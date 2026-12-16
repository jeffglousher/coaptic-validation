"""Repeat both original libcoap modes with an independent tag-aware reference."""
import argparse
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path
import socket
import subprocess
import time

import echo_campaign as live
import echo_modes as modes
import echo_reader as reader
import echo_replay as replay
import fresh_sources as src
from replay import require
import wire

PRIOR = "f1609162f55eea45cb9f4425b5ad8842831f38a2"
PLAN = "4b9dbb92393427d26e3bb38aaee83d8f670b64f332dd362d20ee5caba877ae3d"
RECORD = "eb11f4f90e757968d3380fe26fa1b7e49bfe5f9811975f896bf41ee8f49d0c5a"
IMAGE = "516c08ddef302b4efccdc57eadc7e34861aa226d594a17a7842264e7abb048d7"
POLICY = dict(modes.POLICY, id="P-ECHO-RTAG",
    correction="A single optional Request-Tag of zero through eight bytes is permitted on every "
               "request in either mode. It is independent of Echo. Record tag changes separately. "
               "No body assembly or tag lifetime grade. Reuse the exact executable and order. "
               "Preserve original attempts. Withholding a stimulus because of Request-Tag is a "
               "fixture block and cannot establish a client failure.",
    references=live.POLICY["references"]+["9175#section-3.2","9175#section-3.3"])


def accepted(data, draws, i, mids):
    if i >= len(draws["receipts"]):
        return None
    try:
        msg = live.client.request(data)
    except (ValueError,wire.Mismatch):
        return None
    if msg.mid in mids:
        return None
    options = [(11,b"create")]
    if i:
        options.append((252,bytes.fromhex(draws["values"][i-1])))
    if msg.options[-1][0] == 292:
        options.append(msg.options[-1])
    return msg if options == msg.options else None


def probe(case, command, env):
    draws, events, mids = live.draw(case["case"]), [], set()
    ended, guard, peer = None, False, None
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
        sock.bind(("127.0.0.1",0))
        port = sock.getsockname()[1]
        sock.settimeout(.01)
        start = time.monotonic_ns()
        with subprocess.Popen([str(command),case["mode"],str(port)],env=env,
                              stdout=subprocess.PIPE,stderr=subprocess.PIPE) as proc:
            try:
                while len(events) < 8:
                    now = time.monotonic_ns()-start
                    if ended is None and proc.poll() is not None:
                        ended = now
                    if ended is None and now >= 6_000_000_000:
                        guard = True
                        proc.kill()
                        proc.wait(timeout=1)
                        ended = time.monotonic_ns()-start
                    if ended is not None and now-ended >= 80_000_000:
                        break
                    try:
                        packet, remote = sock.recvfrom(65535)
                    except TimeoutError:
                        continue
                    require(remote[0] == "127.0.0.1","foreign traffic")
                    peer = peer or remote
                    event = dict(port=remote[1],rx_ns=time.monotonic_ns()-start,rx=packet.hex())
                    i = len(events)
                    events.append(event)
                    if ended is None and event["rx_ns"] < 6_000_000_000 and peer == remote and len(mids) == i:
                        request = accepted(packet,draws,i,mids)
                        if request is not None:
                            reply = live.answer(case["case"],draws,i,request)
                            require(sock.sendto(reply,peer) == len(reply),"short response")
                            event.update(tx=reply.hex(),tx_ns=time.monotonic_ns()-start)
                            mids.add(request.mid)
                if ended is None:
                    try:
                        proc.wait(timeout=max(0,6-(time.monotonic_ns()-start)/1e9))
                    except subprocess.TimeoutExpired:
                        guard = True
                        proc.kill()
                        proc.wait(timeout=1)
                    ended = time.monotonic_ns()-start
                stdout, stderr = proc.communicate(timeout=1)
            finally:
                if proc.poll() is None:
                    proc.kill()
        return dict(**case, **draws, events=events, server=port,pid=proc.pid,exit=proc.returncode,
                    guard=guard,stdout=stdout.hex(),stderr=sha256(stderr).hexdigest(),
                    ended_ns=ended,elapsed_ns=time.monotonic_ns()-start)


def separate(data):
    """Remove only a single final tag at the proven option boundary, never a suffix of a value."""
    pos = 4+(data[0]&15) if data else 0
    if data[pos:pos+7] != b"\xb6create":
        return data, None
    pos += 7
    if pos == len(data):
        return data,None
    if data[pos] >> 4 == 13 and data[pos+1:pos+2] == b"\xe4":
        n = data[pos]&15
        if n < 13:
            pos += 2+n
        elif n == 13 and pos+2 < len(data):
            pos += 3+13+data[pos+2]
        else:
            return data,None
        prefix = b"\xd0\x1b"   # 292 - 252 - 13
    else:
        prefix = b"\xe0\x00\x0c"  # 292 - 11 - 269
    option = data[pos:]
    size = len(option)-len(prefix)
    if 0 <= size <= 8 and option.startswith(bytes([prefix[0]+size])+prefix[1:]):
        return data[:pos], option[len(prefix):].hex()
    return data,None


def normalize(row):
    events, tags = [], []
    for event in row["events"]:
        data, tag = separate(replay.raw(event["rx"],65535))
        events.append(dict(event,rx=data.hex()))
        tags.append(tag)
    return dict(row,events=events), tags


def superseded(pilot):
    output = []
    for row,old in zip(pilot["raw"]["rows"],pilot["rows"],strict=True):
        _, tags = normalize(row)
        item = dict(old,original=old["status"],tags=tags)
        if old["replies"] == 0 and tags and tags[0] is not None:
            require(all(live.match(separate(bytes.fromhex(e["rx"]))[0],row,0,set())
                        and "tx" not in e for e in row["events"]), "unverified tag refusal")
            item.update(status="BLOCKED",reason="Reference withheld every response to a valid tagged request.",
                        wire="No challenge issued. Original fixture verdict "+old["status"]+".")
        output.append(item)
    return output


def grades(rows, default, pilot):
    stripped, tags = zip(*(normalize(row) for row in rows),strict=True)
    results = modes.grades(list(stripped), default["rows"]+pilot["rows"])
    return [dict(result,tags=tag,original=result["status"]) for result,tag in zip(results,tags,strict=True)]


def collect(stage, root):
    observer = src.run(src.SUITE,"git","rev-parse","HEAD")
    src.clean(src.SUITE,observer)
    _, env, original = live.inputs(stage)
    prior = root/"mode-1"
    proof = modes.built(stage/"location-1",prior)
    require(src.digest(prior/"trials/record.json") == RECORD and proof["exe"] == IMAGE and
            proof == src.read(prior/"trials/record.json")["plan"]["build"],"different executable")
    plan = dict(observer=observer,policy=POLICY,schedule=modes.schedule(),original=original,
                image=IMAGE,parent=RECORD,driver=live.client.pins.code_hash(Path(__file__)))
    out = root/"mode-2"
    out.mkdir()
    src.save(out/"plan.json",plan)
    rows = []
    for case in plan["schedule"]:
        row = probe(case,modes.image(prior),env)
        src.save(out/f'{case["slot"]:03}.json',row)
        rows.append(row)
    src.clean(src.SUITE,observer)
    require(modes.built(stage/"location-1",prior) == proof and live.inputs(stage)[2] == original,
            "changed build")
    path = out/"record.json"
    src.save(path,dict(plan=plan,rows=rows,finished=datetime.now(timezone.utc).isoformat()))
    require(path.stat().st_size <= 2*1024**2,"capture budget exceeded")
    print("Plan",src.digest(out/"plan.json"),"record",src.digest(path))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage",type=Path)
    parser.add_argument("root",type=Path)
    args = parser.parse_args()
    collect(args.stage.resolve(),args.root.resolve())
