"""Predeclared RFC 9175 client probes using the original native POST binaries."""
import argparse
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path
import secrets
import socket
import subprocess
import time

import fresh_sources as src
import location_campaign as client
import location_view as location
from replay import require
import wire

ACTORS = client.ACTORS
CASES = {"created": (), "unauthorized": (), "success-echo": (8,), "eight": (8,),
         "twelve": (12,), "thirteen": (13,), "forty": (40,), "twice": (8, 40)}
CONTROLS = ("created", "unauthorized")
POLICY = dict(
    id="P-ECHO-CLIENT", references=["9175#section-2.2.1", "9175#section-2.3", "9175#section-5",
                                   "7252#section-4.4", "7252#section-5.2.1"],
    topology="Windows IPv4 loopback only. One new native client and one ephemeral reference socket per "
             "unprotected CON POST /create. Each response is a piggybacked ACK. No application effects.",
    eligibility="Require exact application receipts for bare Created and bare Unauthorized for that "
                "actor and round. Retain every trial and gate only the dependent conclusions.",
    oracle="Match endpoint, method, path, empty body, distinct request MID and a single exact opaque Echo "
           "for each automatic retry. Require correct ACK identity and delivery of the exact final code "
           "and payload. Retain token changes. A clean challenge receipt alone is PARTIAL.",
    controls="Bare 2.01 and 4.01 each require one request and exact delivery. 2.01 with Echo checks "
             "delivery only. There is no subsequent application request.",
    limits="RFC 9175 prefers a retry but allows different requests and discards. No automatic retry "
           "does not prove lack of support. Single endpoint, reachability stimulus only. No issuer "
           "security, cross-endpoint isolation, preemptive reuse, protected freshness, OSCORE, "
           "server implementation, timing, throughput or Plugtest grade. Adapter behavior included.",
    budget="Two rotated rounds of five clients and eight cases. One attempt per cell. 3 s client "
           "budget, 6 s process guard, 80 ms receive drain after exit. Stop after eight client "
           "datagrams. At most 2 MiB for the combined record. Never replace a failed trial.",
    seed="Fresh random Echo bytes per challenge, with fixed 00ff prefix at lengths 12, 13 and 40. "
         "Independent 16-byte random values encoded as 32 ASCII hex bytes bind each response to a "
         "receipt. The second challenge, when reached, supersedes the first. Record all draws.",
    adapter="The coap-rs adapter fixes the initial token to 3192. The libcoap callback checks the "
            "initial token. A changed retry token can limit application delivery if the API does not "
            "map it back. Report wire retries separately from the callback result.",
    judgments="A wrong delivered result, malformed or excess traffic, stale Echo or MID reuse fails "
              "the exact fixture. Silence or process errors are inconclusive. No RFC violation follows "
              "from fixture failure alone. No ranking.")


def schedule():
    rows = []
    for rnd in range(2):
        for n, name in enumerate(CASES):
            for offset in range(5):
                actor = ACTORS[(n + offset + 2*rnd) % 5]
                rows.append(dict(slot=len(rows), round=rnd+1, actor=actor, case=name))
    return rows


def draw(name):
    echoes = [(secrets.token_bytes(8) if n == 8 else b"\x00\xff"+secrets.token_bytes(n-2)).hex()
              for n in CASES[name]]
    count = 1 if name == "success-echo" else 1+len(echoes)
    return dict(values=echoes, receipts=[secrets.token_hex(16) for _ in range(count)])


def answer(name, random, index, request):
    code = 129 if name == "unauthorized" else 65
    opts = b""
    if index < len(random["values"]):
        if name != "success-echo":
            code = 129
        opaque = bytes.fromhex(random["values"][index])
        size = len(opaque)
        opts = (bytes([0xd0+size,239]) if size < 13 else bytes([0xdd,239,size-13])) + opaque
    return wire.response(wire.ACK, code, request.mid, request.token,
                         random["receipts"][index].encode("ascii"), opts)


def match(data, random, index, mids):
    if index >= len(random["receipts"]):
        return None
    try:
        req = client.request(data)
    except (ValueError, wire.Mismatch):
        return None
    options = [(11, b"create")]
    if index:
        options.append((252, bytes.fromhex(random["values"][index-1])))
    return req if req.options == options and req.mid not in mids else None


def probe(case, command, env):
    random = draw(case["case"])
    events, mids = [], set()
    peer, ended, guard = None, None, False
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        sock.settimeout(.02)
        start = time.monotonic_ns()
        child = subprocess.Popen([*command, str(port)], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            while len(events) < 8:
                now = time.monotonic_ns()-start
                if ended is None:
                    if child.poll() is not None:
                        ended = now
                    elif now >= 6_000_000_000:
                        guard = True
                        child.kill()
                        child.wait(timeout=1)
                        ended = time.monotonic_ns()-start
                elif now-ended >= 80_000_000:
                    break
                try:
                    data, endpoint = sock.recvfrom(65535)
                except TimeoutError:
                    continue
                require(endpoint[0] == "127.0.0.1", "unexpected source")
                peer = peer or endpoint
                event = dict(port=endpoint[1], rx_ns=time.monotonic_ns()-start, rx=data.hex())
                request = match(data, random, len(events), mids)
                # Stop issuing replies after any divergence from the schedule.
                if (request and endpoint == peer and len(mids) == len(events) and ended is None
                        and event["rx_ns"] < 6_000_000_000):
                    response = answer(case["case"], random, len(events), request)
                    sent = sock.sendto(response, peer)
                    require(sent == len(response), "short UDP send")
                    event.update(tx_ns=time.monotonic_ns()-start, tx=response.hex())
                    mids.add(request.mid)
                events.append(event)
            if ended is None:
                try:
                    child.wait(timeout=max(0, 6-(time.monotonic_ns()-start)/1e9))
                except subprocess.TimeoutExpired:
                    guard = True
                    child.kill()
                    child.wait(timeout=1)
                ended = time.monotonic_ns()-start
            stdout, stderr = child.communicate(timeout=1)
        finally:
            if child.poll() is None:
                child.kill()
            child.wait()
        return dict(**case, **random, events=events, server=port, pid=child.pid, exit=child.returncode, guard=guard,
                    stdout=stdout.hex(), stderr=sha256(stderr).hexdigest(), ended_ns=ended,
                    elapsed_ns=time.monotonic_ns()-start)


def inputs(stage):
    return client.identity(stage, stage/"location-1", location.BUILD)


def collect(stage, output):
    observer = src.run(src.SUITE, "git", "rev-parse", "HEAD")
    src.clean(src.SUITE, observer)
    client.fresh_campaign.verify(stage, client.pins.RECEIPT)
    commands, env, info = inputs(stage)
    output.mkdir()
    plan = dict(observer=observer, policy=POLICY, schedule=schedule(), inputs=info,
                collector=client.pins.code_hash(Path(__file__)))
    src.save(output/"plan.json", plan)
    rows = []
    for case in plan["schedule"]:
        row = probe(case, commands[case["actor"]], env)
        src.save(output/f'{case["slot"]:03}.json', row)
        rows.append(row)
        if len(rows) % 20 == 0:
            print(len(rows), "attempts retained", flush=True)
    require(inputs(stage)[2] == info, "changed POST inputs")
    src.clean(src.SUITE, observer)
    path = output/"record.json"
    src.save(path, dict(plan=plan, rows=rows, finished=datetime.now(timezone.utc).isoformat()))
    require(path.stat().st_size <= 2*1024**2, "capture budget exceeded")
    print("Retain separately", src.digest(path), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    collect(args.stage.resolve(), args.output.resolve())
