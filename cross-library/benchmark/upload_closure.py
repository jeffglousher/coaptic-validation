"""Isolate final Block1 echo presence using the retained upload clients.

Capture: python -B upload_closure.py NEW_JSON --capture RUST NATIVE
Replay:  python -B upload_closure.py RECORD
"""
from argparse import ArgumentParser
from copy import deepcopy
from datetime import datetime, timezone
from hashlib import sha256
from importlib import metadata
import json
from pathlib import Path
import platform
import re
import subprocess
import sys
import time

import benchmark as b
from replay import require
import upload_campaign as campaign
import upload_matrix as u

NS = 1_000_000_000
# These digests select the same five staged executables and adapter sources
# used for I-BLOCK1. A rebuild belongs in a new comparison population.
INPUT = dict(suite="2958ab1d41afe1f7e3ff84993ab58f7b26dcc6df",
             core="e07fcaddd5ba6526990d974eeef7570d9b73759a",
             record_sha256="8caf22ba1b854c97e54788533fac5d5a467ac3544a8c6d22aa93f2e17abac5be",
             executables="5ea134201e781e414e5eae1c1042adf2d22e3208fe91cf0e244690ea6974a9ed",
             sources="80972aa78170d7a9b8050137b6f126295ec4a3d63400afbff14f8b6c0478d53c",
             aiocoap="bf920ac18e26fc0a4353feb695839db0fea2574f6434fc497916668fccc205bc")
POLICY = dict(
    case="P-BLOCK1-FINAL-ECHO", role="client", requirement="Deliver final 2.04 and payload to the caller.",
    rfc=["7959#section-2.3", "7959#section-2.5", "7959#section-3.2", "7252#section-5.8.3"],
    obligation="Differential interoperability objective. Section 3.2 illustrates a final Block1 echo. "
               "No verdict on whether an origin must include the option.",
    applicability="Native clients transmitting an atomic CON PUT /sink in sixteen 64-byte requests.",
    procedure="Fresh processes on Windows IPv4 UDP loopback. A echoes final Block1, B omits it. "
              "AB with stored, BA with a per-client digest. Acknowledge each non-final block with 2.31.",
    expected="16 exact blocks, identical final ACK policy except Block1, exact 2.04 receipt, exit zero.",
    oracle="upload_closure.grade", deadline_ms=10000, body_sha256=sha256(u.BODY).hexdigest(),
    limits="Normalize native tokens and MIDs per request. No live origin, counter, timing rank or paired-server grade.",
)
UNSUPPORTED = "endpoint does not support blockwise transfers. Try setting block1_size to a larger value"


def digest(value):
    return sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


def sources():
    base = campaign.sources()
    require(digest(base) == INPUT["sources"], "different original adapter sources")
    paths = (Path(__file__), b.HERE/"release_inventory.py", b.HERE/"replay.py")
    return {**base, **{p.name: sha256(p.read_bytes().replace(b"\r\n", b"\n")).hexdigest() for p in paths}}


def plan():
    for round_no, order in enumerate(("AB", "BA")):
        for client in u.STACKS:
            for name in order:
                yield round_no, client, name


def final_body(round_no, client):
    if round_no == 0:
        return b"stored"
    return sha256(b"final-echo-v1\0" + client.encode("ascii") + u.BODY).digest()[:8]


def stimulus(data, block, name, body):
    mid, token, _, _, n, more, szx, payload = u.request(data)
    require((n, more, szx) == (block, block < 15, 2)
            and payload == u.BODY[n*64:(n+1)*64], "different workload")
    if more:
        return u.reference_ack(data)
    return u.wire.response(u.wire.ACK, 68, mid, token, body,
                           b"\xd1\x0e\xf2" if name == "A" else b"")


def grade(row):
    round_no, client, name = row["round"], row["client"], row["arm"]
    require(type(round_no) is int and (round_no, client, name) in set(plan()), "unknown arm")
    body = final_body(round_no, client)
    events = row["events"]
    require(len(events) == 16, "incomplete stimulus")
    end, mids, tag = 0, set(), None
    for i, event in enumerate(events):
        start, sent = event["receive_ns"], event["send_ns"]
        require(type(start) is int and type(sent) is int and end <= start <= sent
                and sent - end <= 2*NS, "invalid timing or missed per-block deadline")
        end = sent
        tx = bytes.fromhex(event["request"])
        mid, token, labels, _, n, more, exp, data = u.request(tx)
        if tag is None:
            tag = labels
        require(mid not in mids and labels == tag and n == i and more == (i < 15) and exp == 2
                and data == u.BODY[64*i:64*(i+1)], "incorrect request")
        mids.add(mid)
        # Literal oracle independent of the live encoder.
        expected = bytes([0x60 | len(token), 95 if more else 68]) + mid + token
        if more or name == "A":
            expected += b"\xd1\x0e" + bytes([16*i + (10 if more else 2)])
        if not more:
            expected += b"\xff" + body
        require(event["reply"] == expected.hex(), "changed ACK")
    require(type(row["elapsed_ns"]) is int and end <= row["elapsed_ns"] <= 10*NS,
            "unconfirmed completion time")
    require(all(type(p) is int and 0 < p <= 65535 for p in (row["local_port"], row["peer_port"]))
            and row["local_port"] != row["peer_port"], "wrong socket pair")
    receipt = row["receipt"]
    require(type(receipt["exit"]) is int and isinstance(receipt["stdout"], str)
            and receipt["diagnostic"] in
            ("none", "other", "Block1 option completely ignored", "Unsupported: " + UNSUPPORTED),
            "unknown receipt")
    if receipt["diagnostic"].startswith("Unsupported: "):
        require(client == "coap-rs" and receipt["exit"] != 0, "contradictory unsupported error")
    if receipt["diagnostic"] == "Block1 option completely ignored":
        require(client == "aiocoap" and name == "B", "unexpected missing-option diagnostic")
    complete = receipt["exit"] == 0 and receipt["stdout"] == "RESULT 68 " + body.hex()
    return dict(status="PASS" if complete else "FAIL", completed=int(complete),
                reason="Exact final receipt" if complete else "Client failed final receipt or exit",
                body_hex=body.hex())


def diagnostic(stderr):
    if "kind: Unsupported" in stderr and UNSUPPORTED in stderr:
        return "Unsupported: " + UNSUPPORTED
    if "Block1 option completely ignored" in stderr:
        return "Block1 option completely ignored"
    return "other" if stderr.strip() else "none"


def trial(command, round_no, client, name):
    row = dict(round=round_no, client=client, arm=name, events=[])
    body = final_body(round_no, client)
    with b.datagram_socket() as sock:
        row["local_port"] = sock.getsockname()[1]
        address = f"127.0.0.1:{row['local_port']}"
        sock.settimeout(2)
        start = time.perf_counter_ns()
        with subprocess.Popen([*command, "put", address], stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, text=True, encoding="utf8", errors="replace") as proc:
            try:
                for n in range(16):
                    tx, peer = sock.recvfrom(65535)
                    received = time.perf_counter_ns() - start
                    require(received <= 10*NS and peer[0] == b.LOOPBACK
                            and row.setdefault("peer_port", peer[1]) == peer[1], "late or foreign client")
                    reply = stimulus(tx, n, name, body)
                    require(sock.sendto(reply, peer) == len(reply), "short send")
                    row["events"].append(dict(request=tx.hex(), reply=reply.hex(),
                                              receive_ns=received, send_ns=time.perf_counter_ns()-start))
                out, err = proc.communicate(timeout=2)
                row["elapsed_ns"] = time.perf_counter_ns() - start
                output = out.strip()
                if output and not re.fullmatch(r"RESULT [0-9]{1,3} [0-9a-f]{0,128}", output):
                    output = "unexpected output"
                row["receipt"] = dict(exit=proc.returncode, stdout=output, diagnostic=diagnostic(err))
                sock.setblocking(False)
                try:
                    sock.recvfrom(65535)
                except BlockingIOError:
                    pass
                else:
                    raise ValueError("extra client datagram")
            finally:
                b.stop(proc)
    row["result"] = grade(row)
    return row


def collect(rust, native, diagnostic_only=False):
    commands = {"coaptic": [rust/"coaptic-upload.exe"], "coap-rs": [rust/"rs-upload.exe"],
                "go-coap": [native/"upload-coap.exe"], "libcoap": [native/"c/Release/upload-libcoap.exe"],
                "aiocoap": [Path(sys.executable), b.PEERS/"upload_aiocoap.py"]}

    def identity():
        hashes = {k: b.digest(cmd[0]) for k, cmd in commands.items()}
        require(digest(hashes) == INPUT["executables"], "use the original staged executables")
        package = Path(metadata.distribution("aiocoap").locate_file("aiocoap"))
        python_sources = {p.relative_to(package).as_posix(): sha256(p.read_bytes().replace(b"\r\n", b"\n")).hexdigest()
                          for p in package.rglob("*.py")}
        require(digest(python_sources) == INPUT["aiocoap"], "different Python package")
        versions = {k: b.capture([*cmd, "version"]) for k, cmd in commands.items()}
        require(versions == u.VERSIONS, "changed client version")
        suite = b.git(b.SUITE, "rev-parse", "HEAD")
        inputs = sources()
        if not diagnostic_only:
            for key, expected in inputs.items():
                path = key if "/" in key else "cross-library/benchmark/" + key
                raw = subprocess.check_output(["git", "show", f"{suite}:{path}"], cwd=b.SUITE)
                require(sha256(raw.replace(b"\r\n", b"\n")).hexdigest() == expected, "uncommitted source")
        return dict(suite=suite, sources=inputs, hashes=hashes, versions=versions)

    data = identity()
    rows = [trial(commands[client], n, client, arm) for n, client, arm in plan()]
    require(identity() == data, "changed inputs")
    return dict(**data, policy=POLICY, original=INPUT, rows=rows, python=sys.version,
                platform=platform.platform(), finished=datetime.now(timezone.utc).isoformat(),
                diagnostic=diagnostic_only)


def verify(doc, suite=None, diagnostic_only=False):
    require(doc["policy"] == POLICY and doc["original"] == INPUT and doc["sources"] == sources()
            and doc["versions"] == u.VERSIONS and digest(doc["hashes"]) == INPUT["executables"]
            and doc["diagnostic"] is diagnostic_only and re.fullmatch("[0-9a-f]{40}", doc["suite"])
            and (suite is None or doc["suite"] == suite), "wrong closure inputs")
    require([(r["round"], r["client"], r["arm"]) for r in doc["rows"]] == list(plan()), "missing arm")
    results, clocks = {}, set()
    for row in doc["rows"]:
        verdict = grade(row)
        signature = tuple((e["receive_ns"], e["send_ns"]) for e in row["events"])
        require(verdict == row["result"] and signature not in clocks, "wrong verdict or repeated clock")
        clocks.add(signature)
        results.setdefault(row["client"], {}).setdefault(row["arm"], []).append(verdict["status"])
    return results


def controls(doc, diagnostic_only=False):
    for mutation in ("client", "arm", "body", "echo", "clock", "receipt", "hash", "missing"):
        changed = deepcopy(doc)
        row = changed["rows"][0]
        if mutation == "client":
            row["client"] = "libcoap"
        elif mutation == "arm":
            row["arm"] = "B"
        elif mutation == "body":
            event = row["events"][3]
            event["request"] = event["request"][:-2] + f"{int(event['request'][-2:], 16) ^ 1:02x}"
        elif mutation == "echo":
            event = row["events"][-1]
            event["reply"] = event["reply"][:-20] + event["reply"][-14:]
        elif mutation == "clock":
            row["events"][3]["receive_ns"] = 0
        elif mutation == "receipt":
            row["receipt"]["stdout"] = "RESULT 68 00"
        elif mutation == "hash":
            changed["hashes"]["aiocoap"] = "0"*64
        else:
            changed["rows"].pop()
        try:
            verify(changed, diagnostic_only=diagnostic_only)
        except ValueError:
            continue
        raise AssertionError("accepted " + mutation)


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("record", type=Path)
    parser.add_argument("--capture", nargs=2, type=Path, metavar=("RUST", "NATIVE"))
    args = parser.parse_args()
    if args.capture:
        require(not args.record.exists(), "select a new record")
        data = collect(*args.capture)
        verify(data)
        with args.record.open("x", encoding="utf8", newline="\n") as output:
            json.dump(data, output, indent=2)
            output.write("\n")
    else:
        data = json.loads(args.record.read_bytes())
    print(verify(data))
    controls(data)
    print("Replayed both arm orders. Rejected eight mutations.")
