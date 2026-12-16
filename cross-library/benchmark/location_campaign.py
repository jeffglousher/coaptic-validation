"""Separate CON responses to POST, scoped to RFC 7252 EID 4949."""
import argparse
from collections import Counter
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import secrets
import socket
import subprocess
import time

import fresh_campaign
import fresh_provenance as pins
import fresh_sources as src
import location_build as builds
from replay import require
import wire

ACTORS = ("coaptic", "libcoap", "go-coap", "coap-rs", "aiocoap")
LOCATIONS = ("none", "path", "query", "both")
RESERVED = (128, 132, 136, 140)
POLICY = dict(id="P-LOCATION-RESERVED", erratum=4949, role="client",
    references=["7252#section-5.10.7", "7252#section-4.2", "7252#section-5.4.1", "7252#section-5.8.2"],
    topology="Windows IPv4 loopback. Separate CON Created response to confirmable POST /create. "
             "One new native client, process and reference socket per trial. No extensions registered.",
    eligibility="Reserved option unsupported, alongside Location-Path or Location-Query. Require the "
                "corresponding clean shape to deliver the exact challenge and acknowledge the separate CON.",
    expected="Reject an unsupported reserved option in the presence of Location. Expect a matching "
             "Empty Reset and no delivery. Test unsupported critical option 65001 separately. "
             "An elective option on its own is an acceptance control.",
    oracle="A matching ACK or delivered challenge contradicts rejection. Require both a matching Empty "
           "Reset and no delivery for a rejection pass. Silence alone, missing receipt, runtime and "
           "infrastructure problems give no pass.",
    budget="One attempt per cell. 110 cells. 3 s client deadline, 6 s harness guard per process. "
           "At most 1 MiB combined record. No timing or retry claim.",
    seed="Native request MID and token. Separate response MID 0x9b00 + slot, high bit flipped on "
         "collision. Independent 16-byte challenge per response retained with the datagrams.",
    limits="Unprotected separate CON only. No piggybacked ACK or NON inference. No application policy "
           "for creating resources. No assigned private extensions. Related CORE_18 and CORE_19 "
           "use different paths, requests and options and receive no credit.")


def schedule():
    shapes = [(name, 0) for name in LOCATIONS]
    shapes += [("both", 65000), ("both", 65001)]
    shapes += [(name, n) for n in RESERVED for name in LOCATIONS]
    return [dict(slot=i*5+j, actor=ACTORS[(i+j) % 5], location=name, option=n,
                 group="critical" if n == 65001 else "EID 4949" if n in RESERVED and name != "none" else "accept")
            for i, (name, n) in enumerate(shapes) for j in range(5)]


def options(case):
    # Small fixed options. No endpoint encoder participates in the reference.
    shape, number = case["location"], case["option"]
    body, previous = b"", 0
    if shape in ("path", "both"):
        body, previous = b"\x81x", 8
    if shape in ("query", "both"):
        body += (b"\xc3" if previous else b"\xd3\x07") + b"v=1"
        previous = 20
    if number:
        delta = number - previous
        body += b"\xd0"+bytes([delta-13]) if delta < 269 else b"\xe0"+(delta-269).to_bytes(2, "big")
    return body


def request(raw):
    require(len(raw) >= 4 and raw[0] >> 4 == 4 and raw[1] == 2, "expected CON POST")
    # POST with no body. Reuse the direct-request decoder only for the
    # token, URI and option syntax after checking the original method.
    msg = wire.decode(raw[:1]+b"\x01"+raw[2:])
    require([v for n, v in msg.options if n == 11] == [b"create"] and not msg.body, "wrong POST fixture")
    return msg


def exchange(case, req, payload):
    mid = (0x9b00+case["slot"]).to_bytes(2, "big")
    if mid == req.mid:
        mid = bytes([mid[0] ^ 128, mid[1]])
    return (wire.header(wire.ACK, 0, req.mid),
            wire.response(wire.CON, 65, mid, req.token, payload, options(case)))


def probe(case, command, env):
    start = time.monotonic_ns()
    challenge = secrets.token_bytes(16)
    packets = []
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        child = subprocess.Popen([*command, str(port)], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            sock.settimeout(3)
            initial, peer = sock.recvfrom(2048)
            require(peer[0] == "127.0.0.1", "non-loopback source")
            req = request(initial)
            ack, response = exchange(case, req, challenge)
            sock.sendto(ack, peer)
            time.sleep(.035)
            sock.sendto(response, peer)
            sock.settimeout(.04)
            while time.monotonic_ns()-start < 6_000_000_000 and len(packets) < 8:
                try:
                    data, endpoint = sock.recvfrom(2048)
                except TimeoutError:
                    if child.poll() is not None:
                        break
                    continue
                require(endpoint == peer, "unrelated reply")
                packets.append(data.hex())
            stdout, stderr = child.communicate(timeout=.5)
        finally:
            if child.poll() is None:
                child.kill()
            child.wait()
    return dict(**case, request=initial.hex(), empty=ack.hex(), response=response.hex(), rx=packets,
                challenge=challenge.hex(), client_port=peer[1], reference_port=port,
                stdout=stdout.decode("ascii").strip(), stderr=sha256(stderr).hexdigest(), exit=child.returncode,
                elapsed_ns=time.monotonic_ns()-start)


def identity(stage, folder, build):
    require(src.digest(folder/"build.json") == build, "changed Location build record")
    meta = src.read(folder/"build.json")
    source = meta["source"]
    builds.check(folder, source["suite"])
    require(source == src.read(folder/"source.json") and source["core"] == src.CANDIDATE
            and source["libcoap"] == src.LIBCOAP and source["aiocoap"] == src.AIOCOAP
            and source["builder"] == pins.code_hash(Path(builds.__file__)) and source["common"] == pins.RECEIPT
            and meta["images"] == builds.images(folder) and meta["rust"]["command"] == builds.CMD
            and meta["rust"]["log"] == src.digest(folder/"cargo.jsonl") and meta["c"]["log"] == src.digest(folder/"cmake.log")
            and meta["c"]["library"] == src.digest(folder/"build/native/libcoap/Release/coap-3.lib")
            and meta["images"]["libcoap"] == src.digest(folder/"build/Release/location-libcoap.exe")
            and meta["images"]["go-coap"] == meta["go"]["sha256"], "changed Location inputs")
    _, exe, env, proof = fresh_campaign.context(stage)
    commands = {k: [str(folder/"bin"/(name+".exe"))] for k, name in builds.NAMES.items()}
    commands["aiocoap"] = [str(exe), "-B", str(folder/"suite/cross-library/peers/location/client.py")]
    return commands, env, dict(build=build, source=source, images=meta["images"], python=proof["images"]["aiocoap"],
                               aiocoap=proof["package"], driver=pins.code_hash(Path(__file__)))


def collect(stage, folder, build):
    observer = src.run(src.SUITE, "git", "rev-parse", "HEAD")
    src.clean(src.SUITE, observer)
    fresh_campaign.verify(stage, pins.RECEIPT)
    commands, env, info = identity(stage, folder, build)
    output = folder/"trials"
    output.mkdir()
    plan = dict(policy=POLICY, schedule=schedule(), inputs=info, observer=observer)
    src.save(output/"plan.json", plan)
    rows = []
    for case in plan["schedule"]:
        row = probe(case, commands[case["actor"]], env)
        src.save(output/f'{case["slot"]:03}.json', row)
        rows.append(row)
        if len(rows) % 20 == 0:
            print(len(rows), "observations retained", flush=True)
    require(identity(stage, folder, build)[2] == info, "changed images")
    src.clean(src.SUITE, observer)
    path = output/"record.json"
    src.save(path, dict(plan=plan, rows=rows, finished=datetime.now(timezone.utc).isoformat()))
    require(path.stat().st_size <= 1024**2, "capture budget exceeded")
    print("Retain separately", src.digest(path), flush=True)
    from location_replay import grades
    results = grades(rows)
    print(dict(Counter((r["group"], r["status"]) for r in results)))
    return int(any(r["status"] != "PASS" for r in results))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", type=Path)
    parser.add_argument("folder", type=Path)
    parser.add_argument("build_sha256")
    args = parser.parse_args()
    raise SystemExit(collect(args.stage.resolve(), args.folder.resolve(), args.build_sha256))
