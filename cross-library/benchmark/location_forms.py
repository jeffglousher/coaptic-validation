"""Collect ACK-carried and NON Created responses with the pinned native POST clients."""
import argparse
from collections import Counter
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path
import secrets
import socket
import subprocess
from time import monotonic_ns, sleep

import fresh_campaign
import fresh_provenance as pins
import fresh_sources as src
import location_campaign as con
from replay import require
import wire


POLICY = dict(
    id="P-LOCATION-FORMS", role="client", erratum=4949,
    references=["7252/4.2", "7252/4.3", "7252/5.2.1", "7252/5.2.2", "7252/5.2.3",
                "7252/5.3.2", "7252/5.4.1", "7252/5.8.2", "7252/5.10.7"],
    topology="Windows IPv4 loopback. New native process, UDP socket and CON POST /create for each trial. "
             "One piggybacked ACK or one separate NON after an Empty ACK. No private extensions.",
    eligibility="For each client, response type and Location shape require the clean baseline to deliver "
                "the exact body without an ACK or Reset. Unsupported options have no assigned semantics.",
    accept="Deliver the exact 2.01 challenge, with no reply. Include unsupported elective options without "
           "Location and an ordinary elective option alongside both Location options.",
    reject="Reject unrecognized critical 65001 and unsupported reserved options alongside Location. "
           "Silently ignore a rejected ACK. A rejected NON permits an Empty Reset or silence.",
    oracle="Delivery contradicts rejection. A matching ACK to either form, or Reset to ACK, is forbidden. "
           "A matching Empty Reset with no delivery is positive rejection evidence for NON only. "
           "No delivery and silence or POST retries are inconclusive. Extra traffic cannot yield a pass.",
    seed="Native request token and MID. NON MID 0x9700 plus slot with high bit flipped on collision. "
         "One independently random 16-byte challenge per response.",
    budget="220 cells, one attempt each. 3 s client deadline, 6 s receive guard and 8 follow-up datagrams. "
           "35 ms separation for NON. Drain for at least 40 ms after response. Combined record at most 1 MiB.",
    limits="Unprotected POST clients only. No server, exact Plugtest, loss, recovery, timing or performance "
           "claim. NO_RESULT may be a timeout or a local error. No match to a specific implementation cause.")


def schedule():
    # Alternate the order within each pair so neither form always runs first.
    return [dict(case, slot=2*i+j, form=("ACK", "NON")[(i+j) % 2])
            for i, case in enumerate(con.schedule()) for j in range(2)]


def exchange(case, req, challenge):
    if case["form"] == "ACK":
        return b"", wire.response(wire.ACK, 65, req.mid, req.token, challenge, con.options(case))
    mid = (0x9700+case["slot"]).to_bytes(2, "big")
    if mid == req.mid:
        mid = bytes([mid[0] ^ 128, mid[1]])
    return wire.header(wire.ACK, 0, req.mid), wire.response(
        wire.NON, 65, mid, req.token, challenge, con.options(case))


def probe(case, command, env):
    start = monotonic_ns()
    challenge = secrets.token_bytes(16)
    packets = []
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        child = subprocess.Popen([*command, str(port)], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            sock.settimeout(3)
            initial, peer = sock.recvfrom(2048)
            received = monotonic_ns()-start
            require(peer[0] == "127.0.0.1", "non-loopback source")
            empty, reply = exchange(case, con.request(initial), challenge)
            acknowledged = None
            if empty:
                require(sock.sendto(empty, peer) == len(empty), "short ACK")
                acknowledged = monotonic_ns()-start
                sleep(.035)
            require(sock.sendto(reply, peer) == len(reply), "short response")
            sent = monotonic_ns()-start
            sock.settimeout(.04)
            drained = False
            while monotonic_ns()-start < 6_000_000_000 and len(packets) < 8:
                try:
                    data, endpoint = sock.recvfrom(2048)
                except TimeoutError:
                    if child.poll() is not None:
                        drained = True
                        break
                    continue
                require(endpoint == peer, "unrelated reply")
                packets.append(dict(at_ns=monotonic_ns()-start, data=data.hex()))
            stdout, stderr = child.communicate(timeout=.5)
        finally:
            if child.poll() is None:
                child.kill()
            child.wait()
    return dict(**case, request=initial.hex(), request_ns=received, empty=empty.hex(), empty_ns=acknowledged,
                response=reply.hex(), response_ns=sent, challenge=challenge.hex(), rx=packets, drained=drained,
                reference_port=port, client_port=peer[1], elapsed_ns=monotonic_ns()-start, exit=child.returncode,
                stdout=stdout.decode("ascii"), stderr=sha256(stderr).hexdigest())


def plan(info, observer):
    return dict(observer=observer, policy=POLICY, inputs=info, schedule=schedule(),
                driver=pins.code_hash(Path(__file__)), wire=pins.code_hash(Path(wire.__file__)))


def collect(stage, folder, build, output):
    observer = src.run(src.SUITE, "git", "rev-parse", "HEAD")
    src.clean(src.SUITE, observer)
    fresh_campaign.verify(stage, pins.RECEIPT)
    commands, env, info = con.identity(stage, folder, build)
    output.mkdir()
    frozen = plan(info, observer)
    src.save(output/"plan.json", frozen)
    rows = []
    for case in frozen["schedule"]:
        row = probe(case, commands[case["actor"]], env)
        src.save(output/f'{case["slot"]:03}.json', row)
        rows.append(row)
        if len(rows) % 40 == 0:
            print(len(rows), "observations retained", flush=True)
    require(frozen == plan(con.identity(stage, folder, build)[2], observer), "changed images or plan")
    src.clean(src.SUITE, observer)
    path = output/"record.json"
    src.save(path, dict(plan=frozen, rows=rows, finished=datetime.now(timezone.utc).isoformat()))
    require(path.stat().st_size <= 1024**2, "capture budget exceeded")
    print("Retain separately", src.digest(path), flush=True)
    from forms_replay import grades
    results = grades(rows)
    print(dict(Counter((r["form"], r["group"], r["status"]) for r in results)))
    return int(any(r["status"] != "PASS" for r in results))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", type=Path)
    parser.add_argument("folder", type=Path)
    parser.add_argument("build")
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    raise SystemExit(collect(args.stage.resolve(), args.folder.resolve(), args.build, args.output.resolve()))
