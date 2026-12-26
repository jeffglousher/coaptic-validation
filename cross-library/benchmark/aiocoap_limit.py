"""Observe aiocoap's native per-remote transmission queue on IPv4 loopback.

Capture with python -B aiocoap_limit.py NEW.json --capture [--diagnostic].
Replay a sealed acquisition with FILE --suite COMMIT --sha256 DIGEST.
"""
import argparse
from contextlib import ExitStack
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import re
import secrets
import select
import sys

import client_soak as control
from client_soak import b, clock, observe, wire
from replay import require

ADAPTER = b.PEERS / "aiocoap_limit.py"
HOLD, QUIET = 400_000_000, 120_000_000
LIMIT, TOTAL = 2_000_000_000, 7_000_000_000
POLICY = dict(
    case="R-CAPACITY", actor="aiocoap", role="client", version="0.4.16",
    rfc=["7252#section-4.7", "7252#section-5.2.1", "7252#section-5.3.2"],
    obligation="Native transmission queue, NSTART=1 per remote",
    profile="Windows, one isolated -I -B simple6 context. IPv4 loopback, unprotected CON GET /test, "
            "one remote, default block handling. Two overlapping requests per cycle.",
    procedure="Observe A on wire. Submit B and confirm B in the native backlog with A active. "
              "Withhold A's ACK for 400 ms. Return piggybacked 2.05, verify B, respond and "
              "observe both application receipts. Repeat after 120 ms quiet. Require clean "
              "exit, empty exchange state and another 120 ms quiet.",
    expected="Four verified responses on one socket. No second transmission before A's ACK "
             "in either cycle. Two seconds per event including gaps, submission to observations "
             "and ACK to resulting wire and application events. Seven seconds overall after READY.",
    seed="Fresh 16-byte seed. SHA-256(seed + one-byte request index + raw GET)[:16].",
    oracle="Independent UDP origin and replay. Read-only observation of aiocoap 0.4.16 "
           "MessageManager.send_message, _backlogs, _active_exchanges and _send_initially. "
           "Match simple6 hostinfo_local to the observed UDP source. Use the shared monotonic "
           "clock to relate child observations to the origin.",
    limits="NSTART bounds outstanding transmissions. No immediate refusal, maximum queue depth, "
           "memory bound, fairness, timing ranking or other transport claim.")
TOKEN = r"(?:[0-9a-f]{2}){1,8}|-"


def sources():
    paths = [Path(__file__), ADAPTER]
    paths.extend(b.HERE / (name + ".py") for name in
                 ("benchmark", "wire", "replay", "observe_peer", "client_soak", "stability"))
    return {p.relative_to(b.SUITE.parent).as_posix(): observe.digest(p) for p in paths}


def exercise(step, seed):
    mids, tokens, holds, delays = set(), set(), [], []

    def request(n):
        event = step("rx")
        raw = bytes.fromhex(event["value"])
        message = wire.decode(raw)
        require(message.type == wire.CON and message.code == 1 and
                message.options == [(11, b"test")] and not message.body and
                message.mid not in mids and message.token not in tokens, "wrong GET or reused identifier")
        mids.add(message.mid)
        tokens.add(message.token)
        body = sha256(seed + bytes([n]) + raw).digest()[:16]
        identity = f"{int.from_bytes(message.mid, 'big')} {message.token.hex() or '-'}"
        ack = wire.response(wire.ACK, 69, message.mid, message.token, body).hex()
        return event, identity, ack, f"RESULT {n} 69 {identity} {body.hex()}"

    for a in (1, 3):
        second = a + 1
        start = step("cmd", f"GET {a}")
        first, ident, response, result = request(a)
        peer = first["peer"]
        sent = step("native", f"SEND {a} {ident} {peer}")
        require(start["start"] < sent["at"] < first["end"] and sent["end"]-start["start"] <= LIMIT,
                "incorrect first send time")

        submit = step("cmd", f"GET {second}")
        queued = step("native")
        require(submit["start"] < queued["at"] and queued["end"]-submit["start"] <= LIMIT,
                "incorrect backlog time")
        step("hold")
        release = step("tx", response)
        holds.append(release["start"] - queued["received"])
        require(HOLD <= holds[-1] <= LIMIT, "incorrect hold after queue observation")
        next_packet, new_ident, reply, delivered = request(second)
        require(queued["value"] == f"QUEUED {second} {new_ident} {ident.split()[0]} {peer}",
                "wrong active or queued request")
        delays.append(next_packet["end"] - release["start"])

        # The child may report A's delivery before or after B's send, and the
        # parent can read the UDP socket and the pipe in either scheduler order.
        pair = [step("native"), step("native")]
        events = {item["value"]: item["at"] for item in pair}
        send = f"SEND {second} {new_ident} {peer}"
        require(set(events) == {result, send} and release["start"] < events[send] < next_packet["end"]
                and release["start"] < events[result] and pair[-1]["end"]-release["start"] <= LIMIT,
                "early send or incorrect first delivery")
        answer = step("tx", reply)
        final = step("native", delivered)
        require(answer["start"] < final["at"] and final["end"]-answer["start"] <= LIMIT,
                "incorrect second delivery time")
        step("quiet")

    stop = step("cmd", "STOP")
    require(step("exit", "0")["end"]-stop["start"] <= LIMIT, "slow shutdown")
    step("quiet")
    return dict(status="PASS", completions=len(mids), queued=len(holds), immediate_refusals=0,
                reused=2, hold_ns=holds, release_to_wire_ns=delays)


def replay(row):
    require(set(row) == {"port", "peer", "seed", "commitment", "trace"} and
            all(type(p) is int and 0 < p < 65536 for p in (row["port"], row["peer"])) and
            row["port"] != row["peer"], "invalid endpoint")
    require(re.fullmatch("[0-9a-f]{32}", row["seed"]), "invalid seed")
    seed = bytes.fromhex(row["seed"])
    require(sha256(seed).hexdigest() == row["commitment"], "changed seed")
    require(isinstance(row["trace"], list) and all(type(e) is dict for e in row["trace"]), "invalid trace")
    events = iter(row["trace"])
    previous = observed = received = 0

    def step(action, expected=None):
        nonlocal previous, observed, received
        e = next(events, None)
        keys = {"action", "start", "end", "value"}
        if action in ("tx", "rx"):
            keys.add("peer")
        if action == "native":
            keys.update(("at", "received"))
        require(e and set(e) == keys and e["action"] == action and
                (expected is None or e["value"] == expected), "unexpected event")
        start, end = e["start"], e["end"]
        require(type(start) is type(end) is int and previous <= start < end <= TOTAL and
                end - previous <= LIMIT, "invalid time budget")
        previous = end
        if action in ("rx", "tx"):
            require(type(e["peer"]) is int and e["peer"] == row["peer"] and
                    bytes.fromhex(e["value"]).hex() == e["value"], "changed socket or bytes")
        if action == "native":
            require(type(e["at"]) is type(e["received"]) is int and
                    observed < e["at"] < e["received"] <= end and received < e["received"],
                    "invalid native timing")
            observed, received = e["at"], e["received"]
        if action in ("hold", "quiet"):
            require(e["value"] is None and end - start >= (HOLD if action == "hold" else QUIET),
                    "insufficient silence")
        return e

    verdict = exercise(step, seed)
    require(next(events, None) is None, "trailing event")
    return verdict


def capture(row):
    seed = secrets.token_bytes(16)
    row.update(seed=seed.hex(), commitment=sha256(seed).hexdigest(), trace=[])
    with ExitStack() as stack:
        command = [sys.executable, "-I", "-B", str(ADAPTER)]
        sock, proc, lines, _, pump = control.start(stack, command)
        row["port"] = sock.getsockname()[1]
        origin = clock()

        def step(action, expected=None):
            start = clock() - origin
            e = dict(action=action, start=start, value=expected)
            if action == "cmd":
                require(not select.select([sock], [], [], 0)[0] and lines.empty(), "early activity")
                proc.stdin.write((expected + "\n").encode("ascii"))
            elif action == "rx":
                raw, address = observe.receive_for(sock, LIMIT)
                require(address and address[0] == b.LOOPBACK, "missing loopback packet")
                row.setdefault("peer", address[1])
                e.update(value=raw.hex(), peer=address[1])
                require(address[1] == row["peer"], "socket changed")
            elif action == "tx":
                raw = bytes.fromhex(expected)
                e["peer"] = row["peer"]
                require(sock.sendto(raw, (b.LOOPBACK, row["peer"])) == len(raw), "short send")
            elif action == "native":
                received, line = lines.get(timeout=2)
                stamp, _, value = line.partition(" ")
                if not (re.fullmatch(r"[0-9]{1,20}", stamp) and
                        re.fullmatch(rf"(?:SEND [1-4] [0-9]{{1,5}} ({TOKEN}) [0-9]{{1,5}}|"
                                     rf"QUEUED [24] [0-9]{{1,5}} ({TOKEN}) [0-9]{{1,5}} [0-9]{{1,5}}|"
                                     rf"RESULT [1-4] [0-9]{{1,3}} [0-9]{{1,5}} ({TOKEN}) [0-9a-f]{{32}})", value)):
                    row["diagnostic_sha256"] = sha256(line.encode()).hexdigest()
                    raise ValueError("unexpected adapter diagnostic")
                e.update(value=value, at=int(stamp)-origin, received=received-origin)
            elif action in ("hold", "quiet"):
                until = origin + start + (HOLD if action == "hold" else QUIET)
                while (left := until - clock()) > 0:
                    require(not select.select([sock], [], [], left / 1e9)[0], "extra datagram")
                require(lines.empty(), "unexpected output")
            elif action == "exit":
                e["value"] = str(proc.wait(timeout=2))
                pump.join(1)
                require(not pump.is_alive() and lines.qsize() == 1 and lines.get()[1] == "", "trailing output")
            else:
                raise ValueError(action)
            e["end"] = clock() - origin
            row["trace"].append(e)
            require(expected is None or expected == e["value"], "unexpected result")
            return e

        result = exercise(step, seed)
    require(replay(row) == result, "replay disagreement")
    return result


def identity(diagnostic):
    require(sys.platform == "win32", "Windows profile required")
    info = observe.identity()
    imported = b.capture([sys.executable, "-I", "-B", "-c", "import aiocoap; print(aiocoap.__file__)"])
    expected = observe.metadata.distribution("aiocoap").locate_file("aiocoap/__init__.py")
    require(Path(imported).samefile(expected), "different isolated package")
    require(info["suite"] and (diagnostic or not info["dirty"]), "dirty checkout")
    return dict(suite=info["suite"], diagnostic=diagnostic, policy=POLICY, sources=sources(),
                package=info["package_sha256"], version=info["version"], os=info["os"],
                python=info["python"], launcher=info["executable_sha256"],
                interpreter=b.digest(Path(sys._base_executable)))


def verify(doc, suite):
    fields = {"suite", "diagnostic", "policy", "sources", "package", "version", "os", "python",
              "launcher", "interpreter", "row", "result", "finished"}
    require(set(doc) == fields and doc["suite"] == suite and re.fullmatch("[a-f0-9]{40}", suite)
            and doc["diagnostic"] is False and doc["policy"] == POLICY and doc["sources"] == sources()
            and doc["package"] == observe.PACKAGE_SHA256 and doc["version"] == POLICY["version"]
            and datetime.fromisoformat(doc["finished"]).tzinfo == timezone.utc, "unexpected acquisition")
    require(all(re.fullmatch("[a-f0-9]{64}", doc[k]) for k in ("launcher", "interpreter")) and
            all(type(doc[k]) is str and 0 < len(doc[k]) <= 256 and doc[k].isprintable()
                for k in ("python", "os")), "invalid runtime")
    require(doc["os"].startswith("Windows-"), "wrong platform")
    result = replay(doc["row"])
    # Python otherwise treats False and 0, or 2.0 and 2, as equal.
    require(json.dumps(doc["result"], sort_keys=True, allow_nan=False) ==
            json.dumps(result, sort_keys=True), "changed verdict")
    return result


def pinned(path, suite, digest):
    raw = path.read_bytes().replace(b"\r\n", b"\n")
    require(sha256(raw).hexdigest() == digest, "unknown evidence digest")
    return verify(json.loads(raw), suite)


def collect(path, diagnostic):
    failed = path.with_suffix(".incomplete.json")
    require(not path.exists() and not failed.exists(), "choose a fresh output")
    report = identity(diagnostic)
    row = report["row"] = {}
    try:
        result = capture(row)
        require(identity(diagnostic) == {k: v for k, v in report.items() if k != "row"}, "changed inputs")
        report.update(result=result, finished=datetime.now(timezone.utc).isoformat())
        if not diagnostic:
            verify(report, report["suite"])
    except Exception as exc:
        control.save(failed, dict(**report, interruption=type(exc).__name__))
        raise
    control.save(path, report)
    print(result)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("record", type=Path)
    parser.add_argument("--capture", action="store_true")
    parser.add_argument("--diagnostic", action="store_true")
    parser.add_argument("--suite")
    parser.add_argument("--sha256")
    args = parser.parse_args()
    if args.capture and not (args.suite or args.sha256):
        collect(args.record, args.diagnostic)
    elif args.suite and args.sha256 and not (args.diagnostic or args.capture):
        print(pinned(args.record, args.suite, args.sha256))
    else:
        parser.error("use --capture [--diagnostic] or replay with --suite and --sha256")
