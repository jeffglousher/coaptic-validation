"""Verify two retained native Observe clients. Use --capture RUST NATIVE for a new record."""
from argparse import ArgumentParser
from contextlib import ExitStack
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import platform
import re
import subprocess
import sys
import time

import benchmark as b
import observe_peer as o
from replay import require
import run
import wire

SCHEMA = "observe-clients/1"
CORE = "da69b4973f02807067f0b7eb7ea4aca2ad68c89e"
BUILD = "f5314ec3b9ac9aa43a30d04d57320c34fb3979da"
PREVIOUS = "eda036d14d5830f5d261038ff74f731cb27507f9d543e29235759ced43c752fc"
HASHES = {
    "coaptic": "d016df3c3d7b3e5610c67cce75ad3e4e23885e4442199982bfaa9ba4acf4eb8e",
    "libcoap": "574c5f8f9e4a1efb89675245daa401139fd579c55c81487440ca580b23ac3fec",
}
VERSIONS = {"coaptic": "0.0.10", "libcoap": "4.3.5b"}
OTHER = {"coaptic": "libcoap", "libcoap": "coaptic"}
PLAN = [(client, mode) for mode in ("clean", "stale", "pair") for client in OTHER]
PLAN.append(("coaptic", "command"))
POLICY = {
    "case": "P-OBSERVE", "role": "client", "obligation": "Conditional",
    "rfc": ["7641#section-3.1", "7641#section-3.4", "7641#section-3.6", "7641#section-4.1"],
    "profile": "Unprotected IPv4 UDP loopback. Fresh process per arm. CON GET /counter, one relation.",
    "clean": "Independent reference. Initial serial 0xfffffe, then two CON updates 0xffffff, 0. "
             "Require empty ACKs and native delivery of 0,1,2.",
    "stale": "Insert CON serial 0xfffffd with body 9 after 1. ACK it without delivering it. "
             "Pause 250 ms after each ACK for teardown. Stop on observed deregistration.",
    "pair": "Relay registration and two native NON updates unchanged between independent peers. "
            "Wait two seconds for deregistration. Forward any NON Observe=1 and check the server reply. "
            "After client exit increment again. Check five seconds of silence and independent GET 3.",
    "command": "Test Coaptic's separate observe-cancel command with UDP on a private reference socket.",
    "expected": "0,1,2 received in both ordering arms and pair. Same-token cancellation, response "
                "without Observe at the relay and verified absence of a third notification.",
    "oracle": "observe_more.replay using wire.decode, observe_counter, run.expect and native stdout.",
    "seed": "Fixed reference MIDs, serials and bodies. Native MIDs, tokens and ports retained.",
    "limits": "Teardown proves server-side removal when a real request and readback are observed. "
              "No claim of cancellation response delivery to a terminated process. The relay keeps "
              "the server-facing address alive after client exit. No passive RST or timing grade. "
              "Stale delivery is attributed to the shipped peer plus its fixture callback. "
              "The command restriction concerns this adapter, not the library API.",
}


def sources():
    root = b.SUITE.parent
    files = [Path(__file__), b.HERE/"observe_peer.py", b.HERE/"wire.py", b.HERE/"replay.py",
             b.HERE/"benchmark.py", root/"crates/peer-coaptic/src/main.rs",
             *(o.INTEROP/p for p in ("support.rs", "libcoap/peer.c", "run.py", "observe_counter.py"))]
    return {p.resolve().relative_to(root).as_posix(): o.digest(p) for p in files}


def provenance():
    # The separate OSCORE campaign identifies the very same executables.
    # Its security results are not inputs to any unprotected grade.
    raw = (b.HERE / "evidence/windows-20261211/extended/protected-1.json").read_bytes().replace(b"\r\n", b"\n")
    require(sha256(raw).hexdigest() == PREVIOUS, "unknown build receipt")
    build = json.loads(raw)
    require(build["core"] == CORE and build["hashes"] == HASHES and build["build"] == BUILD,
            "wrong executables")
    return dict(receipt="protected-1.json", sha256=PREVIOUS, suite=BUILD, lock=build["lock"],
                flags=build["flags"], rust=build["rust"], libcoap="851533c3cf63d16984d370ce39d586ecb3694971",
                patch="none", c_build="../results.json#/process_campaign/build")


def register(packet, client):
    req = wire.decode(packet)
    require(req.type == wire.CON and req.code == 1 and not req.body and req.token,
            "missing native Observe GET")
    if client == "coaptic":
        o.read_get(packet, True)
    else:
        require(len(req.options) == 3 and req.options[:2] == [(6, b""), *o.counter.PATH]
                and req.options[2][0] == 292 and len(req.options[2][1]) <= 4
                and req.options[2][1][:1] != b"\x00", "C registration or Request-Tag")
    return req


def cancellation(packet, req):
    msg = wire.decode(packet)
    require(msg.type == wire.NON and msg.code == 1 and msg.token == req.token and not msg.body
            and msg.mid != req.mid and msg.options == [(6, b"\x01"), *req.options[1:]],
            "invalid deregistration")


def receipt(step, allowed):
    result = step("receipt")
    require(result["event"] == "response" and type(result["exit_code"]) is int
            and 0 < run.validate_timing(result) <= 15*o.NS, "missing application response")
    text = bytes.fromhex(result["payload_hex"]).decode("ascii")
    require(text in allowed, "impossible application receipt")
    run.expect(result, 69, text.encode("ascii"))
    return text


def ordering(step, req, stale):
    # Use the same serial numbers, values and MIDs as observe_peer.lifecycle.
    token = req.token
    step("to_client", o.response(int.from_bytes(req.mid, "big"), token, b"0", 0xfffffe, ack=True))
    sent = []
    for mid, seq, body in ((0x2e01, 0xffffff, b"1"), (0x2e02, 0xfffffd, b"9"), (0x2e03, 0, b"2")):
        if body == b"9" and not stale:
            continue
        sent.append(body.decode())
        step("to_client", o.response(mid, token, body, seq))
        require(step("from_client") == b"\x60\x00" + mid.to_bytes(2, "big"), "missing CON ACK")
        cancel = step("from_client", budget=o.GUARD, optional=True)
        if cancel:
            cancellation(cancel, req)
            break
    require(len(sent) >= 2, "early teardown before two updates")
    valid = ["0,1,2"] if sent[-1] == "2" else []
    if "9" in sent:
        valid.append("0,1,9")
    delivered = receipt(step, valid)
    ok = delivered == "0,1,2"
    return dict(status="PASS" if ok else "FAIL", delivered=delivered, sent=sent,
                teardown_request=bool(cancel),
                reason="Ordered wrap delivered" if ok else "Stale update delivered to callback")


def independent(step, first, req):
    def change(n):
        packet = o.counter.coap_message(2, 27000+n, b"\x90", o.counter.PATH)
        step("write", packet)
        require(step("read") == b"\x61\x44"+packet[2:5], "counter POST receipt")

    serials, seen = [], set()

    def response(raw, expected):
        msg = wire.decode(raw)
        require(msg.token == req.token and msg.code == 69 and msg.body == expected, "counter receipt")
        if not serials:
            require(msg.type == wire.ACK and msg.mid == req.mid, "registration response")
        else:
            require(msg.type == wire.NON and msg.mid not in seen, "reused or non-NON update")
            seen.add(msg.mid)
        return msg

    def update(raw, value):
        msg = response(raw, value)
        require(len(msg.options) == 1 and msg.options[0][0] == 6, "missing Observe option")
        seq = o.counter.sequence(raw)
        require(not serials or o.counter.newer(serials[-1], seq), "out of order notification")
        serials.append(seq)

    step("to_server", first)
    for i in range(3):
        if i:
            change(i)
        packet = step("from_server", budget=5*o.NS)
        update(packet, str(i).encode())
        step("to_client", packet)
    cancel = step("from_client", optional=True)
    if cancel:
        cancellation(cancel, req)
        step("to_server", cancel)
        require(not response(step("from_server"), b"2").options, "cancel reply still observing")
    delivered = receipt(step, ["0,1,2"])
    change(3)
    note = step("from_server", budget=o.QUIET, optional=True)
    if note:
        update(note, b"3")
    read = o.counter.coap_message(1, 27004, b"\x91", o.counter.PATH)
    step("write", read)
    require(step("read") == o.response(27004, b"\x91", b"3", ack=True), "readback failed")
    if not cancel:
        status, reason = "PARTIAL", "Client process exited without sending cancellation"
    elif note:
        status, reason = "FAIL", "Update on old token after server confirmed cancellation"
    else:
        status, reason = "PASS", "Server confirmed NON deregistration and was silent through POST 3"
    return dict(status=status, delivered=delivered, cancellation=bool(cancel), post_exit=bool(note),
                serials=serials, final="3", reason=reason)


def lifecycle(client, mode, step):
    if mode == "command":
        result = step("receipt")
        require(result == dict(schema=run.SCHEMA, event="error", exit_code=1,
                               message="observe-cancel requires a protected counter GET without other modes")
                and not step("from_client", budget=o.GUARD, optional=True), "different CLI disposition")
        return dict(status="NOT IMPLEMENTED", reason=result["message"])
    first = step("from_client", budget=3*o.NS)
    req = register(first, client)
    if mode == "pair":
        return independent(step, first, req)
    return ordering(step, req, mode == "stale")


def replay(row):
    client, mode = row["client"], row["mode"]
    events = iter(row["trace"])
    ports = row["ports"]
    names = {"relay"}
    if mode != "command":
        names.add("client")
    if mode == "pair":
        names.update(("writer", "server"))
        origin = OTHER[client]
        ready = dict(schema=run.SCHEMA, event="ready", peer=origin, port=ports["server"],
                     transport="udp", stack="coaptic UDP")
        if origin == "libcoap":
            ready.update(stack="libcoap 4.3.5b", libcoap_patch_sha256="none")
        require(row["ready"] == ready, "server identity")
    require(set(ports) == names and len(set(ports.values())) == len(names)
            and all(type(v) is int and 0 < v <= 65535 for v in ports.values()), "socket identity")
    end = 0

    def step(action, data=None, *, budget=2*o.NS, optional=False):
        nonlocal end
        event = next(events, None)
        require(event and event["action"] == action and type(event["at"]) is int and event["at"] >= end
                and type(event["ns"]) is int and 0 < event["ns"] <= 6*o.NS, "missing, short or reordered step")
        end = event["at"] + event["ns"]
        if action == "receipt":
            result = run.decode(event["stdout"])
            require("exit_code" not in result and type(event["exit"]) is int and event["ns"] <= 3*o.NS,
                    "invalid process receipt")
            if mode != "command":
                expected = "std::time::Duration" if client == "coaptic" else "QueryPerformanceCounter"
                require(result["clock"]["name"] == expected and result["elapsed_ns"] <= end
                        and abs(result["elapsed_ns"]/1000 - result["elapsed_us"]) < .001, "client clock")
            return dict(result, exit_code=event["exit"])
        packet = bytes.fromhex(event["wire"])
        local = "writer" if action in ("write", "read") else "relay"
        remote = "client" if action.endswith("client") else "server"
        require(event["local"] == ports[local], "sender changed")
        if packet:
            require(4 <= len(packet) <= 1472 and event["remote"] == ports[remote] and event["ns"] <= budget,
                    "invalid peer, deadline or datagram size")
            if data is not None:
                require(packet == data, "changed stimulus or relay packet")
        else:
            require(optional and event["remote"] is None and event["ns"] >= budget, "short or missing wait")
        return packet

    verdict = lifecycle(client, mode, step)
    require(next(events, None) is None and end <= 25*o.NS, "extra event or lifecycle deadline")
    return verdict


def capture(client, mode, commands):
    ports, trace = {}, []
    row = dict(client=client, mode=mode, ports=ports, trace=trace)
    with ExitStack() as stack:
        relay = stack.enter_context(b.datagram_socket())
        ports["relay"] = relay.getsockname()[1]
        if mode == "pair":
            server = stack.enter_context(run.Server(commands[OTHER[client]], "udp"))
            writer = stack.enter_context(b.datagram_socket())
            ports.update(server=server.number, writer=writer.getsockname()[1])
            row["ready"] = server.ready
        args = run.command(commands[client], "client", "udp", ports["relay"], path="counter",
                           timeout=15000, observe=True)
        if mode == "command":
            args[-1] = "observe-cancel"
        start = time.perf_counter_ns()
        proc = stack.enter_context(subprocess.Popen(args, stdin=subprocess.DEVNULL,
                                                   stdout=subprocess.PIPE, stderr=subprocess.DEVNULL))
        stack.callback(b.stop, proc)

        def step(action, data=None, *, budget=2*o.NS, optional=False):
            at = time.perf_counter_ns()
            event = dict(action=action, at=at-start)
            if action == "receipt":
                stdout, _ = proc.communicate(timeout=3)
                event.update(stdout=stdout.decode("ascii").strip(), exit=proc.returncode)
                require(len(stdout.splitlines()) == 1, "extra application output")
                result = dict(run.decode(stdout), exit_code=proc.returncode)
            else:
                sock = writer if action in ("write", "read") else relay
                peer = "client" if action.endswith("client") else "server"
                if data is not None:
                    addr = (b.LOOPBACK, ports[peer])
                    require(sock.sendto(data, addr) == len(data), "short send")
                    result = data
                else:
                    result, addr = o.receive_for(sock, budget)
                    require((addr is None and optional) or (addr and addr[0] == b.LOOPBACK and result
                            and addr[1] == ports.setdefault(peer, addr[1])), "unexpected sender or timeout")
                event.update(local=sock.getsockname()[1], remote=addr[1] if addr else None, wire=result.hex())
            event["ns"] = time.perf_counter_ns() - at
            trace.append(event)
            return result

        live = lifecycle(client, mode, step)
        if mode == "pair":
            require(server.proc.poll() is None, "lost counter server")
    row["verdict"] = replay(row)
    require(row["verdict"] == live, "live and replay disagree")
    return row


def collect(rust, native, diagnostic=False):
    commands = {"coaptic": rust/"peer-coaptic.exe", "libcoap": native/"peer-libcoap.exe"}

    def identity():
        suite = b.git(b.SUITE, "rev-parse", "HEAD")
        files = sources()
        if not diagnostic:
            for name, expected in files.items():
                raw = subprocess.check_output(["git", "show", f"{suite}:{name}"], cwd=b.SUITE)
                require(sha256(raw.replace(b"\r\n", b"\n")).hexdigest() == expected, "uncommitted source")
        hashes = {name: b.digest(exe) for name, exe in commands.items()}
        require(hashes == HASHES, "unrecognized native clients")
        return dict(suite=suite, core=CORE, hashes=hashes, versions=VERSIONS, sources=files, build=provenance())

    fixed = identity()
    rows = [capture(*key, commands) for key in PLAN]
    require(identity() == fixed, "changed inputs")
    return dict(**fixed, schema=SCHEMA, diagnostic=diagnostic, rows=rows, policy=POLICY, python=sys.version,
                system=platform.platform(), target=platform.machine(), finished=datetime.now(timezone.utc).isoformat())


def verify(data, suite=None, diagnostic=False):
    expected = sources()
    if data["suite"] == "9ee48a5e60409f923f518e5143a05275ca89029d":
        expected["cross-library/benchmark/observe_more.py"] = (
            "5c4d5ee761b3395e5c77ffc6819499060b048ae212522f0a0ef124cd976d8537")
        # This capture predates UDP cancellation in the process adapter.
        expected["tools/interop/support.rs"] = (
            "304c7a1949782c93082d6fd511f2601aaad1664016d2a850fb6372a915b350b5")
    require(data["schema"] == SCHEMA and data["policy"] == POLICY and data["diagnostic"] is diagnostic
            and data["sources"] == expected and data["core"] == CORE and data["build"] == provenance()
            and data["hashes"] == HASHES and data["versions"] == VERSIONS and re.fullmatch("[0-9a-f]{40}", data["suite"])
            and (suite is None or data["suite"] == suite), "different clients, source or policy")
    require(all(type(data[k]) is str and data[k].strip() for k in ("python", "system", "target"))
            and datetime.fromisoformat(data["finished"]).tzinfo is not None, "missing runtime identity")
    rows = data["rows"]
    require([(r["client"], r["mode"]) for r in rows] == PLAN, "missing or reordered trials")
    seen = set()
    results = {k:{} for k in OTHER}
    for row in rows:
        clock = tuple(e["ns"] for e in row["trace"])
        require(clock not in seen, "reused trial")
        seen.add(clock)
        verdict = replay(row)
        require(verdict == row["verdict"], "changed outcome")
        results[row["client"]][row["mode"]] = verdict
    for arms in results.values():
        states = {arms[k]["status"] for k in ("clean", "stale", "pair")}
        arms["status"] = "FAIL" if "FAIL" in states else "PASS" if states == {"PASS"} else "PARTIAL"
    return results


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("record", type=Path)
    parser.add_argument("--capture", nargs=2, type=Path, metavar=("RUST", "NATIVE"))
    args = parser.parse_args()
    if args.capture:
        require(not args.record.exists(), "choose a new output")
        result = collect(*args.capture)
        verify(result)
        with args.record.open("x", encoding="utf8", newline="\n") as out:
            json.dump(result, out, indent=2)
            out.write("\n")
    else:
        result = json.loads(args.record.read_bytes())
    print(verify(result))
