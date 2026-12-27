"""Controlled Block2 interruption. Keep server alive, test client process restart separately."""
import argparse
import hashlib
import json
from pathlib import Path
import select
import subprocess
import sys
import time

import benchmark as b
from replay import replay_udp, require
import wire

PEERS = ("coaptic", "coap-rs", "aiocoap", "libcoap", "go-coap")
CASE = dict(kind="block2", path="large", code=69, representation="offset-pattern-1024")
POLICY = dict(case="R-INTERRUPTION", seconds=16, recovery_seconds=5,
              standard="RFC 7959 section 2.4 and RFC 7252 section 4.2",
              fixture="1024-byte immutable representation, 64-byte blocks, CON, unprotected IPv4 loopback",
              server="Pause after block zero, then resume at block one on the same socket. Verify the full body.",
              client="Discard every request for block one. Require a byte-identical retry and bounded unsuccessful exit. "
                     "After the gap require a fresh client process to verify all bytes from block zero.",
              scope="Application restart, no same-client recovery or persistent state claim. "
                    "Neither deadline is an RFC requirement.")


def start_server(conn, peer, record, index):
    tag = (0x1240 + index).to_bytes(2, "big")
    token = (0x3a80 + index).to_bytes(2, "big")
    request = wire.request("large", mid=tag, token=token,
                           extra_options=wire.block2_option(index, False, 2, previous=11))
    _, message = b.server_exchange(conn, peer, record, {"path": "large", "code": 69}, request)
    wire.check(message.block2_fields == (index, index < 15, 2) and
               message.body == wire.LARGE_BODY[index*64:index*64+64], "wrong response fragment")


def interrupt_client(command, obs):
    with b.datagram_socket() as conn, b.client(command, conn.getsockname()[1], "large") as proc:
        raw, peer = b.receive(conn, obs, 3, "client-to-reference")
        req = b.check_request(raw, CASE, conn.getsockname()[1], receiver=True)
        wire.check(req.block2_fields in (None, (0, False, 2)), "wrong starting descriptor")
        b.send(conn, obs, "reference-to-client", wire.response(
            wire.ACK, 69, req.mid, req.token, wire.LARGE_BODY[:64],
            wire.block2_option(0, True, 2)), peer)
        start = time.monotonic_ns()
        obs["discard_ns"] = []
        while proc.poll() is None and time.monotonic_ns() - start < 14_000_000_000:
            if select.select([conn], [], [], .05)[0]:
                b.receive(conn, obs, 1, "client-to-reference")
                obs["discard_ns"].append(time.monotonic_ns() - start)
                wire.check(len(obs["discard_ns"]) <= 8, "excessive retries")
        stdout, stderr = proc.communicate(timeout=.5)
        obs.update(exit=proc.returncode, stdout=stdout.strip()[:256],
                   last_diagnostic=stderr.strip().splitlines()[-1][:180] if stderr.strip() else "",
                   exit_ns=time.monotonic_ns() - start)
    return start


def verify_interrupted(obs, *, receiver):
    from replay import Trace, request_for
    trace = Trace("client", obs["datagrams"])
    _, first = request_for(trace, CASE, 0, 2, False, receiver=receiver)
    require(first.block2_fields in (None, (0, False, 2)), "wrong block zero")
    require(trace.transfer("server") == wire.response(
        wire.ACK, 69, first.mid, first.token, wire.LARGE_BODY[:64], wire.block2_option(0, True, 2)),
        "changed first reply")
    raw, second = request_for(trace, CASE, 1, 2, False, receiver=receiver)
    require(second.mid != first.mid and second.block2_fields == (1, False, 2), "wrong continuation")
    times = obs["discard_ns"]
    require(type(times) is list and 2 <= len(times) <= 8 and all(type(t) is int for t in times)
            and 0 <= times[0] < 1_000_000_000 and 1_000_000_000 <= times[1] - times[0] <= 6_000_000_000
            and all(a < b for a, b in zip(times, times[1:])), "missing or mistimed retry")
    for _ in times[1:]:
        require(trace.transfer("client") == raw, "changed retry")
    marker = object()
    require(next(trace.events, marker) is marker, "unaccounted-for requests")
    require(type(obs["exit"]) is int and obs["exit"] in (1, 3) and obs["stdout"] == ""
            and type(obs["exit_ns"]) is int and times[-1] <= obs["exit_ns"] <= 14_500_000_000,
            "not a bounded unsuccessful exit")


def verify_restart(obs, *, receiver):
    require("restart_error" not in obs, "client restart failed")
    replay_udp("client", CASE, obs["restart"], receiver=receiver)
    require(obs["restart"]["blocks"] == 16, "restart did not use sixteen blocks")


def client_diagnostics(row):
    """Separate the observed interruption and restart from the strict sender grade."""
    obs = row["client"]
    result = {}
    for phase, check in (("interruption", verify_interrupted), ("restart", verify_restart)):
        try:
            if phase == "restart":
                check_window(row, "client")
            check(obs, receiver=True)
        except (ValueError, wire.Mismatch, StopIteration, KeyError) as exc:
            result[phase] = dict(verified=False, reason=str(exc) or "missing evidence")
        else:
            result[phase] = dict(verified=True)
    return result


def run(command):
    server = dict(datagrams=[])
    client = dict(datagrams=[])
    with b.server(command, server) as port, b.datagram_socket() as conn:
        peer = b.LOOPBACK, port
        start_server(conn, peer, server, 0)
        paused = time.monotonic_ns()
        cut = interrupt_client(command, client)
        time.sleep(max(0, 16 - (time.monotonic_ns() - cut) / 1e9))
        now = time.monotonic_ns()
        server["gap_ns"] = now - paused
        for n in range(1, 16):
            start_server(conn, peer, server, n)
        server.update(recovery_ns=time.monotonic_ns()-now, blocks=16,
                      assembled_body_sha256=hashlib.sha256(wire.LARGE_BODY).hexdigest())
    now = time.monotonic_ns()
    client["gap_ns"] = now - cut
    client["restart"] = dict(datagrams=[])
    try:
        b.block2_client(command, CASE, client["restart"], receiver=True)
    except (wire.Mismatch, subprocess.TimeoutExpired) as exc:
        client["restart_error"] = str(exc)
    client["recovery_ns"] = time.monotonic_ns() - now
    return dict(server=server, client=client)


def check_window(row, role):
    obs = row[role]
    require(type(obs["gap_ns"]) is int and type(obs["recovery_ns"]) is int
            and 16_000_000_000 <= obs["gap_ns"] <= 20_000_000_000
            and 0 < obs["recovery_ns"] <= 5_000_000_000, "gap or recovery budget")
    if role == "client":
        server_elapsed = row["server"]["recovery_ns"]
        require(type(server_elapsed) is int and server_elapsed > 0
                and obs["gap_ns"] >= 16_000_000_000 + server_elapsed,
                "client restarted before server continuation finished")


def grade(row, role):
    obs = row[role]
    try:
        check_window(row, role)
        if role == "client":
            verify_interrupted(obs, receiver=False)
            verify_restart(obs, receiver=False)
        else:
            replay_udp("server", CASE, obs)
            blocks = [wire.decode(bytes.fromhex(p["hex"])).block2_fields for p in obs["datagrams"]
                      if p["direction"] == "server-to-reference" and bytes.fromhex(p["hex"])[1]]
            require(blocks == [(n, n < 15, 2) for n in range(16)], "not sixteen 64-byte fragments")
    except (ValueError, wire.Mismatch, StopIteration, KeyError) as exc:
        return dict(status="FAIL", reason=str(exc) or "missing evidence")
    return dict(status="PASS")


def check_receipt_types(row):
    """A recomputed failure grade cannot legitimize a malformed receipt."""
    client = row["client"]
    for side in (row["server"], client):
        require(all(type(side.get(k)) is int for k in ("gap_ns", "recovery_ns")),
                "invalid duration receipt")
    require(type(client.get("exit_ns")) is int and type(client.get("exit")) is int
            and type(client.get("stdout")) is str and type(client.get("discard_ns")) is list
            and all(type(t) is int for t in client["discard_ns"]), "invalid interruption receipt")
    for phase in (row["server"], client["restart"]):
        for name, expected in (("blocks", int), ("client_exit", int), ("client_stdout", str)):
            require(name not in phase or type(phase[name]) is expected, "invalid transfer receipt")


# The immutable December capture predates the split receiver diagnostics.
DECEMBER = "2a5dc2e994be151aee954d0e212871c046ad63f735b5e1360d24f455ab7bb663"


def verify(campaign, common):
    payload = json.dumps(campaign, sort_keys=True, separators=(",", ":"), allow_nan=False)
    archived = hashlib.sha256(payload.encode()).hexdigest() == DECEMBER
    require(json.dumps(campaign["policy"], sort_keys=True) == json.dumps(POLICY, sort_keys=True)
            and set(campaign["rows"]) == set(campaign["digests"]) == set(PEERS), "wrong interruption plan")
    seen = set()
    for key, row in campaign["rows"].items():
        if not archived:
            check_receipt_types(row)
            require(json.dumps(row.get("diagnostics"), sort_keys=True) ==
                    json.dumps(client_diagnostics(row), sort_keys=True), "wrong recovery diagnostics")
            for phase in (row["client"], row["client"]["restart"], row["server"]):
                packets = tuple((p["direction"], p["local_port"], p["peer_port"], p["hex"])
                                for p in phase["datagrams"])
                require(not packets or packets not in seen, "reused interruption capture")
                seen.add(packets)
        require(row["sha256"] == common["implementations"][key]["executable_sha256"], "wrong peer")
        require(row["grades"] == {role: grade(row, role) for role in ("client", "server")},
                "interruption outcome differs from packets")
        saved = json.dumps(row, sort_keys=True, separators=(",", ":"), allow_nan=False)
        require(campaign["digests"][key] == hashlib.sha256(saved.encode()).hexdigest(),
                "interruption trace changed")


def seal(report):
    report["digests"] = {
        key: hashlib.sha256(json.dumps(row, sort_keys=True, separators=(",", ":"),
                                      allow_nan=False).encode()).hexdigest()
        for key, row in report["rows"].items()
    }
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("common", type=Path)
    parser.add_argument("bin", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    common = b.load(args.common)
    report = dict(policy=POLICY, runner=b.git(b.SUITE, "rev-parse", "HEAD"), rows={})
    args.output.mkdir(exist_ok=False)
    (args.output/"plan.json").write_text(json.dumps(report))
    for key in PEERS:
        impl = common["implementations"][key]
        if key == "aiocoap":
            script = b.PEERS / "aiocoap_peer.py"
            require(b.digest(script) == impl["bundled_adapter_source_sha256"], "Python adapter changed")
            command = [sys.executable, str(script)]
        else:
            exe = dict(zip(PEERS, ("coaptic-udp", "coap-rs-peer", "", "common-libcoap", "common-coap")))[key]
            command = [str((args.bin / (exe + ".exe")).resolve())]
        digest = b.digest(Path(command[0]))
        require(digest == impl["executable_sha256"], "changed binary")
        row = run(command)
        row["sha256"] = digest
        row["grades"] = {role: grade(row, role) for role in ("server", "client")}
        row["diagnostics"] = client_diagnostics(row)
        report["rows"][key] = row
        print(key, row["grades"], row["diagnostics"], flush=True)
        (args.output/"progress.json").write_text(json.dumps(report))
    verify(seal(report), common)
    (args.output/"results.json").write_text(json.dumps(report))
    if any(g["status"] != "PASS" for r in report["rows"].values() for g in r["grades"].values()):
        raise SystemExit(1)
