"""Private P-OBSERVE check of peer-coaptic's unprotected observe-cancel command.

Use a clean tools/interop/prepare_current.py export and an external Cargo target.
Keep the JSONL compiler output, prepared sources, executables and run JSON together
as private evidence. Both capture and verify take the same paths. Verify never
starts a peer. An optional stock libcoap executable enables the independent pair.
"""
import argparse
from contextlib import ExitStack
from datetime import datetime, timezone
from hashlib import sha256
import io
import json
from pathlib import Path
import platform
import os
import tomllib
import re
import subprocess
import sys
import tarfile
import time

import benchmark as b
import observe_peer as oracle  # Registers the suite's tools/interop module path.
import prepare_current
from replay import require
import run
import wire


ROOT = b.SUITE.parent
NS = oracle.NS
ARMS = ("reference", "coaptic", "libcoap")
STOCK = "574c5f8f9e4a1efb89675245daa401139fd579c55c81487440ca580b23ac3fec"
POLICY = dict(
    case="P-OBSERVE", role="client", obligation="Conditional",
    rfc=["7641#section-3.1", "7641#section-3.4", "7641#section-3.6", "7641#section-4.1",
         "7641#section-4.5", "7252#section-4.2"],
    profile="Unprotected IPv4 UDP loopback, CON GET /counter, one relationship per client process.",
    procedure="Python CON responder, Coaptic self-control, then stock libcoap 4.3.5b. "
              "Relay native requests and responses unchanged. Use a separate UDP writer "
              "for POSTs 1 through 4 and GETs at 2 and 4. Require two seconds of silence "
              "on the original endpoint during the client's three-second hold.",
    expected="Same endpoint and token, new MID and Observe=1. A 2.05 reply without Observe. "
             "Fresh-token registration on the same socket. Final CLI receipt 0,1,1,2,3,4.",
    representation="Decimal text/plain counter, implicit or explicit format 0. ETag, Max-Age and Size2 "
                   "are allowed. Other metadata makes the server fixture inconclusive.",
    seed="Fixed writer and reference MIDs, serials and counter bodies. Client-generated MIDs and tokens.",
    oracle="current_cli_observe.judge independently replays the UDP trace and native stdout.",
    clock_tolerance_ns=20_000_000,
    clock_rule="Allow 20 ms for host clock granularity. CLI elapsed must cover first client receive "
               "completion through the start of the last notification send.",
    limits="Each verdict covers one directed scenario. A failed writer setup or server response "
           "does not establish a client defect. There is no standalone client qualification. "
           "The reference is a Python wire fixture without server-state credit. Only libcoap is "
           "an independent server stack. The quiet check is bounded. The command exits after "
           "the second subscription's two updates. No final teardown, timing or device grade.")
BUILD = ["cargo", "+stable", "build", "--message-format=json-render-diagnostics",
         "--locked", "--offline", "--release", "-p", "peer-coaptic"]


class Failure(Exception):
    """An observed protocol or endpoint failure, reproducible from retained events."""


def expect(ok, reason):
    if not ok:
        raise Failure(reason)


class OutsideFixture(Exception):
    """The server returned a representation outside this text counter profile."""


def observing_options(msg):
    values = []
    for number, value in msg.options:
        if number == 6:
            values.append(value)
        elif number in (4, 14) or (number == 12 and int.from_bytes(value, "big") == 0):
            continue
        elif number == 28 and int.from_bytes(value, "big") == len(msg.body):
            continue
        else:
            raise OutsideFixture(f"counter metadata outside fixture at option {number}")
    return values


def exercise(arm, step):
    reference = arm == "reference"
    requests, updates, serials = set(), set(), []

    def request(cancel=None):
        packet = step("from_client")
        msg = wire.decode(packet)
        flag = b"\x01" if cancel is not None else b""
        expect(msg.type == wire.CON and msg.code == 1 and not msg.body and len(msg.token) == 8
               and msg.mid not in requests and msg.options == [(6, flag), (11, b"counter")],
               "not a fresh CON GET /counter with the required Observe value")
        expect(cancel is None or msg.token == cancel, "cancellation changed token")
        requests.add(msg.mid)
        if not reference:
            step("to_server", packet)
        return msg

    def deliver(req, value, serial=None, mid=None):
        body = str(value).encode()
        observing = serial is not None
        notification = mid is not None
        if reference:
            packet = oracle.response(mid if notification else int.from_bytes(req.mid, "big"),
                                     req.token, body, serial, ack=not notification)
        else:
            packet = step("from_server")
        msg = wire.decode(packet)
        expect(msg.code == 69 and msg.body == body and msg.token == req.token, "wrong 2.05 body or token")
        if notification:
            expect(msg.type in (wire.CON, wire.NON) and msg.mid not in updates, "invalid notification MID or type")
            updates.add(msg.mid)
        else:
            expect(msg.type == wire.ACK and msg.mid == req.mid, "wrong piggyback response")
        values = observing_options(msg)
        if observing:
            expect(len(values) == 1 and len(values[0]) <= 3, "missing or invalid Observe option")
            seq = int.from_bytes(values[0], "big")
            expect(not notification or oracle.counter.newer(serials[-1], seq), "out of order Observe update")
            serials.append(seq)
        else:
            expect(not values, "cancellation response still observing")
        step("to_client", packet)
        if msg.type == wire.CON:
            ack = step("from_client")
            expect(ack == wire.header(wire.ACK, 0, msg.mid), "missing notification ACK")
            if not reference:
                step("to_server", ack)

    def counter(value, read=False):
        if reference:
            return
        packet = oracle.counter.coap_message(1 if read else 2, (27010 if read else 27000)+value,
                                             b"\x91" if read else b"\x90", oracle.counter.PATH)
        step("write", packet)
        reply = wire.header(wire.ACK, 69 if read else 68, packet[2:4], packet[4:5])
        raw = step("read")
        msg = wire.decode(raw)
        expect(raw.startswith(reply) and msg.body == (str(value).encode() if read else b"")
               and not observing_options(msg), "counter POST or GET")

    initial = request()
    deliver(initial, 0, 0xfffffe)
    counter(1)
    deliver(initial, 1, 0xffffff, 0x2e01)
    cancel = request(initial.token)
    deliver(cancel, 1)
    counter(2)
    counter(2, read=True)
    step("quiet")
    fresh = request()
    expect(fresh.token != initial.token, "re-registration reused old token")
    deliver(fresh, 2, 0)
    for value in (3, 4):
        counter(value)
        deliver(fresh, value, value-2, 0x2e00+value)
    step("receipt")
    counter(4, read=True)
    return dict(status="PASS", serials=serials, readbacks=[] if reference else [2, 4],
                delivered="0,1,1,2,3,4", active_cancel=True, quiet_ns=2*NS)


class Incomplete(Exception):
    """The next expected event is unavailable in a retained prefix."""


def judge(row, live=None, *, prefix=False):
    """Generate the same stimulus and check all input, endpoint and timing evidence on replay."""
    arm, ports = row["arm"], row["ports"]
    require(arm in ARMS, "unknown arm")
    trace = row["trace"]
    events = iter(trace)
    end = 0
    hold = first_client_end = last_delivery = None
    tolerance = POLICY["clock_tolerance_ns"]

    def step(action, data=None):
        nonlocal end, hold, first_client_end, last_delivery
        if live is not None:
            event = live(action, data)
            trace.append(event)
        else:
            try:
                event = next(events)
            except StopIteration:
                if prefix:
                    raise Incomplete from None
                raise ValueError("missing event") from None
        require(event and event["action"] == action and type(event["at"]) is int and event["at"] >= end
                and type(event["ns"]) is int and 0 < event["ns"] <= 6*NS, "missing or overlapping event")
        end = event["at"] + event["ns"]
        if action == "receipt":
            expect(type(event["exit"]) is int and event["exit"] == 0
                   and len(event["stdout"].splitlines()) == 1, "CLI failed or emitted extra output")
            try:
                result = run.decode(event["stdout"])
                elapsed = run.validate_timing(result)
            except (RuntimeError, AttributeError, json.JSONDecodeError) as exc:
                raise Failure("invalid peer receipt: "+str(exc)) from exc
            expect(result.get("event") == "response" and result.get("code") == 69
                   and result.get("payload_hex") == b"0,1,1,2,3,4".hex() and result.get("echo_retries", 0) is None,
                   "wrong application receipt")
            expect(result["clock"] == dict(name="std::time::Duration", resolution_ns=None)
                   and type(result.get("elapsed_us")) in (int, float) and 3*NS <= elapsed <= min(end, 15*NS)
                   and abs(elapsed/1000-result["elapsed_us"]) < 0.001, "inconsistent application clock")
            expect(elapsed+tolerance >= last_delivery-first_client_end,
                   "application clock shorter than observed delivery interval")
            return
        local = "writer" if action in ("write", "read") else "relay"
        peer = "client" if action.endswith("client") else "server"
        require(event["local"] == ports[local], "changed local endpoint")
        packet = bytes.fromhex(event["wire"])
        if action == "quiet":
            expect(not packet and event["remote"] is None, "traffic after cancellation")
            require(event["ns"] >= 2*NS, "short quiet window")
        else:
            if not packet and event["remote"] is None:
                require(data is None and event["ns"] >= 3*NS, "short receive window")
            expect(4 <= len(packet) <= 1472 and peer in ports and event["remote"] == ports[peer],
                   "wrong sender or timeout")
            if data is not None:
                require(packet == data, "changed relay bytes or reference input")
            if action == "from_client" and first_client_end is None:
                first_client_end = end
            if action == "to_client":
                last_delivery = event["at"]
                if not any(number == 6 for number, _ in wire.decode(packet).options):
                    hold = event["at"]
            if action == "from_client" and hold is not None:
                expect(end-hold >= 3*NS-tolerance, "early re-registration")
                hold = None
        return packet

    try:
        if arm != "reference":
            require("server" in ports and "writer" in ports, "missing server socket")
            ready = dict(schema=run.SCHEMA, event="ready", peer=arm, port=ports["server"],
                         transport="udp", stack="coaptic UDP")
            if arm == "libcoap":
                ready.update(stack="libcoap 4.3.5b", libcoap_patch_sha256="none")
            require(row.get("ready") == ready, "wrong server identity")
        else:
            require("ready" not in row, "reference cannot have a native server")
        result = exercise(arm, step)
    except Incomplete:
        result = None
    except OutsideFixture as exc:
        result = dict(status="PARTIAL", subject="server fixture", reason=str(exc), step=len(trace))
    except (Failure, wire.Mismatch) as exc:
        result = dict(status="FAIL", reason=str(exc), step=len(trace))
    if result is None or result["status"] == "PASS":
        require(set(ports) == ({"relay", "client"} if arm == "reference" else
                               {"relay", "client", "server", "writer"}), "missing socket")
    if "server_exit" in row:
        require(arm != "reference" and type(row["server_exit"]) is int, "invalid server exit")
        if result is not None and result["status"] == "PASS":
            result = dict(status="FAIL", reason="server exited unexpectedly", step=len(trace))
    require(len(set(ports.values())) == len(ports)
            and all(type(port) is int and 0 < port <= 65535 for port in ports.values()), "ambiguous ports")
    require(end <= 22*NS and (live is not None or next(events, None) is None), "late or extra event")
    return result


def command(port):
    args = run.command("peer-coaptic", "client", "udp", port, path="counter", timeout=15000, observe=True)
    return [*args[1:-1], "observe-cancel"]


def capture(arm, client, native):
    ports = {}
    row = dict(arm=arm, ports=ports, trace=[])
    if arm == "libcoap" and native is None:
        row["result"] = dict(status="BLOCKED", reason="missing stock libcoap executable")
        return row
    try:
        with ExitStack() as stack:
            relay = stack.enter_context(b.datagram_socket())
            ports["relay"] = relay.getsockname()[1]
            if arm != "reference":
                server = stack.enter_context(run.Server(native if arm == "libcoap" else client, "udp",
                                                        path="counter"))
                writer = stack.enter_context(b.datagram_socket())
                ports.update(server=server.number, writer=writer.getsockname()[1])
                row["ready"] = server.ready
            row["command"] = command(ports["relay"])
            start = time.perf_counter_ns()
            proc = stack.enter_context(subprocess.Popen([client, *row["command"]], stdin=subprocess.DEVNULL,
                                                       stdout=subprocess.PIPE, stderr=subprocess.PIPE))

            def collect():
                stdout, stderr = proc.communicate(timeout=3)
                row["process"] = dict(exit=proc.returncode, stdout=stdout[:65536].decode("ascii", "replace"),
                                      stderr=stderr[:4096].decode("utf8", "replace"))

            def cleanup():
                if "process" not in row:
                    b.stop(proc)
                    collect()

            stack.callback(cleanup)

            def live(action, data):
                at = time.perf_counter_ns()
                event = dict(action=action, at=at-start)
                if action == "receipt":
                    collect()
                    event.update(stdout=row["process"]["stdout"], exit=proc.returncode)
                else:
                    sock = writer if action in ("write", "read") else relay
                    peer = "client" if action.endswith("client") else "server"
                    if data is None:
                        packet, addr = oracle.receive_for(sock, (2 if action == "quiet" else 3)*NS)
                        if addr:
                            require(addr[0] == b.LOOPBACK, "foreign sender")
                            if action == "from_client":
                                ports.setdefault("client", addr[1])
                    else:
                        addr = (b.LOOPBACK, ports[peer])
                        require(sock.sendto(data, addr) == len(data), "short UDP send")
                        packet = data
                    event.update(wire=packet.hex(), local=sock.getsockname()[1],
                                 remote=None if addr is None else addr[1])
                event["ns"] = time.perf_counter_ns()-at
                return event

            row["result"] = judge(row, live)
            if arm != "reference" and (code := server.proc.poll()) is not None:
                row["server_exit"] = code
                row["result"] = judge(row)
        require(judge(row) == row["result"], "live and replay results differ")
    except (ValueError, OSError, subprocess.TimeoutExpired, RuntimeError, AssertionError) as error:
        row["result"] = dict(status="PARTIAL" if row["trace"] else "BLOCKED",
                             reason=f"{type(error).__name__} {str(error)[:512]}")
    return row


def check_export(source, core):
    """Compare Cargo inputs to the exact prepared Git archives and reviewed lock."""
    receipt = json.loads((source/"prepared.json").read_bytes())
    require(receipt["schema"] == "coaptic-process-peer-inputs/1"
            and receipt["source_lock_sha256"] == prepare_current.SOURCE
            and receipt["selected_lock_sha256"] == prepare_current.SELECTED, "wrong preparation")
    files = {source/"prepared.json", source/"Cargo.lock"}
    for key, root, stage in (("suite", ROOT, source), ("core", core, source/"coaptic")):
        item = receipt[key]
        rev = item["commit"]
        require(re.fullmatch("[a-f0-9]{40}", rev), "invalid source revision")
        paths = list(prepare_current.SUITE_INPUTS)
        if key == "core":
            optional = prepare_current.git(root, "ls-tree", "--name-only", rev, "--",
                                           *prepare_current.OPTIONAL).decode().splitlines()
            paths = [*prepare_current.CORE_INPUTS, *optional]
        data = prepare_current.git(root, "archive", "--format=tar", rev, "--", *paths)
        require(item["inputs"] == paths and sha256(data).hexdigest() == item["archive_sha256"],
                "different prepared archive")
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
            for entry in archive:
                if entry.isdir():
                    continue
                path = stage/entry.name
                require(entry.isfile() and path.is_file() and not path.is_symlink()
                        and path.read_bytes() == archive.extractfile(entry).read(), "changed source "+entry.name)
                files.add(path)
    require({p for p in source.rglob("*") if p.is_file()} == files, "unexpected staged files")
    require((source/"Cargo.lock").read_bytes() == prepare_current.selected_lock(
        (source/"Cargo.syn3.lock").read_bytes()), "unreviewed lock")
    return receipt


def binary(source, log):
    raw = log.read_bytes()
    lines = raw.decode("utf-16" if raw.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig")
    records = [json.loads(line) for line in lines.splitlines() if line.startswith("{")]
    require(records and records[-1] == dict(reason="build-finished", success=True), "incomplete build")
    units = {}
    for name, folder, features, kind, src in (
        ("coaptic", "coaptic", ["default", "oscore", "std"], "lib", "lib.rs"),
        ("peer-coaptic", "crates/peer-coaptic", [], "bin", "main.rs"),
    ):
        unit, = [item for item in records if item["reason"] == "compiler-artifact"
                 and item["target"]["name"] == name]
        target, profile = unit["target"], unit["profile"]
        root = (source/folder).resolve()
        manifest = root/"Cargo.toml"
        package = tomllib.loads(manifest.read_text(encoding="utf8"))["package"]
        version = package["version"]
        url, _, spec = unit.get("package_id", "").rpartition("#")
        require(package["name"] == name and os.path.normcase(url) == os.path.normcase("path+"+root.as_uri())
                and spec in (version, name+"@"+version) and target.get("kind") == [kind]
                and target.get("crate_types") == [kind] and Path(target["src_path"]) == root/"src"/src
                and Path(unit["manifest_path"]) == manifest, "wrong package or target "+name)
        require(unit["fresh"] is False and unit["features"] == features and profile["test"] is False
                and profile["opt_level"] == "3" and profile["debug_assertions"] is False,
                "stale, foreign or wrong-profile build "+name)
        files = [Path(p) for p in unit["filenames"]]
        if kind == "lib":
            libs = [p for p in files if re.fullmatch(r"libcoaptic-[a-f0-9]+\.rlib", p.name)]
            require(unit["executable"] is None and len(libs) == 1 and libs[0].parent.name == "deps",
                    "missing Coaptic release library")
            release = libs[0].parent.parent
        else:
            exe = Path(unit["executable"])
            basename = "peer-coaptic.exe" if os.name == "nt" else "peer-coaptic"
            require(exe.is_absolute() and release.name == "release" and exe == release/basename
                    and exe in files and exe.is_file() and not exe.is_symlink(), "wrong peer executable")
        units[name] = dict(features=features, profile=profile, version=version)
    return exe.resolve(strict=True), units


def identity(args):
    receipt = check_export(args.source, args.core)
    client, units = binary(args.source, args.build_log)
    native = b.digest(args.libcoap) if args.libcoap else None
    require(native is None or native == STOCK, "unexpected libcoap build")
    scripts = [Path(__file__), *(Path(m.__file__) for m in
               (b, wire, run, oracle, oracle.counter, prepare_current))]
    sources = {p.resolve().relative_to(ROOT).as_posix(): oracle.digest(p) for p in scripts}
    return client, dict(prepared=receipt, build=BUILD, units=units, log_sha256=b.digest(args.build_log),
                        executable=b.digest(client), libcoap=native, scripts=sources)


def verify(doc, proof):
    require(doc.get("complete") is True and doc["schema"] == "cli-observe/1"
            and doc["policy"] == POLICY and doc["inputs"] == proof,
            "changed source, build or policy")
    require([r["arm"] for r in doc["rows"]] == list(ARMS), "missing or reordered trial")
    for row in doc["rows"]:
        result, trace, ports = row["result"], row["trace"], row["ports"]
        status = result["status"]
        require(type(trace) is list and type(ports) is dict, "invalid trial metadata")
        prefix = status == "PARTIAL" and result.get("subject") != "server fixture"
        if status == "BLOCKED" or prefix:
            require(set(result) == {"status", "reason"} and isinstance(result["reason"], str)
                    and result["reason"].strip(), "unexplained incomplete trial")
        if status == "BLOCKED":
            require(not trace and "client" not in ports and "server_exit" not in row,
                    "blocked trial contains observed traffic")
            if row["arm"] == "libcoap" and proof["libcoap"] is None:
                require(not ports and "process" not in row and "command" not in row
                        and result["reason"] == "missing stock libcoap executable", "wrong missing peer evidence")
            continue
        require(row["arm"] != "libcoap" or proof["libcoap"] == STOCK, "missing native peer")
        require(trace and "relay" in ports and row.get("command") == command(ports["relay"]),
                "missing trace or changed command")
        process = row.get("process", {})
        require(isinstance(process, dict) and type(process.get("exit")) is int
                and isinstance(process.get("stdout"), str)
                and isinstance(process.get("stderr"), str), "invalid process evidence")
        replayed = judge(row, prefix=prefix)
        if prefix and process["exit"] == 0:
            require(any(e["action"] == "receipt" for e in trace), "unobserved successful process")
        require(replayed == (None if prefix else result), "changed verdict")
        for event in trace:
            if event["action"] == "receipt":
                require(all(event[key] == process[key] for key in ("stdout", "exit")),
                        "changed process result")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("capture", "verify"))
    for key in ("source", "core", "build-log", "output", "libcoap"):
        parser.add_argument("--"+key, type=Path, required=key != "libcoap")
    args = parser.parse_args()
    client, proof = identity(args)
    if args.action == "capture":
        out = args.output.resolve()
        require(not any(out.is_relative_to(p.resolve()) for p in (ROOT, args.core, args.source)),
                "select a private output outside source trees")
        with out.open("x", encoding="utf8", newline="\n") as stream:
            doc = dict(schema="cli-observe/1", inputs=proof, policy=POLICY, rows=[], python=sys.version,
                       os=platform.platform(), target=platform.machine(),
                       installed_rustc=subprocess.check_output(["rustc", "+stable", "-Vv"], text=True).strip(),
                       started=datetime.now(timezone.utc).isoformat())
            try:
                for arm in ARMS:
                    doc["rows"].append(capture(arm, client, args.libcoap))
                doc["finished"] = datetime.now(timezone.utc).isoformat()
                require(identity(args) == (client, proof), "changed input during run")
                doc["complete"] = True
            finally:
                json.dump(doc, stream, indent=2, allow_nan=False)
                stream.write("\n")
    else:
        doc = json.loads(args.output.read_bytes())
    verify(doc, proof)
    for row in doc["rows"]:
        print(row["arm"], row["result"])
    return int(any(row["result"]["status"] != "PASS" for row in doc["rows"]))


if __name__ == "__main__":
    sys.exit(main())
