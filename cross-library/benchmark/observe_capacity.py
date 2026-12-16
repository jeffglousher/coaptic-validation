"""Probe native unprotected Observe relation admission, notification and reuse."""
from argparse import ArgumentParser
from contextlib import ExitStack
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import re
import select
import subprocess
import sys
import time

import benchmark as b
import observe_native as n
import observe_peer as o
from replay import require
import wire

SCHEMA = "observe-capacity/1"
SERVERS = ("coaptic", "coap-rs", "libcoap", "aiocoap")
LIMITS = {"coaptic": 2, "libcoap": None, "coap-rs": None, "aiocoap": None}
WAVES = (("a", "b", "c"), ("d", "e", "f"))
WATCHERS = sum(WAVES, ())
WRITER = "writer"
BUDGET = 2_000_000_000
POLICY = dict(
    case="R-CAPACITY", profile="observe-relations", obligation="Configured resource contract",
    rfc=["7641#section-3.4", "7641#section-4.1", "7641#section-4.2", "7641#section-4.5",
         "7252#section-4.2", "7252#section-5.2.3", "7252#section-5.9.3.4"],
    applicability="Unprotected UDP IPv4 loopback. Native observable counter servers. "
                  "Only Coaptic Constrained has a declared fixed relation ceiling in these builds.",
    requirement="Serve each admitted relation, preserve incumbents at capacity, release and reuse "
                "every slot after explicit cancellation and continue serving ordinary requests.",
    procedure="Two successive waves of three distinct clients. Keep all six sockets plus the writer "
              "bound. Serial CON GET Observe=0, POST, Observe=1 per client, POST again, GET readback. "
              "Two seconds per request and full two-second receive window on each POST, no retries.",
    expected="At a declared capacity of two, admit the first two; decline the third with an ordinary "
             "GET response without Observe or 5.03. Deliver each change once to all admitted clients "
             "and none after cancellation. Return 2 then 4 to ordinary GETs.",
    oracle="observe_capacity.grade replays the fixed requests, reply identities, Observe serials, "
           "notifications, acknowledgements and quiet intervals.",
    limits="Only two waves. A missing CON ACK is a service failure even when notifications work. "
           "A server without a tested configured ceiling has a partial capacity result. "
           "coap-rs uses an internal PUT. No rate, memory, overload, client or persistence inference.",
    slots=LIMITS, source={
        "coaptic": "src/storage/profiles.rs:288-298 Constrained, 2 Observe, 4 dedup, 2x1152 RX and TX, no bodies",
        "libcoap": "include/coap3/coap_resource_internal.h:35-37 COAP_RESOURCE_MAX_SUBSCRIBER=0; "
                   "src/coap_resource.c:847-853 subscriber guard disabled by default",
        "coap-rs": "coap 0.29.0 src/observer.rs:23-40 HashMap and HashSet; no adapter ceiling",
        "aiocoap": "aiocoap 0.4.16 resource.py:156-176 observation set; no adapter ceiling",
    },
    toolchains={**{k: v for k, v in n.POLICY["toolchains"].items() if k != "go"},
                "aiocoap": "0.4.16 simplesocketserver"},
    seed="Deterministic MIDs from 0x5100, client tokens a1-a6, writer tokens from MID, fresh OS ports.",
)


def plan():
    for wave, watchers in enumerate(WAVES):
        operations = [("register", who) for who in watchers] + [("change", WRITER)]
        operations += [("cancel", who) for who in watchers] + [("quiet", WRITER), ("read", WRITER)]
        for index, (action, who) in enumerate(operations):
            mid = 0x5100 + wave * len(operations) + index
            opts = []
            if who != WRITER:
                token = bytes([0xa1 + WATCHERS.index(who)])
                opts = [(6, b"" if action == "register" else b"\x01")]
            else:
                token = mid.to_bytes(2, "big")
            method = 2 if action in ("change", "quiet") else 1
            packet = o.counter.coap_message(method, mid, token, opts + o.counter.PATH)
            yield wave, action, who, packet


def capture(command):
    row = dict(steps=[])
    with ExitStack() as stack:
        port = row["port"] = stack.enter_context(b.server(command, {}, mode="serve"))
        address = (b.LOOPBACK, port)
        sockets = {name: stack.enter_context(b.datagram_socket()) for name in (*WATCHERS, WRITER)}
        names = {sock: name for name, sock in sockets.items()}
        row["clients"] = {name: sock.getsockname()[1] for name, sock in sockets.items()}
        for _, action, who, packet in plan():
            start = time.monotonic_ns()
            step = dict(action=action, who=who, request=packet.hex(), start=start, events=[])
            row["steps"].append(step)
            require(sockets[who].sendto(packet, address) == len(packet), "short send")
            ack = reply = False
            deadline = start + BUDGET
            while (left := deadline - time.monotonic_ns()) > 0:
                ready = select.select(list(names), [], [], left / 1e9)[0]
                for sock in ready:
                    data, sender = sock.recvfrom(1473)
                    require(sender == address and 4 <= len(data) <= 1472 and len(step["events"]) < 32,
                            "wrong origin, length or event budget")
                    event = dict(who=names[sock], origin=list(sender), local=sock.getsockname()[1],
                                 wire=data.hex(), time=time.monotonic_ns())
                    step["events"].append(event)
                    kind = data[0] >> 4 & 3
                    if kind == wire.CON:
                        receipt = b"\x60\x00" + data[2:4]
                        require(sock.sendto(receipt, address) == 4, "short ACK")
                        event["ack"] = receipt.hex()
                    if names[sock] == who:
                        ack |= kind == wire.ACK and data[2:4] == packet[2:4]
                        if action == "quiet" and not reply and data[1] != 0:
                            deadline = event["time"] + BUDGET
                        reply |= data[1] != 0
                if action not in ("change", "quiet") and ack and reply:
                    break
            step["end"] = time.monotonic_ns()
    return row


def check_port(port):
    require(type(port) is int and 0 < port <= 65535, "invalid loopback port")
    return port


def decode(event, row, seen):
    who, raw = event["who"], bytes.fromhex(event["wire"])
    require(who in row["clients"] and check_port(event["local"]) == row["clients"][who]
            and event["origin"] == [b.LOOPBACK, row["port"]] and 4 <= len(raw) <= 1472
            and raw.hex() == event["wire"], "wrong endpoint or packet")
    message = wire.decode(raw)
    if message.type == wire.CON:
        require(event["ack"] == "6000" + message.mid.hex(), "missing or incorrect notification ACK")
    else:
        require("ack" not in event, "ACK of non-confirmable message")
    if message.type in (wire.CON, wire.NON):
        require((who, message.mid) not in seen, "reused server MID")
        seen.add((who, message.mid))
    options = dict(message.options)
    require(len(options) == len(message.options) and set(options) <= {4, 6, 14, 28}
            and (6 not in options or len(options[6]) <= 3)
            and (28 not in options or int.from_bytes(options[28], "big") == len(message.body)),
            "unexpected response options")
    return message, o.counter.sequence(raw) if 6 in options else None


def grade(name, row, *, archived=False):
    require(set(row["clients"]) == {*WATCHERS, WRITER}
            and len({check_port(p) for p in [row["port"], *row["clients"].values()]}) == 8,
            "aliased server or clients")
    require(len(row["steps"]) == len(list(plan())), "incomplete capacity schedule")
    admitted, seen, missing, errors = {}, set(), [], []
    reports = [dict(admitted=[], declined={}, notified=[], cancelled=[], late=[]) for _ in WAVES]
    last = 0
    for step, (wave, action, who, packet) in zip(row["steps"], plan()):
        start, end = step["start"], step["end"]
        require((step["who"], step["action"], step["request"]) == (who, action, packet.hex())
                and type(start) is type(end) is int and last < start < end
                and len(step["events"]) <= 32, "changed schedule, deadline or request")
        report = reports[wave]
        writer_change = action in ("change", "quiet")
        if writer_change:
            require(end - start >= BUDGET, "truncated notification or cancellation guard")
        ack = reply = None
        last = start
        # The sender must answer within the original request budget. A quiet
        # POST starts a separate observation interval when its reply arrives.
        deadline = start + BUDGET
        value = 2 * wave
        for event in step["events"]:
            require(type(event["time"]) is int and last < event["time"] <= min(end, deadline),
                    "late or unordered datagram")
            last = event["time"]
            msg, serial = decode(event, row, seen)
            sender = event["who"]
            if sender != who:
                if (not writer_change or action == "quiet" or sender not in report["admitted"]
                        or sender in report["notified"]):
                    report["late"].append(sender)
                    errors.append("unexpected notification")
                    continue
                token, old = admitted[sender]
                require(msg.type in (wire.CON, wire.NON) and msg.code == 69 and msg.token == token
                        and msg.body == str(value + 1).encode() and serial is not None
                        and o.counter.newer(old, serial), "wrong notification body, serial or token")
                report["notified"].append(sender)
                continue
            require(event["time"] <= start + BUDGET, "late request response")
            if msg.type == wire.ACK:
                require(ack is None and msg.mid == packet[2:4], "wrong request ACK")
                ack = msg
                if msg.code == 0:
                    continue
            require(reply is None and msg.type in (wire.CON, wire.NON, wire.ACK)
                    and msg.token == o.counter.packet_token(packet), "wrong application reply")
            reply = msg
            if action == "quiet":
                deadline = event["time"] + BUDGET
            if action == "register":
                if msg.code == 163 and serial is None:
                    report["declined"][who] = "5.03"
                    continue
                require(msg.code == 69 and msg.body == str(value).encode(), "registration result")
                if serial is None:
                    report["declined"][who] = "2.05 without Observe"
                else:
                    admitted[who] = msg.token, serial
                    report["admitted"].append(who)
            else:
                body = b"" if writer_change else str(value + (1 if action == "cancel" else 2)).encode()
                require(serial is None and msg.code == (68 if writer_change else 69)
                        and msg.body == body, "wrong counter operation")
                if action == "cancel":
                    report["cancelled"].append(who)
                if action == "read":
                    report["readback"] = msg.body.decode("ascii")
        require(end <= deadline + 250_000_000, "unbounded receive interval")
        if ack is None or reply is None:
            require(end - start >= BUDGET, "premature receipt timeout")
            if ack is None:
                missing.append(int.from_bytes(packet[2:4], "big"))
            if reply is None:
                errors.append(f"missing {action} for {who}")
        if action == "quiet":
            report["quiet_ns"] = end - start
            if reply is not None:
                require(end >= deadline, "short quiet interval after POST")
                if not archived:
                    report["quiet_ns"] = end - (deadline - BUDGET)
            if not archived:
                receipts = report["cancelled"]
                report["no_op"] = [k for k in receipts if k in report["declined"]]
                unknown = [k for k in receipts if k not in report["admitted"] and k not in report["declined"]]
                if unknown:
                    report["unconfirmed"] = unknown
                report["cancelled"] = [k for k in receipts if k in report["admitted"]]
        last = end
    require(last - row["steps"][0]["start"] < 120 * o.NS, "excessive observation interval")
    # In the Go fixture the application owns the two slots, not the UDP stack.
    limit = 2 if name == "go-coap" else LIMITS[name]
    for clients, report in zip(WAVES, reports):
        if set(report["notified"]) != set(report["admitted"]):
            errors.append("missing promised notification")
        if limit is not None and (report["admitted"] != list(clients[:limit])
                                  or set(report["declined"]) != set(clients[limit:])):
            errors.append("declared admission or refusal not demonstrated")
    demonstrated = min(len(report["notified"]) for report in reports)
    capacity_status = ("PARTIAL" if limit is None else
                       "FAIL" if errors or missing else "PASS")
    return dict(status="FAIL" if errors or missing else capacity_status,
                capacity_status=capacity_status, declared=limit, demonstrated=demonstrated,
                waves=reports, missing_ack_mids=missing, errors=errors)


def sources():
    files = n.sources()
    for path in (Path(__file__).resolve(), o.ADAPTER):
        files[path.relative_to(n.ROOT).as_posix()] = o.digest(path)
    return files


HASHES = {**{k: n.HASHES[k] for k in n.SERVERS}, "aiocoap": o.PACKAGE_SHA256}
VERSIONS = {**{k: n.VERSIONS[k] for k in n.SERVERS}, "aiocoap": o.VERSION}


def identity(stage, diagnostic):
    rust = stage / "upload-rust/observe"
    commands = {"coaptic": [rust / "coaptic-observe.exe"], "coap-rs": [rust / "rs-observe.exe"],
                "libcoap": [stage / "upload-native/observe/Release/observe-libcoap.exe"],
                "aiocoap": [sys.executable, "-B", str(o.ADAPTER)]}
    info = o.identity()
    core = n.ROOT / "coaptic-benchmark-source"
    require(b.git(core, "rev-parse", "HEAD") == n.CORE and b.git(core, "status", "--porcelain") == "",
            "changed core")
    files = sources()
    if not diagnostic:
        for path, expected in files.items():
            src = subprocess.check_output(["git", "show", f"{info['suite']}:{path}"], cwd=n.ROOT)
            require(sha256(src.replace(b"\r\n", b"\n")).hexdigest() == expected, "uncommitted source")
    hashes = {k: b.digest(commands[k][0]) for k in n.SERVERS}
    hashes["aiocoap"] = info["package_sha256"]
    require(hashes == HASHES, "wrong executable or Python source")
    versions = {k: b.capture([*commands[k], "version"]) for k in n.SERVERS}
    versions["aiocoap"] = info["version"]
    require(versions == VERSIONS, "wrong version")
    build = n.build_rust(rust)
    n.verify_build(build)
    return commands, dict(suite=info["suite"], core=n.CORE, hashes=hashes, versions=versions,
                          sources=files, rust=build, python=info["python"], python_sha256=info["executable_sha256"],
                          os=info["os"], target=info["target"], diagnostic=diagnostic)


def collect(stage, diagnostic=False):
    commands, info = identity(stage, diagnostic)
    data = dict(**info, schema=SCHEMA, policy=POLICY, rows={})
    for name in SERVERS:
        row = capture(commands[name])
        row["implementation_sha256"] = HASHES[name]
        data["rows"][name] = row
        print(name, "observed", flush=True)
    require(identity(stage, diagnostic) == (commands, info), "changed inputs")
    data["finished"] = datetime.now(timezone.utc).isoformat()
    return data


def outcomes(rows, *, archived=False):
    require(set(rows) == set(SERVERS), "incomplete server set")
    details = {}
    previous = 0
    for name in SERVERS:
        row = rows[name]
        require(row["implementation_sha256"] == HASHES[name] and row["steps"][0]["start"] > previous,
                "wrong implementation or reused trace")
        previous = row["steps"][-1]["end"]
        details[name] = grade(name, row, archived=archived)
    return dict(details=details, grades={k: v["status"] for k, v in details.items()})


def verify(data, suite=None, diagnostic=False):
    files = sources()
    if data["suite"] == "eacc78b2c6ba0054652a37addc13d72c78db7c88":
        files["cross-library/benchmark/observe_capacity.py"] = (
            "44afdb55bb7ba34ff6373fdfb88dc82521acff2adacd8f225d82e6a6250c006f")
    require(data["schema"] == SCHEMA and data["policy"] == POLICY and data["sources"] == files
            and data["diagnostic"] is diagnostic and data["core"] == n.CORE and data["hashes"] == HASHES
            and data["versions"] == VERSIONS and re.fullmatch("[0-9a-f]{40}", data["suite"])
            and (suite is None or data["suite"] == suite), "unexpected capacity inputs")
    n.verify_build(data["rust"])
    require(all(type(data[key]) is str and data[key].strip() for key in ("os", "python", "target"))
            and re.fullmatch("[0-9a-f]{64}", data["python_sha256"])
            and datetime.fromisoformat(data["finished"]).tzinfo is not None, "missing runtime")
    # The first sealed report named all successful deregistration receipts
    # "cancelled" and measured duration from POST dispatch. Check the full
    # guard from confirmation above even when reproducing those old fields.
    replay = outcomes(data["rows"], archived=data["suite"] == "eacc78b2c6ba0054652a37addc13d72c78db7c88")
    require(json.dumps(replay, sort_keys=True) == json.dumps({k: data[k] for k in replay}, sort_keys=True),
            "changed capacity outcomes")
    return replay["grades"]


def load_pinned(path, digest, suite):
    raw = path.read_bytes()
    require(sha256(raw).hexdigest() == digest, "changed capacity record")
    data = json.loads(raw)
    verify(data, suite=suite)
    return data


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("record", type=Path)
    parser.add_argument("--capture", type=Path, metavar="STAGE")
    parser.add_argument("--diagnostic", action="store_true", help="uncommitted pilot, never release evidence")
    args = parser.parse_args()
    if args.capture:
        observed = args.record.with_suffix(".observed.json")
        require(not args.record.exists() and not observed.exists(), "choose a fresh record")
        data = collect(args.capture, args.diagnostic)
        with observed.open("x", encoding="utf8", newline="\n") as out:
            json.dump(data, out, indent=2, allow_nan=False)
        data.update(outcomes(data["rows"]))
        verify(data, diagnostic=args.diagnostic)
        with args.record.open("x", encoding="utf8", newline="\n") as out:
            json.dump(data, out, indent=2, allow_nan=False)
            out.write("\n")
    print(verify(json.loads(args.record.read_bytes()), diagnostic=args.diagnostic))
