"""A matched ACK ends retransmission even if EDHOC cannot consume its body.

Acquisition uses the actual mapping-1 initiator and aiocoap server interfaces.
No native output is copied into this proof. The distinct positive provider
control uses the existing reviewed public projection from provider_handshake.
"""
import asyncio
from copy import deepcopy
from importlib import metadata
import logging
import os
from pathlib import Path
import re
import subprocess
from time import perf_counter_ns as clock

import edhoc_aiocoap as mapping
import provider_handshake as provider

b, require = mapping.b, mapping.require
HOST = b.LOOPBACK
NS = 1_000_000_000
HOLD = 3_500_000_000
PROMPT = 500_000_000
RETRY_MIN = 1_900_000_000
PROBE_AT = 2_500_000_000
PROBE_BUDGET = 250_000_000
COMMANDS = ("stats", "stats", "stats", "stop")
EMPTY_DIGEST = provider.digest(b"")
LIMIT = 12
CONTROL = ("udp", provider.RUST, 0)
ORIGINAL = "3d4476897cc51460e6c6d03764e9e8bb4e3e16ab2399161ca00e7abc070e88b1"
ORACLE = "270c3ba9fea29b8d0543d1b13dd7c9ff1079b30a12b25abc100fa28fbb339a5e"
NATIVE = "edhoc_udp_peer.exe"

ORDER = (("before", "clean"), ("after", "clean"), ("after", "held"), ("before", "held"),
         ("before", "matched-1"), ("after", "matched-1"),
         ("after", "matched-2"), ("before", "matched-2"))
PROFILE = dict(
    case="S-EDHOC-ACK-MISSING-FORMAT", parent="S-EDHOC-COAP",
    rfc=["7252#section-4.2", "7252#section-4.4", "7252#section-5.3.2",
         "9528#appendix-A.2.1", "9668#section-2"],
    requirement="Delivery confirmation is separate from EDHOC processing. A matching ACK "
                "stops retransmission. This Coaptic profile requires Content-Format 64 on Changed.",
    applicability="Windows IPv4 loopback, Coaptic initiator, aiocoap responder, static test "
                  "identities, method 3 suite 2, sequential message 4, no combined operation.",
    procedure="For each image first complete the native UDP handshake and protected PUT with "
              "independent Aquilliam. In a fresh aiocoap session withhold its ACK until observing "
              "a retry or 3.5 s. In two further trials forward the ACK immediately. Forward only "
              "the first message 1 and the original matching ACK, never synthesize either. Count "
              "all additional datagrams without forwarding. Query stats immediately, at 2.5 seconds "
              "and after 3.5 seconds from release, then stop. Verify owner, termination and counts.",
    expected="Holding the ACK exposes an identical CON retry. A prompt matching ACK without "
             "Content-Format permits no retry, session, next message or application delivery.",
    oracle="Strict UDP mapping, native lifecycle and stats. The timer is randomized from 2 to "
           "3 seconds. Observe for at least 3.5 seconds after release. No silence-only success.",
    limits="Regression only. No aiocoap mapping upgrade, peer authentication inference from "
           "silence, exact randomized timer measurement, timeout expiry or performance claim. "
           "These two endpoints share Lakers ancestry. Redacted replay cannot repeat decryption.",
    hold_ns=HOLD, prompt_ns=PROMPT, retry_min_ns=RETRY_MIN, budget_ns=8*NS, packet_limit=LIMIT,
    probe_at_ns=PROBE_AT, probe_budget_ns=PROBE_BUDGET, order=[list(x) for x in ORDER])
STOPS = dict(stats=True, complete=False, handled_count=0, response_count=0)
ISSUES = ("setup", "wire", "liveness", "shutdown", "deadline")


def same(actual, expected, reason):
    require(provider.exact(actual, expected), reason)


def history():
    path = mapping.CONTROL.with_name("mapping-1.json")
    raw = path.read_bytes().replace(b"\r\n", b"\n")
    require(provider.digest(raw) == ORIGINAL, "wrong mapping archive")
    doc = provider.decode(raw)
    mapping.verify(doc)
    require(all(r["status"] == "FAIL" for r in doc["rows"].values()), "original failures missing")
    return doc


def header(suite, diagnostic, candidate):
    # Never infer pins from the record or stage.
    require(type(candidate) is dict and set(candidate) == {"core", "executable", "build"}, "candidate pins")
    require(type(diagnostic) is bool and re.fullmatch("[0-9a-f]{40}", suite), "acquisition identity")
    old = history()
    first = old["source"]["fixture"]
    before = {k: first[k] for k in ("core", "executable", "build")}
    require(provider.source_hash(Path(provider.__file__)) == ORACLE, "changed independent oracle")
    require(re.fullmatch("[0-9a-f]{40}", candidate["core"]) and
            all(provider.hexdigest(candidate[k]) for k in ("build", "executable")) and
            all(candidate[k] != before[k] for k in candidate), "missing or reused candidate")
    return dict(schema="edhoc-ack/1", diagnostic=diagnostic, suite=suite,
                driver=provider.source_hash(Path(__file__)), policy=deepcopy(PROFILE),
                images=dict(before=before, after={k:candidate[k] for k in before}), lock_sha256=first["lock"],
                reference=dict(file="mapping-1.json", sha256=ORIGINAL,
                               status={k: v["status"] for k, v in old["rows"].items()},
                               source=old["source"]), psutil="7.2.2",
                control=dict(driver=ORACLE, binary=provider.BUILD["aq_edhoc"],
                             receipt=provider.BUILD["go_build"], modules=provider.VERSION.copy()))


def build(stage, expected):
    log = (stage/"build.log").read_bytes()
    require(provider.digest(log) == expected["build"] and b.digest(stage/NATIVE) == expected["executable"],
            "source/build substitution")
    units = set()
    for line in log.decode("utf-8-sig").splitlines():
        if not line.startswith("{"):
            continue
        item = provider.decode(line)
        if item["reason"] != "compiler-artifact":
            continue
        name = item["target"]["name"]
        if name not in ("coaptic", "edhoc_udp_peer"):
            continue
        require(name not in units and item["fresh"] is False, "ambiguous or stale artifact")
        same(item["features"], mapping.edhoc_current.FEATURES, "unexpected features")
        same(item["profile"], dict(opt_level="0", debuginfo=2, debug_assertions=True,
                                   overflow_checks=True, test=False), "unexpected profile")
        if name == "edhoc_udp_peer":
            require(Path(item["executable"]).name == NATIVE, "wrong example")
        units.add(name)
    require(len(units) == 2, "missing build artifacts")


def pin(before, after, go, suite, diagnostic, candidate):
    import aiocoap
    import lakers
    import psutil
    doc = header(suite, diagnostic, candidate)
    source = mapping.observe_peer.identity()
    same({k: source[k] for k in doc["reference"]["source"]["runtime"]},
         doc["reference"]["source"]["runtime"], "changed runtime")
    require(source["suite"] == suite and (diagnostic or not source["dirty"]), "wrong suite checkout")
    if not diagnostic:
        script = Path(__file__).resolve()
        require(script.parent == b.HERE, "uninstalled module")
        tracked = subprocess.check_output(["git", "-C", str(b.HERE), "show",
            "HEAD:cross-library/benchmark/ack_recheck.py"], stderr=subprocess.DEVNULL, timeout=5)
        require(provider.digest(tracked) == doc["driver"], "untracked or changed acquisition")
    package = metadata.distribution("lakers-python")
    native = package.locate_file("lakers/lakers.cp314-win_amd64.pyd")
    require(native.samefile(lakers.lakers.__file__) and b.digest(native) == mapping.LIBRARY
            and metadata.distribution("aiocoap").locate_file("aiocoap/__init__.py").samefile(aiocoap.__file__)
            and psutil.__version__ == doc["psutil"], "changed peer or owner checker")
    same({k: metadata.version(k) for k in mapping.VERSIONS}, mapping.VERSIONS, "peer version")
    for stage, arm in ((before, "before"), (after, "after")):
        build(stage, doc["images"][arm])
    for key, filename in (("go_build", "rebuild.json"), ("aq_edhoc", "aq-edhoc.exe")):
        require(b.digest(go/filename) == provider.BUILD[key], "changed Go receipt")
    for filename, expected in provider.SOURCE.items():
        require(b.digest(go/filename) == expected, "changed independent source")
    return doc


def identity(proc, exe, local, relay, peer):
    import psutil
    child = psutil.Process(proc.pid)
    require(child.ppid() == os.getpid() and proc.returncode is None and child.is_running()
            and child.cmdline()[1:] == ["initiator", HOST+":0", f"{HOST}:{relay[1]}"]
            and Path(child.exe()).resolve(strict=True) == exe, "wrong process")
    sockets = child.net_connections(kind="udp4")
    own = {tuple(s.laddr) for s in psutil.Process().net_connections(kind="udp4")}
    require(len(sockets) == 1 and tuple(sockets[0].laddr) == local and relay in own and peer in own
            and len({local, relay, peer}) == 3 and child.is_running(), "unverified UDP sockets")
    return dict(pid=proc.pid, birth_us=round(child.create_time()*1_000_000), image=b.digest(exe))


async def incoming(sock, rust, python, row, until):
    # Never cancel an outstanding Windows IOCP receive. It can consume an
    # extra packet while discarding its completion at a probe boundary.
    while (left := until-clock()) > 0:
        try:
            raw, source = sock.recvfrom(2049)
        except BlockingIOError:
            await asyncio.sleep(min(0.001, left/NS))
            continue
        stamp = clock()
        require(source in (rust, python) and 4 <= len(raw) <= 2048
                and len(row["packets"]) < LIMIT, "unrecognized datagram")
        name = "coaptic" if source == rust else "aiocoap"
        row["packets"].append(mapping.packet(raw, name, stamp))
        return raw, source
    return None


async def stats(proc, row, command):
    start = clock()
    await provider.send(proc, command)
    item = await provider.receive(proc)
    if item.get("complete") is True and "stats" not in item:
        # Seeing a real session would be adverse evidence, even before a
        # protected request or an application callback has been observed.
        for key, n in (("sender_key",16), ("recipient_key",16), ("common_iv",13)):
            require(any(provider.canonical(item.pop(key), n)), "invalid native session")
        for key in ("sender_id", "recipient_id"):
            value = item.pop(key)
            require(type(value) is str and re.fullmatch("[0-9a-f]{2}", value), "session IDs")
        same(item, dict(complete=True, method=3, suite=2, message4=True,
                        principal=provider.PRINCIPAL[1]), "session profile")
        row["session_at"] = clock()
        item = await provider.receive(proc)
    require(set(item) == set(STOPS) and item["stats"] is True and type(item["complete"]) is bool
            and all(provider.number(item[k], 0, LIMIT) for k in ("handled_count", "response_count")),
            "invalid stats")
    row["stats"].append(dict(command=command.decode("ascii"), start=start, at=clock(), result=item))


async def observe(sock, rust, python, row, proc):
    result = await incoming(sock, rust, python, row, row["spawn"]+2*NS)
    require(result and result[1] == rust, "no message 1")
    first = result[0]
    provider.inspect(first, 1, [rust[1], python[1], sock.getsockname()[1]])
    require(sock.sendto(first, python) == len(first), "short request write")
    row["forward"] = clock()
    result = await incoming(sock, rust, python, row, row["forward"]+NS)
    require(result and result[1] == python, "no reply")
    ack = result[0]
    require(ack.startswith(b"\x68\x44" + first[2:12] + b"\xff"), "different ACK profile")
    provider.inspect(ack[13:], 2, [])
    if row["mode"] == "held":
        await incoming(sock, rust, python, row, row["packets"][0]["at"]+HOLD)
    row["release"] = clock()
    require(sock.sendto(ack, rust) == len(ack), "short ACK write")
    row["sent"] = clock()
    await stats(proc, row, b"stats")
    for offset in (PROBE_AT, HOLD):
        until = row["sent"] + offset
        while await incoming(sock, rust, python, row, until) is not None:
            pass
        if offset == HOLD:
            row["drained"] = clock()
        await stats(proc, row, b"stats")


async def trial(stage, arm, mode):
    exe = (stage/NATIVE).resolve(strict=True)
    row = dict(arm=arm, mode=mode, start=clock(), spawn=None, ready=None, owner=None,
               packets=[], forward=None, release=None, sent=None, drained=None, stats=[],
               rechecked=None, exit=None, applications=None, session_at=None, issue=None, end=None)
    proc = context = None
    deliveries = []
    phase = "setup"
    try:
        async with asyncio.timeout(PROFILE["budget_ns"]/NS):
            with b.datagram_socket() as sock:
                sock.setblocking(False)
                relay = sock.getsockname()
                context, python = await mapping.python_server(deliveries)
                row["spawn"] = clock()
                proc = await asyncio.create_subprocess_exec(
                    str(exe), "initiator", HOST+":0", f"{HOST}:{relay[1]}",
                    limit=8192, stdin=-1, stdout=-1, stderr=-1,
                    creationflags=subprocess.CREATE_NO_WINDOW)
                ready = await provider.receive(proc)
                match = re.fullmatch(r"127\.0\.0\.1:([1-9][0-9]{0,4})", ready["local"])
                require(match and int(match[1]) <= 65535, "invalid native port")
                rust = HOST, int(match[1])
                same(ready, dict(ready=True, local=f"{HOST}:{rust[1]}"), "readiness")
                row["owner"] = identity(proc, exe, rust, relay, python)
                row["ready"] = clock()
                phase = "wire"
                await observe(sock, rust, python, row, proc)
                phase = "liveness"
                same(identity(proc, exe, rust, relay, python), row["owner"], "changed owner")
                row["rechecked"] = clock()
                phase = "shutdown"
                await stats(proc, row, b"stop")
                row["exit"] = await proc.wait()
                require(not await proc.stdout.read(1) and not await proc.stderr.read(1),
                        "extra process output")
                await context.shutdown()
                context = None
                row["applications"] = len(deliveries)
                require(sock.getsockname() == relay, "changed relay")
                try:
                    sock.recvfrom(2049)
                except BlockingIOError:
                    pass
                else:
                    raise ValueError("unexpected late datagram")
    except TimeoutError:
        row["issue"] = "deadline"
    except Exception:
        # Never retain an exception, error line or key-bearing session output.
        row["issue"] = phase
    finally:
        if proc is not None:
            if proc.returncode is None:
                try:
                    proc.kill()
                except ProcessLookupError:
                    pass
            await asyncio.wait_for(proc.wait(), 2)
            if not proc.stdin.is_closing():
                proc.stdin.close()
        if context is not None:
            try:
                await asyncio.wait_for(context.shutdown(), 2)
            except Exception:
                row["issue"] = row["issue"] or "shutdown"
    row["end"] = clock()
    if row["end"] - row["start"] > PROFILE["budget_ns"]:
        row["issue"] = "deadline"
    return row


def order(*times):
    require(all(type(t) is int and t > 0 for t in times)
            and all(a < b for a,b in zip(times, times[1:])), "noncausal timestamps")


def check_packets(row, fingerprints):
    packets = row["packets"]
    require(type(packets) is list and len(packets) <= LIMIT, "unbounded traffic")
    previous = row["start"]
    for packet in packets:
        require(set(packet) == {"sender", "at", "size", "sha256", "exchange", "tkl", "mid_sha256",
                               "kind", "code", "options", "format", "path", "payload",
                               "method3_suite2", "cid_collision"}, "packet schema")
        order(previous, packet["at"], row["end"])
        previous = packet["at"]
        require(packet["sender"] in ("coaptic", "aiocoap") and
                all(provider.hexdigest(packet[key]) and packet[key] != EMPTY_DIGEST
                    for key in ("exchange", "sha256", "mid_sha256"))
                and provider.number(packet["size"], 4, 2048)
                and provider.number(packet["payload"], 0, packet["size"]-4)
                and provider.number(packet["tkl"], 0, 8) and provider.number(packet["kind"], 0, 3)
                and provider.number(packet["code"], 0, 255)
                and type(packet["options"]) is list and len(packet["options"]) <= 64
                and all(provider.number(x, 0, 65535) for x in packet["options"])
                and (packet["format"] is None or provider.number(packet["format"], 0, 65535))
                and all(type(packet[key]) is bool for key in ("path", "method3_suite2", "cid_collision")),
                "packet values")
    if row["issue"] and row["session_at"] is None:
        return
    require(2 <= len(packets), "missing ACK")
    first, ack = packets[:2]
    require(mapping.shape(first, "coaptic", 0, 2, [11,11,12], 65) and first["size"] == 71
            and first["method3_suite2"] and not first["cid_collision"] and first["payload"] == 38
            and first["tkl"] == 8, "wrong message 1")
    require(mapping.shape(ack, "aiocoap", 2, 68, [], None) and ack["size"] == 58
            and not ack["method3_suite2"] and not ack["cid_collision"] and ack["payload"] == 45
            and all(ack[key] == first[key] for key in ("exchange", "mid_sha256", "tkl")),
            "wrong ACK, token or body")
    # Correlation includes the token. With TKL 8 it cannot be the MID
    # commitment. A 16-bit MID alone need not be unique across fresh sessions.
    require(len({first["sha256"], ack["sha256"], first["exchange"], first["mid_sha256"]}) == 4,
            "aliased packet commitments")
    for key in (first["sha256"], ack["sha256"], first["exchange"]):
        require(key not in fingerprints, "repeated exchange")
        fingerprints.add(key)
    for packet in packets[2:]:
        if packet["sha256"] == first["sha256"]:
            same(packet, dict(first, at=packet["at"]), "inconsistent repeated packet")


def result(row, expected, fingerprints, owners):
    require(set(row) == {"arm", "mode", "start", "spawn", "ready", "owner", "packets",
                         "forward", "release", "sent", "drained", "stats", "rechecked",
                         "exit", "applications", "session_at", "issue", "end"}, "trial schema")
    order(row["start"], row["end"])
    require(row["issue"] is None or row["issue"] in ISSUES, "unsupported issue")
    check_packets(row, fingerprints)
    if row["owner"] is not None:
        owner = row["owner"]
        require(set(owner) == {"pid", "birth_us", "image"} and owner["image"] == expected
                and provider.number(owner["pid"], 1, 2**32-1)
                and provider.number(owner["birth_us"], 10**15, 10**16), "different owner")
        key = (owner["pid"], owner["birth_us"])
        require(key not in owners, "repeated process")
        owners.add(key)
    for field in ("spawn", "ready", "forward", "release", "sent", "drained", "rechecked"):
        if row[field] is not None:
            order(row["start"], row[field], row["end"])
    require(type(row["stats"]) is list and len(row["stats"]) <= len(COMMANDS) and
            (row["exit"] is None or type(row["exit"]) is int) and
            (row["applications"] is None or provider.number(row["applications"], 0, LIMIT)),
            "unbounded native report")
    for probe, command in zip(row["stats"], COMMANDS):
        order(row["start"], probe["start"], probe["at"], row["end"])
        native = probe["result"]
        require(set(native) == set(STOPS) and native["stats"] is True and type(native["complete"]) is bool
                and all(provider.number(native[k], 0, LIMIT) for k in ("handled_count", "response_count")),
                "stats fields")
        same(probe, dict(command=command, start=probe["start"], at=probe["at"], result=native),
             "unsupported native result")
    if row["session_at"] is not None:
        require(row["owner"] and len(row["packets"]) >= 2, "unbound session")
        order(row["ready"], row["packets"][1]["at"], row["release"], row["sent"],
              row["session_at"], row["end"])
        return "FAIL"
    if row["issue"]:
        require(row["issue"] != "setup" or not row["packets"], "late setup error")
        return "BLOCKED" if row["issue"] == "setup" else "PARTIAL"
    require(row["owner"] and len(row["stats"]) == len(COMMANDS) and row["exit"] is not None and
            row["applications"] is not None and row["end"] - row["start"] <= PROFILE["budget_ns"],
            "incomplete lifecycle")
    first, ack, *later = row["packets"]
    initial, middle, final, stop = row["stats"]
    order(row["start"], row["spawn"], row["ready"], first["at"], row["forward"], ack["at"],
          row["release"], row["sent"], initial["start"], initial["at"],
          middle["start"], middle["at"], row["drained"],
          final["start"], final["at"], row["rechecked"], stop["start"], stop["at"], row["end"])
    require(row["drained"] - row["sent"] >= HOLD, "short observation")
    held = row["mode"] == "held"
    if held and later:
        order(ack["at"], later[0]["at"], row["release"])
    if held and not later:
        require(row["release"]-first["at"] >= HOLD, "premature release")
    for event in later[1 if held else 0:]:
        order(row["sent"], event["at"], row["drained"])
    if (ack["at"] - row["spawn"] > PROMPT or row["sent"] - row["release"] > PROMPT
            or (not held and row["sent"] - row["spawn"] > PROMPT)
            or initial["at"] - row["sent"] > PROMPT or final["at"] - row["drained"] > PROMPT
            or not PROBE_AT <= middle["start"] - row["sent"] <= PROBE_AT + PROBE_BUDGET
            or any(probe["at"] - probe["start"] > PROBE_BUDGET for probe in row["stats"])
            or row["exit"] != 0):
        return "PARTIAL"
    if row["applications"] or any(not provider.exact(probe["result"], STOPS) for probe in row["stats"]):
        return "FAIL"
    if held:
        return ("PASS" if len(later) == 1 and later[0]["sha256"] == first["sha256"]
                and RETRY_MIN <= later[0]["at"] - first["at"] <= HOLD
                and row["sent"] - later[0]["at"] <= PROMPT else "FAIL")
    if not later:
        return "PASS"
    # Extra server traffic cannot by itself prove a Coaptic retransmission.
    return "FAIL" if any(e["sender"] == "coaptic" for e in later) else "PARTIAL"


def evaluate(doc):
    rows = doc["rows"]
    require(type(rows) is list and len(rows) == len(ORDER), "missing attempts")
    owners, fingerprints, grades = set(), set(), []
    last = 0
    for row, (arm, mode) in zip(rows, ORDER, strict=True):
        same((row["arm"], row["mode"]), (arm, mode), "swapped arms")
        order(row["start"], row["end"])
        require(row["start"] > last, "overlapping trials")
        last = row["end"]
        if mode == "clean":
            require(set(row) == {"arm","mode","start","end","image","control"} and
                    row["image"] == doc["images"][arm]["executable"], "clean binary")
            control = row["control"]
            value = provider.check_row(control, CONTROL, fingerprints)
            require(all(event[key] != EMPTY_DIGEST for event in control["events"]
                        for key in ("input_sha256", "output_sha256")), "empty control frame")
            require(control["status"] == value and control["elapsed_ns"] <= row["end"]-row["start"],
                    "clean claim")
        else:
            value = result(row, doc["images"][arm]["executable"], fingerprints, owners)
        grades.append(value)
    supported = grades[:4] == ["PASS"]*4
    # A session, application effect or interrupted observation cannot
    # establish the narrower baseline of retransmission alone.
    repeated = all(grades[i] == "FAIL" and len(rows[i]["packets"]) == 3
                   and rows[i]["session_at"] is None and rows[i]["issue"] is None
                   and rows[i]["exit"] == 0 and rows[i]["applications"] == 0
                   and len(rows[i]["stats"]) == len(COMMANDS)
                   and all(provider.exact(probe["result"], STOPS) for probe in rows[i]["stats"])
                   and rows[i]["packets"][2]["sha256"] == rows[i]["packets"][0]["sha256"]
                   and RETRY_MIN <= rows[i]["packets"][2]["at"]-rows[i]["packets"][0]["at"] <= HOLD
                   for i in (4,7))
    observed = [grades[i] for i in (5,6)]
    verdict = ("FAIL" if "FAIL" in observed else "PASS" if supported and observed == ["PASS"]*2
               else "PARTIAL")
    return dict(status=verdict, results=grades, controls_passed=supported,
                original_repeated=repeated, repair_demonstrated=repeated and verdict == "PASS",
                mapping_credit=False)


def verify(doc, suite, *, candidate, diagnostic=False):
    same({k:v for k,v in doc.items() if k not in ("rows", "grade")}, header(suite, diagnostic, candidate),
         "source or policy changed")
    actual = evaluate(doc)
    same(doc["grade"], actual, "stale ACK grade")
    return actual


def replay(raw, suite, sha256, *, candidate, diagnostic=False):
    require(type(raw) is bytes and 0 < len(raw) < 256*1024, "record size")
    data = raw.replace(b"\r\n", b"\n")
    require(provider.digest(data) == sha256, "external record pin")
    return verify(provider.decode(data), suite, diagnostic=diagnostic, candidate=candidate)


async def collect(doc, stages, go):
    for arm, mode in ORDER:
        stage = stages[arm]
        expected = doc["images"][arm]["executable"]
        require(b.digest(stage/NATIVE) == expected, "binary changed before trial")
        if mode == "clean":
            start = clock()
            control = await provider.trial(go, stage, CONTROL)
            row = dict(arm=arm, mode=mode, start=start, end=clock(), image=expected, control=control)
        else:
            row = await trial(stage, arm, mode)
        require(b.digest(stage/NATIVE) == expected, "binary changed during trial")
        doc["rows"].append(row)


def acquire(before, after, go, suite, *, candidate, diagnostic=False):
    before, after, go = (Path(d).resolve(strict=True) for d in (before, after, go))
    original = logging.root.manager.disable
    try:
        logging.disable(logging.CRITICAL)
        inputs = pin(before, after, go, suite, diagnostic, candidate)
        doc = dict(inputs, rows=[])
        asyncio.run(collect(doc, dict(before=before, after=after), go))
        same(pin(before, after, go, suite, diagnostic, candidate), inputs, "acquisition inputs changed")
        doc["grade"] = evaluate(doc)
        verify(doc, suite, diagnostic=diagnostic, candidate=candidate)
        return doc
    finally:
        logging.disable(original)
