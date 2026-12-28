"""Independent reader for sealed five-server counter experiments.

Accept the completed, quiet profile only. An interrupted exchange or a new
signature needs its own review. Never replace the register or clean grade.
"""
from datetime import datetime
from hashlib import sha256
import json
from pathlib import Path
import re

from native_replay import same
from replay import require
import wire


ORDER = ["coaptic", "libcoap", "go-coap", "coap-rs", "aiocoap"]
NS = 1_000_000_000
GAP = 3_200_000_000
SCOPE = ("Separate unprotected IPv4 loopback runs with two client sockets. "
         "The driver registers, reads updates, cancels explicitly, registers again and sends a Reset. "
         "The driver changes the counter after each cancellation and watches for five seconds each time. "
         "Silence cannot prove permanent removal or receipt of a Reset. "
         "Run 1 is the original sealed reference from the role review. "
         "Each server includes its application. Go manages a list and coap-rs publishes with an internal PUT. "
         "Any diagnostic prevents a strict pass. Only the sealed runs have complete diagnostic bytes here. "
         "Earlier digest-only content remains unknown. These results do not change historical or clean grades.")


class Counter:
    def __init__(self, row):
        self.row = row
        require(not {"error", "early"} & row.keys() and re.fullmatch("[a-f0-9]{12}", row["nonce"])
                and 0 < len(row["events"]) <= 48 and type(row["ns"]) is int and row["ns"] < 60 * NS,
                "incomplete counter capture")
        self.prefix = bytes.fromhex(row["nonce"])
        window = row["window"]
        self.ports = window["ports"]
        (watch, server), (write, other) = self.ports["watch"], self.ports["write"]
        require(set(self.ports) == {"watch", "write"} and server == other
                and all(type(n) is int and 0 < n < 65536 for n in (watch, write, server, other))
                and len({watch, write, server}) == 3 and window["extra"] == []
                and type(window["ns"]) is int and 120_000_000 <= window["ns"] <= NS, "closing window")
        self.index = self.end = self.sent = 0
        self.mids = set()
        self.formats = {}
        self.missing, self.registrations, self.notes, self.sizes = [], [], [], []
        self.reset = None

    def packet(self, channel, action, *, wait=2, expected=None, paced=False):
        require(self.index < len(self.row["events"]), "missing event")
        event = self.row["events"][self.index]
        self.index += 1
        start, end = event["at"], event["end"]
        require((event["who"], event["action"]) == (channel, action)
                and same([event["port"], event["server"]], self.ports[channel])
                and type(start) is type(end) is int and self.end <= start < end <= self.row["ns"]
                and end - start <= 6 * NS, "wrong channel or clock")
        raw = bytes.fromhex(event["packet"])
        require(raw.hex() == event["packet"] and len(raw) <= 1472, "invalid packet")
        gap = GAP if paced else 0
        require(gap <= start - self.end <= gap + NS, "wrong stimulus delay")
        guard = event["guard"]
        if expected is not None and expected[0] == 0x47:
            require(len(guard) == 2 and all(type(t) is int for t in guard)
                    and self.end <= guard[0] <= guard[1] <= start and guard[1] - guard[0] >= gap
                    and start - guard[1] <= 20_000_000, "missing pre-request check")
            self.sent = start
        else:
            require(guard is None, "stray guard")
        if expected is not None:
            require(raw == expected and (guard is not None or end - self.end <= 250_000_000),
                    "wrong request or late control")
        elif raw:
            require(action != "quiet" and end - self.sent <= wait * NS, "late response or extra update")
        else:
            require(action in ("quiet", "ack_wait") and end - start >= wait * NS, "short wait")
        self.end = end
        return raw

    def read(self, raw, token, value, observed):
        msg = wire.decode(raw)
        options = dict(msg.options)
        require(msg.token == token and msg.code == (69 if value else 68) and msg.body == value
                and len(options) == len(msg.options) and set(options) <= {4, 6, 12, 14, 28}
                and (6 in options) == observed and len(options.get(6, b"")) <= 3, "counter representation")
        if 28 in options:
            require(int.from_bytes(options[28], "big") == len(value), "Size2 mismatch")
            self.sizes.append(self.index - 1)
        if msg.type in (wire.CON, wire.NON):
            require(msg.mid not in self.mids, "server reused message ID")
            self.mids.add(msg.mid)
        if observed:
            fmt = int.from_bytes(options[12], "big") if 12 in options else None
            require(self.formats.setdefault(token, fmt) == fmt, "changed Content-Format")
        return msg, int.from_bytes(options.get(6, b""), "big")

    def request(self, mid, suffix, value, observe=None):
        channel = "watch" if observe is not None else "write"
        token = self.prefix + bytes([suffix])
        options = {None: b"\xb7", 0: b"\x60\x57", 1: b"\x61\x01\x57"}[observe]
        key = mid.to_bytes(2, "big")
        request = wire.header(wire.CON, 1 if value else 2, key, token) + options + b"counter"
        self.packet(channel, "send", expected=request, paced=not value or observe == 1)
        raw = self.packet(channel, "receive")
        empty = wire.header(wire.ACK, 0, key)
        early = raw == empty
        if early:
            raw = self.packet(channel, "receive")
        msg, serial = self.read(raw, token, value, observe == 0)
        if msg.type == wire.ACK:
            require(not early and msg.mid == key, "incorrect piggybacked response")
            if observe == 0:
                self.registrations.append("ACK")
        else:
            require(observe == 0 and msg.type in (wire.CON, wire.NON), "unexpected separate response")
            if msg.type == wire.CON:
                self.packet(channel, "send", expected=wire.header(wire.ACK, 0, msg.mid))
            # An Empty ACK can arrive after the separate response.
            ack = empty if early else self.packet(channel, "ack_wait")
            require(ack in (empty, b""), "incorrect separate ACK")
            if not ack:
                self.missing.append(mid)
            kind = "CON" if msg.type == wire.CON else "NON"
            self.registrations.append(kind + (" with ACK" if ack else " without ACK"))
        return serial

    def update(self, mid, value, serials, *, reset=False):
        self.request(mid, 0xb0, b"")
        raw = self.packet("watch", "receive", wait=5)
        token = self.prefix + (b"\xb2" if reset else b"\xb1")
        msg, serial = self.read(raw, token, value, True)
        require(msg.type in (wire.CON, wire.NON) and 0 < (serial - serials[-1]) % (1 << 24) < 1 << 23,
                "notification envelope or serial")
        self.notes.append("CON" if msg.type == wire.CON else "NON")
        serials.append(serial)
        if reset or msg.type == wire.CON:
            self.packet("watch", "send", expected=wire.header(wire.RST if reset else wire.ACK, 0, msg.mid))
        if reset and msg.type == wire.CON:
            self.reset = msg.mid.hex()

    def silence(self, mid):
        self.request(mid, 0xb0, b"")
        self.packet("watch", "quiet", wait=5)
        return self.end - self.row["events"][self.index - 1]["at"]

    def replay(self):
        first = [self.request(64, 0xb1, b"0", 0)]
        self.update(65, b"1", first)
        self.update(66, b"2", first)
        require(sum((b - a) % (1 << 24) for a, b in zip(first, first[1:])) <= 1 << 23, "serial rate")
        self.request(67, 0xb1, b"2", 1)
        explicit = self.silence(68)
        second = [self.request(69, 0xb2, b"3", 0)]
        self.update(70, b"4", second, reset=True)
        reset = self.silence(71)
        self.request(72, 0xb3, b"5")
        require(self.index == len(self.row["events"]) and self.end <= self.row["ns"] <= self.end + NS,
                "extra events or impossible duration")
        return dict(explicit=True, reset=True, final="5", late=[], quiet_ns=[explicit, reset],
                    missing_ack_mids=self.missing, registrations=self.registrations,
                    notifications=self.notes, serials=[first, second], status="FAIL" if self.missing else "PASS",
                    reason="No ACK for CON registration within budget" if self.missing else "Counter lifecycle completed")


def diagnostic(row, owner, reset):
    raw = bytes.fromhex(owner["stderr"])
    require(type(owner["bytes"]) is int and owner["bytes"] == len(raw) <= 4096
            and raw.hex() == owner["stderr"] and raw.decode().strip() == row["stream"]
            and sha256(row["stream"].encode()).hexdigest() == row["diagnostics"], "diagnostic receipt")
    if not raw:
        return "empty"
    match = re.fullmatch(rb"(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) "
                         rb"(?:[ 0][1-9]|[12][0-9]|3[01]) (?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]"
                         rb"\.[0-9]{3} ALRT got RST for mid=0x([a-fA-F0-9]{4})\r?\n", raw)
    if match and match[1].decode().lower() == reset:
        return "single matching Reset diagnostic"
    return "unresolved"


def replay(row, owner):
    counter = Counter(row)
    require(owner["actor"] == row["actor"] and owner["port"] == counter.ports["watch"][1], "wrong worker")
    outcome = counter.replay()
    require(same(row["observation"], outcome), "wrong wire observation")
    log = diagnostic(row, owner, counter.reset)
    strict = dict(outcome, size2_without_block2=counter.sizes)
    if log != "empty" and strict["status"] == "PASS":
        strict.update(status="PARTIAL", reason="Closing traffic or process diagnostics need review")
    require(same(row["result"], strict), "wrong server outcome")
    verified = outcome["status"] == "PASS" and not counter.sizes and log != "unresolved"
    notes = []
    if counter.missing:
        notes.append("Registration ACK missing within two seconds.")
    if counter.sizes:
        notes.append("Size2 appeared without Block2. Wire review stays open even if the service passed.")
    if log == "unresolved":
        notes.append("The diagnostic could not be attributed to the Reset.")
    elif log != "empty":
        notes.append("One log entry matches the Reset MID. The strict rule still counts the diagnostic.")
    if not notes:
        notes.append("Both cancellations met the wire checks and the diagnostic stream was empty.")
    return dict(grade=strict["status"], wire="verified" if verified else "unresolved", note=" ".join(notes),
                diagnostic=log, result=strict, events=counter.index)


def fingerprint(data):
    return sha256((json.dumps(data, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()).hexdigest()


def check_plan(plan, record):
    review = record["review"]
    profile = plan["profile"]
    clean = record["source_replay"]
    evidence = review["evidence"]
    proof = profile["proof"]
    policy = profile["policy"]
    require(plan["reference"] == evidence["Observe servers"] == profile["reference"]
            and plan["second"] == evidence["Observe server repeat"]
            and review["role_build"] == evidence["Role build"] == profile["build"]
            and proof["core"] == review["clean_core"]
            and all(proof[k] == clean[k] for k in ("core", "suite", "manifests", "package")),
            "server sources changed")
    versions = record["register"]["versions"]
    clean_images = record["register"]["images"]["Clean rebuild"]
    require(proof["images"] == {k: v["sha256"] for k, v in clean_images.items()}
            and all(re.fullmatch("[0-9a-f]{40}", profile[k]) for k in ("builder", "observer"))
            and all(re.fullmatch("[0-9a-f]{64}", profile[k]) for k in ("driver", "build", "script")),
            "wrong base images or adapter identities")
    require(set(versions) == set(profile["hashes"]) == set(proof["versions"]) == set(ORDER)
            and all(proof["versions"][k].removeprefix("libcoap ") == versions[k] for k in ORDER)
            and len(set(profile["hashes"].values())) == len(ORDER)
            and all(re.fullmatch("[0-9a-f]{64}", x) for x in [*profile["hashes"].values(), plan["interpreter"]]),
            "server roster mismatch")
    require(policy["case"] == "P-OBSERVE" and policy["id"] == "counter-servers-1"
            and policy["gap_ns"] == GAP and policy["closing_ns"] == 120_000_000
            and policy["limit"] == 48 and policy["max_ns"] == 360 * NS
            and plan["order"] == policy["schedule"] == ORDER, "other server schedule")


def bind_trial(row, owner, start, seen):
    # Compare the wall-clock creation stamp with the monotonic interval
    # available before the trace. Allow 20 ms for timer granularity.
    a, z = row["span"]
    offset = round((owner["start"] - start.timestamp()) * NS)
    require(a - 20_000_000 <= offset <= z - row["ns"] - row["window"]["ns"] + 20_000_000,
            "worker outside setup interval")
    # Deterministic counter bodies can repeat. A uniform translation of
    # every clock reading does not make the timing evidence independent.
    events = row["events"]
    require(events, "no counter events")
    origin = events[0]["at"]
    timing = tuple((e["at"] - origin, e["end"] - origin) for e in events)
    for identity in (row["nonce"], (owner["worker"], owner["start"]), timing):
        require(identity not in seen, "reused nonce, process or timing")
        seen.add(identity)


def trials(folder, seal, plan, load, seen):
    profile = plan["profile"]
    folder = folder / "fresh"
    record = load(folder / "record.json", seal["record"])
    files = {"plan.json", "record.json", *(f"server-{i:02}.json" for i in range(len(ORDER)))}
    require({p.name for p in folder.iterdir()} == files
            and sum((folder / name).stat().st_size for name in files) <= 2 * 1024**2
            and same(load(folder / "plan.json", fingerprint(profile)), profile)
            and same(record["plan"], profile), "server inventory")
    elapsed = record["elapsed_ns"]
    start, finish = (datetime.fromisoformat(record[k]) for k in ("started", "finished"))
    require(type(elapsed) is int and 0 < elapsed <= 360 * NS
            and start.utcoffset() is not None and finish > start
            and abs((finish - start).total_seconds() - elapsed / NS) <= 1, "campaign clock")
    end = 0
    results = {}
    for i, (actor, row, owner) in enumerate(zip(ORDER, record["rows"], seal["owners"], strict=True)):
        image = profile["hashes"][actor]
        worker = plan["interpreter"] if actor == "aiocoap" else image
        require(row["actor"] == actor and row["image"] == image and owner["image"] == worker
                and type(owner["worker"]) is int and owner["worker"] > 0
                and type(owner["start"]) in (float, int)
                and start.timestamp() - 1 <= owner["start"] <= finish.timestamp() + 1, "wrong server build or owner")
        a, z = row["span"]
        require(type(a) is type(z) is int and end <= a < z <= elapsed
                and z - a >= row["ns"] + row["window"]["ns"], "overlapping or short server span")
        end = z
        pin = fingerprint(row)
        require(same(load(folder / f"server-{i:02}.json", pin), row), "changed sidecar")
        bind_trial(row, owner, start, seen)
        results[actor] = dict(replay(row, owner), proof=pin, slot=i, image=image, worker_image=worker)
    return dict(start=record["started"], record=seal["record"], results=results)


def check_reference(review, cell, first):
    historical = review["observe_diagnostics"][cell["actor"]]
    require(all(same(first[k], historical[k]) for k in ("slot", "grade", "wire", "diagnostic", "proof")),
            "wrong historical server finding")
    if cell["grade"] != "PASS":
        return
    items = [s for r in review["rows"] if r["cell"] == cell["id"]
             for s in r["supplements"] if s["source"] == "Reset log review"]
    require(len(items) == 1 and items[0]["pointer"] == "rows" and items[0]["slot"] == first["slot"]
            and items[0]["outcome"] == first["grade"] and items[0]["sidecar"] == first["proof"]
            and items[0]["revisions"] == [review["clean_core"]], "reference does not match reviewed position")


def verify(record, inputs, load):
    """The first run must be the sealed log review already bound to the register."""
    review = record["review"]
    evidence = review["evidence"]
    require(inputs and inputs[0][1] == evidence["Reset log review"], "missing reference server run")
    plan_pin = evidence["Reset log plan"]
    seen, runs = set(), []
    for folder, pin in inputs:
        root = Path(folder)
        plan = load(root / "plan.json", plan_pin)
        check_plan(plan, record)
        seal = load(root / "seal.json", pin)
        require(seal["plan"] == plan_pin, "unbound server plan")
        runs.append(dict(trials(root, seal, plan, load, seen), seal=pin))
    cells = [r["cell"] for r in record["register"]["rows"]
             if r["cell"]["case"] == "P-OBSERVE" and r["cell"]["role"] == "server"]
    require(len(cells) == len(ORDER) and {c["actor"] for c in cells} == set(ORDER), "missing server cell")
    checks = {}
    for c in cells:
        actor = c["actor"]
        first = runs[0]["results"][actor]
        check_reference(review, c, first)
        entries = [dict(run=i, **run["results"][actor]) for i, run in enumerate(runs, 1)]
        grades = {row["grade"] for row in entries}
        mixed = "Mixed including FAIL" if "FAIL" in grades else "Mixed"
        status = grades.pop() if len(grades) == 1 else mixed
        checks[str(c["id"])] = dict(actor=actor, status=status, rows=entries)
    profile = plan["profile"]
    sources = {k: profile[k] for k in ("observer", "driver", "builder", "build", "script")}
    sources.update(core=profile["proof"]["core"], suite=profile["proof"]["suite"])
    return dict(scope=SCOPE, plan=plan_pin, sources=sources, policy=profile["policy"],
                runs=[{k: run[k] for k in ("start", "record", "seal")} for run in runs], checks=checks)
