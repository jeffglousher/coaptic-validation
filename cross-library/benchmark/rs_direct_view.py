"""Regrade both optional coap-rs mapping captures without running endpoints."""
from datetime import datetime, timedelta
from hashlib import sha256
import json
import re

from q_clock import check_births
import rs_direct as d
from rs_direct import A, P, R, require, rs

PINS = (
    ("443cccbbbd270ff5ae78a00c8051e4f47f4ec683",
     "d55e99ce39133e1889825df801314e104f89c7c1b07d3fc5852496effd8de6d2"),
    ("3715bab312be85563b2d2617ca9627731778ff3c",
     "6e0b2f6902f353d21d4ea888c52d80e5cabc4f5ff21940c3ae5bc0b473b90d29"),
)
OLD = "4f063b2f208a6c089e6b2b1ffb1cc26036ade56486636e40561e751533c6ecff"
NAMES = {R: "coap-rs 0.29.0 + edhoc", A: "Coaptic", P: "aiocoap 0.4.16"}


def same(actual, expected, why):
    require(rs.encode(actual) == rs.encode(expected), why)


def check_window(data):
    start, finish = [datetime.fromisoformat(data[k]) for k in ("started", "finished")]
    require(all(t.utcoffset() == timedelta(0) for t in (start, finish)), "non-UTC timestamp")
    wall = (finish-start).total_seconds()
    rows = data["rows"]
    run = (rows[-1]["end"]-rows[0]["start"])/1e9
    # One uninterrupted local collection. Allow Windows clock quantization
    # and time between the capture wrapper and the first and last child.
    require(wall > 0 and run > 0 and abs(wall-run) <= 0.050, "capture time mismatch")
    return start, finish


def check_owners(owners):
    pids = set()
    for o in owners.values():
        require(set(o) == {"role", "pid", "birth_us", "image"} and type(o["pid"]) is int and
                0 < o["pid"] < 2**32 and o["pid"] not in pids and
                type(o["birth_us"]) is int and o["birth_us"] > 0, "invalid process identity")
        pids.add(o["pid"])


def verify_inputs(info, repeat):
    policy = dict(d.POLICY)
    sources = d.sources()
    if not repeat:
        sources["rs_direct.py"] = OLD
        policy.pop("repeat")
        policy["order"] = d.ORDER
        policy["profile"] = policy["profile"].replace(
            "Fresh native children and Python contexts, ephemeral keys and compact IDs.",
            "Fresh processes and ephemeral keys, compact connection IDs.")
    same(info["policy"], policy, "different procedure")
    same(info["sources"], sources, "different observer")
    require(info["suite"] == PINS[repeat][0] and info["host"] == rs.HOST and
            info["versions"] == d.mapping.VERSIONS and info["lakers"] == d.mapping.LIBRARY and
            info["aiocoap"] == d.mapping.observe_peer.PACKAGE_SHA256, "wrong environment")
    core, rust = info["coaptic"], info["rust"]
    require(sha256(rs.encode(core)).hexdigest() == d.BUILD and core["core"] == d.build.CORE
            and core["args"] == d.build.ARGS, "wrong Coaptic build")
    require(sha256(rs.encode(rust)).hexdigest() == rs.RECEIPTS[R] and rust["image"] == rs.IMAGES[R]
            and rust["sources"] == rs.rs_compile.inputs(), "wrong coap-rs build")
    return {R: rust["image"], A: core["image"]}


def messages(events, pair, elapsed, empty):
    require(len(events) == 4 and len({e["sha256"] for e in events}) == 4, "incomplete sequence")
    last = 0
    missing = []
    for i, e in enumerate(events):
        request = i % 2 == 0
        ack_only = empty and i == 3
        n = None if ack_only else i + 1
        require(type(e["at"]) is int and last < e["at"] <= elapsed, "datagram time")
        last = e["at"]
        for key in ("sha256", "exchange", "mid_sha256"):
            require(re.fullmatch("[a-f0-9]{64}", e[key]), "invalid digest")
        tkl = 0 if ack_only else {A: 8, P: 2, R: 0}[pair[0]]
        require((e["exchange"] == e["mid_sha256"]) == (tkl == 0), "invalid token evidence")
        if not request:
            prev = events[i-1]
            require(e["mid_sha256"] == prev["mid_sha256"] and
                    (ack_only or e["exchange"] == prev["exchange"]), "uncorrelated response")
        elif i:
            require(e["mid_sha256"] != events[0]["mid_sha256"], "reused MID")
        options = [11, 11] if request else []
        fmt = None
        if not ack_only:
            if e["format"] is None:
                missing.append("M" + str(n))
            else:
                fmt = 65 if request else 64
                options.append(12)
        length = 0 if ack_only else [38, 45, 20, 9][i]
        size = 4 + tkl + (18 if request else 0) + (2 if fmt else 0) + length + int(length > 0)
        expected = dict(sender=pair[i % 2], at=last, size=size, tkl=tkl, sha256=e["sha256"],
                        exchange=e["exchange"], mid_sha256=e["mid_sha256"], kind=0 if request else 2,
                        code=2 if request else (0 if ack_only else 68), options=options, format=fmt,
                        path=request, payload=length, number=n)
        same(e, expected, "unexpected message shape")
    return missing


def grade(row, repeat, images):
    pair, events = row["pair"], row["packets"]
    client, server = pair
    require(pair in (d.POLICY["order"] if repeat else d.ORDER), "unscheduled pair")
    require(all(type(row[k]) is int for k in ("start", "ready", "end")) and
            0 < row["start"] < row["ready"] < row["end"] and
            row["ready"] - row["start"] <= d.POLICY["setup_ns"], "setup time")
    owners = row["owners"]
    check_owners(owners)
    require(set(owners) == set(pair) - {P}, "missing owner")
    for name, owner in owners.items():
        require(owner["image"] == images[name] and
                owner["role"] == ("initiator" if name == client else "responder"),
                "wrong endpoint")
    blocked = not repeat and client == P
    empty = server == P
    issue = "relay/ValueError" if blocked else "receipt/TimeoutError" if empty else None
    require(row["issue"] == issue and row["boundary"] == (
        "deadline" if blocked else "other" if empty else "four"), "unexpected stop")
    require(row["app_idle"] is (A in pair) and row["python_socket"] is (P in pair and not blocked)
            and row.get("binding") == ("wildcard" if repeat and client == P else None),
            "unverified socket or application boundary")
    same(row["hook"], [1, 0] if server == R and not blocked else None, "responder state")
    expected = [] if issue else [name for name in reversed(pair)
                                 if name != P and (repeat or name != A or name != client)]
    same(row["sessions"], expected, "different completion evidence")
    same(row["exits"], {} if issue else {k: dict(code=0, diagnostic=False) for k in owners}, "exit")
    require(row.get("completion_before_stop") is (True if repeat and A in pair else None),
            "completion order")
    if blocked:
        require(not events and row["distinct"] is None and "elapsed" not in row, "unexpected credit")
        return "BLOCKED", "Observer stopped before confirming the Python client socket. No graded packet."
    elapsed = row["elapsed"]
    require(row["distinct"] is True and type(elapsed) is int and
            0 < elapsed <= min(d.POLICY["budget_ns"], row["end"]-row["ready"]), "IDs or duration")
    missing = messages(events, pair, elapsed, empty)
    if missing:
        if empty:
            detail = "Empty ACK after M3. Receipt deadline expired."
        elif client == P:
            detail = "Four messages. Only the Rust responder reported completion."
        else:
            detail = f"Four messages. {len(expected)} endpoint receipt(s)."
        return "FAIL", "Missing Content-Format on " + " and ".join(missing) + ". " + detail
    if len(expected) < 2:
        return "PARTIAL", "Four messages. Incomplete endpoint receipts. Stop could race completion."
    return "PARTIAL", "Both receipts and four matching messages. Shared Lakers code. Exports untested."


def load(root):
    result = dict(policy=d.POLICY, core=d.build.CORE, rows=[])
    births, seen = [], set()
    last_end = 0
    for index, (suite, digest) in enumerate(PINS):
        path = f"rs-direct-{index+1}.json"
        raw = (root/path).read_bytes()
        if raw.endswith(b"\r\n"):
            raw = raw[:-2] + b"\n"
        require(len(raw) == 21389 and sha256(raw).hexdigest() == digest, "changed capture")
        data = json.loads(raw)
        require(raw == rs.encode(data), "noncanonical data")
        info, rows = data["inputs"], data["rows"]
        images = verify_inputs(info, bool(index))
        same([r["pair"] for r in rows], info["policy"]["order"], "order or missing trial")
        started, finished = check_window(data)
        for i, row in enumerate(rows):
            status, reason = grade(row, bool(index), images)
            require(last_end < row["start"], "overlapping trials")
            last_end = row["end"]
            for owner in row["owners"].values():
                identity = owner["pid"], owner["birth_us"]
                require(identity not in seen and started.timestamp()-0.020 <= identity[1]/1e6
                        <= finished.timestamp()+0.020, "reused or out-of-window process")
                seen.add(identity)
                births.append((row, owner))
            events = row["packets"]
            result["rows"].append(dict(
                attempt="Repeat" if index else "Original", evidence=f"{path}#/rows/{i}",
                suite=suite, pair=[NAMES[k] for k in row["pair"]],
                release_pair=["coap-rs" if k == R else k for k in row["pair"]],
                status=status, reason=reason, issue=row["issue"], binding=row.get("binding"),
                receipts=[NAMES[k] for k in row["sessions"]],
                formats=["ACK" if e["number"] is None else str(e["format"] or "missing") for e in events],
                sizes=[e["size"] for e in events]))
    check_births(births)
    return result


def markdown(view):
    p = view["policy"]
    lines = ["## Direct EDHOC with optional coap-rs features", "", p["profile"], "",
             p["expected"], "", p["limits"], "",
             "| Run | Initiator → responder | Verdict | Formats M1–M4 | Observation |",
             "|---|---|---|---|---|"]
    for r in view["rows"]:
        lines.append(f"| [{r['attempt']}]({r['evidence']}) | {' → '.join(r['pair'])} | "
                     f"{r['status']} | {' / '.join(r['formats']) or '—'} | {r['reason']} |")
    return lines + [""]
