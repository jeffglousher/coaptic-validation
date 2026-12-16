"""One replayed observation per native attempt, with explicit references for overlapping setup checks."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path

import block1_phase
from existing import need
import plgd_ack_view as ack
import plgd_meta_view as meta
import plgd_report as base
import plgd_window_view as window
import q64
import q64_get_view as get64
import q64_view as put64
import q_live as live
import q_refusal
import q_probe as probe
from q_live import q
import qblock_campaign as wire

HISTORY = "Go 3.9.2 native pairs"
VECTORS = "Go 3.9.2 package"
CONTROL = "Go 3.9.2 ACK boundary"
LONG = "Go 3.9.2 at 64 bytes"
ACTIVE = "Native Q-Block"
SETUP = "Discovery during setup"
DIRECT = "Discovery fragments"
GO = "go-coap"
CORES = ("25207ac", "dc685f9", "1e43e51", "18909fa", "1efed8b")
ORDER = ("q-1", "probe-1")
PINS = {
    "q-1": ("275f140765b0bbbdf3228a70c54b85a306bc0a05",
            "251dd657f27f141ce9317124da439d90f12f321dd9d2132934420b7aa9edcc17", probe.ORIGINAL),
    "probe-1": ("f0cfa658c9d5a375cfd7347b047b88ddde1ba73e",
                "4e70a9d2a84fa9d14e5492b76636f41f4cc432566f08776ecc37d53554d0ceaa",
                "69ede37425460862163bfc7929d0298b3168e80526bebd8f13d6dc4a82901fc0"),
}
LINKS = {f"Native {key} {kind}": seal for key, (_, plan, report) in PINS.items()
         for kind, seal in (("plan", plan), ("record", report))}
EXPECTED = dict(upload="2,000-byte Q-Block1 in two CON requests. Stable tag and Size1, 2.01 and 0:0 to 1:1.",
                large="Two Q-Block2 payloads with stable ETag, Size2 and exact 2,000 bytes on wire and at client.",
                oscore="Protected GET, PUT, GET. Verify Echo if challenged, response authentication, "
                       "final ACK of any separate CON, and alpha readback.")
RUST = "Rust 1.99.0 MSVC dev opt=0, default+std+oscore"
SEED = "2,000 bytes, byte i modulo 251. Native IDs and tokens."
REUSE = "Repeated request token. The wire alone cannot uniquely bind each response to a request."
LIMIT = "Windows IPv4 loopback only. No ranking or timing grade. No credit for another revision."
QREFS = ["9177#section-4.3", "9177#section-4.4", "9177#section-4.6", "9177#section-6",
         "9177#section-7.2", "7252#section-5.3.1"]


def digest(raw):
    return sha256(raw).hexdigest()


def seal(obj):
    return digest(live.encoded(obj))


def packet(event, origin, protected):
    """Omit addresses and logs. Protected packets expose length and hash only."""
    raw = bytes.fromhex(event["hex"])
    outgoing = bytes.fromhex(event.get("forwarded_hex", event["hex"]))
    item = dict(direction=event["direction"], action=event.get("action", "direct"),
                ns=event["time_ns"]-origin if "time_ns" in event else None, length=len(raw), sha256=digest(raw))
    if not protected:
        item["hex"] = raw.hex()
        if raw != outgoing:
            item["forwarded_hex"] = outgoing.hex()
    return item


def operation(name, trace, result, protected=False):
    origin = trace[0]["time_ns"]
    packets = [packet(e, origin, protected) for e in trace]
    out = dict(operation=name, packets=packets, source_digest=seal(trace))
    if result:
        out["client_exit"] = result["exit_code"]
        out["receipt_digest"] = seal(result)
        if "code" in result:
            out["code"] = result["code"]
            out["application_bytes"] = len(bytes.fromhex(result["payload_hex"]))
        elif "line" in result and result["exit_code"] == 0:
            fields = result["line"].split()
            out["code"] = int(fields[2 if protected else 1])
    return out


def steps(trial, protected=False):
    return [operation(s["operation"], s["trace"], s["result"], protected)
            for s in trial.get("steps", [trial])]


def repeated(operations, option):
    tokens = {}
    for step in operations:
        for event in step["packets"]:
            if event["direction"] == "request" and "hex" in event:
                msg = wire.decode(bytes.fromhex(event["hex"]))
                if option in msg.options and msg.options.get(11) in ([b"upload"], [b"large"]):
                    # Byte-identical CON retransmission is the same request.
                    tokens.setdefault((step["operation"], msg.mid), msg.token)
    return len(tokens) > len(set(tokens.values()))


def record(campaign, sample, case, client, server, profile, verdict, actual, expected,
           refs, oracle, source, evidence, identities, operations, *, seed=SEED, limit=LIMIT, **details):
    need(verdict in ("PASS", "FAIL") and actual and expected and refs and identities, "incomplete native result")
    need(all(x in identities for x in (client, server) if x), "unidentified native participant")
    if "coaptic" in identities:
        source = dict(source, fixture_base=base.p.rust.BASE)
    elif "cohort" in source:
        source = {k:v for k,v in source.items() if k != "cohort"}
    return dict(campaign=campaign, sample=sample, case=case, client=client, server=server,
                profile=profile, verdict=verdict, actual=actual, expected=expected, refs=refs,
                oracle=oracle, source=source, evidence=evidence, identities=identities, seed=seed,
                operations=operations, limits=limit, details=details)


def stack(name):
    return GO if name == base.p.GO else name


def go_trials():
    root = base.ROOT
    first = base.load(root)
    checks = [*first["runs"], ack.load(root), window.load(root), meta.load(root)]
    docs = [*base.documents(), ack.read(root/ack.WIRE, ack.ack.WIRE),
            block1_phase.read(root/window.FILE, window.PACKED), block1_phase.read(root/meta.FILE, meta.PACKED)]
    common = docs[0]["policy"]
    go = f'{common["module"]} v{common["version"]} {common["commit"]} {common["sum"]} {common["go"]}'
    c = common["C"]
    for n, (doc, check, prefix) in enumerate(zip(docs, checks, CORES, strict=True)):
        policy = doc["policy"]
        core = policy["rust"]
        need(core.startswith(prefix) and core == check["core"] and check["suite"] == doc["inputs"]["suite"],
             "native revision mismatch")
        source = dict(suite=check["suite"], archive=check["sha256"])
        summary = doc["summary"]["results"] if n < 2 else doc["summary"]
        need(len(summary) == len(doc["runs"]) == 12 and len({x["id"] for x in summary}) == 12, "Go schedule")
        for j, trial in enumerate(summary):
            key, flow = trial["id"], trial["flow"]
            sample = f"Run {n+1}"
            reviewed = first["rows"][j] if n < 2 else check["rows"][j]
            result = reviewed["results"][n] if n < 2 else reviewed
            need(key == reviewed["id"] and trial["status"] == result["status"], "stale Go row")
            ops = steps(doc["runs"][key], flow == "oscore")
            need(sum(len(s["packets"]) for s in ops) == trial["datagrams"], "missing Go datagrams")
            client, server = stack(trial["client"]), stack(trial["server"])
            images = policy["binaries"]
            identities = {GO: go+" "+images["protected" if flow == "oscore" else "qmatch"]}
            identities.update({"coaptic": RUST+" "+images["coaptic"]} if "coaptic" in (client, server)
                              else {"libcoap": c+" "+images["libcoap"]})
            if "coaptic" in identities:
                sample += " · "+prefix
            origin = dict(source, cohort=core) if "coaptic" in identities else source
            reused = flow == "upload" and repeated(ops, 19)
            yield record(HISTORY, sample, base.LABELS[flow], client, server, "3.9.2 · "+
                         ("OSCORE" if flow == "oscore" else "1,024 B unprotected"), result["status"],
                         result["actual"], EXPECTED[flow], policy["oscore" if flow == "oscore" else "qblock"],
                         "plgd_report and revision-specific independent wire replay", origin, result["evidence"],
                         identities, ops, seed="RFC 8613 C.1 fixture. GET, PUT alpha, GET." if flow == "oscore" else SEED,
                         limit=LIMIT+(" "+REUSE if reused else ""), token_reuse=reused, configuration=policy["procedure"])
        if n < 2:
            vec = doc["vectors"]
            need(len(doc["summary"]["cases"]) == 8 and vec["exit"] == 0, "Go package cases")
            for j, item in enumerate(doc["summary"]["cases"]):
                key = item["id"].split("/")[-1]
                matched = [k for k, event in enumerate(vec["events"]) if event[2] == key]
                need([vec["events"][k][0] for k in matched] == ["run", "pass"], "package event identity")
                yield record(VECTORS, f"Run {n+1}", key, GO, "", "3.9.2 · stock OSCORE tests",
                             item["status"], "Named package test ran and passed.", item["scope"], [item["rfc"]],
                             "plgd_vectors event replay. Assertions belong to the upstream test.",
                             source, check["evidence"]+f"#/vectors/events/{matched[-1]}", {GO:go}, [],
                             seed="RFC 8613 Appendix C known answers", limit="Package test only. No endpoint or "
                             "independent byte-verification credit.", indices=matched, commands=vec["args"],
                             event_digest=vec["events_sha256"])
    raw = ack.read(root/ack.ACK, ack.SEAL)
    policy = raw["policy"]
    images = {GO:go+" "+raw["inputs"]["client"], "libcoap":c+" "+raw["inputs"]["server"]}
    for i, (trial, detail) in enumerate(zip(raw["steps"], checks[2]["observer"]["rows"], strict=True)):
        yield record(CONTROL, f"Repeat {i+1}", "Initial protected GET", GO, "libcoap", "3.9.2 · ACK drain",
                     detail["status"], "ACK after return." if detail["late"] else "ACK observed before client return.",
                     policy["expected"], policy["rfc"], policy["oracle"],
                     dict(suite=raw["inputs"]["suite"], archive=ack.SEAL), detail["evidence"], images,
                     steps(trial, True), seed="Protected initial request only.", limit=policy["limits"],
                     drain_ns=detail["drain_ns"], ack_before_return_ns=detail["ack_before_return_ns"])
    for module, case in ((put64, "Q-Block1 POST"), (get64, "Q-Block2 GET")):
        checked = module.load(root)
        src = put64.read(root/module.FILE, module.PACKED)
        policy = checked["policy"]
        for key, row in zip(q64.ORDER, checked["rows"], strict=True):
            server = "libcoap" if key == "libcoap" else "coaptic"
            ops = steps(src["runs"][key])
            need(sum(len(s["packets"]) for s in ops) == row["datagrams"], "lost 64-byte packets")
            yield record(LONG, row["server"], case, GO, server, "3.9.2 · 64 B unprotected", row["status"],
                         row.get("actual") or row["mode"]+". Exact 2,000 bytes.", policy["expected"], policy["rfc"],
                         policy["oracle"], dict(suite=checked["suite"], cohort=key if server == "coaptic" else "",
                                               archive=checked["sha256"]), row["evidence"],
                         {GO:go+" "+put64.IMAGE, server:(c if server == "libcoap" else RUST)+" "+q64.SERVERS[key]},
                         ops, limit=policy["limits"], blocks=row["blocks"], configuration=policy["procedure"])


def verified(path, expected):
    raw = path.read_bytes()
    need(digest(raw) == expected, "unrecognized native evidence "+path.name)
    doc = json.loads(raw)
    need(live.encoded(doc) == raw, "noncanonical capture")
    return doc


def verify_short(trace, window):
    """Check each application call independently of the live send functions."""
    moves = [(e["direction"], wire.decode(bytes.fromhex(e["hex"]))) for e in trace]
    def take(direction, kind, code):
        actual, msg = moves.pop(0)
        need((actual, msg.type, msg.code) == (direction, kind, code), "direct packet mismatch")
        return msg
    size, tag = (168, b"w") if window else (40, b"h")
    def send(n):
        req = take("request", 1, 2)
        value = n*16 + (8 if n*16+16 < size else 0)
        need(req.options == {11:[b"upload"], 12:[b"*"], 19:[bytes([value])],
                             60:[bytes([size])], 292:[tag]} and req.mid == (100+n).to_bytes(2, "big")
             and req.token == bytes([n+1]) and req.body == q.BODY[n*16:min(size,n*16+16)], "upload request")
        return req.token
    def counters(mid, body):
        get = take("request", 0, 1)
        ack_msg = take("response", 2, 69)
        need(get.options == {11:[b"upload"]} and not get.body and not ack_msg.options
             and get.mid == ack_msg.mid == bytes([0, mid]) and get.token == ack_msg.token == bytes([mid])
             and ack_msg.body == body, "counter proof")
    tokens = {send(n) for n in (range(10) if window else (0, 2))}
    reply = take("response", 1, 95 if window else 136)
    need(reply.token in tokens and reply.options == ({19:[b"\x98"]} if window else {12:[b"\x01\x10"]})
         and reply.body == (b"" if window else b"\x01"), "wrong gap report or Continue")
    if window:
        need(trace[9]["time_ns"]-trace[8]["time_ns"] >= 300_000_000, "short observation guard")
    counters(200, b"0:0")
    token = send(10 if window else 1)
    final = take("response", 1, 128)
    need(final.token == token and not final.body and not final.options and final.mid != reply.mid, "short body result")
    counters(201, b"0:1")
    need(not moves, "extra upload datagram")


def anchors(folder, key):
    suite, plan, report = PINS[key]
    manifest = verified(folder/"record.json", report)
    setup = verified(folder/"plan.json", plan)
    policy = live.POLICY if key == "q-1" else probe.POLICY
    need(setup["policy"] == policy and setup["inputs"]["suite"] == suite
         and manifest["plan"] == plan and len(manifest["trials"]) == len(set(manifest["trials"])) == len(policy["order"]),
         "native schedule or provenance")
    need({p.name for p in folder.iterdir()} == {"plan.json","record.json"} |
         {f"{i:02}.json" for i in range(len(policy["order"]))}, "missing or extra native evidence")
    previous = 0
    for i, pin in enumerate(manifest["trials"]):
        trial = verified(folder/f"{i:02}.json", pin)
        need(i == trial["index"] and previous < trial["start"] < trial["stop"], "attempt order")
        trace = trial.get("evidence",trial)["trace"]
        for event in trace:
            if event.get("action") != "release":
                need(trial["start"] < event["time_ns"] < trial["stop"], "attempt clock")
        previous = trial["stop"]
        yield i, trial, dict(suite=suite, cohort=live.build.CORE, archive=report, plan=plan, receipt=pin)


def direct(info):
    clock = [e["time_ns"] for e in info["trace"]]
    need(info["server_alive"] is True and all(b>a for a,b in zip(clock, clock[1:]))
         and q.endpoint(info["client"]) != q.endpoint(info["server"])
         and info["server"][0] == info["client"][0] == "127.0.0.1", "direct endpoints or clock")


def setup_check(trace, server):
    """Give no credit from successful /large downloads to the separate discovery probe."""
    need(trace[0]["hex"] == probe.PROBE or server == "coaptic", "changed discovery probe")
    if server == "coaptic":
        x = wire.Exchange(dict(trace=trace, front=trace[1]["relay"], back=trace[0]["relay"]),
                          trace[0]["destination"][1], 0)
        wire.discovery(x)
        need(not x.items, "extra probe data")
        return "PASS", "The full 229-byte directory carried a common ETag and Size2 on every fragment."
    need(len(trace) == 2, "unknown discovery setup")
    reply = wire.decode(bytes.fromhex(trace[1]["hex"]))
    need(reply.type == 2 and reply.code == 69 and reply.mid == b"\x2f\xbb" and reply.token == b"\x02"
         and reply.body == b"</test>,</large>" and reply.options.get(12) == [b"("], "wrong discovery ACK")
    issues = probe.metadata(reply, 0, 229)
    return ("FAIL", ", ".join(issues)+". First 16 bytes received.") if issues else ("PASS", "Metadata present.")


def active_trials(folder):
    native = {"libcoap":wire.POLICY["toolchains"]["libcoap"]+" "+live.IMAGES["libcoap"],
              "coaptic":RUST+" "+live.IMAGES["coaptic"]}
    setups = []
    for i, sample, src in anchors(folder/"q-1", "q-1"):
        client, server, name, non = live.CASES[i]
        proof = sample["evidence"]
        trace = proof["trace"]
        path = f"q-1/{i:02}.json#/evidence"
        need(sample["outcome"] == "matched" and proof["profile"] == q.PROFILE, "unexpected profile result")
        details = {}
        if client == "reference":
            client = ""
            direct(proof)
            verify_short(trace, name == "continue")
            need(proof["calls"] == 1 and proof["accepted"] == 0 and proof["readback"] == "0:1", "wrong effect")
            actual = ("NUM 9 Continue." if name == "continue" else "4.08 identified NUM 1.") + \
                     " POST returned 4.00. GET returned 2.05 with 0:1. One handler call and zero accepted writes."
            case, profile, expected = "Q-Block1 "+name, "Short NON upload", live.POLICY["short"]
            application = None
            details["response_gap_ns"] = trace[10 if name=="continue" else 2]["time_ns"]-trace[9 if name=="continue" else 1]["time_ns"]
        else:
            application = proof["application"]
            replay = q.checked(trace, name, non, application)
            receipt = proof["receipt"]
            need(replay == {k:v for k,v in proof.items() if k != "receipt"}, "claimed download proof")
            ownership = q.route(trace, receipt["endpoints"], receipt["interval"], receipt,
                                receipt["ownership"]["server"][1], False)
            need(receipt["server_alive"] and all(list(v)==receipt["ownership"][k] for k,v in ownership.items()),
                 "wrong relay endpoint")
            need(name != "permanent" or receipt["host_total_ns"] >= 6_000_000_000, "premature timeout")
            case, profile = "Q-Block2 "+name, ("NON" if non else "CON")+" GET · "+str(16 << proof["szx"])+" B"
            expected = live.POLICY["response"]
            actual = ("The relay forwarded 1,744 representation bytes. Both copies of NUM 1 dropped. Client timed out without a body."
                      if name == "permanent" else "2,000 verified bytes. "+str(proof["blocks"])+" blocks. "+
                      proof["train"]+" response train.")
            details.update(order=proof["order"], repeated_tokens=proof["repeated_tokens"],
                           retry_gaps_ns=proof.get("retry_gaps_ns", []), drops=proof.get("drops", 0))
            body_rows = [event for event in trace[proof["setup_datagrams"]:]
                         if event["direction"] == "response" and event["action"] in ("forward","release")
                         and bytes.fromhex(event["forwarded_hex"])[1] == 69]
            details.update(forwarded_payload=sum(len(wire.decode(bytes.fromhex(event["forwarded_hex"])).body)
                                                 for event in body_rows),
                           content_datagram_bytes=sum(len(bytes.fromhex(e["forwarded_hex"])) for e in body_rows))
            need(details["forwarded_payload"] == (1744 if name == "permanent" else 2000),
                 "forwarded representation length")
            if proof["setup_datagrams"]:
                setup = trace[:proof["setup_datagrams"]]
                status, finding = setup_check(setup, server)
                fragments = [idx for idx, e in enumerate(setup)
                             if e["direction"] == "response" and bytes.fromhex(e["hex"])[1] == 69]
                need(fragments == ([1] if server == "libcoap" else [2, *range(4,13), *range(14,19)]),
                     "setup payload locations")
                setups.append(record(SETUP, f"Parent {i:02}", "Q-Block2 discovery setup", "", server,
                    "Native setup · 16 B", status, finding, "Every returned fragment carries exact Size2 and stable ETag.",
                    probe.POLICY["rules"], "Replay the discovery exchange before /large", src, path+"/trace",
                    {server:native[server]}, [], seed="libcoap capability probe, first request NUM 0 M0.",
                    limit="Overlaps the parent trace. No extra execution. Grade only the returned fragments.",
                    parent=i, observed_packets=len(setup), fragments=fragments))
                actual += f" Separate setup verdict {status}."
        trigger = "injected" if name in ("repair", "permanent") else ""
        yield record(ACTIVE, f"Schedule {i:02}", case, client, server, profile, "PASS", actual, expected,
                     QREFS+(["9177#section-5","9177#section-12.3"] if name=="gap" else []),
                     "Replay short upload and counters or check both relay streams and client receipt",
                     src, path, {k:native[k] for k in sorted({client,server}) if k},
                     [operation(name,trace,application)], seed=live.POLICY["seed"],
                     limit=LIMIT+(" "+REUSE if details.get("repeated_tokens") else ""),
                     loss=trigger, deadline=live.POLICY["deadline"] if client else "6 s per response", **details)
    yield from setups
    for i, sample, src in anchors(folder/"probe-1", "probe-1"):
        direct(sample)
        server = probe.POLICY["order"][i]
        result = probe.grade(sample["trace"])
        need(result == sample["result"], "discovery grade changed")
        text = f'Both fragments matched the {result["length"]}-byte directory. '
        text += ". ".join(result["findings"])+"." if result["findings"] else "Stable ETag and exact Size2."
        yield record(DIRECT, f"Attempt {i+1}", "Q-Block2 discovery", "", server, "Direct · 16 B",
                     result["status"], text, probe.POLICY["expected"], probe.POLICY["rules"],
                     "q_probe.grade compares two selective responses with a full GET on the same socket", src,
                     f"probe-1/{i:02}.json#/trace", {server:native[server]},
                     [operation("discovery",sample["trace"],None)], seed=" / ".join(probe.POLICY["seed"]),
                     limit=probe.POLICY["limit"], configuration=probe.POLICY["scope"])


def load(folder):
    rows = [*go_trials(), *active_trials(folder)]
    result = dict(rows=rows, reviews=q_refusal.collect(), schema="native-receipts/1")
    check(result)
    return result


CANONICAL = "444d9100314436dc7a690aa32dfa93e5d7d550abe18515f6407d719beae4a3d0"


def check(doc):
    rows = doc["rows"]
    need(Counter(r["campaign"] for r in rows) ==
         {HISTORY:60, VECTORS:16, CONTROL:24, LONG:6, ACTIVE:19, SETUP:5, DIRECT:6}, "native cohort drift")
    need(len({(r["source"]["archive"], r["evidence"]) for r in rows}) == len(rows),
         "duplicated case evidence pointer")
    sources = [op["source_digest"] for row in rows for op in row["operations"]]
    need(len(set(sources)) == len(sources), "reused native packet capture")
    need(sum(len(s["packets"]) for r in rows for s in r["operations"]) == 1217, "missing relay events")
    need(doc["reviews"] == q_refusal.collect(), "changed first response controls")
    need(seal(doc) == CANONICAL, "different native projection")
