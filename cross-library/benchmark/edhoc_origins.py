"""Check the October libedhoc controls against retained records. Export no session material."""
from collections import Counter
from pathlib import Path
import json

import edhoc_archive as arc
import edhoc_evidence as ed
from replay import require

ROOT = Path(__file__).resolve().parents[2]/"tools/qualification/evidence/independent-edhoc"
INDEX = "96a4c45f9b363c38d1bae5f5a4198df6c0170675d07212859aae57e8712668d4"
PREFIX = "tools/qualification/evidence/independent-edhoc/"
OPTIONS = "options-ce7e817-8f88d76.json"
LABEL = "EDHOC original controls"
CASES = ("profiles-first.json", "profiles-receipts.json", "wire-errors-first.json", "wire-error2-recovery.json")
SCOPE = ("The October archive adds 46 trials and four native builds. This review retains 45 PARTIAL and one FAIL. Its 11 option cases already appear in "
         "Independent fixture history and count there only. All roles describe fixtures. UDP used a custom "
         "loopback bridge. These controls establish no stock endpoint grade.")
EAD = ("The first native counter records EAD stages seen by handshake completion. It cannot establish "
       "authentication before callback. The corrected name reflects the same limit. Eight successful "
       "configurations were repeated. All eight critical-stage runs ended locally with the same generic "
       "diagnostic. Their cause is unverified. Suite 3 uses a custom backend descriptor.")
ERROR = ("The original decoder check failed for error 2. No decoder receipt survived that failure. "
         "The repeat used the same Coaptic image and returned the same error bytes to a different request. "
         "The native fixture image changed and its suite-list capacity increased from one to two. "
         "These observations do not isolate the cause.")


def retained(record):
    raw = (ROOT/record["file"]).read_bytes().replace(b"\r\n", b"\n")
    # The index binds the retained Windows copy separately from its private origin.
    require(ed.digest(raw.replace(b"\n", b"\r\n")) == record["retained_sha256"], "changed October EDHOC copy")
    return json.loads(raw), ed.digest(raw)


def builds(records):
    results = {}
    for name in sorted(k for k in records if k.endswith("-native-build.json")):
        record = records[name]
        doc, pin = retained(record)
        commands = doc["commands"]
        last = commands[-1]
        passed = doc["result"] == "passed"
        require(doc["revision"] == doc["source_revisions"]["libedhoc"] == arc.candidate.PEER and
                all(type(c["exit_code"]) is int and c["exit_code"] == 0 for c in commands[:-1]) and
                last["phase"] == "build" and type(last["exit_code"]) is int and
                last["exit_code"] == (0 if passed else 1) and ("executable" in doc) == passed,
                "different October build result")
        limits = {}
        if passed:
            limits = {key: int(doc["configuration"]["CONFIG_LIBEDHOC_MAX_NR_OF_"+key+":STRING"])
                      for key in ("CIPHER_SUITES", "EAD_TOKENS")}
        results[record["original_sha256"]] = dict(file=PREFIX+name, retained=record["retained_sha256"],
                file_sha256=pin, image=doc.get("executable", {}).get("sha256", ""), status=doc["result"],
                exit_code=last["exit_code"], limits=limits, fixtures=doc["fixture_sha256"],
                sources=doc["source_revisions"])
    require([r["status"] for r in results.values()] == ["failed","passed","passed","passed"] and
            [r["limits"].get("CIPHER_SUITES") for r in results.values()] == [None,1,2,2] and
            all(r["limits"].get("EAD_TOKENS") == 3 for r in results.values() if r["image"]),
            "different October build inventory")
    return results


def peers(doc, raw, role):
    local, native = raw["processes"]
    for p, name, side in ((local,"coaptic",role), (native,"libedhoc",ed.R if role == ed.I else ed.I)):
        require(p["implementation"] == name and p["role"] == side and
                p["command"][0] == doc["fixtures"][name]["path"] and type(p["exit_code"]) is int and
                p["records"] == [json.loads(line) for line in p["stdout"]], "unmatched October EDHOC process")
    return local, native


def raw_handshake(raw, inputs, local, native, first):
    from edhoc_profiles import validate_profile

    stage = inputs["critical_stage"]
    common = ["--suite",str(inputs["suite"])] + (["--ead"] if inputs["ead"] else [])
    flag = ["--critical-stage",str(stage)] if stage else []
    require(local["command"][1:] == [inputs["role"],*common] and
            native["command"][1:] == [ed.I if inputs["role"] == ed.R else ed.R,*common,*flag],
            "different October EAD stage or suite")
    messages = raw["messages"]
    require([m["message"] for m in messages] == list(range(1,(stage or 4)+1)), "October EDHOC message order")
    for proc in (local, native):
        sent = [m for m in messages if (m["message"] % 2 == 1) == (proc["role"] == ed.I)]
        require(sent == [r for r in proc["records"] if "message" in r] and
                proc["stdin"] == [m["hex"] for m in messages if m not in sent],
                "October EDHOC input and output disagree")
    if stage:
        # All eight original diagnostics are generic. Pin the observation
        # without upgrading it to proof of the internal reason for exit.
        diagnostic = ed.digest(local["stderr"].strip().encode())
        require(local["exit_code"] == 1 and raw["refusal"] and
                diagnostic == "d696a35bdd1883da07a8d6c41bb7a3153381b23aa197629ee273479a6eaa5a9c" and
                not any(r.get("complete") for r in local["records"]), "unverified critical EAD refusal record")
        return ["local exit 1 after requested critical EAD stage", "generic diagnostic", "cause unverified"]
    require(all(p["exit_code"] == 0 and not p["stderr"] for p in (local,native)), "profile exit")
    last = dict(native["records"][-1])
    if first:
        # Re-evaluate only the observed final stage mask. The original name
        # implied callback ordering that this native fixture could not show.
        require("ead_after_success" not in last, "ambiguous native EAD field")
        last["ead_after_success"] = last.pop("ead_authenticated")
    checked = validate_profile(local["records"][-1], last, inputs["role"], inputs["suite"], inputs["ead"])
    claimed = raw["validated"]
    expected = checked["checks"][:-3]+["ordered_ead_presence_and_authentication"] if first else checked["checks"]
    require(arc.packed(claimed) == arc.packed(dict(checked, checks=expected)), "different October exporter receipt")
    return checked["checks"]


def error_case(doc, raw, inputs, local, packets, failed):
    arc.wire_error(inputs, packets)
    incoming = inputs["direction"] == "to-coaptic"
    code = inputs["code"]
    request, reply = (bytes.fromhex(p["hex"]) for p in raw["datagrams"][-2:])
    # Exact encodings for this fixture, not a restriction on all RFC 9528 peers.
    info = {1:b"\x73independent refusal" if incoming else b"\x6cEDHOC failed",
            2:b"\x82\x02\x03", 3:b"\xf5"}[code]
    payload = bytes([code])+info
    size = 8 if incoming else 6
    require(request[:2] == bytes([0x40+size,2]) and len(request) > 4+size and
            reply == bytes([0x60+size,128])+request[2:4+size]+b"\xc1\x40\xff"+payload and
            local["exit_code"] == 1 and "panicked" not in local["stderr"].lower() and
            not any(r.get("complete") or r.get("handled") or r.get("response") for r in local["records"]),
            "different October error exchange")
    if failed:
        require(not incoming and code == 2 and "error_codec" not in raw and
                raw["error"] == "ValueError('independent parser disagrees with error code')",
                "lost original error-2 failure")
        return ["exact error envelope", "original parser disagreement", "decoder receipt absent"]
    codec = raw["error_codec"]
    require(codec["command"][0] == doc["fixtures"]["libedhoc"]["path"] and
            type(codec["exit_code"]) is int and codec["exit_code"] == 0 and not codec["stderr"] and
            len(codec["records"]) == 1 and codec["records"] == [json.loads(s) for s in codec["stdout"]],
            "incorrect October error codec")
    if incoming:
        receipt = dict(peer_error=code, diagnostic_hex=b"independent refusal".hex() if code == 1 else "",
                       suites=[2,3] if code == 2 else [])
        require(codec["role"] == "error-compose" and
                codec["records"] == [dict(message=0, hex=payload.hex())] and
                local["records"][-1] == raw["receipt"] == receipt, "unmatched incoming EDHOC error")
    else:
        require(codec["role"] == "error-process" and codec["stdin"] == [payload.hex()] and
                codec["records"][0]["error_received"] == code, "unmatched outgoing EDHOC error")
    return ["exact error envelope", "independent error codec", "no local completion"]


# Frozen order of all 28 (label, direction, byte length) triples per
# recovery control, including the probes and the final application pair.
ORDER = {ed.I:"d98dab1b1edceeeabff2795894a47607ee74f76d51cddccd515b1825ead27c6c",
         ed.R:"3c111b4c3070e017ecd813590c693255a4d6e351bcbec31739d118958c8bafab"}


def bind_application(raw, role, handled, local):
    packets = raw["datagrams"]
    require(ed.checksum([[p["label"],p["direction"],p["length"]] for p in packets]) == ORDER[role],
            "incomplete October datagram schedule")
    require(type(raw["wall_ns"]) is int and raw["wall_ns"] >= packets[-1]["elapsed_ns"] and
            all(x["elapsed_ns"] < y["elapsed_ns"] for x,y in zip(packets,packets[1:])) and
            arc.packed(raw["handled_events"]) == arc.packed(handled), "different October event bounds")
    data = [bytes.fromhex(p["hex"]) for p in packets]
    repeats = ((4,5),(15,16)) if role == ed.I else ((3,4),(13,14),(6,24),(7,25))
    require(all(len(b) == p["length"] for p,b in zip(packets,data,strict=True)) and
            all(data[a] == data[b] for a,b in repeats), "changed October repeat")
    # Inner response receipts carry the decoded body and options. Correlate
    # the outer exchange by MID and token against the handler's own event.
    for p, event in zip((10,16,26) if role == ed.I else (8,14,26),handled,strict=True):
        request,response = data[p:p+2]
        token = bytes.fromhex(event["token"])
        suffix = event["mid"].to_bytes(2,"big")+token
        require(request.startswith(bytes([0x40+len(token),2])+suffix) and
                response.startswith(bytes([0x60+len(token),68])+suffix) and event["mtype"] == 0,
                "uncorrelated October protected exchange")
    if role == ed.I:
        event, = [r for r in local["records"] if r.get("response")]
        suffix = event["mid"].to_bytes(2,"big")+bytes.fromhex(event["token"])
        require(event == raw["coaptic_response_event"] and event["code"] == 68 and
                event["mtype"] == 2 and event["content_format"] == 42 and
                event["payload"] == b"coaptic-edhoc-udp-response\xff\x00".hex() and
                data[8].startswith(b"\x48\x02"+suffix) and data[9].startswith(b"\x68\x44"+suffix),
                "uncorrelated return exchange")


def protected(raw, role, local, native):
    from edhoc import validate_completion

    messages = raw["messages"]
    flow = [p for p in raw["datagrams"] if p["label"] in {f"message-{n}" for n in range(1,5)}]
    require(len(flow) == len(messages) == 4, "missing UDP handshake")
    for n, (p, msg) in enumerate(zip(flow,messages,strict=True),1):
        outbound = (role == ed.R) == (n % 2 == 1)
        require(msg["message"] == n and p["label"] == f"message-{n}" and
                p["direction"] == ("send" if outbound else "receive") and
                msg["hex"] and p["hex"].endswith(msg["hex"]), "different inner UDP handshake")
    done, = [r for r in local["records"] if r.get("complete") and not r.get("stats")]
    checked = validate_completion(done, native["records"][-1], role)
    stats, = [r for r in local["records"] if r.get("stats")]
    handled = [r for r in local["records"] if r.get("handled")]
    replies = raw["independent_application_responses"]
    require(arc.packed(checked) == arc.packed(raw["validated"]) and stats == raw["stats"] and
            all(p["exit_code"] == 0 and not p["stderr"] for p in (local,native)) and
            stats["handled_count"] == len(handled) == len(replies) == 3 and
            stats["response_count"] == int(role == ed.I), "different October protected counts")
    bind_application(raw,role,handled,local)
    for n, (event, reply) in enumerate(zip(handled, replies, strict=True),1):
        require(event["count"] == n and event["code"] == 3 and event["path"] == "provisioned" and
                event["content_format"] == 42 and event["payload"] == b"coaptic-edhoc-udp-request\x00\xff".hex()
                and reply["code"] == 68 and reply["options"] == [{"number":12,"hex":"2a"}] and
                reply["payload"] == b"coaptic-edhoc-udp-response\xff\x00".hex(),
                "different October application body or option")
    return checked["checks"] + ["28 packet positions", "MID and token correlation", "three decoded PUTs and three independent decoded responses"]


def planned(name):
    runs = ed.inventory()
    if name == CASES[0]:
        return "profiles", list(enumerate(runs["profiles"]))
    if name == CASES[1]:
        return "profiles", [(i,runs["profiles"][i]) for i in (0,1,2,3,12,13,14,15)]
    if name == CASES[2]:
        return "wire", list(enumerate(runs["wire"]))
    require(name == CASES[3], "unknown October EDHOC campaign")
    return "wire", [(i,runs["wire"][i]) for i in (8,9)]


def collect():
    source = arc.sealed(ROOT/"index.json", INDEX)
    records = {r["file"]:r for r in source["records"]}
    require(len(records) == len(source["records"]) == 9, "incomplete October archive")
    native = builds(records)
    runs, rows, traces = {}, [], []
    for name in (CASES[0], CASES[2], CASES[3], CASES[1], OPTIONS):
        record = records[name]
        doc, pin = retained(record)
        manifest = doc["native_build"]
        build = native[manifest["sha256"]]
        images = {p:v["sha256"] for p,v in doc["fixtures"].items()}
        require(build["status"] == "passed" and build["image"] == images["libedhoc"] and
                build["sources"] == manifest["source_revisions"] and build["fixtures"] == manifest["fixture_sha256"] and
                doc.get("sources_after",doc["sources"]) == doc["sources"], "unlinked October native build")
        if name == OPTIONS:
            for case in doc["cases"]:
                packets = [ed.packet(p) for p in case["datagrams"]]
                traces.append(arc.trace(dict(packets=packets))["trace_sha256"])
            overlap = dict(file=PREFIX+name, sha256=pin, traces=traces, build=manifest["sha256"])
            continue
        kind, schedule = planned(name)
        key = name.removesuffix(".json")
        runs[key] = dict(kind=kind, seal=pin, retained=record["retained_sha256"], raw_sha256=record["original_sha256"],
                         core=doc["sources"]["core"]["commit"], suite=doc["sources"]["companion"]["commit"],
                         binaries=images, native=manifest["sha256"])
        for i, ((position, terms), raw) in enumerate(zip(schedule, doc["cases"], strict=True)):
            args = dict(zip(ed.FIELDS[kind].split(), terms, strict=True))
            failed = name == CASES[2] and i == 8
            require(arc.packed(args) == arc.packed({k:raw.get(k) for k in args}) and
                    raw["status"] == ("failed" if failed else "passed"), "unexpected October EDHOC case")
            role = arc.handshake(kind, dict(inputs=args))
            local, peer = peers(doc,raw,role)
            packets = [ed.packet(p) for p in raw.get("datagrams",[])]
            ed.validate_packets(packets)
            if kind == "profiles":
                checks = raw_handshake(raw,args,local,peer,name == CASES[0])
            elif args["direction"]:
                checks = error_case(doc,raw,args,local,packets,failed)
            else:
                checks = protected(raw,role,local,peer)
            item = dict(packets=packets, messages=[ed.digest(bytes.fromhex(m["hex"])) for m in raw.get("messages",[]) if not packets],
                        raw_sha256=ed.checksum(raw), checks=checks, refused_at=args.get("critical_stage") or None,
                        counts={k:raw["stats"][k] for k in ("handled_count","response_count") if "stats" in raw})
            if "wall_ns" in raw:
                item["wall_ns"] = raw["wall_ns"]
            rows.append(dict(run=key, id=f"EDHOC-{kind}-{position+1:02}", ordinal=i+1, role=role,
                             inputs=args, original="FAIL" if failed else "PASS", evidence=f"{PREFIX}{name}#/cases/{i}",
                             request=packets[-2]["sha256"] if args.get("direction") else "",
                             response=packets[-1]["sha256"] if args.get("direction") else "",
                             **arc.trace(item)))
        require(doc["failed"] == int(name == CASES[2]) and doc["passed"]+doc["failed"] == len(schedule),
                "October EDHOC totals")
    initial, repeat = [r for r in rows if r["id"] == "EDHOC-wire-09"]
    require(initial["request"] != repeat["request"] and initial["response"] == repeat["response"] and
            runs[initial["run"]]["binaries"]["coaptic"] == runs[repeat["run"]]["binaries"]["coaptic"] and
            runs[initial["run"]]["binaries"]["libedhoc"] != runs[repeat["run"]]["binaries"]["libedhoc"],
            "unmatched October error-2 repeat")
    return dict(index=INDEX, builds=native, rows=rows, runs=runs, overlap=overlap)


def check(data, agreement, profiles):
    require(ed.checksum(data) == ed.checksum(collect()), "changed October EDHOC controls")
    joined = agreement["rows"] + data["rows"]
    traces = [r["trace_sha256"] for r in joined] + data["overlap"]["traces"]
    require(len(set(traces)) == len(traces) == 315 and len({r["case_sha256"] for r in joined}) == 304,
            "copied October EDHOC trace")
    options = [r for r in profiles["rows"] if r["evidence"].startswith(PREFIX+OPTIONS+"#/")]
    image = data["builds"][data["overlap"]["build"]]["image"]
    require(len(options) == 11 and {r["case_index"] for r in options} == set(range(11))
            and all(r["sha256"] == data["overlap"]["sha256"] and r["images"]["libedhoc"] == image
                    for r in options), "missing October option overlap")
    key = data["overlap"]["build"]
    build = data["builds"][key]
    doc = arc.sealed(ROOT/Path(build["file"]).name, build["file_sha256"])
    links = Counter()
    for row in agreement["rows"]:
        run = agreement["runs"][row["run"]]
        require(run["binaries"]["libedhoc"] == image, "unmatched archive image")
        if "native" in run:
            meta = run["native"]
            require(meta["sha256"] == key and all(arc.packed(meta[k]) == arc.packed(doc[k])
                    for k in ("source_revisions","python_packages")) and len(meta["configuration"]) == 19 and
                    all(k in doc["configuration"] and arc.packed(v) == arc.packed(doc["configuration"][k])
                        for k,v in meta["configuration"].items()), "unmatched October manifest")
        links[arc.provenance(run)] += 1
    require(links == {"native manifest and image":128,"native image match only":130}, "native reuse counts")
    return True


def trial_grade(r):
    return "FAIL" if r["original"] == "FAIL" else "PARTIAL"


def trials(data, entry):
    for i, r in enumerate(data["rows"]):
        run = data["runs"][r["run"]]
        kind = run["kind"]
        raw = kind == "profiles"
        refs = arc.requirements(kind, r["inputs"])
        limits = EAD if raw else ("Custom sequential UDP bridge with independent error codec. "
                                  "Fresh processes for protected controls. Compare decoded application receipts without "
                                  "decrypting the captured application packets again. No combined request coverage.")
        if r["id"] == "EDHOC-wire-09":
            limits += " " + ERROR
        sample = f'{r["run"]} · position {r["ordinal"]}'
        yield entry(LABEL,r["id"],"fixture","coaptic","libedhoc",
                    "Method 3 · "+("raw API" if raw else "loopback UDP bridge"),trial_grade(r),
                    arc.describe(r,dict(observation="")),f"#/october/rows/{i}",core=run["core"],suite=run["suite"],
                    refs=refs, sample=sample, obligation=f'{sample} · libedhoc {arc.candidate.PEER}',
                    expected=arc.expected(kind,r["inputs"]),
                    oracle="edhoc_origins · "+("message relay, stage and exporter checks" if raw else
                           "exact error envelope and retained codec result where present" if r["inputs"]["direction"]
                           else "handshake, exporter, handler and independent decoded response checks"),
                    images=run["binaries"], limits=limits+" Fixture only. No stock endpoint or device grade.",
                    evidence=f'{r["evidence"]} · LF {run["seal"]} · native manifest {run["native"]} · '
                             f'case {r["case_sha256"]} · trace {r["trace_sha256"]}')


def export(data):
    for i, r in enumerate(data["rows"]):
        run = data["runs"][r["run"]]
        yield dict(pointer=f"#/october/rows/{i}", run=r["run"], case=r["id"], position=r["ordinal"],
                   role=r["role"], inputs=arc.packed(r["inputs"]), original=r["original"], verdict=trial_grade(r),
                   checks=arc.packed(r["checks"]), messages=r["messages"], datagrams=r["datagrams"],
                   octets=r["octets"], core=run["core"], suite=run["suite"], peer=arc.candidate.PEER,
                   coaptic_image=run["binaries"]["coaptic"], peer_image=run["binaries"]["libedhoc"],
                   build=run["native"], request=r["request"], response=r["response"], trace=r["trace_sha256"],
                   evidence=r["evidence"], case_sha256=r["case_sha256"], file_sha256=run["seal"])


def manifest(data):
    for key, r in sorted(data["builds"].items(),key=lambda kv:kv[1]["file"]):
        yield dict(file=r["file"], pin=r["file_sha256"], original=key, windows_copy=r["retained"],
                   peer=r["sources"]["libedhoc"], status=r["status"], exit_code=r["exit_code"],
                   image=r["image"], suites=r["limits"].get("CIPHER_SUITES"), ead=r["limits"].get("EAD_TOKENS"),
                   linked=" · ".join([name for name,v in sorted(data["runs"].items()) if v["native"]==key]
                                     + (["option overlap"] if data["overlap"]["build"]==key else [])))


def summary(data):
    # Build times order the manifests. Some runs have no clock, so
    # within one build retain the order of the original catalog.
    order = ("profiles-first","wire-errors-first","wire-error2-recovery","profiles-receipts")
    for k in order:
        run = data["runs"][k]
        subset = [r for r in data["rows"] if r["run"] == k]
        count = Counter(r["original"] for r in subset)
        yield [k, run["suite"][:10], run["binaries"]["libedhoc"][:12], str(count["PASS"]),
               str(count["FAIL"]), str(sum(r["datagrams"] for r in subset))]


HEADERS = ["October run","Suite","Native image","Original pass","Original fail","Datagrams"]


def render(data, table):
    builds = [[r["file"].split("/")[-1].split("-")[0],r["status"],str(r["exit_code"]),r["image"][:12] or "No image",
               str(r["suites"] or "—"),str(r["ead"] or "—"),r["linked"] or "No trials"] for r in manifest(data)]
    return ('<section id="october"><h2>Original EDHOC controls</h2><p>'+SCOPE+'</p><p>'+EAD+'</p><p>'+ERROR+
            '</p><p>Filter by EDHOC original controls in <a href="#trials">Find a trial</a>. '
            'Download the <a href="october.csv">trial index</a> or '
            '<a href="october-builds.csv">native build records</a>.</p>'+
            table(HEADERS,list(summary(data)),"October outcomes grouped by native build · no within-build timing claim")+
            table(["Build time (UTC)","Build","Exit","Image","Suite slots","EAD slots","October uses"],
                  builds,"Native builds · the first build stopped before trials")+'</section>')


def markdown(data):
    return ["", "## Original EDHOC controls", "", SCOPE, "", EAD, "", ERROR,
            "", "Grouped by build, with no within-build timing claim. The first build failed. Three later builds produced distinct images. "
            "See [trial records](october.csv) and [native builds](october-builds.csv).",
            "", "| "+" | ".join(HEADERS)+" |", "|"+"---|"*len(HEADERS),
            *("| "+" | ".join(row)+" |" for row in summary(data))]
