"""Index the frozen libedhoc controls without awarding stock endpoint coverage."""
from collections import Counter
from hashlib import sha256
from html import escape
import json

import edhoc_current as candidate
import edhoc_evidence as ed
from replay import require
from response_evidence import ARCHIVE

LABEL = "EDHOC fixture archive"
CURRENT = "d45c1efd05d8b2034431f99de0c546374a29e649730504df4a6c305ecb55fcd0"
HISTORY = "63d501b77acd775ec99dcdcb5877777144b4b09583e46f67f05d24c1490b72bb"
ORDER = ("udp", "udp-2", "recovery", "recovery-2", "recovery-3", "recovery-4")
LIMIT = ("Original fixture outcomes only. The sanitized records retain digests and selected checks. "
         "They cannot reproduce the private cryptographic transcript or prove application effects. "
         "No endpoint, performance or product grade.")
SCOPE = ("The two 80-case sets share a schedule. Each spans 24 raw handshakes and 56 host UDP trials. "
         "The sequential bridge uses a custom aiocoap envelope with libedhoc. It supplies no combined "
         "EDHOC + OSCORE request coverage. Restarts cover processes only.")
PRIOR = ("Prior receipts retain positions, packet metadata and original outcomes. The summaries omit "
         "input labels and roles. The 94 original passes remain diagnostic. Four failures remain visible. "
         "Observations apply to whole runs and include harness limitations. The quoted pending candidate "
         "in Prior recovery-3 refers to handshake state at 41ea693f05. It has no bearing on the archive "
         "set named Candidate or the other individual case outcomes.")
TOOLS = {"profiles": "edhoc_profiles", "options": "edhoc_options", "wire": "edhoc_wire_errors",
         "udp": "edhoc_udp", "recovery": "edhoc_recovery"}


def sealed(path, expected):
    data = path.read_bytes().replace(b"\r\n", b"\n")
    require(sha256(data).hexdigest() == expected, "different EDHOC archive source")
    return json.loads(data)


def packed(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def handshake(kind, row):
    inputs = row["inputs"]
    if kind == "profiles":
        return inputs["role"]
    if kind == "wire" and inputs["direction"]:
        return {"to-coaptic": ed.I, "from-coaptic": ed.R}[inputs["direction"]]
    return inputs["coaptic_role"]


def wire_error(inputs, packets):
    # Packet hash records establish order and direction only. Neither the error
    # field nor the process exit can be decoded from these summaries.
    if inputs["direction"] == "to-coaptic":
        labels = ["message-1", "independently-encoded-error"]
        if inputs["code"] == 3:
            labels[1:1] = ["message-2", "message-3"]
        flow = ("receive", "send")
    else:
        labels = ["message-1", "message-2-or-error"]
        if inputs["code"] == 3:
            labels.extend(["unknown-kid-message-3", "unknown-kid-error"])
        flow = ("send", "receive")
    require([(p["label"], p["direction"]) for p in packets] ==
            [(v, flow[i % 2]) for i, v in enumerate(labels)], "incorrect EDHOC error direction")


def trace(row):
    packets, messages = row["packets"], row.get("messages", [])
    require(bool(messages) != bool(packets) and all(ed.sha(h) for h in messages),
            "missing or mixed EDHOC trace")
    if "wall_ns" in row:
        require(type(row["wall_ns"]) is int and row["wall_ns"] >= packets[-1]["elapsed_ns"],
                "EDHOC wall interval shorter than packet trace")
    # Count duplicate captures even when timestamps, case names or labels differ.
    content = messages or [[p["direction"], p["sha256"]] for p in packets]
    return dict(case_sha256=row.get("raw_sha256", row.get("sha256")), trace_sha256=ed.checksum(content),
                messages=len(messages), datagrams=len(packets), octets=sum(p["length"] for p in packets),
                last_packet_ns=packets[-1]["elapsed_ns"] if packets else None, wall_ns=row.get("wall_ns"),
                last_label=packets[-1]["label"] if packets else "", checks=row.get("checks", []),
                counts=row.get("counts", {}), refused_at=row.get("refused_at"), replay=row.get("after_replay"))


def reconcile(selected, previous, prior, schedule):
    candidate.verify(selected)
    ed.verify(previous)
    ed.verify_history(prior, HISTORY)
    runs, rows, planned = {}, [], []
    peer_image = selected["campaigns"]["profiles"]["binaries"]["libedhoc"]
    for label, campaigns, source, seal in (
        ("Candidate", selected["campaigns"], "edhoc-current.json#/campaigns", CURRENT),
        ("Earlier", previous, "../results.json#/edhoc", ARCHIVE),
    ):
        for kind in ed.inventory():
            run = campaigns[kind]
            key = f"{label} {kind}"
            if "native" in run:
                require(run["native"]["source_revisions"]["libedhoc"] == candidate.PEER,
                        "ambiguous EDHOC peer source")
            runs[key] = dict(core=run["sources"]["core"]["commit"], suite=run["sources"]["companion"]["commit"],
                             origin="capture", observation="", seal=seal, kind=kind,
                             **{k: v for k, v in run.items() if k != "rows"})
            for index, item in enumerate(run["rows"]):
                pointer = f"{source}/{kind}/rows/{index}"
                args = item["inputs"]
                role = handshake(kind, item)
                require(role in (ed.I, ed.R), "unresolved EDHOC role")
                if kind == "wire" and args["direction"]:
                    wire_error(args, item["packets"])
                image = "recovery" if args.get("group") == "critical-initial" else "coaptic"
                position = len(planned)
                planned.append(dict(id=item["id"], campaign=key, source=runs[key]["core"],
                                    peer=candidate.PEER, inputs=args, status=item["status"], evidence=pointer))
                rows.append(dict(run=key, id=item["id"], ordinal=index+1, schedule=position, role=role,
                                 inputs=args, original=item["status"], evidence=pointer, image=image, **trace(item)))
    require(len(planned) == 160 and packed(planned) == packed(schedule), "different EDHOC schedule")
    for name in ORDER:
        run = prior[name]
        key = "Prior " + name
        runs[key] = dict(kind=name.split("-")[0], seal=ARCHIVE, origin=run["source_origin"],
                         **{k: run[k] for k in ("core", "observation", "raw_sha256", "binaries")},
                         suite=run["companion"])
        for index, item in enumerate(run["cases"]):
            rows.append(dict(run=key, id=f"Prior {name} #{index+1}", ordinal=index+1, schedule=None,
                             role="", inputs=None, original={"passed":"PASS", "failed":"FAIL"}[item["status"]],
                             evidence=f"../results.json#/edhoc_history/{name}/cases/{index}",
                             image="coaptic", **trace(item)))
    require(len(runs) == len({r["raw_sha256"] for r in runs.values()}) == 16 and
            all(r["binaries"]["libedhoc"] == peer_image for r in runs.values()), "mixed or reused EDHOC capture")
    require(len(rows) == 258 and all(ed.sha(r["case_sha256"]) for r in rows) and
            all(len({r[k] for r in rows}) == len(rows) for k in ("evidence", "case_sha256", "trace_sha256")),
            "missing or copied EDHOC trial")
    return dict(peer=candidate.PEER, runs=runs, rows=rows, history=HISTORY,
                build={k: v for k, v in selected.items() if k != "campaigns"})


def collect(base, pin):
    archive = sealed(base.parent/"results.json", ARCHIVE)
    doc = sealed(base/"edhoc-current.json", CURRENT)
    require(archive["edhoc_history_sha256"] == HISTORY, "changed prior EDHOC receipt")
    return dict(schedule_sha256=pin, **reconcile(doc, archive["edhoc"], archive["edhoc_history"],
                                                sealed(base/"progress.json", pin)["libedhoc"]))


def check(data, base, pin):
    require(ed.checksum(data) == ed.checksum(collect(base, pin)), "different EDHOC fixture archive")


def expected(kind, args):
    if args is None:
        return "Original case inputs unavailable. Retain the recorded outcome only."
    if kind == "profiles":
        if args["critical_stage"]:
            return f'Refuse the unknown critical EAD at message {args["critical_stage"]} without completion.'
        return "Complete message 4 and compare identities, EAD handling and exporter outputs."
    if kind == "wire":
        if args["direction"]:
            return f'Compose or parse error {args["code"]} {args["direction"]} and admit no session.'
        return "Start both peers afresh and complete the protected application control after the error."
    if kind == "options":
        return {"critical-initial":"Return 4.02, repeat the refusal, then accept a fresh request.",
                "elective-request":"Ignore the elective option and preserve replay handling.",
                "critical-response":"Reject the critical option then recover with a valid response.",
                "elective-response":"Continue after the elective option in the response."}[args["group"]]
    if kind == "recovery":
        return "Re-establish a session across the indicated restart and check handler counts and stale traffic."
    return {ed.APP:"Complete provisioning and protected PUTs with the recorded negative controls.",
            "wrong-static-pin-same-kid":"Reject the mismatched credential without admitting the application.",
            "restart":"Complete a fresh exchange after coordinated restart and check old traffic.",
            "duplicate-M3":"Preserve cached message 4 across a duplicate message 3.",
            "lost-M4":"Recover after loss of message 4 and continue protected traffic."}[args["name"]]


def positions(kind, args):
    positions = ["2205","2219"]
    if kind == "profiles":
        positions.extend(["1049","1050"] if args["critical_stage"] else ["1407","2212","3559","3589"])
        positions.extend(["1065","2217"] if args["ead"] else [])
    elif kind == "wire" and args["direction"]:
        positions = ["1940","3800","3801","3802","3806"]
        positions.extend({1:["1990","2215"],2:["2000","2006","2011","2215"],3:["2139","2140"]}[args["code"]])
    else:
        positions.extend(["3559","3589","3602","3639","3643","3651"])
        if kind == "recovery" or args.get("name") in ("lost-M4","duplicate-M3","restart"):
            positions.extend(["1476","2165","2166","2168","2190"])
        if args.get("name") == "wrong-static-pin-same-kid" or args.get("fault") == "wrong-pin":
            positions.append("857")
    return ["9528-"+p+"-1" for p in positions]


def requirements(kind, args):
    if args is None:
        return "EDHOC campaign only · inputs unavailable"
    ref = "RFC 9528 · related positions in requirements.csv · " + ", ".join(positions(kind,args))
    if kind == "options":
        ref += " · RFC 7252 §5.4.1"
    return ref


def provenance(run):
    return ("native manifest and image" if "native" in run else "native image match only")


def assessment(row):
    if row["original"] == "FAIL":
        return "FAIL"
    return "DIAGNOSTIC" if row["schedule"] is None else "PARTIAL"


def describe(row, run):
    args = row["inputs"]
    details = ["Original fixture " + row["original"]]
    if args is not None:
        details.append("Coaptic " + row["role"] + " · " + packed(args))
    if row["messages"]:
        details.append(f'{row["messages"]} message digests')
        if row["refused_at"]:
            details.append(f'Recorded local exit at message {row["refused_at"]} · cause unverified')
    else:
        details.append(f'{row["datagrams"]} datagrams · {row["octets"]} bytes · last label {row["last_label"]}')
    if row["counts"]:
        details.append("Counters " + packed(row["counts"]))
    if row["checks"]:
        details.append("Recorded checks " + ", ".join(row["checks"]))
    if run["observation"]:
        details.append("Historical note for the whole run · " + run["observation"])
        if row["run"] == "Prior recovery-3":
            details.append("Pending refers to handshake state in the original run at 41ea693f05.")
    return "\n".join(details)


def trials(data, entry):
    for i, r in enumerate(data["rows"]):
        run = data["runs"][r["run"]]
        kind, args = run["kind"], r["inputs"]
        oracle = "Recorded status only" if args is None else "Original tools/interop/" + TOOLS[kind] + ".py"
        profile = "Method 3 · " + ("raw API" if kind == "profiles" else "loopback UDP bridge")
        if args is None:
            profile = "Prior " + kind + " · unlabeled cases"
        limits = LIMIT
        if args is None:
            limits += " No case-level inputs or roles. " + run["origin"] + " identifies source revisions."
        elif kind == "profiles" and args["suite"] == 3:
            limits += " Suite 3 uses a fixture descriptor and backend."
        elif kind != "profiles":
            limits += " Custom aiocoap envelope. No combined request or device recovery."
        sample = r["run"] + " · position " + str(r["ordinal"])
        if r["schedule"] is not None:
            sample += f' · progress.json#/libedhoc/{r["schedule"]}'
        images = {"coaptic": "campaign " + r["image"] + " image " + run["binaries"][r["image"]],
                  "libedhoc": provenance(run)+" "+run["binaries"]["libedhoc"]}
        yield entry(LABEL, r["id"], "fixture", "coaptic", "libedhoc", profile, assessment(r),
                    describe(r, run), f"#/agreement/rows/{i}", core=run["core"], suite=run["suite"],
                    refs=requirements(kind,args), sample=sample,
                    obligation=f'libedhoc {data["peer"]} · {sample} · no stock pair credit',
                    expected=expected(kind, args), oracle=oracle, images=images, limits=limits,
                    evidence=f'{r["evidence"]} · file {run["seal"]} · capture {run["raw_sha256"]} · '
                             f'case {r["case_sha256"]} · trace {r["trace_sha256"]}')


def export(data):
    for i, row in enumerate(data["rows"]):
        run = data["runs"][row["run"]]
        yield dict(pointer=f"#/agreement/rows/{i}", run=row["run"], case=row["id"],
                   position=row["ordinal"], schedule_index=row["schedule"], handshake_role=row["role"],
                   original=row["original"], assessment=assessment(row), inputs=packed(row["inputs"]),
                   messages=row["messages"], datagrams=row["datagrams"], datagram_bytes=row["octets"],
                   checks=packed(row["checks"]), counts=packed(row["counts"]), source_origin=run["origin"],
                   historical_run_note=run["observation"], core=run["core"], suite=run["suite"], libedhoc=data["peer"],
                   fixture=row["image"], image_sha256=run["binaries"][row["image"]],
                   peer_sha256=run["binaries"]["libedhoc"], peer_link=provenance(run),
                   native_manifest=run.get("native",{}).get("sha256",""), capture_sha256=run["raw_sha256"],
                   case_sha256=row["case_sha256"], trace_sha256=row["trace_sha256"],
                   evidence=row["evidence"], source_sha256=run["seal"])


def overview(data):
    for key in dict.fromkeys(r["run"] for r in data["rows"]):
        run = data["runs"][key]
        rows = [r for r in data["rows"] if r["run"] == key]
        statuses = Counter(r["original"] for r in rows)
        positions = ", ".join(str(r["ordinal"]) for r in rows if r["original"] == "FAIL")
        yield [key, run["core"][:10], run["suite"][:10], str(statuses["PASS"]), str(statuses["FAIL"]),
               positions or "—", str(sum(r["datagrams"] for r in rows)), run["observation"] or
               ("Raw handshake · no datagrams" if run["kind"] == "profiles" else "Sequential bridge")]


REUSE = ("All 258 cases match the final October libedhoc image. For 128 cases the archive also "
         "matches its build manifest, source revisions, Python packages and all 19 projected configuration "
         "fields. The 32 recovery cases and 98 prior positions have only an image link. The two 80-case "
         "sets therefore do not provide independent native builds.")
SUMMARY = ("All 160 indexed positions match their receipts. The original fixture reported 160 passes. "
           "Each remains partial here. Another 98 positions come from six earlier attempts outside that index.")
HEADERS = ["Archive set", "Coaptic", "Suite", "Original pass", "Original fail", "Failed position", "Datagrams", "Historical run scope or note"]


def render(data, table):
    return ('<section id="agreement"><h2>EDHOC fixture archive</h2><p>'+SUMMARY+'</p><p>'+SCOPE+
            '</p><p>'+REUSE+'</p><p>'+PRIOR+' '+LIMIT+'</p><p>Candidate identifies e07fcaddd5 in this archive. '
            'Select EDHOC fixture archive in <a href="#trials">Find a trial</a> for individual evidence '
            'or download <a href="agreement.csv">the EDHOC index</a>.</p>'+
            table(HEADERS, [list(map(escape, row)) for row in overview(data)],
                  "Original outcomes by run · one-based positions · no combined total")+'</section>')


def markdown(data):
    return ["", "## EDHOC fixture archive", "", SUMMARY, "", SCOPE, "", REUSE, "", PRIOR, "", LIMIT,
            "", "Candidate identifies e07fcaddd5 in this archive. See [individual trials](agreement.csv).",
            "", "| "+" | ".join(HEADERS)+" |", "|"+"---|"*len(HEADERS),
            *("| "+" | ".join(row)+" |" for row in overview(data))]
