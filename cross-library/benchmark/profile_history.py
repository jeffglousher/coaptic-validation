"""Index the original independent profile receipts, including superseded attempts."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path

from replay import require

ROOT=Path(__file__).resolve().parents[2]
SPEC="tools/interop/independent-profiles.json"
PIN="9277622e552bbde3716dcd8cfcddbdcc020e7257ba573d14e500afe6568e4ab3"
C="851533c3cf63d16984d370ce39d586ecb3694971"
HOC="0363bd3af02265e919e888b60ccffb4606b68f16"
OPTIONS="bootstrap-options"
LIMITS=("Historical fixture verdicts from seven original receipts. Includes earlier failures and "
        "diagnostic retries. The option tests use libedhoc cryptography and a custom aiocoap envelope. "
        "Their eleven selectors overlap later EDHOC campaigns. No current release, speed or stability credit.")
RFC={"observe-selected-query":"7641 §§3.1, 3.6",
     "observe-selected-fetch":"8132 §2.4, 7641 §§3.1, 3.6",
     "observe-con-q":"9177 §4.5, 7641 §3.6",
     "protected-token-boundary":"8974 §2.1, 8613 §§8.2, 8.4",
     "edhoc-options":"7252 §5.4.1, 9528 §A.2"}
DIAGNOSTIC={
    "AssertionError('unexpected response code')":"Unexpected response code.",
    "AssertionError('epoch 0 did not finish')":"Initial representation incomplete.",
    "AssertionError('epoch 1 did not finish')":"Second representation incomplete.",
    "TimeoutError('timed out')":"Timed out.",
    "AssertionError('Q body/Size2 changed')":"Body or Size2 mismatch.",
    "AssertionError('cancelled selection still notified')":"Cancellation control failed in the original grader.",
    "AssertionError('Q notification changed CON type')":"Notification type control failed in the original grader.",
}


def read(path,digest,windows=False):
    require(0<path.stat().st_size<=512*1024,"independent profile evidence size")
    data=path.read_bytes().replace(b"\r\n",b"\n")
    # The original five Windows receipts were hashed before Git line normalization.
    original=data.replace(b"\n",b"\r\n") if windows else data
    require(sha256(original).hexdigest()==digest,"independent profile evidence changed")
    return json.loads(data)


def source(name,meta,doc):
    if name==OPTIONS:
        require(doc["schema"]=="coaptic-edhoc-options/1" and doc["passed"]==11 and doc["failed"]==0
                and all(doc["sources"][k]["commit"]==meta[k] for k in ("core","companion"))
                and doc["native_build"]["source_revisions"]["libedhoc"]==HOC,"wrong options provider")
        return "libedhoc "+HOC[:9]+" with custom aiocoap envelope"
    b=doc["build_record"]
    require(doc["schema"]=="coaptic-independent-profiles/1" and doc["source_unchanged"] is True
            and all(a["dirty"] is False and a["suite_dirty"] is False
                    and a["source"]==meta["core"] and a["suite_source"]==meta["companion"] for a in (doc,b))
            and doc["source_after"]=={key:doc[key] for key in ("source","dirty","suite_source","suite_dirty","suite_locks")}
            and doc["executables"]==b["executables"] and b["native_revision"]==C
            and not b["native_status"] and doc["aiocoap"]=="0.4.16"
            and doc["passed"] is all(t["passed"] is True for t in doc["cases"]),
            "wrong native peer, build or status")
    return ("libcoap "+C[:9]+" on "+doc["platform"].split("-")[0]+
            (" (reused build)" if b.get("reused_build") else ""))


def outcome(name,c,t):
    if name==OPTIONS:
        role=t["coaptic_role"]
        require(t["status"]=="passed" and t["validated"]["coaptic_role"]==role
                and t["datagrams"] and len(t["independent_application_responses"])==len(t["handled_events"])==1
                and t["handled_events"][0]["code"]==3 and t["handled_events"][0]["count"]==1 and t["independent_application_responses"][0]["code"]==68,
                "options fixture lacks readback")
        return "PASS",f"Coaptic {role}. {len(t['datagrams'])} datagrams, one handled PUT and one 2.04 response."
    require(type(t["passed"]) is bool and t["security"]==c["security"],"malformed fixture result")
    if not t["passed"]:
        require(t["captures"] and "evidence" not in t,"empty failure")
        if name=="windows-q-controls":
            require(t["id"]=="observe-con-q:libcoap->coaptic" and "request timed out" in t["error"]
                    and any(v.get("role")=="server" and v.get("exit_code_before_cleanup")==1
                            for v in t["commands"]),
                    "unrecognized reverse failure")
            return "FAIL","Fresh request timed out. Server exit remains unexplained (issue 115)."
        require(t["error"] in DIAGNOSTIC,"unrecognized fixture failure")
        return "FAIL",DIAGNOSTIC[t["error"]]
    e=t["evidence"]
    require("error" not in t,"conflicting fixture outcome")
    if c["group"]=="protected-extended-token":
        require(e["full_token_preserved"] is True and e["offline_oracle"].startswith("aiocoap OSCORE")
                and [(v["length"],v["tamper"],v["capacity_refusal"]) for v in e["cases"]]==
                    [(32,False,False),(64,False,True),(32,True,False),(32,False,False)]
                and all(v["readback"]["code"]==69 and v["readback"]["exit_code"]==0 for v in e["cases"])
                and [v["native"]["event"]["exit_code"] for v in e["cases"]]==[0,1,1,0]
                and [v["readback"]["payload_hex"] for v in e["cases"]]==["31","31","31","32"]
                and [[a["action"] for a in v["trace"]] for v in e["cases"]]==
                    [["forward"]*4,["forward"]*2,["forward","forward","tamper-tag"],["forward"]*4]
                and [(v["native"]["event"].get("code"),v["native"]["event"].get("message"))
                     for v in e["cases"]]==[(68,None),(None,"send failed"),(None,"request timed out"),(68,None)],
                "incomplete token boundary")
        from protected_tokens import grade,plain_request
        for v in e["cases"]:
            grade(v["trace"],v["length"],tamper=v["tamper"],refusal=v["capacity_refusal"])
            requests=[plain_request(bytes.fromhex(a["hex"]))[0] for a in v["trace"] if a["direction"]=="request"]
            expected=[(1,())]+([] if v["capacity_refusal"] else [(2,("counter",))])
            require([(int(q.code),tuple(q.opt.uri_path)) for q in requests]==expected,"wrong protected operation")
        return "PASS","32 B POST /counter returned 2.04 twice. Authenticated 4.00 on 64 B GET /, no application POST. Integrity control timed out. Counters 1, 1, 1, 2."
    q=c["group"]=="confirmable-q-observe"
    ctrl=e["independent_control"]
    require(e["qblock"] is q and ctrl["passed"] is True and ctrl["trace"] and e["trace"]
            and all(e[k]["code"]==69 and e[k]["exit_code"]==0 for k in ("result","fresh"))
            and (e["body_bytes"],e["block_count"])==((704,22) if q else (96,3)),
            "missing lifecycle or fresh request")
    selection=None if q else c["id"].split(":")[0].split("-")[-1]
    expected=b",".join(bytes([b])*e["body_bytes"] for b in (97,98,99))
    require(e["server_ready"]["peer"]==c["id"].split("->")[1]
            and e["selection"]==ctrl.get("selection")==selection
            and e["result"]["payload_hex"]==expected.hex()
            and e["fresh"]["payload_hex"]==b"core-test-payload".hex(),"wrong peer, selection or payload")
    details=f"Three representations, each {e['body_bytes']} B in {e['block_count']} blocks. Fresh 2.05 and separate wire control."
    if q:
        require(e["requested_szx"]==(6 if c["id"].endswith("->libcoap") else 1)
                and e["negotiated_szx"]==1 and e["max_payloads"]==10,"wrong Q profile")
        details+=f" SZX {e['requested_szx']} to 1."
    return "PASS",details


def index(spec,docs):
    require(spec["schema"]=="coaptic-independent-profile-inventory/1" and
            docs.keys()==spec["receipts"].keys() and len(docs)==7,"independent inventory changed")
    cases=spec["cases"]
    require(len({c["id"] for c in cases})==len(cases)==18,"selector inventory")
    rows=[]
    lookup={}
    for name,meta in spec["receipts"].items():
        doc=docs[name]
        peer=source(name,meta,doc)
        for i,t in enumerate(doc["cases"]):
            hits=[c for c in cases if (c["group"]==OPTIONS)==(name==OPTIONS) and
                  all(k in t and type(t[k]) is type(v) and t[k]==v for k,v in c["selector"].items())]
            require(len(hits)==1,"unmatched or ambiguous historical selector")
            c=hits[0]
            key=(name,c["id"])
            require(key not in lookup,"duplicate receipt selector")
            status,actual=outcome(name,c,t)
            lookup[key]=status
            rows.append(dict(id=c["id"],group=c["group"],security=c["security"],receipt=name,
                             status=status,selected=name==c["receipt"],actual=actual,peer=peer,
                             rfc=RFC[c["id"].split(":")[0]],core=meta["core"],suite=meta["companion"],
                             sha256=meta["sha256"],case_index=i,
                             evidence="../../../../../"+SPEC+f"#/receipts/{name}"))
    for c in cases:
        require(c["status"]=="passed" and lookup.get((c["receipt"],c["id"]))=="PASS",
                "selection lacks its original pass")
        if "previous_receipt" in c:
            require(c["previous_status"]=="failed" and lookup.get((c["previous_receipt"],c["id"]))=="FAIL",
                    "dropped original loss")
    require(Counter(r["status"] for r in rows)=={"PASS":18,"FAIL":15} and
            len(spec["cancelled_runs"])==1,"incomplete history")
    return dict(rows=rows,limits=LIMITS,inventory="../../../../../"+SPEC,inventory_sha256=PIN,
                cancelled=spec["cancelled_runs"][0]["run"],selectors=len(cases))


def load():
    spec=read(ROOT/SPEC,PIN)
    docs={name:read(ROOT/r["path"],r["sha256"],name.startswith("windows-"))
          for name,r in spec["receipts"].items()}
    return index(spec,docs)


def markdown(doc):
    lines=["## Original independent profile history","",doc["limits"],"",
           f"[{doc['selectors']} selectors]({doc['inventory']}) across {len(doc['rows'])} attempts. "
           f"Queued run {doc['cancelled']} never executed. The 181 process cases are a separate inventory. "
           "Links identify receipt metadata. Use the original SHA and zero-based case index for a private audit. See the [fixture corrections and remaining server exit]"
           "(../../../../../tools/qualification/evidence/independent-observe/README.md).","",
           "| Selector | Peer | RFC | Receipt | Core / suite | Result | Selected | Observed |",
           "|---|---|---|---|---|---|---|---|"]
    for r in doc["rows"]:
        lines.append(f"| {r['id']} | {r['peer']} | {r['rfc']} | [{r['receipt']}]({r['evidence']}) /cases/{r['case_index']} | "
                     f"{r['core'][:9]} / {r['suite'][:9]} | {r['status']} | "
                     f"{'Yes' if r['selected'] else 'No'} | {r['actual']} |")
    return lines+[""]
