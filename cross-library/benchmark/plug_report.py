"""Compare current Plugtest results, including both environment failures and the exact retry."""
from collections import Counter
from datetime import datetime,timezone
from hashlib import sha256
import json
from pathlib import Path
import re

import existing
import plug_current as pc
import plug_dtls_recheck as retry
from replay import require

PROBE="plug-archive-diagnostic.json"
CURRENT="plug-current.json"
RETRY="plug-dtls-recheck.json"
PINS={PROBE:"8342c11cc4fb2e9629735b31fd2bd275af2f21e0ece18c6e63984d8c68e62a0c",
      CURRENT:"9286171bb0618aebfebfd2eded2f6aecf1a3d1f75dc292561d0ef106bb75ccfc",RETRY:"2124afd3a92acd4468f8d8d7451ce8ffa66217b5be31bd0cfcd3379241bc6845"}
INPUTS=dict(suite="8d44db814c3940ca479a1000f42b897ee619d226d9fe9d1b873b998d9b24d269",
            core="67afca87c815b37956da6dfc11b26f1d11bc5b351b32d0dc876f7fa9129b4a5a",
            core_lock="c507b3d8d6695eaab854dc903cd04075198675771953644499cfb2785e59e18b",
            lock=pc.rust.LOCK,report="48f7a0788bec1d034015c0546245e10e68e9701953799b64d6829ba55d11f0c9")
LIMITS=("Grouped Engine tests use memory. The App uses loopback, coap-rs 0.28.1 and a shared DTLS bridge. "
        "Do not combine with coap-rs 0.29.0. Both full App attempts exited 101 at two provenance checks. "
        "Local logs identify missing Git in the first and the Windows python3 Store alias in the second. "
        "The separate retry uses the same executable and Python 3.14.4. It cannot upgrade a skipped TD.")


def span(doc,elapsed):
    start,end=(datetime.fromisoformat(doc[key]) for key in ("started","finished"))
    require(start.tzinfo==end.tzinfo==timezone.utc and type(elapsed) is int and
            0<elapsed<=(end-start).total_seconds()*1e9+1_000_000,"Plugtest clock")
    return start,end


def full(doc,diagnostic):
    expected=dict(INPUTS,fixtures=existing.fixture_hashes())
    if diagnostic:
        expected.pop("fixtures")
        expected.pop("report")
        expected["core_lock"]="e739dd4b7ea7588113c074e08209ff91f2ef46cb118f8279f52db0d06ec8687f"
    else:
        require(doc["collector"]==sha256(Path(pc.__file__).read_bytes().replace(b"\r\n",b"\n")).hexdigest(),
                "unexpected collector")
    require(doc["inputs"]==expected and doc["core"]==pc.CORE and doc["suite"]==pc.rust.BASE
            and doc["schema"]==("plug-current/1" if diagnostic else "plug-current/2")
            and doc["machine"]=="AMD64" and doc["system"]=="Windows-11-10.0.26300-SP0"
            and doc["rustc"].startswith("rustc 1.99.1 (58cf8f9c3 2026-10-13)\n")
            and doc["cargo"]=="cargo 1.99.1 (5f94df478 2026-08-27)"
            and doc["settings"]==existing.run_existing.SETTINGS,"wrong prepared profile")
    jobs=doc["jobs"]
    if diagnostic:
        for key,targets in (("engine",["coaptic","block_sweep","plugtest"]),
                            ("app",["coaptic","coaptic_plugtest","coaptic_plugtest",
                                    "cloud_admission_progress","interop","observe_reset"])):
            units=doc["rebuild"][key]
            require(Counter(u["target"] for u in units)==Counter(targets)
                    and all(u["fresh"] is False for u in units),"diagnostic rebuild")
    require(jobs["app"]["units"]==[dict(passed=n,failed=2 if i==0 else 0,skipped=0)
                                   for i,n in enumerate((68,0,0,23,1,0))],
            "wrong executable for policy failures")
    require(set(jobs)==set(doc["rebuild"])=={"engine","app"},"unexpected job set")
    for name,cwd,cmd in pc.jobs():
        if diagnostic:
            cmd=[arg.replace("units=23","units=19") for arg in cmd]
        else:
            pc.verify_units(name,doc["rebuild"][name])
        pc.validate_job(name,jobs[name],cwd,cmd)
    require(jobs["engine"]["exit"]==0 and sorted(jobs["app"]["failed"])==retry.CASES and
            "record_policy" not in doc,"different retest population")
    return span(doc,sum(j["elapsed_ns"] for j in jobs.values()))


def policies(data):
    result=[]
    seen=set()
    for suffix,cipher in (("","CCM_8"),("-gcm","GCM_SHA256")):
        item=data["dtls-record-policy"+suffix]
        require(item["complete"] is True and item["mutations"]==46 and
                item["cipher"]=="TLS_PSK_WITH_AES_128_"+cipher and
                item["backend"]=="4c15adefdb41e6b6afd07b2381fd6ff3c10b8b1b" and
                item["literal"]=="SKIP: bad_record_mac20 is not prescribed decrypt_error51" and
                len(item["captures"])==len(item["cases"])==3,"wrong DTLS policy profile")
        for h in [*item["captures"],item["report"]]:
            require(re.fullmatch("[a-f0-9]{64}",h) and h not in seen,"reused capture")
            seen.add(h)
        for i,c in enumerate(item["cases"]):
            ok=i!=1
            require(type(c["elapsed_ms"]) is int and 0<=c["elapsed_ms"]<=9000 and
                    type(c["application_packets"]) is type(c["case"]) is int and
                    c["case"]==i and c["wrong_key"] is not ok and c["cleaned"] is True and
                    c["completed"] is ok and all(a is ok for a in c["authenticated"]) and
                    all(b is not ok for b in c["failed_handshake"]) and len(c["authenticated"])==
                    len(c["failed_handshake"])==2 and c["application_packets"]==(2 if ok else 0),
                    "incorrect DTLS outcome")
        result.append(dict(cipher=item["cipher"],mutations=item["mutations"],status="PASS",
                           elapsed=[c["elapsed_ms"] for c in item["cases"]]))
    require(len(data)==2,"unexpected policy")
    return result


def verify(probe,doc,focus,previous):
    _,first=full(probe,True)
    start,end=full(doc,False)
    again,finished=span(focus,focus["elapsed_ns"])
    require(first<=start<end<=again<finished,"overlap or reversed attempts")
    unit,=(u for u in doc["rebuild"]["app"] if u["target"]=="coaptic_plugtest" and u["profile"]["test"])
    require(focus["schema"]=="plug-dtls-recheck/1" and focus["core"]==doc["core"] and
            focus["suite"]==doc["suite"] and focus["inputs"]==doc["inputs"] and
            focus["image"]==unit["executable"] and focus["prior"]==doc["jobs"]["app"]["log_sha256"]
            and focus["args"]==retry.ARGS and focus["version"]=="Python 3.14.4"
            and focus["helper"]=="4b8c3912806b3c1591ba3cb403bff77ad309c3fe5756f87c20b7a6f8f0174262"
            and focus["passed"]==retry.CASES and type(focus["exit"]) is int and focus["exit"]==0 and focus["failed"]==focus["skipped"]==[]
            and focus["units"]==[dict(passed=2,failed=0,skipped=0)],"invalid rerun or executable")
    checked=policies(focus["record_policy"])
    require(focus.get("log")=="0835800fb843dec62076d51425379014d9d774fb85a00d646b01522fdfe89755"
            and sum(sum(item["elapsed"]) for item in checked)*1_000_000<=focus["elapsed_ns"],
            "wrong focused log or impossible serial interval")
    rows=existing.td_matrix(doc)
    require(rows==existing.td_matrix(probe),"different TD observations in the diagnostic")
    counts=Counter(s for r in rows if r["group"]!="6LoWPAN" for s,_ in r["cells"][1:])
    return dict(core=doc["core"],suite=doc["suite"],evidence=CURRENT,diagnostic=PROBE,retry=RETRY,
                rows=rows,pairs=existing.PAIRS,limits=LIMITS,policies=checked,
                counts=dict(matched=rows==previous["rows"],appPass=counts["PASS"],appSkip=counts["NOT TESTED"],
                            appFail=counts["FAIL"],enginePassed=sum(r["cells"][0][0]=="PASS" for r in rows)),
                tests={name:dict(passed=len(j["passed"]),failed=j["failed"],exit=j["exit"])
                       for name,j in doc["jobs"].items()},finished=focus["finished"])


def receipts(root):
    for key,pin in PINS.items():
        raw=(root/key).read_bytes().replace(b"\r\n",b"\n")
        require(0<len(raw)<=128*1024 and sha256(raw).hexdigest()==pin,"wrong record "+key)
        yield json.loads(raw)


def markdown(view):
    c=view["counts"]
    lines=["## Original CoAP#4 rerun with "+view["core"][:7],"",view["limits"],"",
           f"Engine passed {view['tests']['engine']['passed']} tests covering {c['enginePassed']} grouped scenarios. "
           f"App passed {view['tests']['app']['passed']} tests in the prepared job. Of the App directions, "
           f"{c['appPass']} passed, {c['appFail']} failed and {c['appSkip']} were skipped. "
           "The 29 additional 6LoWPAN fixtures remain untested.","",
           f"[Archive diagnostic]({PROBE}), [prepared jobs]({CURRENT}), [two focused tests]({RETRY}). "
           "The two focused tests cover record policy. TD_COAP_DTLS_02 stays skipped.","",
           "| Policy | Grade | Synthetic associations | Rejected altered observations |",
           "|---|---|---|---:|"]
    for row in view["policies"]:
        lines.append(f"| {row['cipher']} | {row['status']} | Accepted, refused, fresh recovery | {row['mutations']} |")
    return lines+[""]
