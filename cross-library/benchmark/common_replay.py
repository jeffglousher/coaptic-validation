"""Replay the common five-endpoint run, separate from the mixed-revision release."""
from collections import Counter
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import common_vector_repeat as vector

from blocks_view import normalized
import common_gate
import common_refresh as live
import replay
from release_inventory import replay_m_failure
from replay import require
from scope_gate import population


HERE=Path(__file__).resolve().parent
NAME="common-392.json"
SUITE="21719592a4ed9e66273815de111abb0cbd906f85"
PIN="99ddaca67ced70f3bde3259178e5538703ec0739febb28d222d96edaf13acc19"
LOSS={"R-FIRST-LOSS","I-FIRST-LOSS","R-BLOCK2-LOSS","I-BLOCK2-LOSS"}


VECTOR="common-vector.json"
RECHECK="48b74ebc9bd858ddbbe602741317d0485c6d98b4"
VPIN="316ca45b675359278a5957b125b129293e598d996c48beb55b857993ce39625b"


def checked(cell,case,repeat=False):
    role=cell["role"]
    actor=cell.get("implementation",cell.get("client"))
    status=cell["status"]
    gap=case.get("pending")
    if case["id"]=="S-OSCORE-KAT" and actor not in ("coaptic","aiocoap"):
        gap="The bundled UDP adapter does not expose OSCORE derivation."
    if gap:
        require(status=="NOT TESTED" and cell["reason"]==gap and "observed" not in cell,
                "wrong gap or unearned credit")
        return
    obs=cell["observed"]
    require(type(obs["elapsed_ms"]) is int and 0<obs["elapsed_ms"]<=600000,"invalid duration")
    if case["kind"]=="oscore-c1" and actor=="aiocoap" and not repeat:
        diagnostic="aiocoap OSCORE dependencies unavailable: No module named 'cryptography'"
        require(status=="BLOCKED" and cell["reason"]=="OSCORE adapter prerequisites unavailable: "+diagnostic
                and obs==dict(stdout="",stderr=diagnostic,datagrams=[],exit=77,elapsed_ms=obs["elapsed_ms"],
                              vector="RFC 8613 Appendix C.1"),"changed Python setup outcome")
        return
    if status=="FAIL":
        require(actor=="go-coap" and set(obs)==({"datagrams","elapsed_ms","blocks"}
                if role=="client" else {"datagrams","elapsed_ms"}),"failure attribution")
        replay_m_failure(case,cell)
        return
    require(status=="PASS" and cell["reason"]=="Observed the declared acceptance criteria.",
            "unknown or missing common outcome")
    replay.replay_pass(case,cell)
    if case["kind"]=="oscore-c1":
        common_gate.success(obs,"exit")
        require(obs.get("stderr")=="","unexpected vector diagnostics")
    else:
        if role!="server":
            common_gate.success(obs,"client_exit")
        common_gate.plain_packets(obs,case["path"],role)
        fields={"datagrams","elapsed_ms"}
        if role!="server":
            fields.update(("client_exit","client_stdout"))
        if case["id"] in LOSS:
            fields.update(("fault","request_retry_ms"))
            if role=="pair":
                fields.add("dropped_request")
        if case.get("representation"):
            fields.add("blocks")
            if role=="server":
                fields.add("assembled_body_sha256")
        require(set(obs)==fields,"unexpected observation fields")


def grade(doc,inputs):
    require(doc["policy"]==live.POLICY and doc["sources"]==live.sources(),"different common policy")
    require(normalized(doc["inputs"])==normalized(dict(inputs,suite=SUITE)),
            "different binary, version, host or driver")
    controls=doc["controls"]
    require(set(controls)==set(live.STACKS) and
            len({c["observed"]["challenge"] for c in controls.values()})==5,"common controls")
    for control in controls.values():
        replay.replay_receipt(control)
        common_gate.success(control["observed"],"client_exit")
        common_gate.plain_packets(control["observed"],"test","client")
    cases={c["id"]:c for c in live.b.load(HERE/"cases.json")["cases"]}
    rows=[]
    elapsed=0
    slots=[t for t in population() if t[-1]]
    for i,(slot,r) in enumerate(zip(slots,doc["results"],strict=True)):
        case,role,actor,server,_=slot
        identity=dict(case=case,role=role)
        identity.update(dict(client=actor,server=server) if role=="pair" else dict(implementation=actor))
        require(all(r[k]==v for k,v in identity.items()) and
                set(r)-{"reason","observed","status"}==identity.keys(),"wrong common role or order")
        rule=cases[case]
        checked(r,rule)
        obs=r.get("observed",{})
        elapsed+=obs.get("elapsed_ms",0)
        rows.append(dict(case=case,role=role,actor=actor,server=server,
                         status=r["status"],reason=r["reason"],datagrams=len(obs.get("datagrams",[])),
                         loss=("injected" if "fault" in obs else "not reached") if case in LOSS else None,
                         retry_ms=obs.get("request_retry_ms"),blocks=obs.get("blocks"),
                         evidence=NAME+f"#/results/{i}"))
    start,end=(datetime.fromisoformat(doc[k]) for k in ("started","finished"))
    duration=doc["elapsed_ns"]/1e9
    require(start.tzinfo==end.tzinfo==timezone.utc and 0<duration<=600
            and elapsed/1000<=duration+0.001*len(rows)
            and abs((end-start).total_seconds()-duration)<1,"run time")
    encoded=(json.dumps(doc,ensure_ascii=True,separators=(",",":"),allow_nan=False)+"\n").encode()
    require(sha256(encoded).hexdigest()==PIN,"changed source record")
    return dict(rows=rows,counts=dict(Counter(r["status"] for r in rows)),duration=duration,policy=live.POLICY,
                rules=cases,source=SUITE,evidence=NAME,sha256=PIN,inputs=doc["inputs"])


def load(root,inputs):
    p=root/NAME
    require(p.stat().st_size<=4*1024**2,"common size budget")
    raw=p.read_bytes().replace(b"\r\n",b"\n")
    require(sha256(raw).hexdigest()==PIN,"common campaign receipt changed")
    doc=json.loads(raw)
    result=grade(doc,inputs)
    repeat=(root/VECTOR).read_bytes().replace(b"\r\n",b"\n")
    require(sha256(repeat).hexdigest()==VPIN,"changed repeat")
    result["repeat"]=recheck(json.loads(repeat),inputs,doc["finished"])
    return result


def recheck(record,inputs,previous):
    meta=record["meta"]
    script=(live.b.PEERS/"aiocoap_peer.py").read_bytes().replace(b"\r\n",b"\n")
    require(meta["driver"]==inputs["driver"] and meta["base"]==inputs["worker"]
            and meta["python"]==inputs["python"] and meta["suite"]==RECHECK
            and meta["source"]==live.run.observe_peer.digest(Path(vector.__file__))
            and meta["package"]==inputs["package"]
            and meta["script"] in {sha256(script).hexdigest(),sha256(script.replace(b"\n",b"\r\n")).hexdigest()},
            "changed repeat environment")
    wanted={}
    for name in ("requirements.txt","requirements-oscore.txt","requirements-replay.txt"):
        for line in (HERE/name).read_text().splitlines():
            if "==" in line:
                key,value=line.split("==")
                wanted[key]=value
    require(wanted==meta["pins"],"unpinned repeat dependencies")
    rule,=[c for c in live.b.load(HERE/"cases.json")["cases"] if c["id"]=="S-OSCORE-KAT"]
    elapsed=0
    for role,r in zip(("client","server"),record["results"],strict=True):
        require((r["case"],r["implementation"],r["role"],r["status"])==
                (rule["id"],"aiocoap",role,"PASS"),"wrong repeat role")
        checked(r,rule,repeat=True)
        elapsed+=r["observed"]["elapsed_ms"]
    start,end=[datetime.fromisoformat(record[k]) for k in ("started","finished")]
    require(start.tzinfo==end.tzinfo==timezone.utc and datetime.fromisoformat(previous)<start<end
            and 0<elapsed<=1000*(end-start).total_seconds()+1,"wrong repeat lifetime")
    require(sha256((json.dumps(record,sort_keys=True,indent=2)+"\n").encode()).hexdigest()==VPIN,
            "changed vector receipt")
    return dict(client="PASS",server="PASS",suite=RECHECK,sha256=VPIN,evidence=VECTOR)

def markdown(doc):
    inputs=doc["inputs"]
    lines=["# Common cases with the Block2 campaign builds","",
           f"Validation {SUITE}. Coaptic {inputs['core']}, built at {inputs['checkout']} (plan only). "
           f"[Raw receipt]({NAME}) · [Build inventory](blocks-current/plan.json) · "
           "[Block2 performance](CURRENT-BLOCK2.md).","",
           doc["policy"]["scope"],"",doc["policy"]["procedure"],"",doc["policy"]["limits"],"",
           "Client and server roles use the reference endpoint. Pair rows name the initiating client first. "
           "The reference and relay count captured datagrams, including forwards. Only the client retry "
           "interval is shown. The UDP trace has no per-packet clock. C.1 uses the public example. "
           "Capabilities and additional profiles from other sources remain outside these results.","",
           f"The two aiocoap C.1 attempts were blocked by a missing cryptography package. "
           f"The [separate repeat]({VECTOR}) at {RECHECK} with the pinned replay dependencies "
           "passed for client and server. Their original interpreter had the same aiocoap package code. "
           "This gives no additional protected traffic credit.","",
           "The ten failures concern Go requests with M set in Block2. In five, the relay or reference "
           "stopped before injecting loss. Across the other 45 loss cases the retry arrived and the "
           "exchange completed. The five Go first-request retries at 4,000–4,001 ms meet this "
           "fixture’s one-to-six-second interval. No default timer qualification follows. "
           "See [the extended controls](PROGRESS.md) for the independent drop after "
           "an invalid request. None of these sender errors is assigned to the responding server.","",
           "| Implementation | Version | Executable SHA-256 |","|---|---|---|"]
    for k,v in inputs["versions"].items():
        lines.append(f"| {k} | {v} | {inputs['hashes'][k]} |")
    lines+=["","The Python hash identifies the interpreter. The package digest is under inputs/package. "
           "Resolve inputs/builds from the Block2 plan directory. Compare the aiocoap worker script "
           "digest under candidate_common/implementations/aiocoap in the "
           "[original archive](../results.json) with meta/script in the [repeat](common-vector.json). "
           "All five fresh client controls passed. A pending case applies to this runner only.","",
            " · ".join(f"{v} {k}" for k,v in doc["counts"].items()),"",
            "| Case | Role | Endpoint | Server | Result | Datagrams | Loss | Retry ms | Evidence |",
            "|---|---|---|---|---|---:|---|---:|---|"]
    for row in doc["rows"]:
        rule=doc["rules"][row["case"]]
        lines.append(f"| {row['case']} | {row['role']} | {row['actor']} | {row['server'] or '—'} | "
                     f"[{row['status']}]({row['evidence']}) | {row['datagrams'] or '—'} | "
                     f"{row['loss'] or '—'} | {row['retry_ms'] or '—'} | RFC {rule['rfc']} · {row['reason']} |")
    return "\n".join(lines)+"\n"
