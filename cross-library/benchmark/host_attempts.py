"""Match host attempt receipts to slots without converting diagnostic wire checks into grades."""
from collections import Counter
from hashlib import sha256
from itertools import combinations

import current_common as common
import common_gate
import release_inventory
import replay
from replay import require
import scope_gate as gate
import wire


INITIAL="Initial attempt"
PREBUILT="Five stacks"
CLEAN="Clean rebuild"
ORDER=(INITIAL,PREBUILT,CLEAN)
FULL="Complete exchange"
WIRE="Reassembled from wire only"
INVALID="Invalid Block2 M before completion"
SEAL="6fcba4b01cee6c2c44c60d03d844c4022ac49979c3bd337837e210baabfe1d7f"
RULES="6a3171b4716a6246b5a5a1015af821d0f04a7fef6fe200783000bd4deb54b3a3"
COMPLETE="1e346a0359c65506bb8855e496f31e34e8f4b29de19b02cd95d8edbc20fa0178"
INITIAL_ROWS="2f8cd185af29ee276f4f121165ab0b74945059708539b43c83bd1b87b331f9d0"


# Separate from the position and packet seals. Identical summaries across
# different runs must not permit executable or collection metadata to drift.
IDENTITIES={
    INITIAL:"7c30bf0f585fb3cf0c505cd9ca007cfebc7893dca538941b9c53cae87dc37548",
    PREBUILT:"5ac01a50a946ab4758b5fd8e2db4442ab940cdad0b91eb9aaeb72c9a23c409e5",
    CLEAN:"38a79979218fab4b6adef2c6e0e090bfcc89579659314b361dfca78ab8a9cab2",
}
HOST="86ec658d72d493ec74ddbf1d797bc4f0f3e15a6b202f6053f296bd038e6ac8ef"
RESULTS={
    INITIAL:"0b5c37f10869898cbde0712577cbb3b406524dfae0170741c07a5fd674f31b91",
    PREBUILT:"1751f8f875e330a78e254ec21da7f6ac81f6e8a28ff691157c3f4c1b29e1a3d7",
    CLEAN:"e8aa9d86a2bb0a90a72770b44f25d56322a96463fa14f60d98d4c43a4c053834",
}


def binding(doc):
    require(gate.seal(doc["host"]["plan"])==HOST and
            all(doc["links"][k]["sha256"]==v for k,v in RESULTS.items()),"changed campaign plan or inputs")


def identity(name,run):
    metadata={k:v for k,v in run.items() if k not in ("rows","rules","counts")}
    require(gate.seal(metadata)==IDENTITIES[name],"different common source, image or environment")
    counts=dict(Counter(r["status"] for r in run["rows"]))
    require(gate.seal(run["counts"])==gate.seal(counts),"incorrect run summary")


def key(r):
    return r["case"],r["role"],r["actor"],r["server"]


def server_body(rule,obs):
    # The original reference stopped before writing the assembly digest.
    # Check every exchange directly and return a distinctly labelled reconstruction.
    require(set(obs)=={"datagrams","blocks","elapsed_ms"} and obs["blocks"]==16
            and len(obs["datagrams"])==32,"unexpected interrupted transfer")
    trace=replay.Trace("server",obs["datagrams"])
    body,metadata,exponent=bytearray(),{},2
    for i in range(16):
        _,request=replay.request_for(trace,rule,i,exponent,False)
        response,ack=trace.response(request)
        require(ack and response.code==69,"unmatched Block2 response")
        exponent=replay.check_block(request,response,i,exponent,body,metadata)
    require(next(trace.events,None) is None and body==wire.LARGE_BODY,"incomplete Block2 representation")
    return sha256(body).hexdigest()


def blocked(r,rule):
    case,role,actor,server=common.slot(r)
    obs=r["observed"]
    require(r["status"]=="BLOCKED" and r["reason"].startswith("[WinError 32]")
            and (server if role=="pair" else actor)=="aiocoap" and role in ("pair","server")
            and rule["id"]==case and not rule.get("pending")
            and type(obs["elapsed_ms"]) is int and 0<obs["elapsed_ms"]<=600000,"wrong lock boundary")
    packets=obs["datagrams"]
    digest=None
    if case in ("I-BLOCK2","I-BLOCK2-LOSS") and len(packets)==5:
        # Use the decoder error inferred from this capture. Never replace the saved result.
        try:
            wire.decode(bytes.fromhex(packets[-1]["hex"]))
        except wire.Mismatch as exc:
            release_inventory.replay_m_failure(rule,dict(r,reason=str(exc)))
        else:
            raise ValueError("unconfirmed Block2 error")
        common_gate.plain_packets(dict(datagrams=packets[:-1]),rule["path"],role)
        require(set(obs)=={"datagrams","elapsed_ms"},"unearned fault or completion")
        result=INVALID
    else:
        common_gate.plain_packets(obs,rule["path"],role)
        if case=="P-BLOCK2":
            digest=server_body(rule,obs)
            result=WIRE
        else:
            replay.replay_udp(role,rule,obs)
            if role=="pair":
                common_gate.success(obs,"client_exit")
            result=FULL
    fault=("not reached" if result==INVALID else "injected") if case in gate.LOSS else ""
    return dict(finding=result,fault=fault,derived_body_sha256=digest)


def proof(files,links,runs):
    seen={}
    indexed={}
    for label in ORDER:
        require(links[label]["sha256"]==RESULTS[label],"changed common receipt")
        data=common.retained(files[label].read_bytes(),RESULTS[label])
        common.population(data["results"])
        common.distinct(data)
        indexed[label]=[]
        for pos,(raw,r) in enumerate(zip(data["results"],runs[label]["rows"],strict=True)):
            obs=raw.get("observed",{})
            packets=obs.get("datagrams",[])
            require(common.slot(raw)==key(r) and r["index"]==pos and raw["status"]==r["status"]
                    and len(packets)==r["datagrams"],"host receipt detached from schedule")
            if not packets:
                continue
            stamp=gate.seal(packets)
            require(stamp not in seen,"same packet list including socket ports")
            seen[stamp]=(label,pos)
            payload=gate.seal([(p["direction"],p["hex"]) for p in packets])
            record=dict(index=pos,trace_sha256=stamp,wire_sha256=payload,elapsed_ms=obs["elapsed_ms"])
            if r["status"]=="BLOCKED":
                require(label==INITIAL,"unexpected blocked wire case")
                record.update(blocked(raw,runs[label]["rules"][r["case"]]))
            indexed[label].append(record)
    return indexed


def review(data,runs):
    require(set(data)==set(runs)==set(ORDER),"changed compared campaigns")
    expected={s[:4] for s in gate.population() if s[4]}
    traces=set()
    for name in ORDER:
        run=runs[name]
        identity(name,run)
        rows=run["rows"]
        require(len(rows)==len(expected)==370 and {key(r) for r in rows}==expected
                and gate.seal(rows)==(INITIAL_ROWS if name==INITIAL else COMPLETE)
                and gate.seal(run["rules"])==RULES,"different common schedule, rules or outcomes")
        require([r["index"] for r in data[name]]==[r["index"] for r in rows if r["datagrams"]]
                and len(data[name])==190,"missing packet observation")
        for r in data[name]:
            require(r["trace_sha256"] not in traces,"reused host packet evidence")
            traces.add(r["trace_sha256"])
            require(("finding" in r)==(rows[r["index"]]["status"]=="BLOCKED"),"wrong diagnostic attribution")
    require(Counter(r["finding"] for r in data[INITIAL] if "finding" in r)=={FULL:22,WIRE:1,INVALID:2},
            "incomplete interrupted receipt replay")
    require(gate.seal(data)==SEAL,"changed host trace attribution")


def repeats(data):
    lookups={k:{r["index"]:r for r in data[k]} for k in ORDER}
    for a,b in combinations(ORDER,2):
        require(lookups[a].keys()==lookups[b].keys(),"different wire populations")
        matched=[i for i,r in lookups[a].items() if r["wire_sha256"]==lookups[b][i]["wire_sha256"]]
        same_time=[i for i in matched if lookups[a][i]["elapsed_ms"]==lookups[b][i]["elapsed_ms"]]
        yield a,b,len(matched),len(same_time)
