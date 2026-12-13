"""Independent, bounded replay for WIN-BLOCK2-12S. Retain missing work outside rankings."""
from datetime import datetime, timezone
import gzip
from hashlib import sha256
import json
import io
from pathlib import Path
import statistics

import audit_five
import long_blocks as run
from replay import require

# Independently construct the known 1 KiB object as four cyclic shifts.
BODY = b"".join(bytes(range(offset,256))+bytes(range(offset)) for offset in (0,53,106,159))
TICK = 15_625_000
NS = 1_000_000_000


def check_ack(raw, group, lane, block, validators):
    mid = group*32+lane*16+block+1
    require(raw[:6]==b"\x62\x45"+mid.to_bytes(2,"big")+(mid^42405).to_bytes(2,"big"),
            "wrong ACK, MID or token")
    length = raw[6]-64
    identity = (raw[7:7+length],len(raw))
    require(1 <= length <= 8 and len(raw)>=7+length and
            validators.setdefault(lane,identity)==identity, "ETag drift or omission")
    # Content-Format 42, Block2 (64 bytes), optional Size2 1024, then full payload.
    head = b"\x81\x2a\xb1"+bytes([block*16+(10 if block<15 else 2)])
    body = b"\xff"+BODY[64*block:64*(block+1)]
    require(raw[7+length:] in (head+body,head+b"\x52\x04\x00"+body), "metadata or payload mismatch")


def scan(blob, count, complete, warm_ns=None):
    offset = previous = 0
    first, done, samples = {},{},[]
    for g in range(run.WARM+count):
        warm = g<run.WARM
        if g==run.WARM:
            previous=0
        target = 0 if warm else (g-run.WARM)*run.STEP
        validators = {}
        for block in range(16):
            sent,verified = {},{}
            for i in range(2):
                if not complete and offset==len(blob):
                    return samples
                require(len(blob)-offset>=run.HEADER.size,"short header")
                lane,start,end,size = run.HEADER.unpack_from(blob,offset)
                offset += run.HEADER.size
                require(0<=lane<2 and lane not in sent and 75<=size<=96 and offset+size<=len(blob),
                        "duplicate lane or short reply")
                require(max(previous,target)<=start<end and end>=(last if i else previous),
                        "noncausal trace or early release")
                raw = blob[offset:offset+size]
                check_ack(raw,g,lane,block,validators)
                offset += size
                sent[lane],verified[lane],last = start,end,end
                if block==0:
                    first[lane]=start
                if block==15:
                    done[lane]=end
                    if not warm:
                        samples.append((target,first[lane],end))
            require(sent[0]<=sent[1]<min(verified.values()),"barrier or send order")
            previous=last
            if complete or offset<len(blob):
                require(previous-min(first.values())<=run.DEADLINE,"continued after group overrun")
        if complete:
            if warm and warm_ns is not None:
                require(previous<=warm_ns, "warmup outside window")
            require(max(done.values())-min(first.values())<=run.DEADLINE,"group overrun")
    require(offset==len(blob),"trailing trace")
    return samples


def bounds(row, cpus):
    totals = audit_five.counters(row,cpus)
    values = {}
    for role,(cpu,cycles) in totals.items():
        limit = cpus if role=="server" and row["actor"] in ("go-coap","coap-rs","aiocoap") else 1
        require(cpu*NS<=limit*row["elapsed_ns"]+2*TICK and 0<cycles<limit*row["elapsed_ns"]*10,
                "implausible CPU")
        for a,b,key in (("idle_start","idle_end","idle_ns"),("idle_end","before","warm_ns")):
            lo,hi = row[a][role],row[b][role]
            # Include the neighboring counter reads in warm-up (outside its clock).
            slack = 50_000_000 if key=="warm_ns" else 2*TICK
            require((hi[0]-lo[0])*NS<=limit*(row[key]+slack)
                    and hi[1]-lo[1]<=limit*(row[key]+slack)*10, "implausible idle or warm cost")
        idle = row["idle_end"][role][0]-row["idle_start"][role][0]
        values[role] = dict(ticks=int(cpu*64),idle_ticks=int(idle*64),cycles=cycles,
                            private=row["after"][role][2],peak=row["after"][role][3],
                            private_delta=row["after"][role][2]-row["before"][role][2])
    return values


def grade(row,blob,cpus,count=run.N):
    complete=row["complete"]
    require(type(complete) is bool,"invalid status")
    samples=scan(blob,count,complete,row.get('warm_ns'))
    if not complete:
        require(row["error"] and type(row["error"]) is str, "missing failure reason")
        return dict(status="PARTIAL",error=row["error"],verified_prefix=len(samples))
    require("error" not in row and len(samples)==count*2,"incomplete population")
    ports=[row["server_port"],*row["ports"]]
    require(len(ports)==len(set(ports))==3 and all(type(p) is int and 0<p<65536 for p in ports)
            and all(type(p) is int for k in ("owner_before","owner_after","driver_before","driver_after") for p in row[k])
            and row["owner_before"]==row["owner_after"]==[ports[0]]
            and row["driver_before"]==row["driver_after"]==sorted(ports[1:]),"ownership or ports")
    require(all(type(row[k]) is int for k in ("warm_ns","idle_ns","elapsed_ns")) and
            NS<=row["idle_ns"]<=NS+100_000_000 and 0<row["warm_ns"]<=run.WARM*run.DEADLINE
            and max(count*run.STEP,samples[-1][2])<=row["elapsed_ns"]<=max(
            count*run.STEP,samples[-1][2])+100_000_000, "timing outside window")
    times = [end-t for t,_,end in samples]
    starts = [start-t for t,start,_ in samples]
    service = [end-start for _,start,end in samples]
    p50,p99=(audit_five.pct(times,p) for p in (50,99))
    values = bounds(row,cpus)
    for role,info in values.items():
        info.update(cpu_us=info["ticks"]*TICK/1000/len(times),cycles_each=info["cycles"]/len(times))
    misses=sum(t>=run.STEP for t in times)
    # First send can be delayed by the previous group or by the scheduler.
    # Only the latter is residual delay relative to a free driver.
    residual = [min(x[1] for x in samples[i:i+2])-max(samples[i][0],samples[i-1][2] if i else 0)
                for i in range(0,len(samples),2)]
    maintained = (row["elapsed_ns"]<=1.01*count*run.STEP and sum(t>=run.STEP for t in starts)*100<len(times)
                  and max(times)<run.DEADLINE)
    return dict(status="COMPLETE",maintained=maintained,max_residual_ns=max(residual),
                residual_p99_ns=audit_five.pct(residual,99),verified=len(times),late=misses,late_starts=sum(t>=run.STEP for t in starts),
                beyond_200ms=sum(t>=run.DEADLINE for t in times),p50_ns=p50,p99_ns=p99,jitter_ns=p99-p50,
                dispatch_p99_ns=audit_five.pct(starts,99),service_p99_ns=audit_five.pct(service,99),
                active_ns=row["elapsed_ns"],idle_ns=row["idle_ns"],rate=len(times)*NS/row["elapsed_ns"],
                at_floor=all(v["ticks"]>=run.POLICY["tick_floor"] for v in values.values()),**values)


def compare(windows):
    indexed = {(w["round"], w["actor"]):w for w in windows}
    require(len(windows)==len(indexed)==36,"missing or duplicate window")
    rows = []
    for actor in run.ARMS:
        peers = [indexed[(r,actor)] for r in range(6)]
        complete = [w for w in peers if w["status"]=="COMPLETE"]
        delta, ticks, noise, margin, cycles = [],[],[],[],[]
        resolved = True
        pairs = []
        for r,w in enumerate(peers):
            a,rep = indexed[(r,"coaptic")],indexed[(r,"repeat")]
            group = (a,w,rep)
            ok = all(x["status"]=="COMPLETE" and x["at_floor"] for x in group)
            resolved &= ok and all(x["maintained"] for x in group)
            pair = dict(round=r,at_floor=ok)
            if all(x["status"]=="COMPLETE" for x in group):
                def cpu(x):
                    return x["server"]["cpu_us"]
                delta.append(cpu(a)-cpu(w))
                ticks.append(a["server"]["ticks"]-w["server"]["ticks"])
                noise.append(abs(a["server"]["ticks"]-rep["server"]["ticks"]))
                cycles.append(100*(a["server"]["cycles_each"]/w["server"]["cycles_each"]-1))
                pair.update(delta_us=delta[-1],control_us=cpu(a)-cpu(rep),cycles_pct=cycles[-1])
                if cpu(w)>0:
                    margin.append(100*delta[-1]/cpu(w))
                    pair["margin_pct"]=margin[-1]
            pairs.append(pair)
        def span(values):
            return [statistics.median(values),min(values),max(values)] if values else None
        direction="unresolved"
        if actor in ("coaptic","repeat"):
            direction="control"
        elif resolved:
            if max(ticks)<-max(noise):
                direction="lower"
            if min(ticks)>max(noise):
                direction="higher"
        rows.append(dict(actor=actor,complete=len(complete),at_floor=sum(w["at_floor"] for w in complete),
                         verified=sum(w["verified"] for w in complete),late=sum(w["late"] for w in complete),
                         stalled=sum(w["beyond_200ms"] for w in complete),
                         partial_prefix=sum(w.get("verified_prefix",0) for w in peers),
                         cpu=span([w["server"]["cpu_us"] for w in complete]),
                         driver=span([w["driver"]["cpu_us"] for w in complete]),
                         scheduled=span([w["p99_ns"] for w in complete]),
                         jitter=span([w["jitter_ns"] for w in complete]),
                         service=span([w["service_p99_ns"] for w in complete]),
                         rate=span([w["rate"] for w in complete]),delta=span(delta),
                         margin=span(margin),cycles=span(cycles),direction=direction,pairs=pairs))
    return rows


def read_small(path, expected):
    require(path.stat().st_size<=65536,"oversize manifest")
    raw = path.read_bytes().replace(b"\r\n",b"\n")
    require(sha256(raw).hexdigest()==expected,"replaced "+path.name)
    return json.loads(raw)


def replay(root,base,suite,digest,diagnostic=False):
    require(type(digest) is str and len(digest)==64,"missing independent pin")
    final = read_small(root/"finish.json",digest)
    plan = read_small(root/"plan.json",final["plan"])
    n = 8 if diagnostic else run.N
    expected = run.order()[:6] if diagnostic else run.order()
    require(plan["diagnostic"] is diagnostic and plan["policy"]==run.POLICY
            and plan["count"]==n and plan["plan"]==expected,"different schedule")
    t0,t1 = (datetime.fromisoformat(stamp) for stamp in (plan["started"],final["finished"]))
    require(t0.tzinfo==t1.tzinfo==timezone.utc and t0<t1,"acquisition timestamps")
    inputs = plan["inputs"]
    sources=run.sources()
    if suite=="ebdf7dd2f913d73da499d6b561018b3a492b2bd1":
        sources.update(run.paced_blocks.historical_phase_sources())
    require(inputs["suite"]==suite and len(suite)==40 and inputs["sources"]==sources
            and all(inputs[k]==v for k,v in run.evidence(base).items())
            and inputs["package"]==run.observe_peer.PACKAGE_SHA256
            and inputs["os"].startswith("Windows-") and inputs["python"].startswith("3.14.4 ")
            and inputs["psutil"]=="7.2.2" and inputs["cpu"] and len(inputs["driver"])==64
            and inputs["worker"]==inputs["hashes"]["aiocoap"],
            "changed configuration")
    size = len(expected)
    names = {f"{i:02}.{suffix}" for i in range(size) for suffix in ("json","bin.gz")}
    require({p.name for p in root.iterdir()}==names|{"plan.json","finish.json"}
            and len(final["digests"])==size, "window population")
    windows,seen,ports=[],set(),set()
    elapsed=0
    for i,(r,actor) in enumerate(expected):
        doc = read_small(root/f"{i:02}.json",final["digests"][i])
        require(type(doc["index"]) is type(doc["round"]) is int and (doc["index"],doc["round"],doc["actor"])==(i,r,actor)
                and doc["binary"]==inputs["hashes"][actor],"window swap")
        path=root/f"{i:02}.bin.gz"
        require(path.stat().st_size<=2*1024**2,"oversize compressed trace")
        raw = path.read_bytes()
        require(sha256(raw).hexdigest()==doc["wire"],"wrong trace")
        limit=(run.WARM+n)*32*(run.HEADER.size+96)
        with gzip.GzipFile(fileobj=io.BytesIO(raw)) as stream:
            blob=stream.read(limit+1)
        require(len(blob)<=limit,"oversize trace")
        summary=grade(doc,blob,inputs["cpus"],n)
        if doc["complete"]:
            measured = sha256(blob).digest()
            require(measured not in seen,"reused trace")
            seen.add(measured)
            for p in doc["ports"]:
                pair=(doc["server_port"],p)
                require(pair not in ports,"UDP association reused")
                ports.add(pair)
            elapsed+=doc["idle_ns"]+doc["warm_ns"]+doc["elapsed_ns"]
        windows.append(dict(index=i,round=r,actor=actor,**summary))
    require(elapsed<=(t1-t0).total_seconds()*NS,"impossible acquisition duration")
    return dict(inputs=inputs,policy=run.POLICY,windows=windows,rows=[] if diagnostic else compare(windows))
