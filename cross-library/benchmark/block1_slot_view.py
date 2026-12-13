"""Recalculate work, atomic signaling and deadline outcomes for both Block1 campaigns."""
from collections import Counter
from datetime import datetime
from hashlib import sha256
import json
from math import ceil
from pathlib import Path
from statistics import median

import block1_slots as slots
from block1_slots import clock,pair,require,x
from block1_paired import LIMIT,NS,STEP,u
from q_clock import check_births

BASE="dbdb6f99aa613bac320763324517a430a1f83909"
CURRENT="268e6bf6e4cb7334159e0865e47cf33aa624db80"
RUNS={
    "original":(BASE,"ce40ff832d19a73623983ed02a2410cae0ced7d330efd40d2dcf124660e4bab3"),
    "current":(CURRENT,"e5405a2a9a9fd5831c237c462703f8a47f1a477e016ea1670a515eb906225300"),
}
SCOPE=("Windows UDP loopback. Six windows per arm for capacity, eight for polling. Each window offered 18 unprotected atomic "
       "1 KiB PUTs using 64-byte blocks. Start and finish with one sender. Between them, offer "
       "eight groups of two uploads. A third port checks the count before and after each final block.")
LIMITS=("Confirmed counts require the group effect delta and matching receipts. Atomic also requires "
        "M set on each Continue. A shared body and aggregate counter cannot attribute writes per client. "
        "The first port sends first and performs both single uploads. Final reuse covers that port only. "
        "The capacity runs sleep 1 ms between Coaptic polls. Work, capacities and poll policies differ. "
        "Short windows include counter GETs and often record zero CPU ticks. No CPU or memory ranking.")


def digest(data,compact=False):
    options=dict(separators=(",",":")) if compact else dict(indent=2)
    return sha256((json.dumps(data,allow_nan=False,sort_keys=True,**options)+"\n").encode()).hexdigest()


def assemble(folder):
    def read(name):
        return json.loads((folder/(name+".json")).read_bytes())
    result=dict(plan=read("plan"),finish=read("finish"),windows=[])
    result["windows"]=[read(f"{i:02}") for i in range(len(result["plan"]["order"]))]
    return result


def integer(n):
    return type(n) is int and n>=0


def trace(row):
    events=row["events"]
    index=last=0
    closes=[]
    starts=[]
    m_clear=set()
    def wait(group):
        require(index<len(events) and events[index][1]>=group*STEP,"early release")
        starts.append(events[index][1])
    def exchange(requests,step):
        nonlocal index,last
        end=index+len(requests)
        batch=events[index:end]
        require(len(batch)==len(requests) and [e[0] for e in batch]==list(requests),"missing lane")
        result={}
        for lane,sent,tx,received,ack,checked in batch:
            require(all(integer(v) for v in (lane,sent,received,checked)) and last<=sent<received<=checked
                    and checked<=row["elapsed_ns"] and checked-batch[0][1]<=LIMIT,"exchange clock")
            last=sent
            req=requests[lane]
            require(req.hex()==tx and bytes.fromhex(ack).hex()==ack,"wrong upload request or hex")
            if step is not None:
                mid,token,tags,_,n,more,szx,body=u.request(req)
                seq=(len(starts)-1)*2+lane
                require((int.from_bytes(mid,"big"),int.from_bytes(token,"big"),tags,n,more,szx,body)==
                        (0x6000+seq*16+step,0xc000+seq*16+step,[bytes([1+seq])],
                         step,step<15,2,u.BODY[step*64:step*64+64]),"different data or operation")
            result[lane]=pair.receipt(req,bytes.fromhex(ack),step,received-sent)
            if result[lane]=="clear":
                m_clear.add((len(starts)-1,lane))
        for event in sorted(batch,key=lambda r:r[3]):
            require(last<=event[3],"read before all sends or overlapping checks")
            last=event[5]
        index=end
        if step is None and len(starts)>len(closes) and req==u.probe(2*len(starts)):
            closes.append(last)
        return result
    groups=pair.exercise(exchange,wait)
    require(index==len(events) and len(groups)==len(closes)==len(starts)==10,"wrong release count")
    summary=[]
    for i,g in enumerate(groups):
        atomic=sum(1 for lane in range(g["planned"]) if lane not in g["refused"]
                   and g["effects"] and (i,lane) not in m_clear)
        summary.append(dict(**g,atomic=atomic,elapsed_ns=closes[i]-i*STEP,
                            issue_ns=starts[i]-i*STEP,late=closes[i]>=(i+1)*STEP))
    return summary


def counters(row,role):
    times=[row[k][role] for k in ("idle_start","idle_end","before","after")]
    require(all(len(t)==4 and all(map(integer,t)) and min(t[2:])>0 for t in times),"counter shape")
    for i in (0,1,3):
        require([t[i] for t in times]==sorted(t[i] for t in times),"decreasing cumulative sample")
    a,b,c,d=times
    return dict(cpu_ns=d[0]-c[0],cycles=d[1]-c[1],idle_ns=b[0]-a[0],idle_cycles=b[1]-a[1],
                private=d[2],peak_working=d[3])


def window(row,actor,inputs):
    name="coaptic" if actor in ("one","repeat") else actor
    image=inputs["python_image"] if name=="aiocoap" else inputs["server"][name]
    require(row["driver"] not in (row["binding"]["launcher"],row["binding"]["worker"])
            and row["complete"] is True and row["binding"]["image"]==image and
            (name=="aiocoap" or row["binding"]["launcher"]==row["binding"]["worker"]),"worker image")
    ports=[row["port"],*row["ports"]]
    require(len(ports)==len(set(ports))==4 and all(integer(n) and 0<n<65536 for n in ports) and
            row["owned"]==row["owned_after"]==dict(server=ports[:1],driver=sorted(ports[1:])),"socket owner")
    elapsed=row["elapsed_ns"]
    require(all(integer(row[k]) for k in ("start","end","elapsed_ns","idle_ns","born_us")) and
            row["idle_ns"]>=NS//2 and elapsed>=10*STEP and
            row["end"]-row["start"]>=row["idle_ns"]+elapsed+120_000_000,"observation bounds")
    groups=trace(row)
    verified=sum(g["verified"] for g in groups)
    atomic=sum(g["atomic"] for g in groups)
    refusals=[(lane,step,code) for g in groups for lane,(step,code) in g["refused"].items()]
    return dict(index=row["index"],actor=actor,round=row["round"],elapsed_ns=elapsed,idle_ns=row["idle_ns"],
                confirmed=verified,atomic=atomic,refusals=refusals,requests=len(row["events"]),
                m_clear=sum(g["m_clear"] for g in groups),missed=sum(g["late"] for g in groups),
                delays=[g["elapsed_ns"] for g in groups],effects=[g["after"] for g in groups],
                issue=[g["issue_ns"] for g in groups],server=counters(row,"server"),driver=counters(row,"driver"),
                status="PASS" if atomic==18 else "FAIL")


def quantile(values,p):
    return sorted(values)[ceil(len(values)*p/100)-1]


def aggregate(actor,rows,build,*,rounds=6,labels=None):
    selected=[r for r in rows if r["actor"]==actor]
    require([r["round"] for r in selected]==list(range(rounds)),"round order")
    coaptic=actor in (labels or ("coaptic","one","repeat"))
    config="one" if actor=="one" or coaptic and not build else "two" if coaptic else None
    if labels and actor in labels:
        label=labels[actor]
    elif actor=="coaptic":
        label="Coaptic"
    elif actor=="one":
        label="Coaptic control"
    elif actor=="repeat":
        label="Coaptic repeat"
    else:
        label={"libcoap":"libcoap 4.3.5","go-coap":"Go 3.6.0","aiocoap":"aiocoap 0.4.16",
               "coap-rs":"coap-rs 0.29.0"}[actor]
    if config:
        label+=" · "+("1 slot" if config=="one" else "2 slots")
    result={k:sum(r[k] for r in selected) for k in ("confirmed","atomic","missed","requests","m_clear")}
    durations=[t for row in selected for t in row["delays"]]
    codes=Counter(f"lane {lane}, block {step}, {code}" for r in selected for lane,step,code in r["refusals"])
    refuse=sum(codes.values())
    # Time covers confirmation of each group, even if an upload was refused.
    cpu={}
    for name in ("server","driver"):
        samples=[r[name]["cpu_ns"] for r in selected]
        cpu[name]=dict(total_ns=sum(samples),zero=samples.count(0),idle_ns=sum(r[name]["idle_ns"] for r in selected),
                       min_ns=min(samples),max_ns=max(samples),cycles=sum(r[name]["cycles"] for r in selected),
                       us_per_effect=round(sum(samples)/1000/result["confirmed"],3) if result["confirmed"] else None)
    p50,p99=(quantile(durations,p) for p in (50,99))
    return dict(**result,actor=actor,label=label,refused=refuse,codes=dict(codes),cpu=cpu,
                app=build["sizes"][config] if config and build else None,
                status="PASS" if result["atomic"]==18*rounds else "FAIL",planned=18*rounds,
                groups=len(durations),p50_ns=p50,p99_ns=p99,jitter_ns=p99-p50,
                p99_range_ns=[min(max(r["delays"]) for r in selected),max(durations)],
                per_second=round(NS*result["confirmed"]/sum(r["elapsed_ns"] for r in selected),3),
                indices=[r["index"] for r in selected])


def verify(name,doc):
    suite,finish=RUNS[name]
    plan,windows,end=doc["plan"],doc["windows"],doc["finish"]
    require(set(doc)=={"plan","windows","finish"} and digest(end)==finish and end["plan"]==digest(plan)
            and end["hashes"]==[digest(row,True) for row in windows],"Block1 campaign digest")
    current=name=="current"
    schedule=slots.order() if current else clock.order()
    policy=slots.POLICY if current else pair.POLICY
    require(plan["pilot"] is False and plan["suite"]==suite and plan["order"]==schedule and plan["policy"]==policy
            and len(windows)==len(schedule),"wrong paired upload plan")
    base=plan["reference" if current else "meta"]
    x.equal(base,pair.retry.header(suite,False),"changed original fixtures")
    active=base["inputs"]
    build=None
    if current:
        build=plan["build"]
        require(digest(build)==slots.BUILD and build["source"]==x.c.observe.digest(x.BASE/"block1-8b17dcc.rs.txt")
                and build["core"]==slots.build.CORE and build["args"]==slots.build.ARGS and
                not any(v["fresh"] for v in build["units"].values()),"changed capacity profiles")
        active={**active,"server":{**active["server"],"coaptic":build["binary"]},"core":build["core"]}
        x.equal(plan["active"],active,"different active server identities")
    for path,expected in plan["source"].items():
        source=x.BASE/"block1-paired-dbdb6f9.py.txt" if path=="block1_paired.py" else Path(__file__).with_name(path)
        require(x.c.observe.digest(source)==expected,"changed collection driver")
    rows=[]
    workers=set()
    births=[]
    last=0
    for i,(row,(turn,arm)) in enumerate(zip(windows,schedule,strict=True)):
        worker=(row["binding"]["worker"],row["born_us"])
        require(worker not in workers and row["driver"]==windows[0]["driver"] and
                row["start"]>last and [i,turn,arm]==[row["index"],row["round"],row["actor"]],"wrong order")
        workers.add(worker)
        rows.append(window(row,arm,active))
        births.append((dict(start=row["start"],ready=row["end"]-row["idle_ns"]-row["elapsed_ns"]),
                       dict(birth_us=row["born_us"])))
        last=row["end"]
    check_births(births)
    duration=(datetime.fromisoformat(end["finished"])-datetime.fromisoformat(plan["started"])).total_seconds()
    require(0<=(duration-(last-windows[0]["start"])/NS)<30,"campaign elapsed time")
    arms=(["one"] if current else [])+list(clock.ARMS)
    return dict(name=name,suite=suite,core=active["core"],evidence="block1-"+name+".json",finish=finish,
                policy=policy,servers=active["server"],rows=rows,
                summary=[aggregate(arm,rows,build) for arm in arms])


def engine_checks(root,core):
    import re
    file="block1-core-472b188.txt"
    text=(root/file).read_text(encoding="utf8")
    sha=sha256(text.encode()).hexdigest()
    require(sha=="fba239129eac05b044caca19f2091120904e3d82dcb5c9277c573807f593e9fa"
            and text.splitlines()[0]==text.splitlines()[-1]==core,"different core run")
    header,*batches=text.split("running ")
    jobs=[]
    for name,count,body in zip(("block_sweep","plugtest","std_fixed_storage"),(12,8,2),batches,strict=True):
        tests=re.findall(r"^test (\w+) \.\.\. ok$",body,re.M)
        require(len(set(tests))==len(tests)==count and body.startswith(f"{count} tests\n") and
                f"test result: ok. {count} passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;" in body,
                "incomplete "+name)
        jobs.append(dict(name=name,passed=count,tests=tests))
    return dict(core=core,evidence=file,sha256=sha,toolchain=header.splitlines()[1:9],jobs=jobs,
                commands=["cargo +1.99.0 test --offline --locked "+cmd+" -- --test-threads=1" for cmd in
                          ("--test plugtest --test block_sweep","--features std --test std_fixed_storage")],
                limits="Rust test functions only. 6LoWPAN and Engine DTLS remain skipped. "
                       "The earlier network App directions keep their original revisions.")


def load(root):
    runs=[verify(name,json.loads((root/("block1-"+name+".json")).read_bytes())) for name in RUNS]
    require([k for k in clock.ARMS if k!="repeat" and runs[0]["servers"][k]!=runs[1]["servers"][k]]==
            ["coaptic"],"peer changes")
    import block1_wait_view as wait
    runs.extend((wait.load(root),wait.latest(root),wait.recovered(root)))
    import block1_return_view as recovery
    return dict(scope=SCOPE,limits=LIMITS,runs=runs,checks=engine_checks(root,runs[-1]["core"]),recovery=recovery.load(root),limit=recovery.load(root,True),reuse=recovery.latest(root))


def markdown(data):
    lines=["# Paired Block1 uploads","",SCOPE,"",LIMITS,"",
           "Each group has a 125 ms deadline, measured from scheduled release to verified readback. "
           "The first includes the initial count. The latency distribution includes refused groups. "
           "Jitter is p99 minus p50. CPU per confirmed effect includes rejected requests and probes. "
           "Zero-tick windows indicate limited resolution. Read the cycle counters separately.","",
           "The control comparison varies the fixed incoming body count in the same executable. "
           "Each body is 4,096 bytes. Both modes retain two 1,152-byte RX and TX datagram slots each, "
           "one 4,096-byte TX body, four duplicate entries and two Observe entries. "
           "App size includes the nested adapter. Process memory overlaps those bytes.",""]
    import block1_wait_view as wait
    for run in data["runs"]:
        count=len(run["summary"][0]["indices"])
        if "contrast" in run:
            lines+=wait.lines(run)
        lines += [f"## {run['name'].title()} campaign","",
                  f"[Plan, build identities and wire data]({run['evidence']}) at {run['suite']}, Coaptic {run['core']}. "
                  f"Each arm represents {count} windows and {count*18} planned uploads. A pass requires {count*18} atomic uploads. "
                  "A 4.08 response alone does not identify the reason for a refusal.","",
                  f"| Arm | Atomic verdict | Confirmed | Atomic | 4.xx/5.xx | M clear | Misses / {count*10} | p50 ms | p99 ms | Jitter ms | Confirmed/s | App B |",
                  "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|"]
        for r in run["summary"]:
            lines.append(f"| {r['label']} | {r['status']} | {r['confirmed']} | {r['atomic']} | "
                         f"{r['refused']} | {r['m_clear']} | {r['missed']} | {r['p50_ns']/1e6:.3f} | "
                         f"{r['p99_ns']/1e6:.3f} | {r['jitter_ns']/1e6:.3f} | {r['per_second']} | {r['app'] or '—'} |")
        lines+=["",f"| Arm | CPU role | µs per effect | CPU ms range | Zero ticks / {count} | Idle CPU ms | Active cycles |",
                "|---|---|---:|---:|---:|---:|---:|"]
        for r in run["summary"]:
            for role,c in r["cpu"].items():
                lines.append(f"| {r['label']} | {role} | {c['us_per_effect']} | "
                             f"{c['min_ns']/1e6:.3f}–{c['max_ns']/1e6:.3f} | {c['zero']} | "
                             f"{c['idle_ns']/1e6:.3f} | {c['cycles']} |")
        lines+=["","| Window | Round | Arm | Requests | Confirmed | Atomic | Misses | Worst group ms | Server CPU ms | Driver CPU ms |",
                 "|---:|---:|---|---:|---:|---:|---:|---:|---:|---:|"]
        for row in run["rows"]:
            lines.append(f"| {row['index']} | {row['round']} | {row['actor']} | {row['requests']} | "
                         f"{row['confirmed']} | {row['atomic']} | {row['missed']} | {max(row['delays'])/1e6:.3f} | "
                         f"{row['server']['cpu_ns']/1e6:.3f} | {row['driver']['cpu_ns']/1e6:.3f} |")
        lines+=[""]
    import block1_return_view as recovery
    lines+=recovery.lines(data["recovery"])
    lines+=recovery.lines(data["limit"])
    lines+=recovery.lines(data["reuse"])
    checks=data["checks"]
    lines+=["## Candidate Engine and fixed-storage checks","",
            f"[Named test outcomes]({checks['evidence']}) for {checks['core']}. "+checks["limits"],""]
    for job in checks["jobs"]:
        lines.append(f"- {job['name']} passed {job['passed']} tests.")
    lines+=["",*["`"+cmd+"`" for cmd in checks["commands"]],""]
    return "\n".join(lines)
