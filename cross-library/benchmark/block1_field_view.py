"""Replay the paired five-server upload profile. Score atomic service before cost."""
from datetime import datetime, timezone
from pathlib import Path
from statistics import median

import block1_field as f
from block1_field import pace, current, NS, RATE, N, require, x
from block1_pace_view import check_accounting, slots, window
from block1_repeat_view import partition

SUITE = "9e9d615a00a10e6c4b75352cbe1bd048cbb0b2c8"
FILE = "block1-field.json.gz"
SHA = "289f7bfeb034e42cefb93bfc22bc2d28606efc36e866f76e0e804b0933844a24"
FINISH = "e24b8b4abce5a59bd984d72b18a66fcc5e7b581062afa65aca7e88129763799a"
PROCESSES = ("server","driver")


def metadata(root):
    prior = current.load(root)
    phase = current.phase
    old = phase.read(root/phase.REUSE_ARCHIVE,phase.REUSE_SHA)["plan"]["active"]
    build = phase.read(root/current.FILE,current.PACKED)["plan"]["build"]
    require(prior["status"]=="PASS" and current.digest(build)==current.BUILD,"different release")
    for name in f.ARMS:
        arm = "three" if name=="coaptic" else name
        expected = "FAIL" if name==f.DIAGNOSTIC else "PASS"
        require([r["three"] for r in prior["rows"] if r["arm"]==arm]==[expected]*2,
                "different eligibility control")
    sources = pace.sources()
    for code in (f.anchor,f):
        path = Path(code.__file__)
        sources[path.name] = x.c.observe.digest(path)
    return dict(suite=SUITE,core=current.CORE,build=current.BUILD,previous=current.PACKED,
                images=dict(old["server"],coaptic=build["binary"]),python=old["python_image"],
                versions=prior["versions"],source=sources,policy=f.POLICY,
                oracle={name:f.reference(name) for name in f.ARMS})


def identity(r,meta,seen):
    name = r["actor"]
    python = name=="aiocoap"
    args = (["three"] if name=="coaptic" else
            ["-I","-B","upload_aiocoap.py"] if python else [])
    binding = r["binding"]
    worker,launcher = binding["worker"],binding["launcher"]
    image = meta["python"] if python else meta["images"][name]
    require(all(type(k) is int and 0<k<2**32 for k in (worker,launcher,r["driver"]))
            and r["driver"] not in (worker,launcher) and (worker!=launcher)==python
            and r["args"]==args+["serve"] and binding["image"]==image,"wrong server or mode")
    instance = worker,r["born_us"]
    require(instance not in seen,"reused worker")
    seen.add(instance)
    ports = [r["port"],*r["ports"]]
    require(len(set(ports))==len(ports)==4 and all(type(k) is int and 0<k<=65535 for k in ports)
            and r["owned"]==r["owned_after"]==dict(server=ports[:1],driver=sorted(ports[1:])),
            "UDP ownership")
    roles = {*PROCESSES,"launcher"} if python else set(PROCESSES)
    for at in ("idle_start","idle_end","before","after"):
        require(set(r[at])==roles,"missing counter")
    for role in roles:
        counts = slots.counters(r,role)
        require((role=="launcher" or counts["cycles"]>0) and
                counts["cpu_ns"]%f.POLICY["quantum_ns"]==0,"invalid clock")


def timings(r):
    require(all(type(r[k]) is int for k in ("index","round","start","ready","end","born_us",
                "idle_ns","elapsed_ns","exchanges")) and 0<r["start"]<r["ready"] and r["idle_ns"]>=NS
            and N*NS//RATE<=r["elapsed_ns"]<=f.POLICY["active_limit_ns"]
            and r["end"]-r["ready"]>=r["idle_ns"]+r["elapsed_ns"]+f.POLICY["quiet_ns"],"window span")
    previous = 0
    for i,(a,b,t) in enumerate(r["groups"]):
        require(all(type(k) is int for k in (a,b,t)) and
                max(previous,i*NS//RATE)<=a<=b<t<=r["elapsed_ns"] and
                b-a<f.LIMIT and t-a<18*f.LIMIT,"group timing")
        previous = t


def replay(data,meta,*,finish=FINISH):
    plan,end,rows = (data[k] for k in ("plan","finish","windows"))
    x.equal(plan,dict(meta,started=plan["started"],order=list(f.order())),"changed schedule or release")
    require(set(data)=={"plan","finish","windows"} and len(rows)==55 and
            slots.digest(plan)==end["plan"] and
            [slots.digest(r,True) for r in rows]==end["hashes"],"changed observations")
    schedule = [(-1,"pilot",name) for name in f.ARMS]+list(f.order())
    previous,seen = 0,set()
    for i,(r,(turn,label,name)) in enumerate(zip(rows,schedule,strict=True)):
        require((r["actor"],r["round"],r["index"],r["label"])==(name,turn,i,label) and
                r["driver"]==rows[0]["driver"] and previous<r["start"],"worker order")
        previous = r["end"]
        oracle = meta["oracle"][name]
        require(r["complete"] is True and "error" not in r and "failure" not in r
                and r["transcript"]==oracle["transcript"] and r["exchanges"]==oracle["exchanges"]
                and len(r["groups"])==N,"incomplete or changed work")
        identity(r,meta,seen)
        timings(r)
    slots.check_births([(r,dict(birth_us=r["born_us"])) for r in rows])
    check_accounting(rows)
    start,stop = datetime.fromisoformat(plan["started"]),datetime.fromisoformat(end["finished"])
    require(start.tzinfo==stop.tzinfo==timezone.utc and
            0<=(stop-start).total_seconds()-(previous-rows[0]["start"])/NS<30,"wall clock")
    require(slots.digest(end)==finish,"unsealed campaign")
    return [observation(r) for r in rows]


CROSSINGS = ("previous","first","second","full","short")


def deadline_trace(groups):
    """Locate the first recorded deadline crossing. Never infer server-only time."""
    trace = dict.fromkeys(CROSSINGS,0)
    previous = streak = longest = 0
    for i,(first,second,end) in enumerate(groups):
        release,due = i*NS//RATE,(i+1)*NS//RATE
        if end < due:
            streak = 0
        else:
            if previous >= due:
                key = "previous"
            elif first >= due:
                key = "first"
            elif second >= due:
                key = "second"
            else:
                key = "full" if end-first >= due-release else "short"
            trace[key] += 1
            streak += 1
            longest = max(longest,streak)
        previous = end
    return dict(**trace,longest=longest)


def observation(r):
    result = window(dict(r,arm=r["label"]))
    first,rest = partition(r["groups"])
    trace = deadline_trace(r["groups"])
    require(first+rest==result["misses"]==sum(trace[k] for k in CROSSINGS)
            and first==trace["previous"]+trace["first"],"deadline partition")
    result["trace"] = trace
    result.update(late_start=first,late_finish=rest,evidence=FILE+f"#/windows/{r['index']}",
                  sent_p99=slots.quantile([t-a for a,_,t in r["groups"]],99),
                  private_change=r["after"]["server"][2]-r["before"]["server"][2])
    if r["actor"]=="aiocoap":
        result["launcher"] = slots.counters(r,"launcher")
    return result


def spread(samples):
    v = list(samples)
    return [median(v),min(v),max(v)]


def resolved(sample):
    return (sample["at_floor"] is True and type(sample["cpu_ns"]) is int and
            sample["cpu_ns"]>=f.POLICY["floor"]*f.POLICY["quantum_ns"])


def matched(trials):
    require(len(trials)==10 and all(type(r["verified"]) is int and r["verified"]==2*N
            for r in trials),"unequal work")


def summary(rows,name):
    trials = [r for r in rows if r["actor"]==name and r["arm"]!="pilot"]
    matched(trials)
    strict = name!=f.DIAGNOSTIC
    misses = sum(r["misses"] for r in trials)
    def counters(role):
        return dict(cpu_us=spread(r[role]["cpu_ns"]/1000/r["verified"] for r in trials),
                    cycles=spread(r[role]["cycles"]/r["verified"] for r in trials),
                    at_floor=sum(resolved(r[role]) for r in trials),
                    private=spread(r[role]["private"] for r in trials),
                    peak=spread(r[role]["peak_working"] for r in trials),
                    idle=spread(r[role]["idle_ns"]/r["idle_ns"] for r in trials))
    return dict(actor=name,atomic="PASS" if strict else "FAIL",
                timing="PASS" if strict and not misses else "FAIL",
                confirmed=20*N,eligible=strict and not misses,groups=10*N,misses=misses,
                trace={k:sum(r["trace"][k] for r in trials) for k in CROSSINGS},
                longest=spread(r["trace"]["longest"] for r in trials),
                late_start=sum(r["late_start"] for r in trials),
                late_finish=sum(r["late_finish"] for r in trials),
                m_clear=0 if strict else 20*N*15,maximum=max(r["maximum"] for r in trials),
                server=counters("server"),driver=counters("driver"),
                per_s=spread(r["verified"]*NS/r["elapsed_ns"] for r in trials),
                **{k:spread(r[k] for r in trials) for k in ("p50","p99","jitter","sent_p99","private_change")})


def paired(rows,peer,role,metric):
    full = {(r["actor"],r["round"],r["arm"]):r for r in rows if r["arm"]!="pilot"}
    require(len(full)==50 and peer in f.ARMS[1:] and role in PROCESSES,"comparison population")
    for name in ("coaptic",peer):
        matched([r for r in full.values() if r["actor"]==name])
    rounds = []
    at_floor = 0
    for turn in range(5):
        ordered = [full[actor,turn,label] for label in ("primary","repeat") for actor in ("coaptic",peer)]
        at_floor += sum(resolved(r[role]) for r in ordered)
        a,b,c,d = [r[role][metric] for r in ordered]
        rounds.append(dict(indices=[r["index"] for r in ordered],primary=a-b,repeat=c-d,
                           coaptic=abs(a-c),peer=abs(b-d)))
    delta = [r[k] for r in rounds for k in ("primary","repeat")]
    gap = max(max(r["coaptic"],r["peer"]) for r in rounds)
    return dict(process=role,metric=metric,rounds=rounds,lower=sum(d<0 for d in delta),
                higher=sum(d>0 for d in delta),gap=gap,beyond=sum(abs(d)>gap for d in delta),
                at_floor=at_floor,margin=spread(d/(2*N) for d in delta))


def comparisons(rows):
    eligible = {name:summary(rows,name)["eligible"] for name in f.ARMS}
    outcomes = []
    for name in f.ARMS[1:]:
        valid = eligible["coaptic"] and eligible[name]
        controls = [paired(rows,name,role,m) for role in PROCESSES for m in ("cpu_ns","cycles")]
        cpu = controls[0]
        separated = (valid and cpu["at_floor"]==20 and cpu["beyond"]==10 and
                     10 in (cpu["lower"],cpu["higher"]))
        outcomes.append(dict(peer=name,eligible=valid,controls=controls,
            server_time=("INELIGIBLE" if not valid else "UNRESOLVED" if not separated else
                         "LOWER" if cpu["lower"]==10 else "HIGHER")))
    return outcomes


def load(root):
    meta = metadata(root)
    raw = current.phase.read(root/FILE,SHA)
    rows = replay(raw,meta)
    results = [summary(rows,n) for n in f.ARMS]
    return dict(suite=SUITE,core=current.CORE,policy=f.POLICY,versions=meta["versions"],
                evidence=FILE,sha256=SHA,bytes=meta["oracle"],windows=rows,results=results,
                comparisons=comparisons(rows))

def markdown(doc):
    lines = ["## Simultaneous uploads across the five servers","",
             f"Validation {doc['suite']}. Coaptic {doc['core']}. [Raw observations]({doc['evidence']}).",""]
    for field in ("requirement","applicability","procedure","seed","oracle","acceptance","limits"):
        lines += [doc["policy"][field],""]
    lines += ["One fresh server per window. All totals exclude pilots. A group counts as late "
              "when its independent post-final count reaches the next release or later. "
              "Each window has 512 pairs. The ranges show the median, minimum and maximum of "
              "ten window statistics. Jitter is the difference between scheduled p99 and p50. "
              "Timed service requires valid atomic replies and no late groups.","",
              "| Server | Atomic | Timed service | Effects | M clear | Late / 5120 | Late by first stamp including previous pair | Scheduled p99 ms | Worst ms | Jitter ms | PUT/s |",
              "|---|---|---|---:|---:|---:|---:|---|---:|---|---|"]
    def band(values,k=1):
        mid,lo,hi = values
        return f"{mid/k:.3f} [{lo/k:.3f}, {hi/k:.3f}]"
    for r in doc["results"]:
        n = r["actor"]
        label = "libcoap 4.3.5" if n=="libcoap" else n+" "+doc["versions"][n]
        lines.append(f"| {label} | {r['atomic']} | {r['timing']} | {r['confirmed']} | "
                     f"{r['m_clear']} | {r['misses']} | {r['late_start']} | {band(r['p99'],1e6)} | "
                     f"{r['maximum']/1e6:.3f} | {band(r['jitter'],1e6)} | {band(r['per_s'])} |")
    lines += ["","### Where the deadline was reached","",
              "Retrospective timing breakdown. Count each missed pair once from left to right. "
              "The preceding pair can finish at or beyond the current deadline. Next check the "
              "two timestamps just before the socket calls. If both are early, compare the interval "
              "from the first stamp through counter verification with that pair's scheduled slot. "
              "Deadlines use successive integer releases at 97 Hz. Equality counts as late. "
              "The longest streak resets each window and shows median [min, max]. "
              "These times include the driver and cannot assign blame or change a verdict.","",
              "| Server | Previous pair | First stamp | Second stamp | Both early, full slot or longer | Both early, shorter | Longest streak |",
              "|---|---:|---:|---:|---:|---:|---|"]
    for r in doc["results"]:
        values = " | ".join(str(r["trace"][k]) for k in CROSSINGS)
        mid,lo,hi = r["longest"]
        lines.append(f"| {r['actor']} | {values} | {mid:g} [{lo}, {hi}] |")
    lines += ["","### Dispatch and process memory","",
              "Send-to-counter includes both sockets and verification after the first send "
              "timestamp. It excludes earlier backlog. The scheduled deadline remains unchanged. "
              "Private change is the worker process at the end minus its reading before the initial "
              "GET. These observations cannot establish a leak or retained-body equivalence.","",
              "| Server | Send-to-counter p99 ms | Worker private change KiB |",
              "|---|---|---|"]
    for r in doc["results"]:
        lines.append(f"| {r['actor']} | {band(r['sent_p99'],1e6)} | {band(r['private_change'],1024)} |")
    lines += ["","### Endpoint costs","",
              "The timing driver includes verification. All CPU figures include the counter probes. "
              "A measured zero is unresolved. Private bytes at end and peak working set overlap. "
              "The baseline capacity, memory and full qualification gates remain open.","",
              "| Server | Process | Windows at floor / 10 | CPU µs / PUT | Cycles / PUT | Private KiB | Peak working KiB |",
              "|---|---|---:|---|---|---|---|"]
    for r in doc["results"]:
        for role in PROCESSES:
            a = r[role]
            lines.append(f"| {r['actor']} | {role} | {a['at_floor']} | {band(a['cpu_us'])} | "
                         f"{band(a['cycles'])} | {band(a['private'],1024)} | {band(a['peak'],1024)} |")
    lines += ["","### Paired observations","",
              "Each of the ten differences subtracts the named peer from Coaptic in the same "
              "rotation and half. The largest gap is the maximum absolute difference within "
              "a rotation between identical images of either implementation. Time is in ns "
              "per confirmed PUT. Cycles remain cycles. Losing and ineligible pairs stay visible.","",
              "| Peer | Server CPU comparison | Process | Counter | Median [min, max] | Lower / higher | Largest gap | Beyond gap / 10 |",
              "|---|---|---|---|---|---|---:|---:|"]
    for c in doc["comparisons"]:
        for t in c["controls"]:
            lines.append(f"| {c['peer']} | {c['server_time']} | {t['process']} | {t['metric']} | "
                         f"{band(t['margin'])} | {t['lower']} / {t['higher']} | "
                         f"{t['gap']/(2*N):.3f} | {t['beyond']} |")
    lines += ["","### Every five-server window","",
              "Each evidence pointer indexes the uncompressed JSON. An idle reading spans "
              "the measured idle interval before the active window. The Python launcher is "
              "outside the worker cost. Its active and idle counters are retained separately.","",
              "| ID | Server | Round | Phase | Effects | Late | p50 / p99 ms | Server / driver µs per PUT | Server / driver idle ms | Launcher active ms |",
              "|---|---|---:|---|---:|---:|---|---|---|---:|"]
    for w in doc["windows"]:
        def both(key,scale):
            return " / ".join(f"{w[role][key]/scale:.3f}" for role in PROCESSES)
        extra = f"{w['launcher']['cpu_ns']/1e6:.3f}" if "launcher" in w else "—"
        lines.append(f"| [{w['index']}]({w['evidence']}) | {w['actor']} | {w['round']} | {w['arm']} | "
                     f"{w['verified']} | {w['misses']} | {w['p50']/1e6:.3f} / {w['p99']/1e6:.3f} | "
                     f"{both('us_per_upload',1)} | {both('idle_ns',1e6)} | {extra} |")
    return "\n".join(lines)+"\n"
