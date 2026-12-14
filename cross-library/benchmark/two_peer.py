"""Two independent native clients on one loopback CoAP server. No security context."""
from base64 import b64encode, b64decode
from contextlib import ExitStack
from datetime import datetime, timezone
from hashlib import sha256
import gzip
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
import time

import benchmark
from replay import require
import secure_campaign as base
import secure_wire
import wire

native = base.native
grade = base.grade
LOOP = "127.0.0.1"
CLIENTS = ("left", "right")
ROLES = ("server", *CLIENTS)
RATE = 200
PERIOD = 5_000_000
CONTROL_OPS = 4
CONTROL_WARM = 2
OPS = 3200
WARM = 32
now = time.perf_counter_ns


ADDITIONAL = ("go-coap", "coap-rs", "aiocoap")


def arguments(kind, port, size, paths):
    if kind == base.C:
        return [LOOP, str(port), str(size), "--fixture-etag"]
    if kind == "go-coap":
        return ["server", "coap", LOOP, str(port), str(size), "unused"]
    if kind == "coap-rs":
        return [kind, LOOP, str(port), str(size)]
    if kind == "aiocoap":
        packages = paths["go-coap"].parents[1]/"existing-285/env/Lib/site-packages"
        prefix = packages.parents[3]/("native-five-no-cache-"+str(port))
        require(not prefix.exists(), "unexpected bytecode cache")
        return ["-I", "-S", "-B", "-X", "pycache_prefix="+str(prefix),
                str(base.HERE/"shared_aiocoap.py"),str(packages),str(port),str(size)]
    require(kind==base.RUST,"unknown server")
    return [kind, LOOP, str(port), str(size), "1472"]


def start(stack, out, spec, paths, via):
    kind, size = spec["server"], spec["size"]
    log = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="native-duo-")))/"server.log"
    output = stack.enter_context(log.open("wb"))
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as reserve:
        reserve.bind((LOOP, 0))
        port = reserve.getsockname()[1]
    args = arguments(kind,port,size,paths)
    server = stack.enter_context(subprocess.Popen([str(paths[kind]), *args],
                                 stdin=subprocess.DEVNULL, stdout=output, stderr=output))
    stack.callback(benchmark.stop, server)
    native.wait_udp_owner(server, port)
    out["ledger"] = native.server_resources(log, kind, deadline=time.monotonic()+5, server=server,
                            size=size, security="unprotected", exchange="piggyback")
    out["port"] = port
    out["bound"] = now()
    workers = {"server": server}
    relays = {}
    ops, warm = (CONTROL_OPS, CONTROL_WARM) if via else (OPS, WARM)
    for side in CLIENTS:
        target = port
        if via:
            sock = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            sock.bind((LOOP, 0))
            sock.settimeout(1)
            relays[side] = sock
            target = sock.getsockname()[1]
        cmd = [str(paths["client"]), str(target), str(size), str(ops), str(warm), "1000",
               "spin", "unprotected", "--peer-bootstrap", "--rate", str(RATE),
               "--concurrency", "1", "--message-type", "con", "--cpu-gated"]
        child = stack.enter_context(subprocess.Popen(cmd, stdin=subprocess.PIPE,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True))
        stack.callback(benchmark.stop, child)
        workers[side] = child
    out["destinations"] = {side: relays[side].getsockname()[1] if via else port for side in CLIENTS}
    return workers, relays


def bind(workers, paths, out):
    result = {}
    for name, child in workers.items():
        exe = paths[out["spec"]["server"] if name == "server" else "client"]
        process = native.psutil.Process(child.pid)
        result[name] = base.identify_process(process, exe)
        if name in CLIENTS:
            require(process.cmdline()[1] == str(out["destinations"][name]), "wrong target")
        elif "go-coap" in paths:
            spec = out["spec"]
            kind = spec["server"]
            expected = arguments(kind,out["port"],spec["size"],paths)
            require(process.cmdline()[1:]==expected and not process.children(),"different server command")
            result[name]["mode"] = kind
    return result


def forward(relays, out, count):
    # Hold both requests until they coexist. Do not route measured traffic this way.
    clients = out.setdefault("origins", {})
    for _ in range(count):
        for sender in ("client", "server"):
            pair = []
            for side in CLIENTS:
                raw, addr = relays[side].recvfrom(1473)
                at = now()
                if sender == "client":
                    clients.setdefault(side, addr[1])
                ports = (clients[side], out["port"])
                src, dst = ports if sender == "client" else ports[::-1]
                require(addr == (LOOP, src) and 4 <= len(raw) <= 1472, "unexpected UDP sender")
                pair.append((side, raw, at, src, dst))
            for side, raw, at, src, dst in pair:
                sock = relays[side]
                require(sock.sendto(raw, (LOOP, dst)) == len(raw), "partial forward")
                out["events"].append(dict(side=side, src=src, dst=dst, via=sock.getsockname()[1],
                                          received=at, sent=now(), wire=b64encode(raw).decode("ascii"),
                                          forwarded_sha256=sha256(raw).hexdigest()))


def sample(paths, spec, via, out):
    out.update(spec=spec, start=now(), events=[], report={})
    with ExitStack() as stack:
        workers, relays = start(stack, out, spec, paths, via)
        blocks = (spec["size"]+1023)//1024
        if via:
            forward(relays, out, (1+CONTROL_WARM)*blocks)
        for side in CLIENTS:
            require(native.control_line(workers[side].stderr, 10) == "ready", side+" failed at warmup")
        out["ready"] = now()
        out["bindings"] = bind(workers, paths, out)
        if not via:
            cycles = native.windows_cycle_reader()
            def observe():
                return {k: dict(process_cycles=cycles(p.pid), **native.snapshot(native.psutil.Process(p.pid)))
                        for k,p in workers.items()}
            out["idle"] = dict(before=observe())
            out["idle"]["start"] = now()
            time.sleep(1)
            out["before"] = observe()
        order = CLIENTS if spec["slot"]%2 == 0 else CLIENTS[::-1]
        out["run"] = now()
        out["sent"] = {}
        for side in order:
            out["sent"][side] = now()
            secure_wire.gate(workers[side], "run")
        out["released"] = now()
        if via:
            forward(relays, out, CONTROL_OPS*blocks)
        out["received"] = {}
        for side in order:
            require(native.control_line(workers[side].stderr, 32) == "measured", side+" failed before report")
            out["received"][side] = now()
        out["measured"] = now()
        if not via:
            out["after"] = observe()
            out["sampled"] = now()
            out["idle"]["elapsed_ns"] = out["run"] - out["idle"]["start"]
        require(out["bindings"] == bind(workers, paths, out), "endpoint changed")
        for side in order:
            child = workers[side]
            secure_wire.gate(child, "report")
            line = native.control_line(child.stdout, 5, 1<<20)
            out["report"][side] = json.loads(line, object_pairs_hook=native.unique_startup_fields)
            secure_wire.gate(child, "exit")
            require(child.wait(timeout=5) == 0 and not child.stdout.read(1) and
                    not child.stderr.read(1), "bad exit or extra output")
        for sock in relays.values():
            secure_wire.quiet(sock, 10_000_000)
        require(workers["server"].poll() is None, "server exited")
    out["end"] = now()
    return out


def route_packet(record, item, side, reply):
    raw = b64decode(item["wire"], validate=True)
    src, dst = record["origins"][side], record["port"]
    require(4 <= len(raw) <= 1472 and item["side"] == side and
            item["forwarded_sha256"] == sha256(raw).hexdigest() and
            item["via"] == record["destinations"][side] and
            (item["src"], item["dst"]) == ((dst,src) if reply else (src,dst)), "wire route")
    return wire.decode(raw)


def witness(row):
    """Replay the independently recorded request/reply pairs before accepting timing."""
    spec = row["spec"]
    size = spec["size"]
    blocks = (size+1023)//1024
    expected = (CONTROL_OPS+CONTROL_WARM+1)*blocks
    require(len(row["events"]) == 4*expected, "incomplete packet evidence")
    last = row["bound"]
    mids = {side: set() for side in CLIENTS}
    tokens = {side: set() for side in CLIENTS}
    active = {}
    for i in range(expected):
        phase = i < (1+CONTROL_WARM)*blocks
        block = i % blocks
        request, response = (row["events"][4*i+k:4*i+k+2] for k in (0,2))
        for pair in (request, response):
            times = [e[k] for k in ("received","sent") for e in pair]
            require(all(type(t) is int for t in times) and
                    (row["bound"] if phase else row["released"]) <= last <= times[0] and
                    times == sorted(times) and times[-1] <= (row["ready"] if phase else row["measured"]),
                    "two requests must arrive before either is forwarded")
            last = times[-1]
        if i+1 == (1+CONTROL_WARM)*blocks:
            last = row["released"]
        for side, q, a in zip(CLIENTS,request,response,strict=True):
            req = route_packet(row,q,side,False)
            res = route_packet(row,a,side,True)
            if block == 0:
                require(len(req.token)==8 and req.token not in tokens[side],"reused native token")
                tokens[side].add(req.token)
                active[side] = req.token,q["received"]
                if not phase:
                    index = i//blocks - 1 - CONTROL_WARM
                    require(q["received"]>=row["sent"][side]+index*PERIOD,"early scheduled read")
            token,first = active[side]
            require(req.token==token and a["sent"]-first<10**9,"native token or wire deadline")
            options = [(11,b"bench")]
            if block:
                options.append((23,bytes([(block<<4)|6])))
            require((req.type,req.code,req.options,req.body) == (wire.CON,1,options,b"")
                    and req.mid not in mids[side] and req.token, "GET, request Block2 or MID reuse")
            mids[side].add(req.mid)
            fields = [(4,b"fixture"),(12,b"*")]
            if blocks>1:
                fields.append((23,bytes([(block<<4)|(8 if block+1<blocks else 0)|6])))
                if spec["server"] in (base.C,"go-coap"):
                    fields.append((28,size.to_bytes(2,"big")))
            require((res.type,res.code,res.mid,res.token) == (wire.ACK,69,req.mid,req.token) and
                    res.options == fields and res.body == secure_wire.body(size,block),
                    "piggyback response, ETag, Block2, Size2 or body")
    return len(row["events"])


def endpoint_work(r, spec, ops, warm):
    size = spec["size"]
    grade.shape(r,"""bootstrap_echo_retries long_window paced_span_limit_seconds operation_deadline_ms
        outbound_datagram_limit minimum_planned_datagrams schema bytes requested_operations attempted
        completed failed unattempted failure concurrency message_type peak_pending cancelled_inflight
        pending_call_metadata_bytes rx_body_slots total_sent_datagrams warmup elapsed_ns
        scheduled_rate_ops_per_second achieved_ops_per_second scheduled_dispatch_span_ns
        pacing_late_operations pacing_missed_period_operations pacing_total_lateness_ns
        pacing_max_lateness_ns pacing_dropped_operations pacing_semantics received_datagrams
        sent_datagrams latencies_ns dispatch_indices start_delays_ns core_heap_limit_bytes
        app_inline_bytes verification_heap_bytes timing_heap_bytes udp_scratch_bytes policy
        security measurement readability_waits readability_timeouts""")
    native.validate_report(r,size,ops,"spin","unprotected",RATE)
    grade.fields(r,long_window=False,paced_span_limit_seconds=120,outbound_datagram_limit=60000,
                 pending_call_metadata_bytes=352,readability_waits=0,readability_timeouts=0,
                 pacing_semantics="absolute operation-start deadlines; bounded outstanding Calls; late "
                    "starts catch up without dropping; elapsed includes pacing; latencies exclude pacing",
                 measurement="Coaptic client diagnostic; complete body verification under selected security; "
                    "setup excluded; no durable recovery; heap request excludes allocator overhead; "
                    "App inline includes UDP scratch")
    grade.controls.validate_client_storage(r)
    if spec["server"] in ADDITIONAL:
        require(size in (64,4096), "unqualified payload")
        packets = ops*((size+1023)//1024)
    else:
        packets = native.matched_packets(spec["server"],"unprotected","piggyback",size,ops,warm,
                                         concurrency=1,message_type="con",profile="host-control")
    planned = (ops+warm+1)*((size+1023)//1024)
    grade.fields(r, sent_datagrams=packets,received_datagrams=packets,operation_deadline_ms=1000,
                 total_sent_datagrams=planned,minimum_planned_datagrams=planned,bootstrap_echo_retries=0,
                 warmup=warm,dispatch_indices=list(range(ops)),timing_heap_bytes=24*ops,
                 verification_heap_bytes=2*size,pacing_dropped_operations=0)
    scheduled = native.paired_completions(r,RATE,1,False)
    service = r["latencies_ns"]
    delays = r["start_delays_ns"]
    require((ops-1)*PERIOD+scheduled[-1] <= r["elapsed_ns"] and
            all(0 < t < 10**9 for t in service) and
            all(t <= PERIOD+delays[i+1] for i,t in enumerate(scheduled[:-1])),
            "overlapping single-client calls or operation timeout")
    p50,p99,peak = grade.summary(scheduled)
    late = sum(t>=PERIOD for t in scheduled)
    starts = sum(d>=PERIOD for d in delays)
    ok = (abs(r["elapsed_ns"]-ops*PERIOD)*100 <= ops*PERIOD and peak<10**9 and
          max(late,starts)*100 < ops)
    return dict(completed=ops,bytes=size*ops,late=late,missed_starts=starts,timing=ok,
                scheduled_p99_ns=p99,scheduled_max_ns=peak,jitter_ns=p99-p50,
                service_p99_ns=grade.summary(service)[1],elapsed_ns=r["elapsed_ns"])


def overlap(row):
    # Each native origin lies between the run write and observed end minus elapsed.
    intervals = []
    for side in CLIENTS:
        duration = row["report"][side]["elapsed_ns"]
        lo, hi = row["sent"][side], row["received"][side]-duration
        require(lo<=hi,"client duration outside gates")
        intervals.append((lo,hi,duration))
    latest = max(hi for _,hi,_ in intervals)
    earliest_end = min(lo+elapsed for lo,_,elapsed in intervals)
    return max(0,earliest_end-latest)


def check(row, spec, via, owners, history, *, images=None):
    require(grade.same(row["spec"],spec), "different window")
    kind = spec["server"]
    if images is None:
        images = base.METADATA.binaries
        require(kind in (base.RUST,base.C),"unexpected original server")
    else:
        require(row["bindings"]["server"]["mode"]==kind,"mismatched executable mode")
    if kind in ADDITIONAL:
        require(row["ledger"] is None,"invented server storage ledger")
    elif kind==base.C:
        native.validate_c_handler(row["ledger"],kind,spec["size"],"unprotected","piggyback")
    else:
        grade.controls.validate_server_storage(row["ledger"],kind)
        grade.fields(row["ledger"],response_exchange="piggyback")
    ports = set()
    for role in ROLES:
        p = row["bindings"][role]
        require(p["image"]==images[kind if role=="server" else "client"] and
                p["owner"] not in owners and re.fullmatch("[0-9a-f]{64}",p["owner"]) and
                type(p["port"]) is int and 0<p["port"]<65536 and p["port"] not in ports,"process owner")
        ports.add(p["port"])
        owners.add(p["owner"])
    require(row["bindings"]["server"]["port"]==row["port"] and set(row["bindings"])==set(ROLES)
            and all(set(row[k])==set(CLIENTS) for k in ("sent","received","report","destinations")),
            "server port or client set")
    order = CLIENTS if spec["slot"]%2==0 else CLIENTS[::-1]
    marks = [row[k] for k in ("start","bound","ready","run")]
    marks += [row["sent"][k] for k in order]+[row["released"]]+[row["received"][k] for k in order]
    marks += [row["measured"],row["end"]]
    require(all(type(t) is int and t>0 for t in marks) and marks==sorted(marks)
            and marks[-1]-marks[0]<=90*10**9,"window time or launch order")
    ops,warm = (CONTROL_OPS,CONTROL_WARM) if via else (OPS,WARM)
    results = {}
    for side in CLIENTS:
        r = row["report"][side]
        results[side] = endpoint_work(r,spec,ops,warm)
        digest = sha256(base.encoded([r["start_delays_ns"],r["latencies_ns"]])).digest()
        require(digest not in history,"reused timing samples")
        history.add(digest)
    floor = overlap(row)
    if via:
        require(all(type(p) is int and 0<p<65536 for p in row["destinations"].values()) and
                len(ports.union(row["destinations"].values()))==5 and
                all(row["origins"][k]==row["bindings"][k]["port"] for k in CLIENTS),
                "wrong relay or port")
        return dict(packets=witness(row),operations=2*ops)
    require(not row["events"] and "origins" not in row and
            all(v==row["port"] for v in row["destinations"].values()),"timed relay")
    span = row["measured"]-row["run"]
    require(row["ready"]<row["idle"]["start"]<=row["run"]-10**9 and
            row["idle"]["elapsed_ns"]==row["run"]-row["idle"]["start"] and
            row["measured"]<=row["sampled"]<=row["end"] and
            row["idle"]["elapsed_ns"]<=2*10**9,"idle or sampled interval")
    ledger = dict(row,resource_window_ns=row["sampled"]-row["run"],
                  phase_durations_seconds=dict(total=(row["end"]-row["start"])/1e9))
    costs = {}
    for name in ROLES:
        for k in ("cpu_user_seconds","cpu_system_seconds"):
            require(row["idle"]["before"][name][k]<=row["before"][name][k]<=row["after"][name][k],
                    "process time regression")
        # Go may use all 16 logical processors of this pinned host. The
        # coap-rs runtime has two workers plus the main task on its caller.
        processors = {"go-coap":16,"coap-rs":3}.get(kind,1) if name=="server" else 1
        cost = grade.endpoint(ledger,name,ops*(2 if name=="server" else 1),processors=processors)
        require(cost["cpu_ns"]<=processors*ledger["resource_window_ns"]+2*grade.TICK,"implausible CPU")
        require(cost["idle_cpu_ns"]<=processors*row["idle"]["elapsed_ns"]+2*grade.TICK,"implausible idle CPU")
        high = 0
        for snapshot in (row["idle"]["before"],row["before"],row["after"]):
            memory = snapshot[name]["memory"]
            require(0<memory["rss"]<=memory["peak_wset"] and memory["private"]>0
                    and memory["peak_wset"]>=high,"invalid or regressing process memory")
            high = memory["peak_wset"]
        costs[name] = cost
    require(set(row["before"])==set(row["after"])==set(row["idle"]["before"])==set(ROLES),
            "process set")
    eligible = (floor*100>=ops*PERIOD*99 and span*100<=ops*PERIOD*101 and
                ledger["resource_window_ns"]*100<=ops*PERIOD*101 and all(x["timing"] for x in results.values()))
    return dict(clients=results,completed=2*ops,late=sum(v["late"] for v in results.values()),
                timing=eligible,overlap_floor_ns=floor,wall_ns=span,useful_hz=2*ops*10**9/span,
                cpu_floor=all(c["ticks"]>=grade.FLOOR for c in costs.values()),costs=costs)


POLICY = dict(
    case="HOST-TWO-C1-200", schema="native-pair/1",
    reference=["7252#section-4.7","7252#section-5.2.1","7252#section-5.3","7959#section-2.4"],
    scope="Windows IPv4 UDP loopback. One unprotected server and two copies of the same "
          "native client on distinct ports. CON GET /bench, one outstanding per client, "
          "piggybacked 2.05, octet-stream, ETag fixture. 64 B or four 1 KiB Block2 fragments.",
    procedure="Four separate wire controls before 32 direct windows. Two bootstrap GETs per "
              "window, one per process. Each client warms up with 32 GETs, waits through one "
              "idle second and offers 3,200 reads at 200/s. Service includes body verification. "
              "Alternate gate order. Rotate identical server binaries A/C and B/D per size.",
    expected="Every read must complete correctly within the 1 s client timeout. No extra "
             "datagrams. Keep incomplete attempts and veto ranking. A wire control failure stops acquisition.",
    timing="Each client separately needs fewer than 1% starts and completions at least 5 ms "
           "late, maximum scheduled time below 1 s and elapsed time within 1% of 16 s. "
           "Require at least 15.84 s conservative common overlap. Host and CPU spans at most 16.16 s.",
    cpu="At least 20 ticks on every process in every window. Compare paired same-size mean "
        "server CPU per verified GET. All four rotations must clear the largest same-binary "
        "repeat gap and two process ticks per window in one direction, with cycle agreement.",
    limits="Whole processes. Different cache and body retention. Stock C adds Size2 on Block2. "
           "Setup and warmup share a gate. Loopback only. A common time interval does not "
           "prove simultaneous transfers or retained bodies. No ranking across payloads, "
           "client implementations or memory guarantees. No security or qualification credit.",
    orders=list(base.ORDERS), arms=base.KINDS, rate=RATE, ops=OPS, warmup=WARM, idle_seconds=1,
    min_cpu_ticks=20, tick_ns=15_625_000, idle_max_seconds=2, timeout_ms=1000,
    clocks="Earliest client origin immediately before its run signal, latest at observed "
           "measured gate less elapsed. No simultaneous call or clock synchronization claim.",
    period_ns=PERIOD, schedule="Fixed order, no seed. OS randomness for native identifiers.",
    build=base.METADATA.public_digest, max_bytes=8*1024*1024,
    max_seconds=1250, max_window_seconds=90, wire_ops=CONTROL_OPS, wire_warmup=CONTROL_WARM)

CHECKOUT = "4356ddbed5263831e236f309ae16769eb4dffbb5"


def plan():
    controls = [dict(slot=2*i+j,size=size,server=kind)
                for i,kind in enumerate((base.RUST,base.C)) for j,size in enumerate((64,4096))]
    return controls+base.schedule(False)


def identity(stage):
    paths,build = base.tool_inputs(stage,base.METADATA)
    core = base.ROOT/"coaptic"
    refs = {role:native.source_identity(path) for role,path in (("core",core),("suite",base.ROOT))}
    require(not any(r["status"] for r in refs.values()) and refs["core"]["revision"]==CHECKOUT and
            base.dev.git(core,"diff","--name-only",base.METADATA.core,CHECKOUT)=="PLAN.md",
            "different deployed sources")
    files = [Path(__file__),base.HERE/"wire.py",base.HERE/"secure_wire.py",base.HERE/"benchmark.py"]
    sources = dict(base.source())
    sources.update({p.relative_to(base.ROOT).as_posix():sha256(p.read_bytes().replace(b"\r\n",b"\n")).hexdigest()
                    for p in files})
    return paths,dict(build=build,checkouts=refs,sources=sources)


def capture(stage, out, *, policy=POLICY, identify=identity, schedule=plan, controls=4):
    require(sys.platform=="win32" and not out.is_relative_to(base.ROOT),"private Windows stage only")
    require(grade.FLOOR==policy["min_cpu_ticks"] and grade.TICK==policy["tick_ns"], "CPU policy")
    paths, info = identify(stage)
    out.mkdir()
    used = 0
    def write(name, data):
        nonlocal used
        used += len(data)
        require(used<=policy["max_bytes"],"acquisition budget")
        base.save(out/name, data)
        return sha256(data).hexdigest()

    owners, history = set(),set()
    strategy = dict(policy=policy,inputs=info,schedule=schedule(),started=datetime.now(timezone.utc).isoformat())
    manifest = dict(plan=write("plan.json",base.encoded(strategy)),receipts=[],start=now())
    for index, spec in enumerate(strategy["schedule"]):
        via = index < controls
        require(now()-manifest["start"] < (policy["max_seconds"]-90)*10**9,"campaign deadline")
        row = {}
        try:
            sample(paths,spec,via,row)
            summary = check(row,spec,via,owners,history,images=info.get("images"))
        except Exception as exc:
            row["incomplete"] = dict(error=type(exc).__name__,reason=str(exc)[:400],at=now())
            summary = None
        packed = gzip.compress(base.encoded(row),mtime=0)
        digest = write(f"{index:02}.json.gz",packed)
        manifest["receipts"].append(dict(index=index,sha256=digest,summary=summary))
        if summary is None:
            print(index,"INCOMPLETE",row["incomplete"]["error"],flush=True)
            if via:
                break
        else:
            print(index,spec["server"],spec["size"],summary.get("packets",summary.get("completed")),
                  summary.get("late"),summary.get("timing"),flush=True)
    manifest["end"] = now()
    require(identify(stage)[1]==info,"sources changed during acquisition")
    print("Campaign",write("campaign.json",base.encoded(manifest)),flush=True)
    if any(r["summary"] is None for r in manifest["receipts"]):
        raise SystemExit(3)


if __name__=="__main__":
    if len(sys.argv)!=3:
        raise SystemExit("usage: two_peer.py PREPARED_STAGE NEW_PRIVATE_OUTPUT")
    capture(Path(sys.argv[1]).resolve(strict=True),Path(sys.argv[2]).resolve())
