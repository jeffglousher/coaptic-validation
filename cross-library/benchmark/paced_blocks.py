"""Longer paired Block2 windows on the retained Windows server executables."""
from argparse import ArgumentParser
from contextlib import ExitStack
from datetime import datetime, timezone
from hashlib import sha256
import gzip
import json
from pathlib import Path
import platform
import select
import sys
import time

import psutil
from audit_release import load_archive
import audit_five
import benchmark as b
import five
from replay import require
import wire

ARMS = ("coaptic","go-coap","baseline","aiocoap","repeat","libcoap","coap-rs")
N = 512
STEP = 7_812_500
WARM = 8
CLOCK = 1_000_000_000
POLICY = dict(id="WIN-BLOCK2-2X128", case="P-BLOCK2", rfc="7959#section-2.4",
              topology="Windows IPv4 loopback UDP. Two independent client sockets. Unprotected origin.",
              procedure="Seven rotations of seven processes. 500 ms idle, eight warm-up groups, "
                        "512 paced groups of two 1024-byte GETs at 128 groups/s. Lockstep 64-byte blocks.",
              expected="Exact body, stable validator, ACK correlation, no trailing data. 200 ms hard "
                       "timeout per group. Flag each verification at or after next scheduled group.",
              budget="20 process CPU ticks per active window minimum. Require all rotations. "
                     "Identical EXE control defines observed noise. Ranges crossing zero inconclusive.",
              limits="NSTART one per socket. Barriers limit pressure. No setup or client library ranking. "
                     "Driver includes verification and logging. Memory is sampled private bytes and peak "
                     "working set, not matched transfer memory. No service-equivalence inference.",
              oracle="paced_blocks.replay", step_ns=STEP, groups=N, warmup=WARM, rounds=len(ARMS),
              idle_ns=500_000_000, group_timeout_ns=200_000_000, cpu_floor_ticks=20)


def order():
    return [[r,ARMS[(r*3+i)%len(ARMS)]] for r in range(len(ARMS)) for i in range(len(ARMS))]


def identities(base):
    old = base["five_server"]["inputs"]["hashes"]
    current = base["udp_features"]["hashes"]["candidate"]
    return dict(old,coaptic=current,repeat=current,baseline=old["coaptic"])


PHASE_STEP = round(CLOCK / 127)
PHASE = dict(POLICY, id="WIN-BLOCK2-2X127", step_ns=PHASE_STEP,
             procedure=POLICY["procedure"].replace("128 groups/s", "127 groups/s") +
             " Token is MID XOR 0xa5a5. Separates the two ACK fields and walks CPU clock phases.",
             budget=POLICY["budget"]+" Diagnostic only even above floor. Never pool 127 and 128 Hz.")


def sources(archived=False):
    files = [__file__,five.__file__,b.__file__,wire.__file__,audit_five.__file__]
    if not archived:
        import native_diagnostic
        import soak_audit
        files.extend([native_diagnostic.__file__, soak_audit.__file__])
    return {p.name: sha256(p.read_bytes().replace(b"\r\n",b"\n")).hexdigest()
            for p in map(Path,files)}


def exercise(sockets, peer, group, base, trace):
    clock = time.perf_counter_ns
    deadline = clock()+PHASE["group_timeout_ns"]
    prior = [None, None]
    for block in range(16):
        waiting = {}
        for lane, sock in enumerate(sockets):
            packet = five.packet("P-BLOCK2",group,lane,block)
            token = (int.from_bytes(packet[2:4],"big") ^ 0xa5a5).to_bytes(2,"big")
            request = packet[:4]+token+packet[6:]
            stamp = clock()-base
            require(sock.sendto(request,peer) == len(request), "short send")
            waiting[sock] = lane,request,stamp
        while waiting:
            ready = select.select(list(waiting),[],[],max(0,deadline-clock())/CLOCK)[0]
            require(ready, "timeout")
            for sock in ready:
                lane,sent,stamp = waiting.pop(sock)
                reply,addr = sock.recvfrom(1473)
                require(addr == peer and len(reply)<=1472, "wrong peer or length")
                prior[lane] = five.check("P-BLOCK2",sent,reply,block,prior[lane])
                trace.append([lane,stamp,clock()-base,reply.hex()])
    require(clock()<=deadline,"group overrun")


def checked_trace(trace, group):
    """Validate both fields independently, then adapt to the historical body oracle."""
    result = []
    for i, (lane, start, end, encoded) in enumerate(trace):
        packet = bytes.fromhex(encoded)
        mid = group*64 + lane*16 + i//2 + 1
        require(len(packet)>=6 and packet.hex()==encoded and packet[2:4]==mid.to_bytes(2,"big")
                and packet[4:6]==(65535-(mid ^ 0x5a5a)).to_bytes(2,"big"), "wrong MID or token")
        result.append([lane,start,end,(packet[:4]+packet[2:4]+packet[6:]).hex()])
    return result


def execute(cmd, reader, row):
    with b.server(cmd, {}, include_pid=True) as (port,pid), ExitStack() as stack:
        sockets = [stack.enter_context(b.datagram_socket()) for _ in range(2)]
        procs = {"server": psutil.Process(pid), "driver": psutil.Process()}
        def snap():
            out = {}
            for role,p in procs.items():
                cpu,mem = p.cpu_times(),p.memory_info()
                out[role] = [cpu.user+cpu.system,reader(p.pid),mem.private,mem.peak_wset]
            return out
        row.update(server_port=port,ports=[s.getsockname()[1] for s in sockets],
                   idle_start=snap(),warm=[],groups=[])
        clock = time.perf_counter_ns
        start = clock()
        time.sleep(POLICY["idle_ns"]/CLOCK)
        row.update(idle_ns=clock()-start,idle_end=snap())
        for group in range(WARM):
            row["warm"].append([])
            exercise(sockets,(b.LOOPBACK,port),group,start,row["warm"][-1])
        row.update(before=snap())
        base = clock()
        for group in range(N):
            while (left:=base+group*PHASE_STEP-clock()) > 0:
                time.sleep(left/CLOCK)
            row["groups"].append([])
            exercise(sockets,(b.LOOPBACK,port),group+WARM,base,row["groups"][-1])
        while (left:=base+N*PHASE_STEP-clock()) > 0:
            time.sleep(left/CLOCK)
        row.update(elapsed_ns=clock()-base,after=snap())
        require(not select.select(sockets,[],[],0)[0] and procs["server"].is_running(), "trailing data or dead server")
        row["status"]="complete"


def quantiles_us(times):
    return [audit_five.pct(times, p) / 1000 for p in (50, 99)]


def grade(row, cpus, archived=False):
    step = STEP if archived else PHASE_STEP
    require(row["status"]=="complete" and "error" not in row and len(row["warm"])==WARM and len(row["groups"])==N,
            "partial window")
    ports = [row["server_port"],*row["ports"]]
    require(len(ports)==len(set(ports))==3 and all(type(p) is int and 0<p<65536 for p in ports), "ports")
    require(type(row["idle_ns"]) is type(row["elapsed_ns"]) is int and
            POLICY["idle_ns"] <= row["idle_ns"] <= POLICY["idle_ns"]+100_000_000 and
            row["elapsed_ns"] >= N*step, "wrong window length")
    previous = row["idle_ns"]
    for i, trace in enumerate(row["warm"]):
        if not archived:
            trace = checked_trace(trace,i)
        *_,previous = audit_five.group(trace,"P-BLOCK2",2,i,0,previous)
    previous = late = missed = 0
    latencies, service, slip = [], [], []
    for i, trace in enumerate(row["groups"]):
        target = i*step
        if not archived:
            trace = checked_trace(trace,i+WARM)
        first,last,_,previous = audit_five.group(trace,"P-BLOCK2",2,i+WARM,target,previous)
        for lane in range(2):
            late += first[lane] >= target+step
            missed += last[lane] >= target+step
            latencies.append(last[lane]-target)
            service.append(last[lane]-first[lane])
            slip.append(first[lane]-target)
    require(previous <= row["elapsed_ns"] <= max(previous,N*step)+100_000_000, "invalid gate duration")
    counters = audit_five.counters(row,cpus)
    p50,p99 = quantiles_us(latencies)
    result = dict(useful=2*N,throughput=2*N*CLOCK/row["elapsed_ns"],p50_us=p50,p99_us=p99,
                  jitter_us=p99-p50,late_starts=late,missed=missed,elapsed_ns=row['elapsed_ns'],
                  dispatch_p99_us=quantiles_us(slip)[1], service_p99_us=quantiles_us(service)[1],
                  beyond_200ms=sum(t >= POLICY['group_timeout_ns'] for t in latencies))
    for role,(cpu,cycles) in counters.items():
        threads = 1 if role=="driver" or row["spec"][1] in ("coaptic","repeat","baseline","libcoap") else cpus
        require(cpu <= threads*row["elapsed_ns"]/CLOCK + 2*audit_five.TICK and
                cycles < threads*row["elapsed_ns"]*10, "impossible process counters")
        idle = row["idle_end"][role][0]-row["idle_start"][role][0]
        result[role] = dict(cpu_us=cpu*1e6/(2*N),ticks=int(cpu/audit_five.TICK),
                            cycles=cycles/(2*N),idle_ticks=int(idle/audit_five.TICK),
                            private=row["after"][role][2],peak=row["after"][role][3])
    return result


ARCHIVE = "2554a7494156f20704be7edf55cf957b459144fb90dc8c9edafe144ec4c8c2fa"


def incomplete(row):
    """Count only the verified prefix of the one archived timed-out window."""
    require(row["spec"] == [4,"go-coap"] and row["status"] == "partial"
            and row["error"] == "ValueError timeout" and len(row["groups"]) == 14
            and len(row["groups"][-1]) == 28 and len(row["warm"]) == WARM
            and "after" not in row, "unknown partial result")
    previous = row["idle_ns"]
    for i, trace in enumerate(row["warm"]):
        *_,previous = audit_five.group(trace,"P-BLOCK2",2,i,0,previous)
    previous = 0
    for i, trace in enumerate(row["groups"][:-1]):
        *_,previous = audit_five.group(trace,"P-BLOCK2",2,i+WARM,i*STEP,previous)
    # The unfinished group gets no credit. Validate its recorded replies too.
    prior = [None, None]
    for i, (lane, start, end, encoded) in enumerate(row["groups"][-1]):
        require(lane in (0,1) and 13*STEP <= start < end and previous <= end, "bad partial timing")
        if i % 2:
            require(lane != row["groups"][-1][i-1][0], "duplicate socket")
        packet = five.packet("P-BLOCK2", 13+WARM, lane, i//2)
        prior[lane] = five.check("P-BLOCK2",packet,bytes.fromhex(encoded),i//2,prior[lane])
        previous = end
    return dict(error=row["error"], useful=26, outstanding_replies_logged=28)


def historical_phase_sources():
    return {"audit_five.py":"d126271e0fea7f41c3023fe74878ff3279d9e953248c5f068a1af0f77c6ec4fe",
            "paced_blocks.py":"dcb3d884758cbc57fba7ee4d6a3dcf1069c3ddb5aa983227ef1b61d68f5b7915",
            "native_diagnostic.py":"a74eb232670033b9bab8fc413abeea34c22452c6b481e2cd0e9fd83c0de9d197"}


def replay(directory,base,archived=False):
    raw = (directory/"manifest.json").read_bytes().replace(b"\r\n", b"\n")
    metadata = json.loads(raw)
    expected = sources(archived)
    if archived:
        require(sha256(raw).hexdigest() == ARCHIVE and metadata["suite"] ==
                "e62c12b67c0507bb75dba3bfd8b4ae6f8ef5749e", "changed campaign")
        expected["paced_blocks.py"] = "ca30b80eb53ec5580fa7417af8dd34a90dde0bdc83823688a660e2d558685f45"
        expected["audit_five.py"] = historical_phase_sources()["audit_five.py"]
    elif metadata["suite"]=="54ab776c007485cc8ffc3ff316576b6235e35ba3":
        require(sha256(raw).hexdigest()=="ea04408d7a077b42b5b3c503ef7055ecccbed50c328bce1767c2cfd6616e90c4",
                "changed phase campaign")
        expected.update(historical_phase_sources())
    require(metadata["core"] == base["udp_features"]["versions"]["core"]
            and metadata["previous"] == base["five_server"]["inputs"]["core"]
            and datetime.fromisoformat(metadata["finished"]).tzinfo == timezone.utc, "unsigned run")
    require(metadata["policy"]==(POLICY if archived else PHASE) and metadata["plan"]==order() and metadata["sources"]==expected
            and metadata["hashes"]==identities(base) and len(metadata["windows"])==len(order()),"profile")
    seen = set()
    for i,spec in enumerate(order()):
        trial=metadata["windows"][i]
        path=directory/f"{i:02d}.json.gz"
        from io import BytesIO
        with path.open("rb") as f:
            blob=f.read(6*1024*1024+1)
        require(len(blob)<=6*1024*1024 and sha256(blob).hexdigest()==trial["digest"],"changed timing evidence")
        with gzip.GzipFile(fileobj=BytesIO(blob)) as stream:
            raw=stream.read(6*1024*1024)
        require(len(raw)<6*1024*1024,"oversize trace")
        row=json.loads(raw)
        require(row["spec"]==spec and row["hash"]==metadata["hashes"][spec[1]],"wrong assignment")
        signature=tuple(e[0][1] for e in row["groups"] if e)
        require(signature not in seen,"copied timing sequence")
        seen.add(signature)
        if row["status"]=="complete":
            corrected = grade(row,metadata["cpus"],archived)
            if archived:
                # e62c12b used fractions in a percent API. Never serve those three fields.
                exclude = {"p50_us", "p99_us", "jitter_us"}
                require(all(corrected[k] == v for k,v in trial["result"].items() if k not in exclude),
                        "changed archived measurement")
            else:
                require(corrected == trial["result"], "changed summary")
            trial["result"] = corrected
        else:
            require(row["status"] == "partial" and trial["result"] == {"error":row["error"]},
                    "concealed failure")
            if archived:
                trial["result"] = incomplete(row)
    return metadata


def capture(directory,stage,native,python,base):
    candidate=stage/"scaled-replay/udp-features/coaptic-udp.exe"
    commands={"coaptic":[candidate],"repeat":[candidate],"baseline":[stage/"five-release/coaptic-udp.exe"],
              "libcoap":[native/"common-libcoap.exe"],"go-coap":[native/"common-coap.exe"],
              "coap-rs":[stage/"five-release/fixed-rs.exe"],"aiocoap":[python,b.PEERS/"aiocoap_peer.py"]}
    hashes=identities(base)
    def check():
        require({k:b.digest(v[0]) for k,v in commands.items()}==hashes and
                b.digest(commands["aiocoap"][1])==base["candidate_common"]["implementations"]["aiocoap"]["bundled_adapter_source_sha256"]
                and b.capture(commands["aiocoap"]+["version"])=="0.4.16", "wrong executables")
    check()
    require(b.git(b.SUITE,"status","--porcelain","--","benchmark/paced_blocks.py")=="",
            "uncommitted runner")
    directory.mkdir(exist_ok=False)
    data = dict(policy=PHASE,plan=order(),sources=sources(),suite=b.git(b.SUITE,"rev-parse","HEAD"),
                cpus=psutil.cpu_count(),python=sys.version,system=platform.platform(),processor=platform.processor(),
                psutil=psutil.__version__,hashes=hashes,windows=[],core=base["udp_features"]["versions"]["core"],
                previous=base["five_server"]["inputs"]["core"])
    reader=five.windows_cycle_reader()
    manifest=directory/"manifest.json"
    manifest.write_text(json.dumps(data,indent=2),encoding="utf-8")
    for i,spec in enumerate(data["plan"]):
        row=dict(spec=spec,hash=hashes[spec[1]],status="partial")
        try:
            execute(commands[spec[1]],reader,row)
        except (ValueError,wire.Mismatch,OSError,b.Blocked,psutil.Error) as exc:
            row["error"]=type(exc).__name__+" "+str(exc)[:120]
        path=directory/f"{i:02d}.json.gz"
        path.write_bytes(gzip.compress(json.dumps(row,separators=(",",":")).encode(),compresslevel=3,mtime=0))
        summary=grade(row,data["cpus"]) if row["status"]=="complete" else {"error":row["error"]}
        data["windows"].append(dict(digest=sha256(path.read_bytes()).hexdigest(),result=summary))
        manifest.write_text(json.dumps(data,indent=2),encoding="utf-8")
        print(i,spec,row["status"],summary.get("missed"),flush=True)
    check()
    require(sources()==data["sources"],"source changed")
    data["finished"]=datetime.now(timezone.utc).isoformat()
    manifest.write_text(json.dumps(data,indent=2),encoding="utf-8")


if __name__=="__main__":
    parser=ArgumentParser(description=__doc__)
    parser.add_argument("directory",type=Path)
    parser.add_argument("--archived",action="store_true")
    parser.add_argument("--capture",type=Path,nargs=3,metavar=("STAGE","NATIVE","PYTHON"))
    args=parser.parse_args()
    base=load_archive()
    if args.capture:
        capture(args.directory,*args.capture,base)
    doc=replay(args.directory,base,args.archived)
    print(len(doc["windows"]),"windows verified")
