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


def sources():
    return {p.name: sha256(p.read_bytes().replace(b"\r\n",b"\n")).hexdigest()
            for p in map(Path,(__file__,five.__file__,b.__file__,wire.__file__,audit_five.__file__))}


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
            five.exercise(sockets,(b.LOOPBACK,port),"P-BLOCK2",group,start,row["warm"][-1])
        row.update(before=snap())
        base = clock()
        for group in range(N):
            while (left:=base+group*STEP-clock()) > 0:
                time.sleep(left/CLOCK)
            row["groups"].append([])
            five.exercise(sockets,(b.LOOPBACK,port),"P-BLOCK2",group+WARM,base,row["groups"][-1])
        while (left:=base+N*STEP-clock()) > 0:
            time.sleep(left/CLOCK)
        row.update(elapsed_ns=clock()-base,after=snap())
        require(not select.select(sockets,[],[],0)[0] and procs["server"].is_running(), "trailing data or dead server")
        row["status"]="complete"


def grade(row, cpus):
    require(row["status"]=="complete" and len(row["warm"])==WARM and len(row["groups"])==N,
            "partial window")
    ports = [row["server_port"],*row["ports"]]
    require(len(ports)==len(set(ports))==3 and all(type(p) is int and 0<p<65536 for p in ports), "ports")
    require(row["idle_ns"]>=POLICY["idle_ns"] and row["elapsed_ns"]>=N*STEP,"short window")
    previous = row["idle_ns"]
    for i, trace in enumerate(row["warm"]):
        *_,previous = audit_five.group(trace,"P-BLOCK2",2,i,0,previous)
    previous = late = missed = 0
    latencies = []
    for i, trace in enumerate(row["groups"]):
        target = i*STEP
        first,last,_,previous = audit_five.group(trace,"P-BLOCK2",2,i+WARM,target,previous)
        for lane in range(2):
            late += first[lane] >= target+STEP
            missed += last[lane] >= target+STEP
            latencies.append(last[lane]-target)
    require(previous<=row["elapsed_ns"], "late samples discarded")
    counters = audit_five.counters(row,cpus)
    p50,p99 = [audit_five.pct(latencies,p)/1000 for p in (.5,.99)]
    result = dict(useful=2*N,throughput=2*N*CLOCK/row["elapsed_ns"],p50_us=p50,p99_us=p99,
                  jitter_us=p99-p50,late_starts=late,missed=missed)
    for role,(cpu,cycles) in counters.items():
        idle = row["idle_end"][role][0]-row["idle_start"][role][0]
        result[role] = dict(cpu_us=cpu*1e6/(2*N),ticks=int(cpu/audit_five.TICK),
                            cycles=cycles/(2*N),idle_ticks=int(idle/audit_five.TICK),
                            private=row["after"][role][2],peak=row["after"][role][3])
    return result


def replay(directory,base):
    metadata = json.loads((directory/"manifest.json").read_bytes())
    require(metadata["policy"]==POLICY and metadata["plan"]==order() and metadata["sources"]==sources()
            and metadata["hashes"]==identities(base) and len(metadata["windows"])==len(order()),"profile")
    seen = set()
    for i,spec in enumerate(order()):
        trial=metadata["windows"][i]
        path=directory/f"{i:02d}.json.gz"
        require(sha256(path.read_bytes()).hexdigest()==trial["digest"],"changed timing evidence")
        with gzip.open(path,"rb") as stream:
            raw=stream.read(6*1024*1024)
        require(len(raw)<6*1024*1024,"oversize trace")
        row=json.loads(raw)
        require(row["spec"]==spec and row["hash"]==metadata["hashes"][spec[1]],"wrong assignment")
        signature=tuple(e[0][1] for e in row["groups"] if e)
        require(signature not in seen,"copied timing sequence")
        seen.add(signature)
        if row["status"]=="complete":
            require(grade(row,metadata["cpus"])==trial["result"],"changed window summary")
        else:
            require(trial["result"]=={"error":row["error"]}, "concealed failure")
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
    data = dict(policy=POLICY,plan=order(),sources=sources(),suite=b.git(b.SUITE,"rev-parse","HEAD"),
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
    parser.add_argument("--capture",type=Path,nargs=3,metavar=("STAGE","NATIVE","PYTHON"))
    args=parser.parse_args()
    base=load_archive()
    if args.capture:
        capture(args.directory,*args.capture,base)
    doc=replay(args.directory,base)
    print(len(doc["windows"]),"windows verified")
