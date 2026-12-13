"""Sustained unprotected two-client Block2 windows. Inspect every miss and both process counters."""
import argparse
from contextlib import ExitStack
from datetime import datetime, timezone
import gzip
from hashlib import sha256
import json
from pathlib import Path
import platform
import select
import struct
import sys
import time

import psutil
import audit_five
from audit_release import load_archive
import benchmark as b
import five
import observe_peer
import paced_blocks
from replay import require
import wire

CLOCK = 1_000_000_000
NOW = time.perf_counter_ns
STEP = round(CLOCK/127)
N, WARM = 1524, 8
ARMS = ("coaptic","libcoap","go-coap","coap-rs","aiocoap","repeat")
HEADER = struct.Struct(">BQQH")
DEADLINE = 200_000_000
POLICY = dict(id="WIN-BLOCK2-12S", case="P-BLOCK2", role="server",
    rfc=["7959#section-2.4","7252#section-4.4","7252#section-5.2.1","7252#section-5.3.2"],
    obligation="Profile performance screen, no absolute throughput requirement in these RFCs.",
    topology="Windows loopback IPv4, two clients, UDP, unprotected CON, one outstanding per socket.",
    procedure="Six position and predecessor balanced rotations. Fresh process, 1 s idle, "
              "8 warm pairs then 1524 pairs at 127 Hz. 1 KiB body, 64 B blocks. Both replies "
              "verified before next block. No skipped releases. MID 1+32*group+16*lane+block, "
              "token MID XOR a5a5. Each window starts at group zero including warm-up.",
    expected="Piggybacked 2.05 from the named endpoint with exact ACK, token, option semantics "
             "and bytes. Flag verification at or after the next scheduled release. Stop the "
             "window on error or 200 ms service timeout. Retain its prefix separately.",
    timing="Scheduled completion includes dispatch and verification. Service starts at first send. "
           "Jitter is scheduled p99 minus p50, nearest ranks. One useful unit per complete download.",
    budget="Six complete windows per arm. Require socket ownership, 20 active process ticks each "
           "on driver and server, and report all late completions. No idle subtraction. Require "
           "all paired differences outside the maximum absolute same-binary difference and "
           "on the same side of zero for a resolved CPU direction. A window outside 1% "
           "of planned duration, >=1% late starts or any scheduled delay of 200 ms suppresses direction.",
    limits="Diagnostic only. Existing executable and adapter costs. Storage and service guarantees "
           "differ. No client library, blockwise memory parity, protected, or CPU qualification. "
           "Private and peak working-set counts overlap. The driver includes Python wire verification.",
    oracle="check_long_blocks.grade, independent dense ID, ACK bytes, stable ETag, format, optional Size2 and exact body.",
    wire="gzip of records >BQQH (lane, send ns, verified ns, ACK length), then exact ACK. "
         "Warm times relative to warm start, timed relative to first scheduled release.",
    step_ns=STEP, groups=N, warmup=WARM, idle_ns=CLOCK, timeout_ns=DEADLINE, tick_floor=20)


def order():
    # Williams design. Each of the 30 ordered adjacencies occurs once inside a round.
    return [[r, ARMS[(r+i)%6]] for r in range(6) for i in (0,1,5,2,4,3)]


def packet(group, lane, block):
    mid = 1+32*group+16*lane+block
    return wire.request("large",mid=mid.to_bytes(2,"big"),token=(mid^0xa5a5).to_bytes(2,"big"),
                        extra_options=wire.block2_option(block,False,2,previous=11))


def exchange(sockets, target, group, base, trace):
    prior = [None,None]
    expires = NOW()+DEADLINE
    for block in range(16):
        waiting = {}
        for lane,sock in enumerate(sockets):
            request = packet(group,lane,block)
            sent = NOW()-base
            require(sock.sendto(request,target)==len(request),"short write")
            waiting[sock] = lane,sent,request
        while waiting:
            ready = select.select(list(waiting),[],[],max(0,expires-NOW())/CLOCK)[0]
            require(ready,"service timeout")
            for sock in ready:
                lane,sent,request = waiting.pop(sock)
                raw,addr = sock.recvfrom(1473)
                require(addr == target and len(raw)<=96,"unexpected endpoint or length")
                prior[lane] = five.check("P-BLOCK2",request,raw,block,prior[lane])
                trace.extend(HEADER.pack(lane,sent,NOW()-base,len(raw)))
                trace.extend(raw)
        require(NOW()<=expires,"overrun")


def owner(process, port):
    # An interpreter launcher is not necessarily the UDP endpoint.
    connections = process.net_connections(kind="udp4")
    require(all(c.laddr.ip==b.LOOPBACK for c in connections),"non-loopback socket")
    owned = sorted(c.laddr.port for c in connections)
    require(owned==sorted(port),"process must own exactly its UDP sockets")
    return owned


def wait_until(target):
    while (left:=target-NOW()) > 0:
        time.sleep(left/CLOCK)


def measure(command, reader, row, trace, count=N):
    observation = {}
    with b.server(command,observation,include_pid=True) as (port,pid), ExitStack() as stack:
        procs = {"server":psutil.Process(pid),"driver":psutil.Process()}
        sockets = [stack.enter_context(b.datagram_socket()) for _ in range(2)]
        for role,exe in (("driver",sys._base_executable),("server",command[0])):
            require(Path(procs[role].exe()).samefile(exe),"wrong running image")
        def snap():
            out = {}
            for role,p in procs.items():
                cpu,mem = p.cpu_times(),p.memory_info()
                out[role] = [cpu.user+cpu.system,reader(p.pid),mem.private,mem.peak_wset]
            return out
        target = (b.LOOPBACK,port)
        row.update(server_port=port, ports=[s.getsockname()[1] for s in sockets],
                   owner_before=owner(procs["server"],[port]),
                   driver_before=owner(procs["driver"],[s.getsockname()[1] for s in sockets]),idle_start=snap())
        start = NOW()
        wait_until(start+CLOCK)
        row.update(idle_ns=NOW()-start,idle_end=snap())
        start = NOW()
        for i in range(WARM):
            exchange(sockets,target,i,start,trace)
        row.update(warm_ns=NOW()-start,before=snap())
        start = NOW()
        for i in range(count):
            wait_until(start+i*STEP)
            exchange(sockets,target,i+WARM,start,trace)
        wait_until(start+count*STEP)
        row.update(elapsed_ns=NOW()-start,after=snap())
        row["owner_after"] = owner(procs["server"],[port])
        row["driver_after"] = owner(procs["driver"],row["ports"])
        require(not select.select(sockets,[],[],0.12)[0],"trailing wire data")
    require(not observation.get("server_stderr"),"server diagnostic")


def evidence(base):
    hashes = paced_blocks.identities(base)
    return dict(hashes={k:hashes[k] for k in ARMS},
                versions={k:base["candidate_common"]["implementations"][k]["observed_version"] for k in five.PEERS},
                core=base["udp_features"]["versions"]["core"], builds=["../results.json#/udp_features",
                    "../results.json#/five_server/inputs","../results.json#/candidate_common/implementations"])


def sources():
    return {**paced_blocks.sources(),Path(__file__).name:observe_peer.digest(Path(__file__)),
            "observe_peer.py":observe_peer.digest(Path(observe_peer.__file__))}


PROBE = """
from pathlib import Path
from hashlib import sha256
import aiocoap, json, sys
from importlib.metadata import distribution
d = distribution('aiocoap')
root = Path(d.locate_file('aiocoap'))
assert Path(aiocoap.__file__).resolve() == (root/'__init__.py').resolve()
items = {p.relative_to(root).as_posix():sha256(p.read_bytes().replace(b'\\r\\n',b'\\n')).hexdigest()
         for p in root.rglob('*.py')}
print(json.dumps([d.version,sha256(json.dumps(items,sort_keys=True).encode()).hexdigest(),sys.version]))
"""


def verify_identity(commands, base, diagnostic):
    spec = evidence(base)
    require({k:b.digest(Path(c[0])) for k,c in commands.items()}==spec["hashes"],"executable substitution")
    peer = json.loads(b.capture([commands["aiocoap"][0],"-I","-B","-c",PROBE]))
    require(peer==["0.4.16",observe_peer.PACKAGE_SHA256,sys.version],"wrong server package")
    require(b.digest(commands["aiocoap"][-1])==
            base["candidate_common"]["implementations"]["aiocoap"]["bundled_adapter_source_sha256"]
            and b.capture(commands["aiocoap"]+["version"])=="0.4.16","wrong Python peer")
    meta = observe_peer.identity()
    require(sys.platform=="win32" and meta["suite"] and (diagnostic or not meta["dirty"]),"clean Windows source")
    return dict(**spec, suite=meta["suite"], sources=sources(), driver=meta["executable_sha256"],
                python=sys.version, psutil=psutil.__version__, os=platform.platform(), cpu=platform.processor(),
                cpus=psutil.cpu_count(), package=peer[1],worker=b.digest(Path(sys._base_executable)))


def save(path, value):
    with path.open("x",encoding="utf8",newline="\n") as f:
        json.dump(value,f,sort_keys=True,indent=2,allow_nan=False)
        f.write("\n")


def capture(folder, stage, native, python, diagnostic):
    base = load_archive()
    binary = stage/"scaled-replay/udp-features/coaptic-udp.exe"
    commands = {"coaptic":[binary],"repeat":[binary],"libcoap":[native/"common-libcoap.exe"],
                "go-coap":[native/"common-coap.exe"],"coap-rs":[stage/"five-release/fixed-rs.exe"],
                "aiocoap":[python,"-I","-B",b.PEERS/"aiocoap_peer.py"]}
    inputs = verify_identity(commands,base,diagnostic)
    count = 8 if diagnostic else N
    plan = order()[:6] if diagnostic else order()
    folder.mkdir(exist_ok=False)
    save(folder/"plan.json",dict(policy=POLICY,plan=plan,count=count,diagnostic=diagnostic,
                                inputs=inputs,started=datetime.now(timezone.utc).isoformat()))
    reader = five.windows_cycle_reader()
    digests = []
    used = set()
    for i,(r,actor) in enumerate(plan):
        trace = bytearray()
        row = dict(index=i,actor=actor,round=r,binary=inputs["hashes"][actor],complete=False)
        try:
            measure(commands[actor],reader,row,trace,count)
            for port in row["ports"]:
                pair = (row["server_port"],port)
                require(pair not in used,"repeated UDP association")
                used.add(pair)
            row["complete"] = True
        except (ValueError,wire.Mismatch,OSError,b.Blocked,psutil.Error) as exc:
            row["error"] = type(exc).__name__+" "+str(exc)[:120]
        data = gzip.compress(trace,compresslevel=3,mtime=0)
        (folder/f"{i:02}.bin.gz").write_bytes(data)
        row["wire"] = sha256(data).hexdigest()
        path = folder/f"{i:02}.json"
        save(path,row)
        digests.append(b.digest(path))
        print(i,actor,row.get("error","complete"),len(trace),flush=True)
    require(verify_identity(commands,base,diagnostic)==inputs,"changed acquisition")
    save(folder/"finish.json",dict(digests=digests,plan=b.digest(folder/"plan.json"),
                                   finished=datetime.now(timezone.utc).isoformat()))


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output",type=Path)
    parser.add_argument("stage",type=Path)
    parser.add_argument("native",type=Path)
    parser.add_argument("python",type=Path)
    parser.add_argument("--diagnostic",action="store_true")
    args = parser.parse_args()
    capture(args.output,args.stage,args.native,args.python,args.diagnostic)
