"""Private, loopback-only process retention capture. One supervised server at a time."""
import argparse
from contextlib import ExitStack
from datetime import datetime, timezone
from hashlib import sha256
import os
from pathlib import Path
import secrets
import select
import sys
from time import perf_counter_ns as clock, sleep

import psutil

import discovery_roles as custody
import pace_replay
import pace_windows as live
from pace_windows import benchmark, five, src, wire
import retention_policy as policy
from retention_policy import p, WIDTH
from replay import require


def utc():
    return datetime.now(timezone.utc).isoformat()


def sources():
    files=[Path(__file__),Path(policy.__file__),Path(custody.__file__),Path(pace_replay.__file__),
           Path(sys.modules["replay"].__file__)]
    return {f.name:p.pins.code_hash(f) for f in files}


class Trace:
    """Avoid a growing Python bytearray during the memory measurement."""
    def __init__(self):
        self.buffer=bytearray(policy.BYTES)
        self.size=0

    def extend(self,part):
        end=self.size+len(part)
        require(end<=len(self.buffer),"trace guard")
        self.buffer[self.size:end]=part
        self.size=end

    def save(self,out):
        with out.open("xb") as f:
            f.write(memoryview(self.buffer)[:self.size])


def pause(until):
    while (remaining:=until-clock())>0:
        sleep(remaining/p.SECOND)


def quiet(sockets,record):
    ready=select.select(sockets,[],[],0)[0]
    if ready:
        record["trailing"]=[]
        for sock in ready:
            body,addr=sock.recvfrom(2048)
            record["trailing"].append(dict(socket=sockets.index(sock),at=clock(),data=body.hex(),
                        source_match=addr==(benchmark.LOOPBACK,record["server"]["port"])))
        raise ValueError("queued UDP traffic")


def check_owner(first,marker,expected):
    require(marker["image"]==expected and
            all(marker[k]==first[k] for k in ("owner","image","port")) and
            marker["binding"]==custody.binding("server",marker),
            "changed server custody")


def measure(command,spec,seed,record,traces,cycles):
    start=record["origin_ns"]=clock()
    def timing():
        require(clock()-start<policy.POLICY["max_trial_ns"],"trial time guard")
    with benchmark.server(command,record,include_pid=True) as (port,pid),ExitStack() as stack:
        def owner():
            return custody.owner(pid,port,command+["benchmark-serve"],"server")
        record.update(server_pid=pid,driver_pid=os.getpid())
        record["server"]=owner()
        check_owner(record["server"],record["server"],record["image"])
        processes=dict(server=psutil.Process(pid),driver=psutil.Process())
        peer=(benchmark.LOOPBACK,port)
        sockets=[stack.enter_context(benchmark.datagram_socket()) for _ in range(WIDTH)]
        record["clients"]=[s.getsockname()[1] for s in sockets]

        def snapshot():
            timing()
            return live.snapshot(processes,cycles,start,record)

        record["idle_start"]=snapshot()
        pause(start+record["idle_start"]["end"]+p.IDLE)
        record["idle_end"]=snapshot()
        for n,trace in enumerate(traces):
            timing()
            quiet(sockets,record)
            wave=dict(index=n,primed=0,useful=0,samples=[])
            record["waves"].append(wave)

            def packet(slot,lane):
                return policy.request(seed,slot,n,lane)

            def send(i,origin):
                live.exchange(spec["index"],i,origin,sockets,peer,trace,wave,packet)

            warm=clock()
            wave["warm_offset"]=warm-start
            for i in range(0,p.WARM,WIDTH):
                send(i,warm)
            wave["warm_ns"]=clock()-warm
            wave["before"]=snapshot()
            base=clock()
            wave["offset_ns"]=base-start
            for i in range(0,p.COUNT,WIDTH):
                pause(base+p.target(i))
                if spec["sampled"] and i and i%p.RATE==0:
                    wave["samples"].append(snapshot())
                require(clock()-base<policy.POLICY["window_guard_ns"],"window time guard")
                send(p.WARM+i,base)
            pause(base+p.target(p.COUNT))
            wave["elapsed_ns"]=clock()-base
            wave["after"]=snapshot()
            require(wave["elapsed_ns"]<=policy.POLICY["window_guard_ns"],"window time guard")
            quiet(sockets,record)
            if not n:
                for seconds in policy.IDLE_SECONDS:
                    target=wave["after"]["end"]+seconds*p.SECOND
                    pause(start+target)
                    quiet(sockets,record)
                    sample=snapshot()
                    record["idle"].append(sample)
                    require(sample["at"]-target<=policy.POLICY["max_idle_lag_ns"],"idle sampling lag")
                record["resumed"]=owner()
                check_owner(record["server"],record["resumed"],record["image"])
        record["final"]=owner()
        check_owner(record["server"],record["final"],record["image"])
        quiet(sockets,record)
        timing()
    record["duration_ns"]=clock()-start
    record["status"]="complete"


def identity(stage):
    commands,info=live.inputs(stage)
    pace_replay.validate_plan(dict(inputs=info,policy=p.POLICY,schedule=p.schedule()))
    return commands,dict(inputs=info,policy=policy.POLICY,schedule=policy.schedule(),sources=sources())


def collect(stage,folder,preflight=False):
    require(sys.platform=="win32","Windows only")
    commands,initial=identity(stage)
    src.clean(src.SUITE,initial["inputs"]["observer"])
    require(not folder.exists() and not folder.is_relative_to(src.SUITE)
            and not folder.is_relative_to(stage),"fresh private sibling required")
    cycles=five.windows_cycle_reader()
    live.snapshot({"driver":psutil.Process()},cycles,clock(),{})
    if preflight:
        print("Verified",initial["inputs"]["observer"],len(initial["schedule"]),policy.POLICY["id"])
        return
    plan=dict(initial,seed=secrets.randbelow(65535)+1,started=utc())
    folder.mkdir()
    src.save(folder/"plan.json",plan)
    digests=[]
    for spec in plan["schedule"]:
        name=f'{spec["index"]:02}'
        traces=[Trace(),Trace()]
        record=dict(spec=spec,started=utc(),status="incomplete",waves=[],idle=[],
                    image=plan["inputs"]["proof"]["images"][spec["actor"]])
        print(name,spec["actor"],"sampled" if spec["sampled"] else "boundaries",record["started"],flush=True)
        try:
            measure(commands[spec["actor"]],spec,plan["seed"],record,traces,cycles)
        except (OSError,psutil.Error) as exc:
            record.update(error=type(exc).__name__,reason="process or socket fault")
            # A launch or cleanup fault can occur before the server context
            # returns a PID. Never infer termination from missing identity.
            if "server_pid" not in record or psutil.pid_exists(record["server_pid"]):
                raise
        except (ValueError,benchmark.Blocked,wire.Mismatch) as exc:
            record.update(error=type(exc).__name__,reason=str(exc) if type(exc) is ValueError else "review required")
        finally:
            record["stopped_ns"]=clock()
            record["finished"]=utc()
            if "server_stderr" in record:
                record["stderr_sha256"]=sha256(record.pop("server_stderr").encode()).hexdigest()
            record["traces"]=[]
            for n,t in enumerate(traces):
                path=folder/f"{name}-{n}.wire"
                t.save(path)
                record["traces"].append(dict(size=t.size,sha256=src.digest(path)))
            src.save(folder/(name+".json"),record)
        # The final iteration variable also keeps a buffer alive in Python.
        del t,traces
        digests.append(src.digest(folder/(name+".json")))
        print(name,record["status"],[w["useful"] for w in record["waves"]],record.get("reason",""),flush=True)
        if "server_pid" in record:
            require(not psutil.pid_exists(record["server_pid"]),"verify server stop")
        else:
            require(record.get("error")==benchmark.Blocked.__name__,"unconfirmed server supervision")
        require(sum(path.stat().st_size for path in folder.iterdir())<=policy.POLICY["max_output_bytes"]-4096,
                "output guard")
    # The observer revision is frozen before starting. Validate every input
    # again even if unrelated reporting work has continued during the idle intervals.
    final_commands,final=identity(stage)
    def comparable(info):
        dependencies={k:v for k,v in info["inputs"].items() if k!="observer"}
        return dict(info,inputs=dependencies)
    require(final_commands==commands and comparable(final)==comparable(initial),"capture inputs changed")
    src.save(folder/"finish.json",dict(plan=src.digest(folder/"plan.json"),runs=digests,
             final_suite=final["inputs"]["observer"],finished=utc()))
    print("Retain separately",src.digest(folder/"finish.json"),flush=True)


if __name__=="__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("stage",type=Path)
    cli.add_argument("output",type=Path)
    cli.add_argument("--preflight",action="store_true")
    args=cli.parse_args()
    collect(args.stage.resolve(strict=True),args.output.resolve(),args.preflight)
