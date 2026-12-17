"""Capture only the scheduled local transactions. Preserve exceptions as interrupted attempts."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path
import queue
import secrets
import select
import subprocess
import sys
import threading

import check_clients
import client_soak as c
import release_progress
import retry_phase as rules
import worker_soak
from replay import require


HERE=Path(__file__).resolve().parent
REF=HERE/"evidence/windows-20261211/extended/clients-2.json"


def original():
    return release_progress.pinned("clients-2",REF.read_bytes())


def files():
    return {path.name:sha256(path.read_bytes().replace(b"\r\n",b"\n")).hexdigest()
            for path in (Path(__file__),Path(rules.__file__),Path(worker_soak.__file__))}


def preflight(stage,commands):
    old=original()
    previous=old["trial"]["plan"]["source"]
    info=c.observe.identity()
    require(sys.platform=="win32" and not info["dirty"] and info["suite"],"clean Windows suite required")
    require(c.sources(True)==previous["sources"],"different client sources")
    require(c.b.digest(Path(sys._base_executable))==check_clients.PYTHON,"different Python worker")
    isolated=c.b.capture([sys.executable,"-I","-B","-c","import aiocoap;print(aiocoap.__file__)"])
    expected=c.observe.metadata.distribution("aiocoap").locate_file("aiocoap/__init__.py")
    require(Path(isolated).samefile(expected),"different isolated package")
    info.update(psutil=c.psutil.__version__,sources=c.sources(True),raw_sources=c.sources(),
                logs={k:c.b.digest(stage/k/"build.log") for k in previous["logs"]},
                binaries={k:c.b.digest(Path(cmd[0])) for k,cmd in commands.items()})
    # Reject an unexpected image before invoking even its version subcommand.
    for k in ("binaries","target","package_sha256","executable_sha256","python","version","logs","psutil"):
        require(info[k]==previous[k],"changed preflight "+k)
    versions={k:c.b.capture([*cmd,"version"]) for k,cmd in commands.items()}
    require(versions==previous["versions"],"different native versions")
    return dict(info=info,versions=versions,scripts=files(),worker=check_clients.PYTHON,
                original_suite=old["suite"],original_core=old["core"],
                original_sha256=release_progress.PINS["clients-2"][0])


def snapshot(process,start):
    return c.snap(process,start)


def owner(handle,worker,identity,origin):
    launcher=handle[3]
    sockets=worker.net_connections(kind="udp4")
    require(len(sockets)==1 and worker.is_running() and launcher.is_running(),"ambiguous client port")
    if launcher!=worker:
        require(worker.ppid()==launcher.pid and not launcher.net_connections(kind="udp4"),
                "launcher owns client socket")
    identity["checks"].append(dict(pid=worker.pid,at=c.clock()-origin,port=sockets[0].laddr.port))


def start(stack,cmd,row,origin):
    # The archived client launcher discards the reader timestamp. Keep both
    # ends of that handoff without changing any source bound to the archive.
    sock=stack.enter_context(c.b.datagram_socket())
    proc=stack.enter_context(subprocess.Popen(
        [*cmd,"read",str(sock.getsockname()[1])],stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,stderr=subprocess.STDOUT,bufsize=0))
    stack.callback(c.b.stop,proc)
    stream=queue.Queue(maxsize=32)
    pump=threading.Thread(target=c.drain,args=(proc.stdout,stream),daemon=True)
    pump.start()
    received,line=stream.get(timeout=10)
    row["handoff"]=c.clock()-origin
    require(line=="READY","missing native readiness")
    row["ready"]=received-origin
    return sock,proc,stream,c.psutil.Process(proc.pid),pump


def client(actor,spec,command,info,seed,origin,submitted):
    row=dict(actor=actor,ops=[],submitted=submitted,launched=c.clock()-origin)
    try:
        with ExitStack() as stack:
            handle=start(stack,command,row,origin)
            sock,proc,stream,_,pump=handle
            row["reference_port"]=sock.getsockname()[1]
            worker,row["identity"]=worker_soak.identify(handle,actor,info)
            target=row["ready"]+spec["offset_ms"]*rules.MS
            row["before"]=snapshot(worker,origin)
            for n,phase in enumerate(("warm","drop","recovery"),1):
                if phase=="drop":
                    c.wait_until(origin+target)
                op=dict(n=n,phase=phase,rx=[])
                row["ops"].append(op)
                c.one(actor,(sock,proc,stream,worker,pump),op,origin,n,phase,row,seed)
                if phase=="warm":
                    owner(handle,worker,row["identity"],origin)
            row["after"]=snapshot(worker,origin)
            owner(handle,worker,row["identity"],origin)
            proc.stdin.write(b"STOP\n")
            row["exit"]=proc.wait(timeout=5)
            pump.join(timeout=2)
            row["output_end"]=not pump.is_alive() and stream.qsize()==1 and stream.get()[1]==""
            row["trailing"]=bool(select.select([sock],[],[],0)[0])
            row["closed"]=c.clock()-origin
    except Exception as exc:
        row["interruption"]=dict(at=c.clock()-origin,kind=type(exc).__name__,detail=str(exc)[:180])
    return row


def now():
    return datetime.now(timezone.utc).isoformat()


def run(stage,output,pilot):
    commands={k:[str(stage/name)] for k,name in c.BINARIES.items()}
    commands["aiocoap"]=[sys.executable,"-I","-B",str(c.ADAPTER)]
    images=preflight(stage,commands)
    schedule=list(rules.schedule(pilot))
    root=secrets.token_bytes(32)
    output.mkdir(exist_ok=False)
    path=output/"plan.json"
    c.save(path,dict(profile=rules.PROFILE,inputs=images,started=now(),pilot=pilot,
                     commitment=sha256(root).hexdigest(),schedule=schedule))
    anchor=c.b.digest(path)
    print("Plan",anchor,flush=True)
    reference=c.psutil.Process()
    with ThreadPoolExecutor(max_workers=len(rules.ACTORS)) as pool:
        for spec in schedule:
            i=spec["index"]
            seed=rules.challenge(root,i)
            origin=c.clock()
            before=snapshot(reference,origin)
            tasks={k:pool.submit(client,k,spec,commands[k],images["info"],seed,origin,c.clock()-origin)
                   for k in spec["actors"]}
            rows=[task.result() for task in tasks.values()]
            result=dict(spec=spec,origin=origin,before=before,after=snapshot(reference,origin),
                        clients=rows,seed=seed.hex(),plan_sha256=anchor)
            c.save(output/f"round-{i:02}.json",result)
            print("Round",i,"interrupted",sum("interruption" in row for row in rows),flush=True)
    require(images==preflight(stage,commands) and c.b.digest(path)==anchor,"changed inputs")
    stamps={f.name:c.b.digest(f) for f in sorted(output.glob("*.json"))}
    c.save(output/"finish.json",dict(finished=now(),root=root.hex(),sha256=stamps,inputs=images))
    print("Finish",c.b.digest(output/"finish.json"),flush=True)


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage",type=Path)
    parser.add_argument("output",type=Path)
    parser.add_argument("--pilot",action="store_true")
    args=parser.parse_args()
    run(args.stage.resolve(strict=True),args.output.resolve(),args.pilot)
