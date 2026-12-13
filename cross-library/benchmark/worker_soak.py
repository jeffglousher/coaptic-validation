"""R-CLIENT-1800 repeat with the worker PID bound to the observed UDP port."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path
import secrets
import sys

import client_soak as c
from replay import require

CONTROL = dict(
    same_profile="R-CLIENT-1800", revision=2,
    environment="Second complete five-peer cohort. Overlaps part of the rejected first cohort "
                "on the shared host. Same budgets, independent port set and challenges. No ranking.",
    owner="Use the unique worker under each launch PID. At +12.5 seconds every epoch, "
          "check that the same process owns the one observed UDP port. Record launcher "
          "overhead separately. Reject ambiguous attribution or any failed check.")


def identify(handle, actor, info):
    parent = handle[3]
    children = parent.children(recursive=True)
    require(not children or (actor == "aiocoap" and len(children) == 1), "ambiguous worker")
    worker = children[0] if children else parent
    image = c.b.digest(Path(worker.exe()))
    expected = (c.b.digest(Path(sys._base_executable)) if actor == "aiocoap"
                else info["binaries"][actor])
    require(image == expected and c.b.digest(Path(parent.exe())) == info["binaries"][actor],
            "unexpected process image")
    binding = dict(launcher=parent.pid, worker=worker.pid, image=image, checks=[])
    return worker, binding


def monitor(origin, handles, workers, bindings, pilot, stop):
    for index in range(1 if pilot else c.COUNT):
        offset = 500_000_000 if pilot else c.PERIOD*index+12_500_000_000
        c.wait_until(origin+offset)
        if stop.is_set():
            return
        for k in c.PEERS:
            parent, worker = handles[k][3], workers[k]
            require(parent.is_running() and worker.is_running(), "worker exited")
            endpoints = worker.net_connections(kind="udp4")
            require(len(endpoints) == 1, "unexpected UDP socket count")
            entry = dict(pid=worker.pid, port=endpoints[0].laddr.port, at=c.clock()-origin)
            if parent != worker:
                require(worker.ppid() == parent.pid and not parent.net_connections(kind="udp4"),
                        "wrong launcher")
                entry["launcher"] = c.snap(parent, origin)
            bindings[k]["checks"].append(entry)


def launch(stage, path, pilot):
    require(sys.platform == "win32", "Windows counters required")
    commands = {k: [str(stage/name)] for k, name in c.BINARIES.items()}
    commands["aiocoap"] = [sys.executable, "-I", "-B", str(c.ADAPTER)]
    info = c.identity(stage, commands)
    require(pilot or (info["suite"] and info["core"] and not info["dirty"] and
                      not info["core_dirty"]), "clean source required")
    path.mkdir(exist_ok=False)
    with ExitStack() as stack:
        handles = {k: c.start(stack, commands[k]) for k in c.PEERS}
        workers, bindings = {}, {}
        for k in c.PEERS:
            workers[k], bindings[k] = identify(handles[k], k, info)
        seed = secrets.token_bytes(32)
        plan = dict(policy=c.POLICY, commitment=sha256(seed).hexdigest(), control=CONTROL,
                    supervisor=c.b.digest(Path(__file__)), pilot=pilot, source=info,
                    started=datetime.now(timezone.utc).isoformat(), origin=c.clock()+c.NS)
        c.save(path/"plan.json", plan)
        print("Plan", c.b.digest(path/"plan.json"), info["versions"], flush=True)
        with ThreadPoolExecutor(max_workers=6) as pool:
            stop = c.threading.Event()
            observer = pool.submit(monitor, plan["origin"], handles, workers, bindings, pilot, stop)
            pending = {}
            for k in c.PEERS:
                handle = (*handles[k][:3], workers[k], handles[k][-1])
                pending[k] = pool.submit(c.run, k, handle, plan["origin"], path, pilot, seed)
            records = {k: f.result() for k, f in pending.items()}
            stop.set()
            fault = observer.exception()
    result = dict(plan=plan, seed=seed.hex(), clients=records, bindings=bindings,
                  finished=datetime.now(timezone.utc).isoformat(), stable=False)
    if fault:
        result["monitor_error"] = type(fault).__name__
    try:
        after = c.identity(stage, commands)
        for field in ("dirty", "suite"):
            after[field] = info[field]
        result["stable"] = (after == info and c.b.digest(Path(__file__)) == plan["supervisor"])
    finally:
        c.save(path/"clients.json", result)
    require(result["stable"] and not fault and
            all("interruption" not in r for r in records.values()), "incomplete capture")


if __name__ == "__main__":
    parser = c.argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--pilot", action="store_true")
    args = parser.parse_args()
    launch(args.stage.resolve(), args.output, args.pilot)
