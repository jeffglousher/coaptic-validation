"""One matching Empty Reset per valid request, with bounded private diagnostics."""
import argparse
from datetime import datetime,timezone
from hashlib import sha256
from pathlib import Path
import re
import select
import subprocess
from time import perf_counter_ns as clock

from fresh_sources import clean, digest, read, save
from replay import require
import roles_token_evidence as evidence
from roles_token_evidence import runtime, pairs, base
from roles_window import observe, verify_window

FIRST = "ddd9ebad07eb2e78d579e2c86c1a606ac305f732"
FIRST_PIN = "6496f6835cb67f1f728ea2fe309c69367c4f9e9cc64a35a36c6895b1740bb1f6"
FIRST_DRIVER = "d91be2fa445d2bd0bc5acdcd28fabb925b0d798109568de450920b31ce87b862"
SLOTS = [(client,n) for client,options in pairs.LENGTHS.items() for n in options]
POLICY = dict(id="token-reset-1",schedule=[list(x) for x in SLOTS],watchdog_ns=5*pairs.NS,limit=8,
              max_ns=120*pairs.NS,max_bytes=2*1024**2,
              rfc=["7252/4.2","7252/4.4","8974/2.2.2"],controls=evidence.DIRECTIONS,
              procedure="One fresh process for each reachable native length setting. Accept the libcoap discovery "
              "with its own token and 4.04. Send a matching Empty Reset to every valid /test request. "
              "Leave malformed requests unanswered. Observe the closing socket for 120 ms.",
              expected="Cancel retransmission after a received matching Reset and notify the application of failure. "
              "A successful GET callback is unexpected. Distinguish the adapter from its library API.",
              limits="Private IPv4 loopback. Diagnostic only. No peer grade. Sending a Reset does not prove delivery. "
              "Failure from an API is distinct from a panic in the calling adapter. A timeout or early exit alone "
              "cannot establish Reset processing. No use of the hidden diagnostic text to change original verdicts.")


def inputs(stage,roles,more,previous,revision=None):
    plan,clients,_,prior = runtime.inputs(stage,roles,evidence.BUILD,more,evidence.CLIENT_BUILD,previous,evidence.OBSERVER)
    controls = runtime.verify(more/"pairs-1",plan,evidence.DIRECTIONS,prior)
    proof = evidence.rs_length_audit.reviewed(stage,more/"matched",evidence.CLIENT_BUILD)
    require(proof["image"]==plan["client"]["coap-rs"],"different test client")
    src = runtime.rs.src
    observer = revision or src.run(src.SUITE,"git","rev-parse","HEAD")
    require(re.fullmatch("[0-9a-f]{40}",observer),"invalid observer")
    meta = dict(observer=observer,policy=POLICY,images=plan["client"],source=plan["proof"]["suite"],
                core=plan["proof"]["core"],role_build=evidence.BUILD,client_build=evidence.CLIENT_BUILD,
                readers={Path(m).name:runtime.rs.pins.code_hash(Path(m)) for m in
                         (__file__,runtime.__file__,pairs.__file__,evidence.__file__,base.server.window.__file__)})
    if revision==FIRST:
        meta["readers"]["roles_reset.py"] = FIRST_DRIVER
        meta["readers"]["roles_token_directions.py"] = runtime.FIRST_DRIVER
    return meta,clients,controls


def answer(client,n,tx):
    kind = pairs.request(client,n,tx)
    if kind=="get":
        return b"\x70\x00"+tx[2:4]
    if kind=="probe":
        return pairs.prior.reference(tx[:-1],discovery=True)
    return None


def capture(out,key,cmd,row):
    client,n = row["client"],row["length"]
    with pairs.b.datagram_socket() as sock:
        peer = None
        run = pairs.invocation(row,cmd,sock.getsockname()[1])
        start = clock()
        with (out/(key+".out")).open("xb") as stdout,(out/(key+".err")).open("xb") as stderr:
            with subprocess.Popen(run,stdin=subprocess.DEVNULL,stdout=stdout,stderr=stderr) as proc:
                try:
                    while proc.poll() is None:
                        age = clock()-start
                        if age>=POLICY["watchdog_ns"] or len(row["events"])==POLICY["limit"]:
                            row["killed"]=True
                            pairs.b.stop(proc)
                            break
                        if not select.select([sock],[],[],0.01)[0]:
                            continue
                        tx,source = sock.recvfrom(65535)
                        at = clock()-start
                        peer = peer or source
                        require(source==peer and peer[0]==pairs.b.LOOPBACK,"unexpected client")
                        rx = answer(client,n,tx)
                        if rx is not None:
                            require(sock.sendto(rx,peer)==len(rx),"short diagnostic reply")
                        row["events"].append(dict(at=at,end=clock()-start,tx=tx.hex(),rx=rx.hex() if rx else None))
                finally:
                    pairs.b.stop(proc)
            row.update(ns=clock()-start,exit=proc.returncode)
        row["window"] = observe(dict(client=(sock,peer[1] if peer else None)))


def files(out,key):
    paths = [out/(key+suffix) for suffix in (".out",".err")]
    require(all(p.stat().st_size<=16_384 for p in paths),"unexpected diagnostic size")
    return [p.read_bytes() for p in paths]


def diagnosis(stdout,stderr):
    # Report categories and source location only. The original streams stay
    # beside the private record and never enter a portable report.
    text = stderr.decode("utf8","replace").replace("\\","/").replace("\r\n","\n")
    hit = re.search(r"coaptic-extended\.rs:(\d+):\d+:\nGET result: ([A-Za-z]+)\n",text)
    if hit and "panicked at" in text and hit[2] in {"Reset","Rejected","Canceled","Cancelled","Timeout"}:
        message = f"GET result · {hit[2]} at coaptic-extended.rs line {hit[1]}"
    elif "panicked at" in text:
        message = "panic"
    elif not stderr:
        message = "none"
    else:
        message = "other diagnostic"
    output = ("none" if not stdout else "timeout" if stdout.strip()==b"TIMEOUT" else
              "result" if stdout.strip().startswith(b"RESULT ") else "other output")
    return dict(diagnostic=message,output=output,stderr=sha256(stderr).hexdigest(),stdout=sha256(stdout).hexdigest())


def review(row,streams):
    client,n = row["client"],row["length"]
    events = row["events"]
    require((client,n) in SLOTS and (type(n) is int or n is None) and type(row["ns"]) is type(row["exit"]) is int
            and row["ns"]>0 and type(row["killed"]) is bool and len(events)<=POLICY["limit"],"invalid receipt")
    require(not row["killed"] or len(events)==POLICY["limit"] or row["ns"]>=POLICY["watchdog_ns"],"early stop")
    previous = 0
    requests = {}
    kinds = []
    for e in events:
        tx = bytes.fromhex(e["tx"])
        kind = pairs.request(client,n,tx)
        require(e["tx"]==tx.hex() and type(e["at"]) is type(e["end"]) is int and
                previous<e["at"]<=e["end"]<=row["ns"],"invalid diagnostic interval")
        previous = e["end"]
        response = answer(client,n,tx)
        require(e["rx"]==(response.hex() if response else None),"wrong diagnostic reply")
        if kind in ("probe","get"):
            require(requests.setdefault(kind,tx)==tx,"different retry")
        kinds.append(kind)
    if client=="libcoap" and "get" in kinds:
        require(kinds[0]=="probe" and requests["get"][2:4]!=requests["probe"][2:4],"missing distinct discovery")
    extra = verify_window(row["window"],["client"],missing_client=not events)
    details = diagnosis(*streams)
    resets = kinds.count("get")
    if details["diagnostic"].startswith("GET result"):
        require(client=="coaptic" and resets and not row["killed"] and row["exit"]==101
                and not streams[0] and details["diagnostic"]=="GET result · Reset at coaptic-extended.rs line 107",
                "diagnostic not attributable to this client and stimulus")
    if details["output"]=="timeout" and client=="coap-rs":
        require(row["ns"]>=3*pairs.NS-15_625_000 and not row["killed"] and row["exit"]==0,
                "incompatible Rust timer and exit")
    pending = "no valid GET" if not resets else "indeterminate"
    if resets and details["output"]=="result":
        pending = "response output after Reset stimulus"
    elif resets and (extra or resets>1 or "control" in kinds):
        pending = "additional traffic"
    elif resets and (row["killed"] or details["output"]=="timeout"):
        pending = "no timely application failure observed"
    elif resets and row["exit"]!=0:
        pending = "abnormal exit"
    return dict(**details,resets=resets,malformed=kinds.count("invalid"),probes=kinds.count("probe"),
                trailing=len(row["window"]["extra"]),observation=pending)


def reference(controls,client,length):
    return [i for i,r in enumerate(controls["rows"])
            if r["client"]==client and r["length"]==length and r["server"]=="challenge"]


def verify(out,plan,pin,controls):
    if plan["observer"]==FIRST:
        require(pin==FIRST_PIN,"changed first Reset campaign")
    require(digest(out/"record.json")==pin and read(out/"plan.json")==plan,"wrong reset receipt")
    data = read(out/"record.json")
    rows = data["rows"]
    require(data["plan"]==plan and plan["policy"]==POLICY and
            [(r["client"],r["length"]) for r in rows]==SLOTS,"diagnostic schedule")
    names = {"record.json","plan.json"}
    seen = set()
    panic_logs = set()
    end = 0
    for i,row in enumerate(rows):
        key = f"reset-{i:02}"
        names.update(key+suffix for suffix in (".out",".err",".json"))
        expected = reference(controls,row["client"],row["length"])
        require(expected and row["controls"]==expected and row["binary"]==plan["images"][row["client"]]
                and row["result"]==review(row,files(out,key)) and read(out/(key+".json"))==row
                and digest(out/(key+".json"))==runtime.fingerprint(row),"wrong control, client or diagnostic")
        result = row["result"]
        if result["diagnostic"].startswith("GET result"):
            require(result["stderr"] not in panic_logs,"duplicate panic log")
            panic_logs.add(result["stderr"])
        times = (row["ns"],row["window"]["ns"],tuple(e["at"] for e in row["events"]))
        require(times not in seen,"copied timing")
        seen.add(times)
        a,b = row["span"]
        require(type(a) is type(b) is int and end<=a<b<=data["elapsed_ns"] and
                b-a>=row["ns"]+row["window"]["ns"],"overlapping diagnostic trials")
        end = b
    require(set(p.name for p in out.iterdir())==names and data["elapsed_ns"]<=POLICY["max_ns"] and
            sum(p.stat().st_size for p in out.iterdir())<=POLICY["max_bytes"],"wrong diagnostic roster")
    base.check_time(dict(data,uploads=[dict(elapsed_ns=r["ns"]+r["window"]["ns"]) for r in rows],isolation={}))
    return data


def acquire(paths,out,parts):
    plan,clients,controls = parts
    clean(runtime.rs.src.SUITE,plan["observer"])
    out.mkdir()
    save(out/"plan.json",plan)
    data = dict(plan=plan,started=datetime.now(timezone.utc).isoformat(),rows=[])
    start = clock()
    for i,(client,n) in enumerate(SLOTS):
        key = f"reset-{i:02}"
        row = dict(client=client,length=n,binary=plan["images"][client],events=[],killed=False,
                   controls=reference(controls,client,n))
        a = clock()-start
        try:
            capture(out,key,clients[client],row)
            row["result"] = review(row,files(out,key))
        finally:
            row["span"]=[a,clock()-start]
            save(out/(key+".json"),row)
        data["rows"].append(row)
        require(clock()-start<=POLICY["max_ns"],"diagnostic time cap")
        print(i,client,n,row["result"]["observation"],flush=True)
    data.update(elapsed_ns=clock()-start,finished=datetime.now(timezone.utc).isoformat())
    save(out/"record.json",data)
    pin = digest(out/"record.json")
    print("Retain separately",pin,flush=True)
    require(plan==inputs(*paths)[0],"client changed during run")
    clean(runtime.rs.src.SUITE,plan["observer"])
    return verify(out,plan,pin,controls)


if __name__=="__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for key in ("stage","roles","more","previous","out"):
        cli.add_argument(key,type=Path)
    mode = cli.add_mutually_exclusive_group()
    mode.add_argument("--preflight",action="store_true")
    mode.add_argument("--verify")
    args = cli.parse_args()
    paths = tuple(p.resolve() for p in (args.stage,args.roles,args.more,args.previous))
    out = args.out.resolve()
    settings = inputs(*paths,read(out/"plan.json")["observer"] if args.verify else None)
    if args.preflight:
        print(len(SLOTS),"diagnostic slots with controls")
    elif args.verify:
        print(len(verify(out,settings[0],args.verify,settings[2])["rows"]),"reset trials verified")
    else:
        acquire(paths,out,settings)
