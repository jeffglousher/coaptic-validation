"""Native Go and aiocoap OSCORE, positive loopback flows using RFC 8613 C.1."""
import asyncio
from contextlib import asynccontextmanager
from datetime import datetime,timezone
from hashlib import sha256
from importlib.metadata import version
import json
from pathlib import Path
import platform
import subprocess
import sys

import plgd_native as n
from plgd_native import GO,protected as p,require,now

PY=p.PY
DIRECTIONS=((GO,PY),(PY,GO))
STEPS=(0,1,3)
POLICY=dict(schema="plgd-python/1",go={k:n.POLICY[k] for k in
            ("version","commit","module","sum","go","flags","env")},image=n.IMAGES["protected"],
            python=p.DEPS,requirement=n.POLICY["oscore"],obligation=n.POLICY["obligation"],
            procedure="Windows IPv4 UDP loopback. Forwarding relay. One persistent server per direction. "
                      "Fresh client per request, sequences 0, 100, 300. Five seconds per exchange. "
                      "One attempt per role with a sixteen second host limit per operation.",
            expected="GET /test returns 2.05 core-test-payload. PUT /methods alpha returns empty 2.01. "
                     "GET /methods returns 2.05 alpha. Require exact readback, delivery and both receipts.",
            limits="Public volatile test contexts. The wire decoder shares aiocoap with one endpoint. "
                   "No timing grade, negative controls, storage or setup claim.")


@asynccontextmanager
async def server(exe,name,row):
    if name==GO:
        with n.serve(exe,GO,True) as (ready,proc,lines):
            yield ready["port"]
            row["alive"]=proc.poll() is None
        row["effects"]=list(lines.queue)
        return
    app=p.pyserver
    site=app.Site()
    row["effects"]=[]
    site.add_resource(("test",),app.Value(p.PUBLIC,row["effects"]))
    site.add_resource(("methods",),app.Value(b"",row["effects"]))
    credentials=app.CredentialsMap()
    context=p.oracle.FixtureContext(server=True)
    context.authenticated_claims=["public-fixture"]
    credentials["public-fixture"]=context
    port=n.run.port()
    svc=await p.aiocoap.Context.create_server_context(app.OscoreSiteWrapper(site,credentials),
        bind=("127.0.0.1",port),transports=["simplesocketserver"])
    try:
        yield port
    finally:
        await svc.shutdown()


def go_client(exe,port,i):
    r=subprocess.run([exe,"client",f"127.0.0.1:{port}",str(i)],capture_output=True,timeout=16)
    return dict(exit_code=r.returncode,line=r.stdout.decode("ascii").rstrip("\r\n"),
                diagnostic=sha256(r.stderr).hexdigest() if r.stderr else None)


async def observe(exe,client,peer,row):
    async with server(exe,peer,row) as port:
        row.update(port=port,steps=[])
        for i,index in enumerate(STEPS):
            step={}
            row["steps"].append(step)
            with n.relay(port,step) as relay:
                step.update(front=list(relay.front.getsockname()),back=list(relay.back.getsockname()),
                            trace=relay.trace,start=now(),index=index)
                if client==PY:
                    step["result"]=await p.pyclient.exchange(relay.number,index)
                else:
                    step["result"]=await asyncio.to_thread(go_client,exe,relay.number,i)
                step["finish"]=now()
                await asyncio.sleep(0.05)
            step["closed"]=now()


def check(row,client,peer,last):
    expected=[]
    require("failure" not in row and (client,peer) in DIRECTIONS,"missing direction")
    for i,(index,step) in enumerate(zip(STEPS,row["steps"],strict=True)):
        require("relay_error" not in step and type(step["index"]) is int and step["index"]==index,
                "wrong operation or relay failure")
        trace=step["trace"]
        clock=n.q.Exchange(step,row["port"],last)
        start,finish,closed=(step[k] for k in ("start","finish","closed"))
        span=clock.last-trace[0]["time_ns"]
        require(all(type(v) is int for v in (start,finish,closed)) and last<start<=trace[0]["time_ns"]
                and start<clock.last<=finish<closed and finish-start<=16*p.NS
                and 0<span<=5*p.NS,"exchange boundaries")
        _,code,body=p.exchange(trace,client,peer,index)
        line=f"RESULT {i} {code} {body.hex()}"
        event=step["result"]
        if client==GO:
            required=dict(exit_code=0,line=line,diagnostic=None)
        else:
            elapsed=event["elapsed_ns"]
            require(type(elapsed) is int and span<=elapsed<=min(finish-start,5*p.NS),"Python clock")
            required=dict(event="response",code=code,payload_hex=body.hex(),elapsed_ns=elapsed)
            expected.append(line)
        require(n.encoded(required)==n.encoded(event),"wrong client result")
        last=closed
    if peer==GO:
        require(row["alive"] is True,"Go server exit")
    else:
        expected=[b"alpha".hex()]
    require(row["effects"]==expected,"wrong server effects")
    return last


def verify(doc):
    require(doc["policy"]==POLICY,"changed policy")
    last=0
    for client,peer in DIRECTIONS:
        last=check(doc["runs"][client+"->"+peer],client,peer,last)
    require(len(doc["runs"])==2,"extra directions")


def identity(exe):
    root=Path(__file__).resolve().parent
    paths=[Path(m.__file__).resolve() for m in (p.pyclient,p.pyserver,p.oracle,p.audit,p,n,n.q,n.run)]
    sources={q.name:sha256(q.read_bytes().replace(b"\r\n",b"\n")).hexdigest()
             for q in [*paths,Path(__file__)]}
    require(n.rust.digest(exe)==POLICY["image"] and {k:version(k) for k in p.DEPS}==p.DEPS,"peer mismatch")
    git=lambda *args:subprocess.check_output(["git",*args],cwd=root,text=True).strip()
    require(not git("status","--porcelain","--",str(Path(__file__).resolve()),*map(str,paths)),
        "changed collector source")
    return dict(suite=git("rev-parse","HEAD"),sources=sources,python=sys.version,system=platform.platform(),
                arch=platform.machine(),python_hash=n.rust.digest(Path(sys.executable)))


async def collect(exe,out):
    require(not out.exists(),"new output required")
    doc=dict(policy=POLICY,identity=identity(exe),runs={},start=datetime.now(timezone.utc).isoformat())
    for client,peer in DIRECTIONS:
        key=client+"->"+peer
        row=doc["runs"][key]={}
        try:
            await observe(exe,client,peer,row)
        except Exception as exc:
            row["failure"]=type(exc).__name__
    doc["finish"]=datetime.now(timezone.utc).isoformat()
    require(doc["identity"]==identity(exe),"source drift")
    with out.open("xb") as f:
        f.write(n.encoded(doc))
    verify(doc)
    print("Verified both directions and six operations",n.rust.digest(out))


if __name__=="__main__":
    asyncio.run(collect(*map(Path,sys.argv[1:])))
