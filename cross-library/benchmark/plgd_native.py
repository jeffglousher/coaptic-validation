"""Additional native plgd profile. Local synthetic exchanges only, no timing grade."""
from contextlib import contextmanager
from pathlib import Path
from hashlib import sha256
from queue import Queue
from time import perf_counter_ns as now
import json
import re
import subprocess
from threading import Thread

import argparse
from datetime import datetime, timezone
import os
import platform
import sys

import qblock_campaign as q
import plgd_rust as rust
import plgd_vectors as vectors
import provider_oscore as protected
from qblock_campaign import b, run, require

GO="plgd-3.9.2"
APP="coaptic"
C="libcoap"
STEPS={**q.STEPS,"oscore":("initial","put","readback")}
DIRECTIONS=[(a,c) for x in (APP,C) for a,c in ((GO,x),(x,GO))]


@contextmanager
def relay(port,step):
    proxy=run.Proxy(port,"profiles")
    try:
        with proxy:
            yield proxy
    except RuntimeError as exc:
        if not str(exc).startswith("proxy failed:") or proxy.error is None:
            raise
        step["relay_error"]="WinError 10054" if "[WinError 10054]" in proxy.error else "relay failure"


@contextmanager
def serve(exe,stack,secure):
    if stack!=GO:
        with run.Server(exe,"oscore" if secure else "udp") as svc:
            yield svc.ready,svc.proc,svc
        return
    with subprocess.Popen([str(exe),"server"],stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE,stderr=subprocess.PIPE) as proc:
        lines=Queue(maxsize=8)
        def drain():
            for line in proc.stdout:
                lines.put_nowait(line.decode("ascii").rstrip("\r\n"))
        thread=Thread(target=drain,daemon=True)
        thread.start()
        try:
            banner=lines.get(timeout=6)
            require(re.fullmatch(r"READY [1-9]\d{0,4}",banner),"unrecognized Go banner")
            ready=dict(peer=GO,port=int(banner.split()[1]),transport="oscore" if secure else "udp")
            yield ready,proc,lines
        finally:
            if proc.poll() is None:
                proc.kill()
            proc.wait(timeout=5)
            thread.join(timeout=2)
            require(not thread.is_alive() and not proc.stderr.read(1024),"Go server diagnostic")


def observe(exes,client,server,flow):
    secure=flow=="oscore"
    with serve(exes[server],server,secure) as (ready,proc,lines):
        row=dict(server=ready,steps=[])
        for i,name in enumerate(STEPS[flow]):
            step={}
            with relay(ready["port"],step) as proxy:
                step.update(front=list(proxy.front.getsockname()),back=list(proxy.back.getsockname()),
                          trace=proxy.trace,operation=name,start=now())
                if client==GO:
                    args=[f"127.0.0.1:{proxy.number}",str(i)] if secure else [str(proxy.number),name]
                    res=subprocess.run([str(exes[client]),"client",*args],capture_output=True,timeout=16)
                    step["result"]=dict(exit_code=res.returncode,
                        line=res.stdout.decode("ascii").rstrip("\r\n"),
                        diagnostic=sha256(res.stderr).hexdigest() if res.stderr else None)
                elif secure:
                    step["result"]=run.request(exes[client],"oscore",proxy.number,timeout=q.DEADLINE,
                        path="test" if not i else "methods",method="PUT" if i==1 else "GET",
                        payload=b"alpha" if i==1 else b"",sequence=(0,100,300)[i])
                else:
                    step["result"]=run.request(exes[client],"udp",proxy.number,path=flow,
                        timeout=q.DEADLINE,method="POST" if name=="upload" else "GET",
                        payload=q.BODY if name=="upload" else b"",qblock1=name=="upload",qblock2=name=="large")
                step["finish"]=now()
            row["steps"].append(step)
            if proc.poll() is not None:
                break
        row["server_exit"]=proc.poll()
        row["alive"]=proc.poll() is None
    if server==GO:
        row["server_events"]=list(lines.queue)
    else:
        require(lines.stdout_after_ready_complete and not lines.stdout_after_ready_truncated
                and not lines.stdout_after_ready_error,"incomplete server diagnostics")
        events=bytes(lines.stdout_after_ready)
        row["server_events"]=[] if not events else [sha256(events).hexdigest()]
        if events and not secure:
            print(server,events[:256],flush=True)
    return row


MODULE=b.PEERS/"plgd392"
FILES=("protected.go","qmatch.go","go.mod","go.sum")
IMAGES={"qmatch":"e34e0a48b16b3d8d394fbb76fb2b800a22750c7958b40e501a998d00fd09c70e",
        "protected":"95228885c793e11598f2d929bc342f71fb32222f78c7396c3d00aebd54c21de8",
        APP:"860370a5d01e8cef29b2f4bbc703bda92a06f9b626019a6ad91e82a37a22566c",
        C:q.HASHES[C]}
ENV=dict(GOOS="windows",GOARCH="amd64",GOAMD64="v1",GOWORK="off",GOTOOLCHAIN="local",
         GOPROXY="off",GOENV="off",GOMAXPROCS="2",CGO_ENABLED="0",GOFLAGS="")
FLAGS=["build","-mod=readonly","-trimpath","-buildvcs=false","-p=2"]
POLICY=dict(schema="plgd-native/1",version="3.9.2",commit="4ed141d680a666713373aed252a7d95eb6c555cb",
    module="github.com/plgd-dev/go-coap/v3",sum="h1:NpUyvKnmA68Wa27D/QvP9MG5Cpv6ZfSDT4kps6kuCs4=",
    go="go version go1.26.9 windows/amd64", flags=FLAGS, env=ENV, binaries=IMAGES,
    C=q.POLICY["toolchains"][C],rust=rust.CORE,driver=rust.BASE,lock=rust.LOCK,
    vectors=vectors.POLICY, roles=[a+"->"+c for a,c in DIRECTIONS],
    qblock=q.POLICY["rfc"],oscore=["8613#section-7.4","8613#section-8","8613#appendix-C.1"],
    obligation="Supplementary, conditional on native support. No substitution for plgd 3.6.0.",
    procedure="IPv4 UDP loopback, forwarding relay, one fresh client per operation. "
        "One server per flow. One attempt each. 12 s request budget (Go OSCORE 5 s), 16 s host cap. "
        "Unprotected CON POST /upload 2000 bytes i modulo 251, counters before and after. "
        "CON GET /large with the same pattern. Q-only transfers, ordinary counter reads. "
        "OSCORE C.1 volatile GET /test, PUT /methods alpha, GET /methods at sequences 0, 100, 300. "
        "Allow a single authenticated Echo retry on the first GET to C. Go replay window 32.",
    expected="Q1 two blocks 1024+976, one tag, Size1, 2.01 and counters 0:0 to 1:1. "
        "Q2 two blocks 1024+976, stable ETag, Size2, 2.05 and exact bytes at the client. "
        "OSCORE 2.05 core-test-payload, 2.01 empty, 2.05 alpha verified independently.",
    limits="Windows host, one serial lifecycle per direction. OSCORE positives only. "
        "No replay, persistence, protected Q, benchmark, EDHOC or full release credit. "
        "Coaptic fixture has 14 routes, four calls, zero deferred, 4096-byte bodies. "
        "Go buffers whole representations. Resource guarantees are unmatched.")


def encoded(value):
    return (json.dumps(value,allow_nan=False,sort_keys=True,separators=(",",":"))+"\n").encode()


def sources():
    import process_audit, oscore_qblock1, protected_pairs
    files=[Path(m.__file__) for m in (protected,process_audit,oscore_qblock1,protected_pairs,rust,vectors)]
    files.extend([Path(__file__),*(MODULE/n for n in FILES)])
    return {**q.sources(),**{p.resolve().relative_to(q.ROOT).as_posix():
            sha256(p.read_bytes().replace(b"\r\n",b"\n")).hexdigest() for p in files}}


def control(x,client,server,body):
    req=x.take("request",0,1)
    opts={11:[b"upload"]}
    if client==C:
        opts[292]=q.tag(req)
    require(req.options==opts and not req.body,"counter request")
    rep=x.take("response",2,69)
    require(rep.mid==req.mid and rep.token==req.token and rep.body==body and
            rep.options==({12:[b""]} if server==GO else {}),"counter readback")


def probe(x):
    req=x.take("request",0,1)
    require(not req.body and req.options=={11:[b".well-known",b"core"],31:[b""]},"discovery probe")
    rep=x.take("response",2,69)
    require(rep.mid==req.mid and rep.token==req.token and rep.body==b'</>;rt="core"'
            and rep.options=={4:q.etag(rep),12:[b"("],28:[b"\x0d"],31:[b""]},"discovery result")
    return {req.token}


def go_upload(x,*,interrupted=False):
    tag=None
    for i,block in enumerate((b"\x0e",b"\x16")):
        req=x.take("request",0,2)
        tag=tag or q.tag(req)
        require(req.body==q.BODY[i*1024:(i+1)*1024] and req.options==
                {11:[b"upload"],12:[b"*"],19:[block],31:[b"\x0e"],60:[b"\x07\xd0"],292:tag},
                "Go Q-Block1 with Q-Block2 preference")
        if not i or not interrupted:
            x.ack(req,65 if i else 0)



def check_profile(step,client,server,secure):
    # These are native fixture invariants, not general RFC restrictions.
    trace=step["trace"]
    first=trace[0]["time_ns"]
    last=max(e["time_ns"] for e in trace if e["direction"]=="response")
    budget=5 if secure and client==GO else 12
    require(0<last-first<=budget*10**9,"wire exceeds request budget")
    result=step["result"]
    if client!=GO:
        require(result["host_total_ns"]>=trace[-1]["time_ns"]-first and
                result["elapsed_ns"]>=last-first and
                result["elapsed_us"]==result["elapsed_ns"]/1000 and
                result["host_total_us"]==result["host_total_ns"]/1000,"native clock consistency")
    if secure:
        return
    for event in trace:
        m=q.decode(bytes.fromhex(event["hex"]))
        if event["direction"]=="request" and m.code:
            if client==GO and step["operation"] in ("large","upload"):
                require(len(q.tag(m)[0])==8 and len(m.token)==8,"native Go identity")
            if client==C and m.options.get(11)!=[b".well-known",b"core"]:
                protected.audit.check_native_tag(q.tag(m)[0])
            if client==APP and m.code==2:
                require(len(q.tag(m)[0])==8,"native Coaptic tag")
        if event["direction"]=="response" and 31 in m.options and len(m.body)>16:
            metadata={k:v for k,v in m.options.items() if k in (4,12,14)}
            require(metadata=={APP:{4:[b"lg-1"]},GO:{4:[b"large"],12:[b"*"]},
                    C:{4:[b"\x01"],12:[b"*"],14:[b"<"]}}[server],"native representation changed")


def check_exit(row):
    # An interrupted transaction is evidence only for the exact verified prefix.
    diagnostic=b'{"event":"error","message":"poll: Q-Block requires a body identity","schema":"coaptic-peer/2"}\n'
    require(row["server_events"]==[sha256(diagnostic).hexdigest()] and
            type(row["server_exit"]) is int and row["server_exit"]==1 and row["alive"] is False,
            "missing native exit report")
    ready=row["server"]
    require(ready==dict(peer=APP,port=ready["port"],transport="udp",event="ready",
                        schema=run.SCHEMA,stack="coaptic UDP"),"different server")
    pre,st=row["steps"]
    require(pre["operation"]=="before" and "relay_error" not in pre
            and encoded(pre["result"])==encoded(dict(exit_code=0,line="RESULT 69 303a30",diagnostic=None))
            and st["operation"]=="upload" and st["relay_error"]=="WinError 10054"
            and encoded(st["result"])==encoded(dict(exit_code=1,line="",
                diagnostic="7c8a201a212ce8d38198c2a80d61c87737ea86cadf1cb4904fddea0eafd71ef6")),
            "changed interrupted receipts")
    require(0<pre["start"]<pre["finish"]<st["start"]<st["finish"] and
            all(0<step["finish"]-step["start"]<=16*10**9 for step in (pre,st)),
            "interrupted order")
    x=q.Exchange(pre,ready["port"],pre["start"])
    control(x,GO,APP,b"0:0")
    require(not x.items and x.last<=pre["finish"],"bad initial counter")
    check_profile(pre,GO,APP,False)
    y=q.Exchange(st,ready["port"],st["start"])
    require(y.last<=st["finish"] and len(st["trace"])==4 and
            st["trace"][-1]["direction"]=="request" and
            st["trace"][-1]["hex"]==st["trace"][-2]["hex"],"retry differs")
    go_upload(y,interrupted=True)
    require(len(y.items)==1,"missing exact final retry")
    check_profile(st,GO,APP,False)


def check_row(row,client,server,flow,previous):
    secure=flow=="oscore"
    ready=row["server"]
    base=dict(peer=server,port=ready["port"],transport="oscore" if secure else "udp")
    if server!=GO:
        base.update(schema=run.SCHEMA,event="ready",stack="coaptic "+("OSCORE" if secure else "UDP"))
        if server==C:
            base.update(stack="libcoap 4.3.5b",libcoap_patch_sha256="none")
    require(ready==base and row["alive"] is True and row["server_exit"] is None,"server not live")
    events=[]
    for i,(name,step) in enumerate(zip(STEPS[flow],row["steps"],strict=True)):
        require(step["operation"]==name and "relay_error" not in step,"incomplete relay")
        x=q.Exchange(step,ready["port"],previous)
        require(type(step["start"]) is type(step["finish"]) is int and
                previous<step["start"]<=step["trace"][0]["time_ns"]<=x.last<=step["finish"]
                and step["finish"]-step["start"]<=16*10**9,"unbound trial")
        previous=step["finish"]
        if secure:
            _,code,body=protected.exchange(step["trace"],client,server,(0,1,3)[i])
            if server==GO:
                events.append(f"RESULT {i} {code} {body.hex()}")
        else:
            code,body=q.ANSWERS[name]
            if name in ("before","after"):
                control(x,client,server,body)
            else:
                probes=probe(x) if client==C else set()
                if name=="upload" and client==GO:
                    go_upload(x)
                else:
                    (q.upload if name=="upload" else q.download)(x,probes)
            require(not x.items,"extra datagram")
        check_profile(step,client,server,secure)
        result=step["result"]
        if client==GO:
            prefix=f"RESULT {i} " if secure else "RESULT "
            require(encoded(result)==encoded(dict(exit_code=0,line=prefix+f"{code} {body.hex()}",
                                                   diagnostic=None)),"wrong Go client result")
        else:
            require(result["schema"]==run.SCHEMA and result["event"]=="response" and
                    type(result["exit_code"]) is int and result["exit_code"]==0 and
                    type(result["code"]) is int and result["code"]==code and
                    result["payload_hex"]==body.hex() and result.get("echo_retries",0)==0 and
                    result["clock"]["name"]==("std::time::Duration" if client==APP else "QueryPerformanceCounter")
                    and 0<run.validate_timing(result)<=q.DEADLINE*10**6 and
                    result["elapsed_ns"]<=result["host_total_ns"]<=step["finish"]-step["start"],
                    "native response or deadline")
    require(row["server_events"]==events,"wrong server dispatch")


def summarize(data):
    cases=vectors.verify(data["vectors"])
    results=[]
    previous=0
    for client,server in DIRECTIONS:
        for flow in STEPS:
            key=client+"->"+server+"/"+flow
            row=data["runs"][key]
            try:
                check_row(row,client,server,flow,previous)
                status,why="PASS",""
            except (ValueError,RuntimeError,AssertionError,q.wire.Mismatch) as exc:
                status,why="FAIL",str(exc)
            previous=row["steps"][-1]["finish"]
            results.append(dict(id=key,client=client,server=server,flow=flow,status=status,reason=why,
                datagrams=sum(len(st["trace"]) for st in row["steps"]),exit=row["server_exit"],
                operations=[st["operation"] for st in row["steps"]]))
    require(set(data["runs"])=={r["id"] for r in results},"wrong roster")
    return dict(cases=cases,results=results)


def paths(stage,recheck=False):
    rust_dir=stage/"recheck" if recheck else stage
    return {APP:rust_dir/"peer-coaptic.exe",C:b.SUITE/"target/interop-stock/Release/peer-libcoap.exe",
            **{key:stage/(key+".exe") for key in ("qmatch","protected")}}


def identity(stage,go,env,policy):
    recheck=policy is not POLICY
    rust_dir=stage/"recheck" if recheck else stage
    require(not b.git(q.ROOT,"status","--porcelain"),"collector requires committed source")
    for name in FILES:
        require((stage/name).read_bytes().replace(b"\r\n",b"\n")==
                (MODULE/name).read_bytes().replace(b"\r\n",b"\n"),"different Go source")
    def cmd(*args):
        return subprocess.check_output([str(go),*args],cwd=stage,env=env,text=True,timeout=60).strip()
    require(cmd("version")==POLICY["go"] and cmd("mod","verify")=="all modules verified","Go environment")
    info=json.loads(cmd("list","-mod=readonly","-m","-json",POLICY["module"]))
    require(info["Version"]=="v"+POLICY["version"] and info["Sum"]==POLICY["sum"]
            and "Replace" not in info,"substituted dependency")
    require(b.digest(go)=="5b25a4a434c7bbba11112a94c3fa9c1502c0f377bd971705ee8e07b8e3c12620","compiler")
    require({name:b.digest(path) for name,path in paths(stage,recheck).items()}==policy["binaries"],"changed images")
    builds={}
    for key in ("qmatch","protected"):
        text=cmd("version","-m",key+".exe")
        require("\tdep\t"+POLICY["module"]+"\tv3.9.2\t"+POLICY["sum"] in text,"wrong plgd")
        builds[key]=text.splitlines()
    proof=json.loads((rust_dir/"rust.json").read_bytes())
    require(proof["binary"]==policy["binaries"][APP] and proof["core"]==policy["rust"] and proof["suite"]==rust.BASE
            and proof["args"]==rust.ARGS and proof["lock"]==rust.LOCK and
            proof["log"]==b.digest(rust_dir/"rust-build.jsonl") and
            all(proof["units"][key]["fresh"] is False for key in ("coaptic","peer-coaptic")),
            "Rust provenance")
    return dict(builds=builds,rust=proof,driver=b.digest(go),sources=sources(),
                python=platform.python_version(),platform=platform.platform(),arch=platform.machine(),
                suite=b.git(q.ROOT,"rev-parse","HEAD"))


RECHECK=dict(POLICY,rust="dc685f9fc20fe25f3bfd3fce3a3eeda2cd738bc5",binaries=dict(IMAGES,coaptic="b6adf4be74f146435c64668a43e53e9d932afe281408be85edb976e95385201a"),
             qblock=[*POLICY["qblock"],"9177#section-4.7"],
             procedure=POLICY["procedure"].replace("Allow a single","Require a single"))


def capture(stage,go,out,recheck):
    policy=RECHECK if recheck else POLICY
    env={k:v for k,v in os.environ.items() if not k.upper().startswith("GO") or
         k in ("GOCACHE","GOMODCACHE","GOPATH")}
    env.update(ENV)
    require(not out.exists() and out.parent.is_dir() and not out.is_relative_to(q.ROOT),"fresh output")
    before=identity(stage,go,env,policy)
    data=dict(policy=policy,inputs=before,vectors=vectors.collect(go,stage,env),runs={})
    images=paths(stage,recheck)
    for client,server in DIRECTIONS:
        for flow in STEPS:
            key=client+"->"+server+"/"+flow
            images[GO]=images["protected" if flow=="oscore" else "qmatch"]
            data["runs"][key]=observe(images,client,server,flow)
            print(key,data["runs"][key]["server_exit"],flush=True)
    data["finished"]=datetime.now(timezone.utc).isoformat()
    require(identity(stage,go,env,policy)==before,"changed build or collector")
    data["summary"]=summarize(data)
    body=encoded(data)
    require(len(body)<=512*1024,"record budget")
    with out.open("xb") as file:
        file.write(body)
    print(sha256(body).hexdigest(),len(body),flush=True)
    for r in data["summary"]["results"]:
        print(r["status"],r["id"],r["reason"])


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    for arg in ("stage","go","output"):
        parser.add_argument(arg,type=Path)
    parser.add_argument("--recheck",action="store_true")
    args=parser.parse_args()
    capture(args.stage.resolve(),args.go.resolve(),args.output.resolve(),args.recheck)
