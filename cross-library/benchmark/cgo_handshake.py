"""Independent pinned libedhoc and aquilliam, without a Coaptic endpoint.

The observer keeps a strict, redacted projection only. The libedhoc fixture
exports key material on a private pipe. No transcript, process output,
credential, session key or exporter digest is persisted. An externally pinned
proof replays the projection, not the ephemeral cryptography.
"""
import asyncio
import hmac
import json
from pathlib import Path
import re
import secrets
import socket
import subprocess
import sys
from time import perf_counter_ns as clock

import benchmark as b
import provider_handshake as p
from replay import require

GO,C = p.GO,"libedhoc"
ROOT = b.SUITE.parent
PEER = ROOT/"tools/interop/libedhoc"
C_REV = "0363bd3af02265e919e888b60ccffb4606b68f16"
C_SHA = "96c3ca28f003d7e454dd02fca95cd1d17e0574cbbbd3c3126bed34c480ddb423"
C_MANIFEST = "666387548394ec9b8799d43e44d428c6a9cc88b8d3c33a842059816b82d5ed18"
C_INPUT = {"peer.c":"10130245f9b0d8556def3af5c255ba872065322b3f7e6b9d8c51cef767d1c51f",
           "profiles.h":"e7abcb098ae26e2a94f2668a6068cdc4518116256e30ff01caafb84191bd99de"}
SCHEMA="libedhoc-aquilliam/1"
BUDGET=p.BUDGET
CLEAN="trusted"
CONTROLS={"wrong-identity":"authentication","--unknown-kid":"credential"}
CASES=tuple(("stdio",initiator,control) for control in (CLEAN,*CONTROLS) for initiator in (GO,C))
POLICY=dict(case="S-EDHOC-C-GO",method=3,suite=2,message4=True,connection_ids=["00","01"],
            credentials="Mutually pinned synthetic P-256 CCS by reference. No EAD.",
            obligation="Conditional forward profile. Message 4 required by this profile.",
            rfc=["9528#section-3.3.3","9528#section-3.6","9528#section-4.2.1",
                 "9528#section-5.2.3","9528#section-5.3.3","9528#section-5.4.3",
                 "9528#section-5.5.3","9528#section-6","9528#section-9.7","9528#appendix-A.1"],
            budget_ns=BUDGET,
            procedure="Fresh peers for every case. Direct stdio message relay in both directions. "
                      "Compare five exporter values in memory. The C sender then uses a wrong key "
                      "under the expected KID or the original key under unknown KID 23.",
            expected="Both trusted peers finish M4, agree on five custom exports and extract reciprocal IDs. "
                     "The Go receiver rejects the substituted identity at M2 or M3 and emits no next "
                     "message or session. The harness closes C input only after Go rejection.",
            oracle="Exact native controls, handshake lengths, digests, credential checks, exporter equality "
                   "and terminal status. Neither absent traffic nor process cleanup proves rejection.",
            limits="No independent re-authentication from this projection. Check an external release digest. "
                   "The fixture requires explicit refusal. Unobserved RFC 9528 section 6 delivery "
                   "and section 9.7 handling of likely forgeries receive no grade. "
                   "No plgd/go-coap or libcoap credit, Coaptic comparison, performance or persistence claim.")
BUILD=dict(libedhoc=C_REV,c_binary=C_SHA,c_manifest=C_MANIFEST,c_sources=C_INPUT,
           c_build="Release llvm-mingw 20260616 UCRT x86_64",go_binary=p.BUILD["aq_edhoc"],
           go_build=p.BUILD["go_build"],go=p.BUILD["go"],flags=p.BUILD["flags"],
           go_sources=p.SOURCE,go_modules=p.VERSION,python="3.14.4",windows=26300)


def same(a,b_,label):
    require(p.exact(a,b_),label)


def sources():
    return {path.name:p.source_hash(path) for path in
            (Path(__file__),b.HERE/"collect_cgo.py",b.HERE/"provider_handshake.py",
             b.HERE/"replay.py",b.HERE/"benchmark.py")}


def manifest(c):
    folder=c.parent/"evidence"
    found=[path for path in folder.glob("*/manifest.json") if b.digest(path)==C_MANIFEST]
    require(len(found)==1,"missing or ambiguous libedhoc build receipt")
    info=b.load(found[0])
    require(info["revision"]==C_REV and info["result"]=="passed"
            and info["executable"]["sha256"]==C_SHA and
            all(info["fixture_sha256"][k]==v for k,v in C_INPUT.items()),"different libedhoc build")


def pin(go,c,suite,diagnostic):
    require(sys.version_info[:3]==(3,14,4) and sys.getwindowsversion().build==26300,"host profile")
    require(b.git(ROOT,"rev-parse","HEAD")==suite,"wrong companion revision")
    if not diagnostic:
        require(Path(__file__).resolve().parent==b.HERE and
                b.git(ROOT,"status","--porcelain","--untracked-files=all")=="","dirty or private driver")
        for name in sources():
            require(b.git(ROOT,"ls-files","--error-unmatch","cross-library/benchmark/"+name),
                    "untracked driver dependency")
    require(b.digest(c)==C_SHA and b.digest(go)==BUILD["go_binary"]
            and b.digest(go.with_name("rebuild.json"))==BUILD["go_build"],"binary or build receipt")
    manifest(c)
    for name,value in C_INPUT.items():
        # The original C build recorded a raw CRLF checkout. Normalize only
        # line endings when comparing with its pinned fixture hash.
        rendered=(PEER/name).read_bytes().replace(b"\r\n",b"\n").replace(b"\n",b"\r\n")
        require(p.digest(rendered)==value,"C source")
    for name,value in p.SOURCE.items():
        require(b.digest(go.with_name(name))==value and
                p.source_hash(b.PEERS/"aq-edhoc"/name)==value,"Go source")
    check=subprocess.run([str(go),"version"],capture_output=True,timeout=3,
                         creationflags=subprocess.CREATE_NO_WINDOW)
    require(check.returncode==0 and not check.stderr and p.exact(p.decode(check.stdout),p.VERSION),
            "Go runtime")
    return sources()


def nonempty_digest(value):
    return p.hexdigest(value) and value!=p.digest(b"")


def c_session(role):
    return dict(method=3,suite=2,message4=True,sender_id=f"{1-role:02x}",recipient_id=f"{role:02x}",
                ead_received=[0]*4,ead_after_success=0,local_pin_match=True,peer_pin_match=True)


def c_receipt(raw,role):
    """Consume the complete C receipt. Return only a public session and TEMPORARY exporter digests."""
    require(type(raw) is dict and not {"local_pin_match","peer_pin_match"}.intersection(raw),
            "native receipt supplied an observer verdict")
    item=dict(raw)
    for key,n in (("master_secret",16),("master_salt",8)):
        require(any(p.canonical(item.pop(key),n)),"empty native export")
    for key,index in (("local",role),("peer",1-role)):
        credential=p.canonical(item.pop(key+"_credential"),82)
        require(hmac.compare_digest(p.digest(credential),p.CCS[index]),"C credential mismatch")
        item[key+"_pin_match"]=True
    hashes=[]
    exports=item.pop("exports")
    require(type(exports) is list and all(type(v) is dict for v in exports),"native exporter structure")
    for value,(label,count,n) in zip(exports,p.EXPORT,strict=True):
        record=dict(value)
        exported=p.canonical(record.pop("hex"),n)
        require(any(exported),"empty C exporter")
        same(record,dict(label=label,context=bytes(range(count)).hex(),length=n),"C exporter inputs")
        hashes.append(p.digest(exported))
    require(len(set(hashes))==len(p.EXPORT),"repeated C exporter")
    same(item,c_session(role),"C session")
    return c_session(role),hashes


def exporters(left,right):
    require(len(left)==len(right)==len(p.EXPORT) and
            all(nonempty_digest(value) for value in (*left,*right)),"invalid exporter material")
    return [dict(label=label,context_bytes=count,length=n,equal=hmac.compare_digest(a,b_))
            for (label,count,n),a,b_ in zip(p.EXPORT,left,right,strict=True)]


def peer_order(initiator):
    require(initiator in (GO,C),"initiator")
    return (initiator,C if initiator==GO else GO)


def delivery_count(case):
    _,initiator,control=case
    return 4 if control==CLEAN else (2 if initiator==GO else 3)


def expected_error(case):
    return f"ERROR message_{delivery_count(case)} {CONTROLS[case[2]]}"


def stamp(first,*remaining):
    require(type(first) is int and first>0 and all(type(v) is int for v in remaining)
            and all(a<b_ for a,b_ in zip((first,*remaining),remaining)),"noncausal event")


def grade(row,case,used):
    transport,initiator,control=case
    order=peer_order(initiator)
    require(set(row)=={"transport","initiator","responder","identity","events","start","end",
                       "go_done","c_done","work","status"},"trial fields")
    same([row["transport"],row["initiator"],row["identity"]],list(case),"trial order")
    require(row["responder"]==order[1],"responder")
    require(len(row["events"])==delivery_count(case),"missing or extra messages")
    previous=row["start"]
    for n,event in enumerate(row["events"],1):
        stamp(previous,event["seen"],event["sent"],row["end"])
        previous=event["sent"]
        value=event["input_sha256"]
        require(nonempty_digest(value) and value not in used,"duplicate or empty message")
        used.add(value)
        same(event,dict(message=n,sender=order[(n-1)%2],size=p.LENGTHS[n-1],
                        input_sha256=value,output_sha256=value,seen=event["seen"],sent=event["sent"]),
             "changed message or route")
    # The collector observes Go termination first, including before the
    # deliberate EOF to the C peer on a rejection.
    stamp(previous,row["go_done"],row["c_done"],row["end"])
    require(row["end"]-row["start"]<=BUDGET,"session deadline")
    if control==CLEAN:
        work=row["work"]
        checks=[]
        for item,(label,count,n) in zip(work["exporters"],p.EXPORT,strict=True):
            require(type(item["equal"]) is bool,"export comparison")
            checks.append(dict(label=label,context_bytes=count,length=n,equal=item["equal"]))
        same(work,dict(go=p.session(GO,order.index(GO)),c=c_session(order.index(C)),exporters=checks,
                       exits={GO:0,C:0}),"unverified completion")
        return "PASS" if all(item["equal"] for item in checks) else "FAIL"
    work=row["work"]
    if "accepted_next" in work:
        value=work["accepted_next"]
        require(nonempty_digest(value) and value not in used,"next message evidence")
        used.add(value)
        same(work,dict(accepted_next=value,number=delivery_count(case)+1),"unverified next message")
        return "FAIL"
    stamp(row["go_done"],work["close_c"],row["c_done"])
    same(work,dict(go_error=expected_error(case),go_stdout_bytes=0,close_c=work["close_c"],
                   c_cleanup="input-eof",exits={GO:1,C:1}),"no explicit rejection")
    return "PASS"


def metadata(suite,diagnostic):
    require(type(diagnostic) is bool and re.fullmatch("[0-9a-f]{40}",suite),"suite identity")
    return dict(schema=SCHEMA,suite=suite,diagnostic=diagnostic,build=BUILD,
                policy=POLICY,sources=sources())


def verify(doc,suite,*,diagnostic=False):
    same({k:v for k,v in doc.items() if k!="rows"},metadata(suite,diagnostic),"changed proof profile")
    used=set()
    results=[]
    previous=1
    for row,case in zip(doc["rows"],CASES,strict=True):
        stamp(previous,row["start"],row["end"])
        previous=row["end"]
        result=grade(row,case,used)
        require(result==row["status"],"wrong trial verdict")
        results.append(result)
    return results


def frame(record,n):
    raw=p.canonical(record["hex"],p.LENGTHS[n-1])
    same(record,dict(message=n,hex=raw.hex()),"native message")
    p.inspect(raw,n,[])
    return raw


async def finish(proc):
    code=await proc.wait()
    require(not await proc.stdout.read(1),"unexpected additional process output")
    error=await proc.stderr.read(256)
    require(len(error)<256 and not await proc.stderr.read(1),"unbounded diagnostic")
    return code,error.replace(b"\r\n",b"\n")


async def stop(procs):
    for child in procs.values():
        if child.returncode is None:
            try:
                child.kill()
            except ProcessLookupError:
                pass
        await asyncio.wait_for(child.wait(),2)
        if not child.stdin.is_closing():
            child.stdin.close()


async def launch(binary,role,args=()):
    return await asyncio.create_subprocess_exec(str(binary),role,*args,limit=8192,
            stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
            creationflags=subprocess.CREATE_NO_WINDOW)


async def negative(row,case,procs):
    go,c=procs[GO],procs[C]
    response=await go.stdout.readline()
    if response:
        n=delivery_count(case)+1
        raw=frame(p.decode(response),n)
        row["go_done"]=clock()
        row["work"]=dict(accepted_next=p.digest(raw),number=n)
        await stop(procs)
        row["c_done"]=clock()
        return
    code,err=await finish(go)
    row["go_done"]=clock()
    expected=expected_error(case)
    require(code==1 and err==expected.encode()+b"\n","Go did not explicitly reject the peer")
    close_c=clock()
    c.stdin.close()
    same(await p.receive(c),dict(error="input-eof",code=-1),"unexpected C cleanup")
    c_code,error=await finish(c)
    row["c_done"]=clock()
    require(c_code==1 and error==b"input-eof failed: -1\n","unexpected C exit")
    row["work"]=dict(go_error=expected,go_stdout_bytes=0,close_c=close_c,
                     c_cleanup="input-eof",exits={GO:code,C:c_code})


async def stdio(go,c,case):
    _,initiator,control=case
    order=peer_order(initiator)
    row=dict(transport="stdio",initiator=initiator,responder=order[1],identity=control,
             events=[],start=clock(),status=None)
    procs={}
    try:
        async with asyncio.timeout(BUDGET/1e9):
            for i,impl in enumerate(order):
                args=[control] if impl==C and control!=CLEAN else []
                procs[impl]=await launch(go if impl==GO else c,p.ROLES[i],args)
            same(await p.receive(procs[order[1]]),dict(ready=True),"responder startup")
            for n in range(1,delivery_count(case)+1):
                source=order[(n-1)%2]
                msg=frame(await p.receive(procs[source]),n)
                seen=clock()
                await p.send(procs[order[n%2]],msg.hex().encode())
                row["events"].append(dict(message=n,sender=source,size=len(msg),
                    input_sha256=p.digest(msg),output_sha256=p.digest(msg),seen=seen,sent=clock()))
            if control!=CLEAN:
                await negative(row,case,procs)
            else:
                a,aa=p.observe_session(await p.receive(procs[GO]),GO,order.index(GO),False)
                b_,bb=c_receipt(await p.receive(procs[C]),order.index(C))
                exits={}
                for name,key in ((GO,"go_done"),(C,"c_done")):
                    code,err=await finish(procs[name])
                    row[key]=clock()
                    require(code==0 and err==b"","unverified peer exit")
                    exits[name]=code
                row["work"]=dict(go=a,c=b_,exporters=exporters(aa,bb),exits=exits)
    finally:
        await stop(procs)
    row["end"]=clock()
    row["status"]=grade(row,case,set())
    return row


async def run(go,c,record):
    rows=[]
    for case in CASES:
        row=await stdio(go,c,case)
        # Only grade-checked redacted projections may enter the failure ledger.
        if record is not None:
            record(row)
        rows.append(row)
    return rows


def acquire(go,c,suite,*,diagnostic=False,record=None):
    go,c=Path(go).resolve(strict=True),Path(c).resolve(strict=True)
    doc=metadata(suite,diagnostic)
    same(pin(go,c,suite,diagnostic),doc["sources"],"driver changed before run")
    doc["rows"]=asyncio.run(run(go,c,record))
    same(pin(go,c,suite,diagnostic),doc["sources"],"changed inputs")
    verify(doc,suite,diagnostic=diagnostic)
    return doc
