"""Reverse EDHOC refusal controls against the pinned Aquilliam sender.

Stdio observes native authentication and abort only. The fixture does not
exercise RFC 9528 section 6 error-message delivery. Replay requires an external
record digest. No raw messages, native output or exporter hashes are retained.
"""
import asyncio
from copy import deepcopy
import hmac
from pathlib import Path
import re
import subprocess
import platform
from time import perf_counter_ns as clock

import provider_handshake as p

GO, RUST = p.GO, p.RUST
DIR = Path(__file__).resolve().parent
ROOT = p.HERE.parents[1]
# Trusted sessions precede the three affected role controls.
CASES = ((RUST,0), (GO,0), (RUST,2), (GO,3), (RUST,4))
IMAGES = {GO:p.BUILD["aq_edhoc"], RUST:p.BUILD["edhoc_peer"]}
BUDGET = p.BUDGET
HOST = dict(windows_build=p.PROFILE["windows_build"],python=p.PROFILE["python"],psutil="7.2.2")
ORACLE = "270c3ba9fea29b8d0543d1b13dd7c9ff1079b30a12b25abc100fa28fbb339a5e"
POLICY = dict(
    case="S-EDHOC-REVERSE-ABORT", method=3, cipher_suite=2, message4=True,
    references=["9528#section-3.6","9528#section-4.2.1","9528#section-5.3.3",
                "9528#section-5.4.3","9528#section-5.5.3","9528#section-6","9528#section-9.7"],
    obligation="Sections 5.3.3, 5.4.3 and 5.5.3 prescribe error and abort for processing failures. "
               "Section 6 allows suppressing errors and section 9.7 permits ignoring a likely forgery "
               "without sending an error or aborting. Explicit Authentication and abort are required "
               "by this pinned Coaptic fixture. Other implementations may handle forgeries differently.",
    error_delivery="NOT TESTED", budget_ns=BUDGET,
    profile="Pinned static P-256 CCS by KID, C_I=0 C_R=1, no EAD. Windows x64 stdio. "
            "Fresh processes and native ephemeral randomness per trial, 192-byte limit.",
    procedure="First establish matched clean sessions in both roles and compare five exporters. "
              "In separate sessions invert only the low bit of the last octet of Go message 2, "
              "3 or 4 before sending it to the Coaptic receiver.",
    expected="Immediately reject on the receiver with exactly Authentication, exit 1 and no next "
             "message or session output. Close the waiting sender only after receiver termination. "
             "The message 4 sender can finish its own session. No credit from EOF or timeout.",
    oracle="Native process and source identities, ordered bounded relay events and exit receipts. "
           "Reject repeated frames. A failed clean control cannot qualify rejection in that role.",
    limits="Redacted replay checks commitments and expected work only. It cannot independently "
           "prove the live XOR, exporter comparison or authentication. No CoAP, OSCORE traffic "
           "or performance grade.")
PHASES = ("startup","relay","receipt","shutdown","deadline")
ROLES = p.ROLES


def same(a,b,label):
    p.require(p.exact(a,b),label)


def pin(go,rust,suite,diagnostic):
    import psutil
    import sys
    p.require(p.pin(go,rust,ROOT,diagnostic)==suite,"changed build or suite revision")
    same(dict(windows_build=sys.getwindowsversion().build,python=platform.python_version(),
              psutil=psutil.__version__),HOST,"wrong runtime")
    p.require(p.source_hash(Path(p.__file__))==ORACLE,"changed base oracle")
    if not diagnostic:
        path=Path(__file__).resolve()
        p.require(path.parent==p.HERE,"uninstalled driver")
        raw=subprocess.check_output(["git","-C",str(ROOT),"show","HEAD:"+path.relative_to(ROOT).as_posix()],
                                    stderr=subprocess.DEVNULL,timeout=5)
        p.require(p.digest(raw)==p.source_hash(path),"untracked or mismatched driver")
    return header(suite,diagnostic)


def header(suite,diagnostic):
    p.require(type(diagnostic) is bool and re.fullmatch("[a-f0-9]{40}",suite),"revision")
    p.require(p.source_hash(Path(p.__file__))==ORACLE,"wrong base oracle")
    return dict(schema="reverse-edhoc/2",suite=suite,diagnostic=diagnostic,host=HOST.copy(),
                driver=p.source_hash(Path(__file__)),base=ORACLE,build=deepcopy(p.BUILD),
                policy=deepcopy(POLICY))


def order(*points):
    p.require(all(type(v) is int and v>0 for v in points)
              and all(a<b for a,b in zip(points,points[1:])),"noncausal evidence")


def binding(impl,role,pid,birth_us):
    p.require(type(pid) is int and 0<pid<2**32 and type(birth_us) is int and
              10**15<birth_us<10**16,"invalid process identity")
    return dict(role=ROLES[role],image=IMAGES[impl],pid=pid,birth_us=birth_us)


def identity(child,impl,role):
    import psutil
    proc=psutil.Process(child.pid)
    p.require(proc.is_running() and p.digest(Path(proc.exe()).read_bytes())==IMAGES[impl]
              and proc.cmdline()[1:]==[ROLES[role]],"unexpected running peer or flags")
    return binding(impl,role,child.pid,round(proc.create_time()*1_000_000))


def event(n,initiator,fault,source,output,seen,sent):
    changed=n==fault
    size=p.LENGTHS[n-1]
    return dict(number=n,sender=p.sides(initiator)[(n-1)%2],size=size,
                input_sha256=source,output_sha256=output,
                xor_sha256=p.digest(bytes(size-1)+bytes([changed])),seen=seen,sent=sent)


def relay(raw,n,row):
    # The independent check on the bytewise XOR runs before writing to stdin.
    delivered,info=p.relay(raw,n,[],row["fault"],row["events"])
    diff=bytes(a^b for a,b in zip(raw,delivered,strict=True))
    p.require(diff==bytes(len(raw)-1)+bytes([row["fault"]==n]),"unexpected mutation")
    return delivered,info


def exits(fault):
    return {RUST:dict(code=int(bool(fault)),error="Authentication" if fault else ""),
            GO:dict(code=1,error=f"ERROR message_{fault+1} other") if fault in (2,3)
               else dict(code=0,error="")}


def expected_sessions(initiator,fault):
    return {impl:p.session(impl,i) for i,impl in enumerate(p.sides(initiator))
            if not fault or (impl==GO and fault==4)}


def check_exporters(checks):
    okay=True
    for item,(label,count,length) in zip(checks,p.EXPORT,strict=True):
        p.require(type(item["equal"]) is bool,"nonboolean exporter result")
        same(item,dict(label=label,context_bytes=count,length=length,equal=item["equal"]),
             "wrong exporter vector")
        okay=okay and item["equal"]
    return okay


def check_failure(work,initiator,fault,used,last,end):
    p.require(fault in (2,3,4),"not a negative control")
    order(last,work["at"],end)
    if fault==4:
        want=dict(at=work["at"],session=p.session(RUST,0))
    else:
        fingerprint=work["next_sha256"]
        p.require(p.hexdigest(fingerprint) and fingerprint not in used,"invalid next frame")
        used.add(fingerprint)
        want=dict(at=work["at"],next_message=fault+1,next_sha256=fingerprint,
                  size=p.LENGTHS[fault])
    same(work,want,"wrong acceptance evidence")


def grade(row,case,used,clean):
    initiator,fault=case
    p.require(set(row)=={"initiator","fault","start","ready","end","events","bindings","work",
                         "issue","status","error_delivery"},"unexpected fields")
    same([row["initiator"],row["fault"]],[initiator,fault],"changed direction or fault")
    p.require(row["error_delivery"]=="NOT TESTED","no error-message delivery evidence")
    peers=p.sides(initiator)
    p.require(not fault or peers[fault%2]==RUST,"wrong challenged receiver")
    order(row["start"],row["end"])
    issue=row["issue"]
    bound=row["bindings"]
    p.require(set(bound)<=set(peers) and len({v["pid"] for v in bound.values()})==len(bound),
              "repeated or unknown processes")
    for impl,v in bound.items():
        same(v,binding(impl,peers.index(impl),v["pid"],v["birth_us"]),"process identity")
        identity_key=(v["pid"],v["birth_us"])
        p.require(identity_key not in used,"reused process identity")
        used.add(identity_key)
    p.require(type(row["events"]) is list,"events must be a list")
    if row["ready"] is None:
        p.require(not row["events"] and issue in ("startup","deadline") and row["work"] is None,
                  "missing responder readiness")
        return "BLOCKED"
    p.require(set(bound)==set(peers),"missing native binding")
    order(row["start"],row["ready"],row["end"])
    last=row["ready"]
    count=fault or 4
    p.require(len(row["events"])<=count,"extra message")
    for n,e in enumerate(row["events"],1):
        order(last,e["seen"],e["sent"],row["end"])
        last=e["sent"]
        a,b=e["input_sha256"],e["output_sha256"]
        p.require(p.hexdigest(a) and p.hexdigest(b) and (a!=b)==(n==fault)
                  and a not in used and b not in used,"altered or duplicated message")
        used.update((a,b))
        same(e,event(n,initiator,fault,a,b,e["seen"],e["sent"]),"relay mismatch")
    if issue in PHASES:
        p.require(issue!="startup" and row["work"] is None,"unsound incomplete evidence")
        return "PARTIAL"
    p.require(len(row["events"])==count and row["end"]-row["start"]<=BUDGET,"incomplete or late")
    work=row["work"]
    if issue=="accepted-corruption":
        check_failure(work,initiator,fault,used,last,row["end"])
        return "FAIL"
    p.require(issue is None and set(work)=={"sessions","exporters","exits","receiver_stdout_bytes",
              "rust_done","close_go","go_done","waiting_go"},"unsubstantiated terminal work")
    same(work["sessions"],expected_sessions(initiator,fault),"wrong session boundary")
    same(work["exits"],exits(fault),"wrong receiver verdict or sender shutdown")
    order(last,work["rust_done"],work["go_done"],row["end"])
    if fault in (2,3):
        order(work["rust_done"],work["close_go"],work["go_done"])
        same(work["waiting_go"],dict(running=True,stdin_open=True),"premature sender exit")
    else:
        p.require(work["close_go"] is None and work["waiting_go"] is None,"unexpected input closure")
    if fault:
        same(work["receiver_stdout_bytes"],0,"extra receiver output")
        same(work["exporters"],[],"no paired export after corruption")
        return "PASS" if clean.get(initiator)=="PASS" else "PARTIAL"
    p.require(work["receiver_stdout_bytes"] is None,"missing positive receipt")
    return "PASS" if check_exporters(work["exporters"]) else "FAIL"


def verify(record,suite,*,diagnostic=False):
    same({k:v for k,v in record.items() if k!="rows"},header(suite,diagnostic),"changed inputs")
    previous=1
    used,clean=set(),{}
    results=[]
    for row,case in zip(record["rows"],CASES,strict=True):
        order(previous,row["start"],row["end"])
        previous=row["end"]
        result=grade(row,case,used,clean)
        p.require(result==row["status"],"wrong outcome")
        if not case[1]:
            clean[case[0]]=result
        results.append(result)
    return results


def replay(raw,suite,sha256,*,diagnostic=False):
    raw=raw.replace(b"\r\n",b"\n")
    p.require(p.digest(raw)==sha256,"external digest required")
    return verify(p.decode(raw),suite,diagnostic=diagnostic)


def message(line,n):
    raw=p.canonical(line["hex"],p.LENGTHS[n-1])
    same(line,dict(message=n,hex=raw.hex()),"invalid native frame")
    p.inspect(raw,n,[])
    return raw


async def terminal(child,expected):
    code=await child.wait()
    p.require(await child.stdout.read(1)==b"","unexpected extra output")
    diagnostic=await child.stderr.read(128)
    p.require(len(diagnostic)<128 and not await child.stderr.read(1),"oversize native diagnostic")
    want=(expected["error"]+"\n").encode() if expected["error"] else b""
    p.require(code==expected["code"] and diagnostic.replace(b"\r\n",b"\n")==want,
              "unexpected native exit")
    return expected


async def receipts(row,procs):
    initiator,fault=row["initiator"],row["fault"]
    roles=p.sides(initiator)
    work=dict(exits={},sessions={},exporters=[],receiver_stdout_bytes=None,close_go=None,waiting_go=None)
    want=exits(fault)
    if fault:
        line=await procs[RUST].stdout.readline()
        if line:
            p.require(len(line)<=8192 and line.endswith(b"\n"),"truncated extra receipt")
            item=p.decode(line)
            if fault==4:
                public,_=p.observe_session(item,RUST,0,False)
                evidence=dict(at=clock(),session=public)
            else:
                raw=message(item,fault+1)
                evidence=dict(at=clock(),next_message=fault+1,next_sha256=p.digest(raw),size=len(raw))
            row.update(issue="accepted-corruption",work=evidence)
            return
        work["receiver_stdout_bytes"]=0
    else:
        receipt,rust_hashes=p.observe_session(await p.receive(procs[RUST]),RUST,roles.index(RUST),False)
        work["sessions"][RUST]=receipt
    work["exits"][RUST]=await terminal(procs[RUST],want[RUST])
    work["rust_done"]=clock()
    if fault in (2,3):
        peer=procs[GO]
        same(identity(peer,GO,roles.index(GO)),row["bindings"][GO],"changed sender")
        work["waiting_go"]=dict(running=peer.returncode is None,stdin_open=not peer.stdin.is_closing())
        p.require(all(work["waiting_go"].values()),"sender already stopped")
        work["close_go"]=clock()
        peer.stdin.close()
    else:
        receipt,go_hashes=p.observe_session(await p.receive(procs[GO]),GO,roles.index(GO),False)
        work["sessions"][GO]=receipt
        if not fault:
            for (label,count,length),a,b in zip(p.EXPORT,rust_hashes,go_hashes,strict=True):
                work["exporters"].append(dict(label=label,context_bytes=count,length=length,
                                              equal=hmac.compare_digest(a,b)))
    work["exits"][GO]=await terminal(procs[GO],want[GO])
    work["go_done"]=clock()
    row["work"]=work


async def trial(go,rust,case):
    initiator,fault=case
    order_=p.sides(initiator)
    row=dict(initiator=initiator,fault=fault,start=clock(),ready=None,events=[],bindings={},
             work=None,issue=None,status=None,error_delivery="NOT TESTED")
    phase="startup"
    procs={}
    try:
        async with asyncio.timeout(BUDGET/1e9):
            for i,impl in enumerate(order_):
                program=go/"aq-edhoc.exe" if impl==GO else rust/"edhoc_peer.exe"
                proc=await asyncio.create_subprocess_exec(str(program),ROLES[i],
                    stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                    limit=8192,creationflags=subprocess.CREATE_NO_WINDOW)
                procs[impl]=proc
                row["bindings"][impl]=identity(proc,impl,i)
            same(await p.receive(procs[order_[1]]),dict(ready=True),"responder readiness")
            row["ready"]=clock()
            phase="relay"
            for n in range(1,(fault or 4)+1):
                raw=message(await p.receive(procs[order_[(n-1)%2]]),n)
                at=clock()
                delivered,info=relay(raw,n,row)
                await p.send(procs[order_[n%2]],delivered.hex().encode())
                row["events"].append(event(n,initiator,fault,info["input_sha256"],
                                           info["output_sha256"],at,clock()))
            phase="receipt"
            await receipts(row,procs)
    except TimeoutError:
        row.update(issue="deadline",work=None)
    except Exception:
        # Never serialize native output, exception text or private inputs.
        row.update(issue=phase,work=None)
    finally:
        for proc in procs.values():
            if proc.returncode is None:
                try:
                    proc.kill()
                except ProcessLookupError:
                    pass
            await asyncio.wait_for(proc.wait(),2)
            if not proc.stdin.is_closing():
                proc.stdin.close()
    row["end"]=clock()
    if row["end"]-row["start"]>BUDGET:
        row.update(issue="deadline",work=None)
    return row


async def run(go,rust):
    rows=[]
    used,clean=set(),{}
    for case in CASES:
        row=await trial(go,rust,case)
        row["status"]=grade(row,case,used,clean)
        if not case[1]:
            clean[case[0]]=row["status"]
        rows.append(row)
    return rows


def acquire(go,rust,suite,*,diagnostic=False):
    go,rust=Path(go).resolve(strict=True),Path(rust).resolve(strict=True)
    doc=pin(go,rust,suite,diagnostic)
    doc["rows"]=asyncio.run(run(go,rust))
    same(pin(go,rust,suite,diagnostic),{k:v for k,v in doc.items() if k!="rows"},"changed inputs")
    verify(doc,suite,diagnostic=diagnostic)
    return doc
