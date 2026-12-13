"""Final Block1 ACK suppression and duplicate recovery at five unprotected servers."""
import argparse
from contextlib import ExitStack
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import re
import select
import sys
from time import perf_counter_ns as now

import q1_server as q
from q_clock import check_births
import upload_campaign as uploads
import upload_matrix as u
from replay import require
import wire

x,b = q.x,q.b
NS = 10**9
WAIT = 2_400_000_000
QUIET = 50_000_000
STEPS = ("initial",*(f"A{i}" for i in range(15)),"prefix","A15","written","duplicate","replayed",
         *(f"B{i}" for i in range(15)),"reused","B15","complete")
COUNTS = dict(initial=0,prefix=0,written=1,replayed=1,reused=1,complete=2)
PLANS = {"ordinary":("initial","A15","written","duplicate","replayed","B15","complete"),
         "block1":STEPS}
PLANS.update({a+"-alone":tuple(s for s in steps if s!="written") for a,steps in PLANS.items()})
POLICY = dict(cases=["R-PUT-RETRY","R-BLOCK1-RETRY"],role="server",scheduled=False,
    rfc=["7252#section-4.2","7252#section-4.5","7252#section-4.8","7252#section-5.2.1","7252#section-5.2.2","7252#section-5.8.3",
         "7959#section-2.3","7959#section-2.5","7959#section-2.9.1","9175#section-3.3"],
    obligation="Same ACK and one effect are fixture requirements. RFC 7252 section 4.5 allows "
               "relaxed duplicate handling for idempotent requests. No general violation claim.",
    profile="Windows IPv4 UDP loopback. Unprotected, fresh /sink server per trial. Reference sender "
            "and separate effect reader, one outstanding CON per socket. Two 1024 B PUTs per arm, "
            "ordinary then 16 blocks at SZX 2. Fresh server and sockets for each arm.",
    procedure="Use the upload-1 client script for A. Record the piggybacked final ACK but withhold "
              "it from the reference sender. Read the independent counter. Repeat the same final CON "
              "from the same port at 2.4 seconds. Check the counter again. Send a new full B upload "
              "with a new tag, tokens and MIDs on the original socket. Check before and after B15. "
              "Ordinary arms omit both prefixes, prefix probes and the Block1 option. "
              "Repeat each arm with no intervening read between the final CON and the retry.",
    expected="15 empty 2.31 replies per upload with matching NUM and SZX, then 2.04 stored. "
             "Byte-identical final ACK on retransmission. Block1 counters 0,0,1,1,1,2. "
             "Ordinary PUTs skip Continue and require counters 0,1,1,2. "
             "Isolated repeats omit the first post-write probe. They measure cumulative effects only.",
    limits="One deterministic retransmission per server. Suppression at the reference receiver, "
           "not physical loss. Report Continue M independently under the atomic upload profile. "
           "A missing or changed ACK fails this strict service even if the counter remains one. "
           "A and B use the same body, so stale bytes cannot be distinguished. No native client recovery, "
           "performance, crash, authenticated or exactly-once guarantee. An Empty ACK is valid "
           "CoAP but different from the recorded completion. Check 2 s for any further reply. "
           "Unexpected traffic invalidates acquisition rather than awarding an endpoint pass.",
    seed="A uses upload_matrix.put. B increments MIDs by 512 and tokens by 256 and uses tag V. "
         "The six counter probes use upload_matrix.probe in order.",
    oracle="Replay 7 and 39 requests with the counter read, then 6 and 38 without it. "
           "Validate worker and endpoint, identical requests, counters and a fresh upload.",
    arms=list(PLANS),checked_to_sent_ns=5_000_000,
    ready_ns=5*NS,deadline_ns=2*NS,retry_ns=WAIT,retry_slack_ns=200_000_000,
    quiet_ns=QUIET,duplicate_drain_ns=2*NS,trial_ns=25*NS,order=list(u.STACKS),body_sha256=sha256(u.BODY).hexdigest())


def request(step,arm):
    if step in COUNTS:
        return u.probe(list(COUNTS).index(step))
    if step=="duplicate":
        step="A15"
    if arm.startswith("ordinary"):
        a=step=="A15"
        return u.coap_message(3,0x500f if a else 0x520f,b"\xa1\x0f" if a else b"\xa2\x0f",
                              [(11,b"sink"),(12,b"*"),(292,b"U" if a else b"V")],u.BODY)
    i=int(step[1:])
    if step[0]=="A":
        return u.put(i)
    return u.coap_message(3,0x5200+i,(0xa200+i).to_bytes(2,"big"),
                          [(11,b"sink"),(12,b"*"),(27,bytes([16*i+(10 if i<15 else 2)])),
                           (292,b"V")],u.BODY[64*i:64*i+64])


def header(suite,diagnostic):
    require(type(diagnostic) is bool and re.fullmatch("[0-9a-f]{40}",suite),"suite identity")
    inputs = x.source()
    original = b.load(x.BASE/"upload-1.json")
    uploads.verify(original)
    inputs.update(server=original["hashes"],versions=original["versions"],core=original["core"],
                  upload_sources=original["source_files"])
    files = [Path(__file__),b.HERE/"q1_server.py",b.HERE/"q_clock.py"]
    return dict(schema="block1-ack/1",suite=suite,diagnostic=diagnostic,inputs=inputs,policy=POLICY,
                sources={p.name:x.c.observe.digest(p) for p in files})


def pin(stage,suite,diagnostic):
    require(b.git(b.SUITE,"rev-parse","HEAD")==suite,"changed checkout")
    commands,_ = q.pin(stage,suite,diagnostic)
    commands.update(coaptic=[stage/"upload-rust/final/coaptic-upload.exe"],
                    libcoap=[stage/"upload-native/c/Release/upload-libcoap.exe"])
    doc = header(suite,diagnostic)
    for name,cmd in commands.items():
        require(b.digest(cmd[0])==doc["inputs"]["server"][name] and
                b.capture([*cmd,"version"])==doc["inputs"]["versions"][name],"adapter mismatch")
    return commands,doc


def silence(sockets,deadline):
    for _ in range(20):
        remaining=max(0,deadline-now())
        require(not select.select(sockets,[],[],remaining/NS)[0],"unexpected traffic")
        if now()>=deadline:
            return
    raise ValueError("clock repeatedly woke early")


def drain(step):
    if step=="duplicate":
        return POLICY["duplicate_drain_ns"]
    return QUIET if step in ("A15","B15","complete") else 0


def collect(row,cmd,inputs):
    name,arm=row["name"],row["arm"]
    diagnostics={}
    with ExitStack() as stack:
        port,pid=stack.enter_context(b.server(cmd,diagnostics,include_pid=True,mode="serve"))
        worker,binding=x.owner(pid,"server",name,inputs)
        if worker.pid!=pid:
            stack.callback(x.stop_child,worker)
        origin,reader=[stack.enter_context(b.datagram_socket()) for _ in range(2)]
        binding["birth_us"]=round(worker.create_time()*1e6)
        row.update(binding=binding,peer=port,origin=origin.getsockname()[1],
                   reader=reader.getsockname()[1],ready=now())
        for step in PLANS[arm]:
            row["issue"]=step
            sock=reader if step in COUNTS else origin
            tx=request(step,arm)
            if step=="duplicate":
                silence([origin,reader],first+WAIT)
            else:
                silence([origin,reader],0)
            event=dict(step=step,request=tx.hex(),local=sock.getsockname()[1],start=now(),
                       owned=x.check_socket(worker,port))
            silence([origin,reader],0)
            event["checked"]=now()
            require(sock.sendto(tx,(b.LOOPBACK,port))==len(tx),"short send")
            event["sent"]=now()
            if step=="A15":
                first=event["sent"]
            data,source=x.c.observe.receive_for(sock,POLICY["deadline_ns"])
            event["received"]=now()
            require(source is None or (source==(b.LOOPBACK,port) and 4<=len(data)<=1472),
                    "unexpected datagram")
            event.update(reply=data.hex() if source else None,port=port if source else None,
                         withheld=step=="A15" and source is not None)
            row["events"].append(event)
            if step!="duplicate" and not source:
                raise ValueError("incomplete transfer before recovery")
            if drain(step):
                silence([origin,reader],event["received"]+drain(step))
            event["end"]=now()
        row["issue"]="shutdown"
        row["rechecked"]=x.check_socket(worker,port)
        silence([origin,reader],0)
    require(not diagnostics,"server diagnostics")
    row.update(issue=None,end=now())


def grade(row,name,arm,inputs,owners):
    require(row["arm"]==arm and set(row)=={"name","arm","start","end","events","binding","peer","origin","reader","ready",
                       "issue","rechecked"} and row["issue"] is None and row["name"]==name,"trial schema")
    q.session(row,name,inputs,owners)
    require(row["ready"]-row["start"]<=POLICY["ready_ns"] and
            row["end"]-row["start"]<=POLICY["trial_ns"],"trial budget")
    previous=row["ready"]
    replies={}
    counts={}
    bad_reply=set()
    failures=[]
    signals=[]
    result="No reply"
    for step,e in zip(PLANS[arm],row["events"],strict=True):
        require(set(e)=={"step","request","reply","port","local","start","owned","sent","received",
                         "end","withheld","checked"},"exchange schema")
        tx=request(step,arm)
        local=row["reader"] if step in COUNTS else row["origin"]
        x.equal([e["step"],e["request"],e["local"],e["withheld"]],
                [step,tx.hex(),local,step=="A15"],"wrong retry schedule")
        at=e["owned"]["at"]
        x.times(previous,e["start"],at,e["sent"],e["received"],e["end"],row["end"])
        require(type(e["checked"]) is int and at<=e["checked"]<e["sent"]
                and e["sent"]-e["checked"]<=POLICY["checked_to_sent_ns"],"send readiness guard")
        x.equal(e["owned"],dict(worker=row["binding"]["worker"],port=row["peer"],at=at),
                "socket ownership")
        previous=e["end"]
        require(e["end"]-e["received"]>=drain(step),"quiet period")
        if step=="A15":
            first=e["sent"]
        if step=="duplicate":
            delay=e["sent"]-first
            require(WAIT<=e["start"]-first and delay<=WAIT+POLICY["retry_slack_ns"],"retry time")
        elapsed=e["received"]-e["sent"]
        raw=e["reply"]
        if raw is None:
            require(step=="duplicate" and e["port"] is None and elapsed>=POLICY["deadline_ns"],
                    "unexpected or early timeout")
            failures.append("duplicate timeout")
            replies[step]=None
            continue
        require(type(e["port"]) is int and e["port"]==row["peer"] and
                re.fullmatch("(?:[0-9a-f]{2}){4,1472}",raw),"return port or payload")
        replies[step]=raw
        try:
            msg=wire.decode(bytes.fromhex(raw),block1_response=True)
            if step=="duplicate":
                result="Empty ACK" if msg.type==wire.ACK and msg.code==0 else (
                    ("ACK " if msg.type==wire.ACK else "Non-ACK ")+f"{msg.code>>5}.{msg.code&31:02d}")
            wire.check(elapsed<=POLICY["deadline_ns"],"late response")
            wire.check(msg.type==wire.ACK and msg.mid==tx[2:4],"expected matching ACK")
            wire.check(msg.code!=0,"Empty ACK without piggybacked receipt")
            msg=u.reply(dict(tx=tx.hex(),rx=raw,ns=elapsed),tx)
            opt=dict(msg.options).get(27)
            if step in COUNTS:
                wire.check(msg.code==69 and opt is None and re.fullmatch(b"[0-9]{1,3}",msg.body),
                           "invalid count response")
                value=int(msg.body)
                wire.check(msg.body==str(value).encode(),"noncanonical count")
                counts[step]=value
                if value!=COUNTS[step]:
                    failures.append(f"{step} count {value}, expected {COUNTS[step]}")
            elif step in ("A15","B15","duplicate"):
                wire.check(msg.code==68 and msg.body==b"stored" and
                           (opt is None or (arm.startswith("block1") and opt==b"\xf2")),
                           "expected 2.04 stored")
            else:
                num=int(step[1:])
                wire.check(msg.code==95 and not msg.body and opt is not None,"missing 2.31")
                n,more,exp=wire.decode_block2(opt)
                wire.check(n==num and exp==2,"Continue NUM or SZX")
                if not more:
                    signals.append(step)
        except wire.Mismatch as exc:
            bad_reply.add(step)
            if step=="duplicate" and result=="No reply":
                result="Malformed reply"
            failures.append(step+" "+str(exc))
    final=row["rechecked"]
    x.times(previous,final["at"],row["end"])
    x.equal(final,dict(worker=row["binding"]["worker"],port=row["peer"],at=final["at"]),
            "lost server socket")
    same=replies["duplicate"]==replies["A15"]
    if not same:
        failures.append("different final ACK")
    expected={k:COUNTS[k] for k in PLANS[arm] if k in COUNTS}
    effects=counts==expected
    complete=counts.get("replayed")
    recovered=(complete is not None and counts.get("complete")==complete+1
               and (not arm.startswith("block1") or counts.get("reused")==complete)
               and not any(k.startswith("B") for k in bad_reply))
    return dict(status="FAIL" if failures else "PASS",same_ack=same,counts=counts,
                counts_match=effects,duplicate_reply=result,recovered=recovered,
                retry_after_ns=delay,continue_m_clear=signals,
                reason=", ".join(failures) if failures else "Same final ACK. One effect, then fresh upload stored.")


def verify(doc,suite,diagnostic=False):
    x.equal({k:v for k,v in doc.items() if k not in ("rows","finished")},header(suite,diagnostic),
            "changed retry inputs")
    require(datetime.fromisoformat(doc["finished"]).tzinfo==timezone.utc,"UTC required")
    owners=set()
    previous=0
    births=[]
    plan=((name,arm) for name in u.STACKS for arm in PLANS)
    for (name,arm),record in zip(plan,doc["rows"],strict=True):
        require(set(record)=={"trial","verdict"},"record fields")
        row=record["trial"]
        require(previous<row["start"],"overlapping servers")
        x.equal(grade(row,name,arm,doc["inputs"],owners),record["verdict"],"retry verdict")
        previous=row["end"]
        births.append((row,row["binding"]))
    check_births(births)


def capture(stage,out,diagnostic):
    pending=out.with_suffix(".incomplete.json")
    require(not pending.exists() and not out.exists() and not out.is_relative_to(b.SUITE.parent),
            "new private path required")
    suite=b.git(b.SUITE,"rev-parse","HEAD")
    commands,meta=pin(stage,suite,diagnostic)
    doc=dict(meta,rows=[])
    owners=set()
    try:
        for name,arm in ((name,arm) for name in u.STACKS for arm in PLANS):
            trial=dict(name=name,arm=arm,start=now(),events=[],issue="setup")
            record=dict(trial=trial)
            doc["rows"].append(record)
            collect(trial,commands[name],meta["inputs"])
            v=record["verdict"]=grade(trial,name,arm,meta["inputs"],owners)
            print(name,arm,v["status"],v["duplicate_reply"],v["counts"],len(v["continue_m_clear"]),flush=True)
        x.equal(pin(stage,suite,diagnostic)[1],meta,"inputs changed during trial")
        doc["finished"]=datetime.now(timezone.utc).isoformat()
        verify(doc,suite,diagnostic)
        data=(json.dumps(doc,indent=2,sort_keys=True)+"\n").encode()
        require(len(data)<512*1024,"record budget")
        with out.open("xb") as stream:
            stream.write(data)
        print(sha256(data).hexdigest())
    except Exception:
        with pending.open("x",encoding="utf8") as stream:
            json.dump(doc,stream)
        raise


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage",type=Path)
    parser.add_argument("out",type=Path)
    parser.add_argument("--diagnostic",action="store_true")
    args=parser.parse_args()
    capture(args.stage.resolve(),args.out.resolve(),args.diagnostic)
