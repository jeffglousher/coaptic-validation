"""Native negative controls. No RFC 9177 transfer grade."""
import argparse
from contextlib import ExitStack
from datetime import datetime, timezone
from hashlib import sha256, shake_256
import json
from pathlib import Path
import platform
import re
import secrets
import select
import sys
import subprocess
import threading
import queue
from time import perf_counter_ns as now

import benchmark as b
import client_soak as c
import qblock_campaign as q
from replay import require
import upload_matrix as u
import wire

B = b.HERE
HERE = Path(__file__).resolve().parent
BASE = B/"evidence/windows-20261211/extended"
PEERS = ("go-coap","coap-rs","aiocoap")
CLIENT = "e1a958b8fcca7bb608a3bdd14bc5ed26be646589ea08c0afd57fb2ed2ed69c33"
SERVER = "8caf22ba1b854c97e54788533fac5d5a467ac3544a8c6d22aa93f2e17abac5be"
NS = 1_000_000_000
DRAIN = 100_000_000
POLICY = dict(
    reference="P-QBLOCK", cases=["Q1-INCOMPLETE-EFFECT","Q2-UNSOLICITED-PREFIX"],
    obligation="Conditional critical-option behavior and atomic endpoint contract.",
    rfc=["9177#section-4.1","9177#section-4.2","9177#section-4.3","9177#section-4.4",
         "9177#section-4.6","7252#section-4.2","7252#section-5.4.1"],
    profile="Unprotected UDP IPv4 Windows loopback, direct wire driver. One native process "
            "and UDP socket per trial, NSTART 1. No relay, loss, retransmit or injected fallback.",
    server="Original upload-1 /sink. GET counter, PUT first 1024 of 2000 bytes with Q-Block1 "
           "NUM=0 M=1 SZX=6, Size1 and Request-Tag. Withhold the final 976. GET counter, "
           "ordinary 1024-byte complete PUT control under a new tag, GET final counter. "
           "First fragment deliberately equals the fixture's entire ordinary body.",
    client="Original clients-2 GET /test. Three serial GETs and correlated piggybacked ACKs. "
           "A complete 16-byte representation, an unsolicited Q-Block2 16-byte first fragment "
           "M=1 SZX=0, Size2=32 and ETag, then a complete fresh 16-byte control. "
           "The driver deliberately sends Q-Block2 without an advertisement as a negative control.",
    seed="Server body = common LARGE_BODY. Client challenges = SHAKE256(seed || n || exact GET), "
         "fresh 32-byte seed per process. Retain only synthetic public body data.",
    expected="Unknown critical CON options require 4.02. No effect before complete Q1. "
             "A Q2 prefix alone must never be delivered as the complete GET result. "
             "Unrecognized critical piggybacked responses require rejection. Any 2.xx final result "
             "from the full-body client is a failure after only the first Q2 fragment. "
             "The pinned Go refusal must identify option 19 to count as evidence of Q1 rejection.",
    budget="5 s server or 10 s client ready, 2 s per exchange, 100 ms quiet each. "
           "Fresh client process after any interrupted run.",
    oracle="q_ext.grade reconstructs stimuli, exact control receipts, counter changes, "
           "challenge delivery and timing. No negative inference from timeouts.",
    limits="Scope is the measured full-body adapter and its native implementation together. "
           "A raw option or partial body may be exposed by design. No native support inference, "
           "no successful Q transfers, client opt-in, general compliance or performance claims. "
           "P-QBLOCK remains open for all six cells even if a diagnostic passes.")


def equal(a,b,label):
    require(json.dumps(a,sort_keys=True,allow_nan=False)==json.dumps(b,sort_keys=True,allow_nan=False),label)


def source():
    a=BASE/"clients-2.json"
    b1=BASE/"upload-1.json"
    require(c.observe.digest(a)==CLIENT and c.observe.digest(b1)==SERVER,"changed reference")
    client,server=b.load(a),b.load(b1)
    native=client["trial"]["plan"]["source"]
    parents=b.SUITE.parent
    matched={}
    for path in ("cross-library/peers/upload_aiocoap.py","cross-library/peers/soak_aiocoap.py",
                 "cross-library/peers/coap-rs-peer/examples/rs-upload.rs",
                 "cross-library/peers/coap-rs-peer/examples/rs-soak.rs",
                 "tools/benchmark/peers/go/cmd/upload-coap/main.go",
                 "tools/benchmark/peers/go/cmd/soak-client/main.go"):
        value=c.observe.digest(parents/path)
        require(value==native["sources"].get(path,server["source_files"].get(path)),
                "different adapter "+path)
        matched[path]=value
    return dict(sources={**matched,**{p.name:c.observe.digest(p) for p in (
        Path(__file__), B/"benchmark.py", B/"replay.py", B/"wire.py", B/"upload_matrix.py",
        B/"client_soak.py", B/"observe_peer.py", B/"qblock_campaign.py", parents/"tools/interop/run.py")}},
        references={"clients-2":CLIENT,"upload-1":SERVER}, client_suite=client["suite"],
        host={k:native[k] for k in ("os","target","python","psutil")},
        server_suite=server["suite"], versions={k:u.VERSIONS[k] for k in PEERS},
        client={k:native["binaries"][k] for k in PEERS},
        server={k:server["hashes"][k] for k in PEERS},
        python_package=native["package_sha256"], python_image=client["trial"]["bindings"]["aiocoap"]["image"],
        server_tools=server["toolchains"], client_logs={k:native["logs"][k] for k in ("rust","go")},
        client_tools="Go 1.26.9 Windows amd64, Rust 1.99.0 release. See retained build logs.")


def identity(stage):
    suite=b.git(b.SUITE.parent,"rev-parse","HEAD")
    require(HERE==B and b.git(b.SUITE.parent,"status","--porcelain")==""
            and b.git(b.SUITE.parent,"ls-files","--error-unmatch","--","cross-library/benchmark/q_ext.py")
            == "cross-library/benchmark/q_ext.py", "use a clean installed suite")
    doc=source()
    commands={"client":{k:[stage/"soak-clients"/c.BINARIES[k]] for k in PEERS[:2]},
              "server":{"go-coap":[stage/"upload-native/upload-coap.exe"],
                        "coap-rs":[stage/"upload-rust/final/rs-upload.exe"]}}
    for role,path in (("client","soak_aiocoap.py"),("server","upload_aiocoap.py")):
        commands[role]["aiocoap"]=[Path(sys.executable),"-I","-B",b.PEERS/path]
        for k,cmd in commands[role].items():
            require(b.digest(cmd[0])==doc[role][k] and
                    b.capture(cmd+["version"])==doc["versions"][k],"wrong native "+role+" "+k)
    for k,h in doc["client_logs"].items():
        require(b.digest(stage/"soak-clients"/k/"build.log")==h,"different client build")
    info=c.observe.identity()
    isolated=b.capture([sys.executable,"-I","-B","-c","import aiocoap;print(aiocoap.__file__)"])
    supervised=c.observe.metadata.distribution("aiocoap").locate_file("aiocoap/__init__.py")
    require(Path(isolated).samefile(supervised),"different isolated aiocoap package")
    check_host(doc,platform.platform(),platform.machine(),sys.version,c.psutil.__version__)
    require(info["package_sha256"]==doc["python_package"]
            and b.digest(Path(sys._base_executable))==doc["python_image"],"wrong Python")
    return commands,dict(suite=suite,inputs=doc,policy=POLICY,diagnostic=False,system=platform.platform(),
                         python=sys.version,driver=b.digest(Path(sys.executable)),target=platform.machine(),
                         psutil=c.psutil.__version__)


def check_host(inputs,system,target,python,psutil):
    equal(dict(os=system,target=target,python=python,psutil=psutil),inputs["host"],"wrong host")


def put(n):
    token=(0x2200+n).to_bytes(2,"big")
    mid=0x1100+n
    opts=[(11,b"sink")]
    if n not in (2,4):
        return u.coap_message(1,mid,token,opts)
    opts.append((12,b"*"))
    if n==2:
        opts.extend([(19,b"\x0e"),(60,b"\x07\xd0"),(292,b"Q")])
    else:
        opts.extend([(60,b"\x04\x00"),(292,b"U")])
    return u.coap_message(3,mid,token,opts,wire.LARGE_BODY)


def reply(n,seed,raw):
    msg=wire.decode(raw)
    require(msg.type==wire.CON and msg.code==1 and msg.token and not msg.body
            and msg.options==[(11,b"test")],"wrong GET or Q2 advertisement")
    body=shake_256(seed+bytes([n])+raw).digest(16)
    opts=[(4,body[:4]),(28,bytes([32 if n==2 else 16]))]
    if n==2:
        opts.append((31,b"\x08"))
    return wire.response(wire.ACK,69,msg.mid,msg.token,body,q.run.coap_options(opts)),body


def quiet(sock):
    stop=now()+DRAIN
    while (left:=stop-now())>0:
        require(not select.select([sock],[],[],left/NS)[0],"extra datagram")


def owner(pid,role,name,inputs):
    parent=c.psutil.Process(pid)
    children=parent.children(recursive=True)
    require(not children or (name=="aiocoap" and len(children)==1),"ambiguous worker")
    worker=children[0] if children else parent
    image=inputs["python_image"] if name=="aiocoap" else inputs[role][name]
    require(b.digest(Path(parent.exe()))==inputs[role][name] and
            b.digest(Path(worker.exe()))==image,"different running image")
    return worker,dict(launcher=pid,worker=worker.pid,image=image)


def check_socket(worker,port):
    ports=[s.laddr.port for s in worker.net_connections(kind="udp4")]
    require(ports==[port],"wrong socket owner")
    return dict(port=port,worker=worker.pid,at=now())


def stop_child(worker):
    if worker.is_running():
        worker.terminate()
        worker.wait(timeout=2)


def serve(row,cmd,name,inputs):
    with ExitStack() as stack:
        sock=stack.enter_context(b.datagram_socket())
        proc=stack.enter_context(subprocess.Popen([*cmd,"serve"],stdin=subprocess.DEVNULL,
                                 stdout=subprocess.PIPE,stderr=subprocess.STDOUT,bufsize=0))
        stack.callback(b.stop,proc)
        output=queue.Queue(maxsize=4)
        pump=threading.Thread(target=c.drain,args=(proc.stdout,output),daemon=True)
        pump.start()
        _,text=output.get(timeout=5)
        ready=re.fullmatch(r"READY ([0-9]{1,5})",text)
        require(ready and 0<int(ready[1])<=65535,"invalid native port")
        port=int(ready[1])
        worker,binding=owner(proc.pid,"server",name,inputs)
        if worker.pid!=proc.pid:
            stack.callback(stop_child,worker)
        row.update(peer=port,local=sock.getsockname()[1],binding=binding,events=[])
        for n in range(1,6):
            request=put(n)
            e=dict(request=request.hex(),start=now())
            row["events"].append(e)
            e["owned"]=check_socket(worker,port)
            require(sock.sendto(request,(b.LOOPBACK,port))==len(request),"short server request")
            e["sent"]=now()
            data,addr=c.observe.receive_for(sock,2*NS)
            require(addr and addr[0]==b.LOOPBACK,"missing loopback reply")
            e.update(received=now(),port=addr[1],reply=data.hex())
            quiet(sock)
            e["end"]=now()
        require(worker.is_running() and proc.poll() is None and output.empty(),"server stopped or noisy")
    row.update(end=now(),alive_after_controls=True)


def read(row,cmd,name,inputs):
    seed=secrets.token_bytes(32)
    with ExitStack() as stack:
        sock,proc,lines,_,pump=c.start(stack,cmd)
        worker,binding=owner(proc.pid,"client",name,inputs)
        if worker.pid!=proc.pid:
            stack.callback(stop_child,worker)
        row.update(local=sock.getsockname()[1],binding=binding,events=[],seed=seed.hex())
        for n in range(1,4):
            e=dict(start=now(),command=f"GET {n}")
            row["events"].append(e)
            require(lines.empty(),"unexpected receipt")
            proc.stdin.write((e["command"]+"\n").encode())
            raw,addr=c.observe.receive_for(sock,2*NS)
            require(addr and addr[0]==b.LOOPBACK,"missing loopback GET")
            row.setdefault("peer",addr[1])
            e.update(received=now(),port=addr[1],request=raw.hex())
            e["owned"]=check_socket(worker,addr[1])
            data,_=reply(n,seed,raw)
            e.update(send_start=now(),reply=data.hex())
            require(sock.sendto(data,addr)==len(data),"short reply")
            e["sent"]=now()
            at,text=lines.get(timeout=2)
            parse_receipt(text,n)
            e.update(at=at,receipt=text)
            quiet(sock)
            e["end"]=now()
        proc.stdin.write(b"STOP\n")
        row.update(exit=proc.wait(timeout=2),exited=now())
        pump.join(1)
        require(not pump.is_alive() and lines.qsize()==1 and lines.get()[1]=="","extra output")
        quiet(sock)
        row["end"]=now()


def times(*values):
    require(all(type(t) is int and t>0 for t in values) and
            all(a<b for a,b in zip(values,values[1:])),"bad monotonic times")


def parse_receipt(text,n):
    # At most 16 bytes of application data were sent to this client.
    match=re.fullmatch(fr"RESULT {n} ([1-9][0-9]{{0,2}}) ((?:[0-9a-f]{{2}}){{0,16}})",text)
    require(match and int(match[1])>>5 in (2,4,5),"malformed application result")
    return int(match[1]),bytes.fromhex(match[2])


def grade(row,role,name,inputs):
    local,peer=row["local"],row["peer"]
    require(local!=peer and all(type(p) is int and 0<p<65536 for p in (local,peer)),"bad sockets")
    binding=row["binding"]
    image=inputs["python_image"] if name=="aiocoap" else inputs[role][name]
    require(set(binding)=={"image","launcher","worker"} and binding["image"]==image
            and all(type(binding[k]) is int and binding[k]>0 for k in
            ("launcher","worker")) and
            ((binding["launcher"]==binding["worker"])==(inputs[role][name]==image)),
            "wrong process")
    client=role=="client"
    extra={"seed","exit","exited"} if client else {"alive_after_controls"}
    require(set(row)=={"start","end","local","peer","binding","events"}|extra
            and len(row["events"])==(3 if client else 5),"incomplete controls")
    times(row["start"],row["events"][0]["start"],row["end"])
    require(row["events"][0]["start"]-row["start"]<=(10 if client else 5)*NS,"startup deadline")
    previous=row["start"]
    mids=set()
    etags=set()
    counts=[]
    for n,e in enumerate(row["events"],1):
        fields={"start","received","port","request","owned","reply","sent","end"}
        require(set(e)==fields|({"command","send_start","at","receipt"} if client else set()),"fields")
        times(previous,e["start"],e["end"])
        previous=e["end"]
        equal(e["owned"],dict(port=peer,worker=binding["worker"],at=e["owned"]["at"]),"wrong owner")
        require(type(e["port"]) is int and e["port"]==peer,"port changed")
        req=bytes.fromhex(e["request"])
        rep=bytes.fromhex(e["reply"])
        require(e["request"]==req.hex() and e["reply"]==rep.hex() and req[2:4] not in mids,
                "stale or noncanonical packet")
        mids.add(req[2:4])
        if client:
            times(e["start"],e["received"],e["owned"]["at"],e["send_start"],e["sent"],e["at"],e["end"])
            require(e["at"]-e["start"]<=2*NS and e["end"]-e["at"]>=DRAIN,"client timing")
            require(re.fullmatch("[0-9a-f]{64}",row["seed"]),"changed seed")
            expected,body=reply(n,bytes.fromhex(row["seed"]),req)
            require(rep==expected and e["command"]==f"GET {n}","changed Q2 stimulus")
            require(body[:4] not in etags,"repeated ETag")
            etags.add(body[:4])
            if n==2:
                fragment=q.decode(rep)
                require(fragment.options=={4:[body[:4]],28:[b"\x20"],31:[b"\x08"]}
                        and len(fragment.body)==16,"Q2 shape")
            code,data=parse_receipt(e["receipt"],n)
            exact=code==69 and data==body
            if n==2:
                success=code>>5==2
                delivered=data==body
            else:
                require(exact,"failed ordinary receipt")
        else:
            times(e["start"],e["owned"]["at"],e["sent"],e["received"],e["end"])
            require(e["received"]-e["start"]<=2*NS and e["end"]-e["received"]>=DRAIN,"server timing")
            require(req==put(n),"changed PUT or probe")
            if n==2:
                fragment=q.decode(req)
                require(fragment.options=={11:[b"sink"],12:[b"*"],19:[b"\x0e"],60:[b"\x07\xd0"],
                                           292:[b"Q"]} and len(fragment.body)==1024,"Q1 shape")
            m=q.decode(rep)
            require(m.type==wire.ACK and m.mid==req[2:4] and
                    m.token==(req[4:6] if m.code else b""),"wrong response identity")
            require((m.code==0 and len(rep)==4) or m.code>>5 in (2,4,5),"invalid ACK shape")
            if n in (1,3,5):
                require(m.code==69 and m.body in (b"0",b"1",b"2") and
                        m.options in ({},{12:[b""]}),"invalid count")
                counts.append(int(m.body))
            if n==2:
                require(m.options in ({},{12:[b""]}) and (m.code!=68 or m.body==b"stored"),
                        "invalid Q1 receipt")
                ack=m
            if n==4:
                require(m.code==68 and m.body==b"stored" and m.options in ({},{12:[b""]}),
                        "failed complete PUT control")
    if client:
        times(previous,row["exited"],row["end"])
        require(type(row["exit"]) is int and row["exit"]==0 and row["end"]-row["exited"]>=DRAIN,
                "unclean shutdown")
        return dict(status="FAIL" if success else "PARTIAL",delivered_prefix=delivered,
                    premature_success=success,controls=2,
                    observed=row["events"][1]["receipt"],full_transfer="NOT TESTED")
    times(previous,row["end"])
    require(row["alive_after_controls"] is True,"server exited")
    require(counts[0]==0 and counts[1] in (0,1) and counts[2]==counts[1]+1,"failed control counts")
    refusal=ack.code==130 and (name!="go-coap" or ack.body==b"unknown critical option(s): 19")
    status="FAIL" if counts[1] or ack.code in (65,68) else ("PASS" if refusal else "PARTIAL")
    return dict(status=status,counts=counts,premature_effects=counts[1],q1_code=ack.code,
                q1_body_hex=ack.body.hex(),full_transfer="NOT TESTED")


def verify(doc,suite):
    require(doc["suite"]==suite and re.fullmatch("[a-f0-9]{40}",suite)
            and doc["diagnostic"] is False and doc["system"].startswith("Windows-")
            and datetime.fromisoformat(doc["finished"]).tzinfo==timezone.utc,"wrong acquisition")
    equal(doc["inputs"],source(),"changed source inputs")
    equal(doc["policy"],POLICY,"changed policy")
    require(doc["driver"]==doc["inputs"]["client"]["aiocoap"],"wrong driver")
    previous=doc["start"]
    require(set(doc)=={"suite","inputs","policy","diagnostic","system","python","driver","target",
                       "start","rows","end","finished","psutil"},"document fields")
    check_host(doc["inputs"],doc["system"],doc["target"],doc["python"],doc["psutil"])
    require(len({doc["rows"][k+"/client"]["seed"] for k in PEERS})==len(PEERS),"repeated seed")
    require(set(doc["rows"])=={k+"/"+r for k in PEERS for r in ("client","server")},"trial set")
    results={}
    for name in PEERS:
        for role in ("server","client"):
            key=name+"/"+role
            row=doc["rows"][key]
            times(previous,row["start"],row["end"])
            previous=row["end"]
            result=grade({k:v for k,v in row.items() if k!="result"},role,name,doc["inputs"])
            equal(row["result"],result,"changed verdict")
            results[key]=result
    times(previous,doc["end"])
    return results


def collect(path,stage):
    failed=path.with_suffix(".incomplete.json")
    require(not path.exists() and not failed.exists(),"choose a new path")
    commands,info=identity(stage)
    doc=dict(**info,start=now(),rows={})
    try:
        for name in PEERS:
            for role,func in (("server",serve),("client",read)):
                row=doc["rows"][name+"/"+role]=dict(start=now())
                func(row,commands[role][name],name,info["inputs"])
                row["result"]=grade(row,role,name,info["inputs"])
        equal(identity(stage)[1],info,"changed inputs across run")
        doc.update(end=now(),finished=datetime.now(timezone.utc).isoformat())
        result=verify(doc,doc["suite"])
    except Exception as error:
        c.save(failed,dict(doc,interruption=type(error).__name__))
        raise
    c.save(path,doc)
    print(doc["suite"],b.digest(path),result)


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("record",type=Path)
    parser.add_argument("--capture",type=Path)
    parser.add_argument("--suite")
    parser.add_argument("--sha256")
    args=parser.parse_args()
    if args.capture:
        require(not args.record.resolve().is_relative_to(b.SUITE.parent.resolve())
                and args.suite is None and args.sha256 is None, "use a new private capture path")
        collect(args.record,args.capture)
    else:
        raw=args.record.read_bytes().replace(b"\r\n",b"\n")
        require(sha256(raw).hexdigest()==args.sha256,"external digest required")
        print(verify(json.loads(raw),args.suite))
