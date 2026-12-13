"""Check concurrent native Block1 clients against a loopback reference origin."""
from datetime import datetime, timezone
from hashlib import sha256
from argparse import ArgumentParser
import re
import json
from pathlib import Path
import queue
import subprocess
import sys
import threading
from time import perf_counter_ns as clock

import benchmark as b
import observe_peer as o
from replay import require
import upload_matrix as blocks
import wire

POLICY = dict(case="P-REQUEST-TAG", role="client", obligation="Conditional",
              rfc=["9175#section-3.4","9175#section-3.5.2","7959#section-2.5","7252#section-5.2.2","7252#section-5.1"],
              topology="Unprotected CON PUT, IPv4 UDP loopback. One native client socket per stack.",
              procedure="Launch A. Send Empty ACK to its first block. Launch and complete B. "
                        "Send separate CON Continue for A. Complete A. Repeat with changed payloads. "
                        "PUT /sink, Content-Format 42, 1024 bytes in sixteen blocks of 64 each.",
              seed="Reference MIDs 0x7a00 and 0x7a01. XOR wire.LARGE_BODY with 00,55,aa,ff in A0,B0,A1,B1 order.",
              expected="Different Request-Tag values for live operations, stable within each. Distinct live "
                       "tokens, 64 unique request MIDs, correct bodies, exact 2.04 digest receipts.",
              oracle="tag_overlap.exercise replay of wire, issued commands and response callbacks",
              budget="2 seconds per event and 10 seconds per round, no injected loss.",
              limits="Tags selected by application where supported. No duplicate-tag rejection, capacity, "
                     "retransmission suppression, protected integrity or performance inference.")


def exercise(step):
    mids, receipts, tags = set(), [], []
    for index in range(2):
        active = {}

        def block(raw, name, part, *, echoed_mid=False):
            mid, token, actual, _, num, more, exp, body = blocks.request(raw)
            require(token and len(actual)==1 and len(actual[0])<=8, "token or tag count")
            if not echoed_mid:
                require(mid not in mids, "duplicate client MID")
                mids.add(mid)
            require(actual==[name.encode("ascii")],"wrong application tag")
            tag = actual[0].hex()
            require(active.setdefault(name,tag)==tag and len(set(active.values()))==len(active),
                    "tag changed or collided")
            mask = (0xaa if index else 0) ^ (0x55 if name=="B" else 0)
            expected = bytes(v ^ mask for v in wire.LARGE_BODY[part*64:(part+1)*64])
            require(num==part and more==(part<15) and exp==2 and body==expected, "incorrect block or content")
            if name=="B":
                require(token!=pending,"live token conflict")
            return token

        def accept(raw, name, part):
            block(raw,name,part)
            step("tx",blocks.reference_ack(raw))
            if part==15:
                digest = sha256(raw).hexdigest()[:16]
                step("app",f"RESULT {index} {name} 68 {digest}")
                receipts.append(digest)

        step("command", f"START {index} A")
        first=step("rx")
        pending=block(first,"A",0)
        step("tx",wire.header(wire.ACK,0,first[2:4]))
        step("command", f"START {index} B")
        second=step("admission")
        if not second:
            return dict(status="PARTIAL",requests=len(mids),tags=tags+[active],receipts=receipts,
                        reason="No B datagram within two seconds after start command")
        accept(second,"B",0)
        for part in range(1,16):
            accept(step("rx"),"B",part)
        mid=(0x7a00+index).to_bytes(2,"big")
        step("tx",wire.response(wire.CON,95,mid,pending,options=b"\xd1\x0e\x0a"))
        reply=step("rx")
        if reply[0]>>4==6 and reply[1]==3:
            # An ACK cannot carry a new PUT. Decode the payload only to
            # identify the offending operation. Never accept or answer it.
            require(reply[2:4]==mid,"unmatched invalid ACK")
            diagnostic=bytes([0x40 | (reply[0]&15)])+reply[1:]
            require(block(diagnostic,"A",1,echoed_mid=True)==pending,"wrong token on invalid ACK")
            return dict(status="FAIL", requests=len(mids), tags=tags+[active],receipts=receipts,
                        reason="ACK carried PUT A1 instead of Empty ACK and separate request")
        pair=[reply,step("rx")]
        receipt=wire.header(wire.ACK,0,mid)
        require(pair.count(receipt)==1, "separate ACK")
        pair.remove(receipt)
        accept(pair[0],"A",1)
        for part in range(2,16):
            accept(step("rx"),"A",part)
        tags.append(active)
    step("exit","0")
    return dict(status="PASS", requests=len(mids), tags=tags, receipts=receipts,
                reason="Two overlapping pairs, same socket, four verified final responses")


def replay(row):
    port,peer=row["port"],row["peer"]
    require(type(port) is type(peer) is int and 0<port<=65535 and 0<peer<=65535 and peer!=port,
            "same or invalid port")
    events=iter(row["trace"])
    end=begin=0

    def step(action,expected=None):
        nonlocal end,begin
        e=next(events,None)
        require(e and e["action"]==action and type(e["start"]) is type(e["end"]) is int
                and end<=e["start"]<e["end"], "event order or time")
        if action=="admission" and e["value"]=="":
            require(e["end"]-begin<=10*o.NS, "round budget")
            require("peer" not in e and e["end"]-e["start"]>=2*o.NS and e["end"]-end<=2.25*o.NS,
                    "early or unbounded admission stop")
            return b""
        require(e["end"]-end<=2*o.NS,"late receipt")
        end=e["end"]
        if action=="command" and expected.endswith(" A"):
            begin=e["start"]
        require(end-begin<=10*o.NS, "round budget")
        value=e["value"]
        if action in ("tx","rx","admission"):
            require(type(e["peer"]) is int and e["peer"]==peer and 8<=len(value)<=2944
                    and bytes.fromhex(value).hex()==value, "socket or encoding")
            if action!="tx":
                return bytes.fromhex(value)
        require(value==(expected.hex() if action=="tx" else expected), "wrong receipt or stimulus")

    result=exercise(step)
    require(not list(events),"extra events")
    return result


def capture(command, row, mode="watch"):
    with b.datagram_socket() as sock:
        row["port"]=sock.getsockname()[1]
        lines=queue.Queue()
        proc=subprocess.Popen([*command,mode,str(row["port"])],stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL,text=True,encoding="ascii")
        def collect():
            for line in proc.stdout:
                lines.put(line.rstrip("\r\n"))
            lines.put(None)
        reader=threading.Thread(target=collect,daemon=True)
        reader.start()
        base=clock()

        def step(action,expected=None):
            event=dict(action=action,start=clock()-base)
            row["trace"].append(event)
            if action in ("rx","admission"):
                packet,source=o.receive_for(sock,2*o.NS)
                event.update(value=packet.hex(),end=clock()-base)
                if action=="admission" and source is None:
                    return b""
                require(source and source[0]==b.LOOPBACK and packet,"no native datagram")
                event["peer"]=source[1]
                require(row.setdefault("peer",source[1])==source[1],"changed endpoint")
                return packet
            if action=="tx":
                event["peer"]=row["peer"]
                require(sock.sendto(expected,(b.LOOPBACK,row["peer"]))==len(expected),"short write")
                value=expected.hex()
            elif action=="command":
                proc.stdin.write(expected+"\n")
                proc.stdin.flush()
                value=expected
            elif action=="app":
                value=lines.get(timeout=2)
            else:
                value=str(proc.wait(timeout=2))
                reader.join(timeout=1)
                require(not reader.is_alive() and lines.get(timeout=1) is None,"unexpected output")
            event.update(value=value,end=clock()-base)
            require(value==(expected.hex() if action=="tx" else expected),"wrong callback or command")

        try:
            row["verdict"]=exercise(step)
        finally:
            b.stop(proc)
            reader.join(timeout=1)
            proc.stdin.close()
            proc.stdout.close()
    require(replay(row)==row["verdict"],"replay disagrees")


ROOT=b.SUITE.parent
PROGRAMS={
    "aiocoap": ("0.4.16",o.PACKAGE_SHA256,None),
    "coap-rs": ("0.29.0","efb4a91a1e51eb0a71d1430bfdcb1c9b4d183934533872817f8b73a705ab0be3",
                "a4396e19ae71fa9e54b179402323f3fe9194479daf3b3220f7762ea7b4071128"),
    "libcoap": ("libcoap 4.3.5","d4f0d9037f431cbbcbdf60c10e7054b08986a35e66d27e06737dcb7db866543f",
                "54588d62a39a72a33ca92d2b6a87ba7c80380f511ab514b6d21fe13150f2a078"),
    "go-coap": ("3.6.0","0f461ba3f15c7f1121aa967efc09e8e4591efca318b45ab555daecab3e436fa9",
                "1d56c5162da8ed4317b3bb90b5056da33c60f5e8e7ae75c9759fa0d924a60fb6"),
}
TRIALS={"aiocoap":"aiocoap","coap-rs":"coap-rs","libcoap":"libcoap","default":"go-coap","pair":"go-coap"}
FLAGS={
    "aiocoap":"simple6, request_tag, maximum_block_size_exp=2",
    "coap-rs":"Rust 1.99.0 MSVC --locked --offline --release -p coap-rs-peer --example rs-tagged, "
              "codegen-units=15 for coap and coap-lite, all three units opt3 fresh=false. "
              "coap 0.29.0 no default features, coap-lite 0.13.3 default, lru_time_cache, std.",
    "libcoap":"851533c3cf63d16984d370ce39d586ecb3694971 CMake 4.4.3 MSVC 19.44.35228 x64 Release, "
              "unprotected coap-3.lib SHA256 24a5a1e4a8bb7a3c5d4e1605d16316606868a03edbb93abcb8dce525ab40b5e8",
    "go-coap":"go1.26.9 windows/amd64 v1 build -mod=readonly -trimpath CGO_ENABLED=1. "
              "SZX64, NSTART 1, global and endpoint request limits 1 by default and 2 in pair.",
}


def sources():
    paths=["cross-library/benchmark/"+name+".py" for name in
           ("tag_overlap","benchmark","wire","upload_matrix","observe_peer","replay")]
    paths+=["cross-library/peers/"+p for p in ("tag_aiocoap.py","tag-c/CMakeLists.txt",
             "tag-c/tag-libcoap.c","coap-rs-peer/Cargo.toml","coap-rs-peer/examples/rs-tagged.rs")]
    paths+=["cross-library/Cargo.toml","cross-library/Cargo.lock"]
    paths+=["tools/benchmark/peers/go/"+p for p in ("go.mod","go.sum","cmd/tagged-client/main.go")]
    return {p:o.digest(ROOT/p) for p in paths}


def identity(stage):
    rust=stage/"upload-rust/rs-tagged"
    c=stage/"upload-native/tag-c"
    go=stage/"upload-native/tag-go"
    commands={"aiocoap":[sys.executable,"-B",b.PEERS/"tag_aiocoap.py"], "coap-rs":[rust/"rs-tagged.exe"],
              "libcoap":[c/"Release/tag-libcoap.exe"],"go-coap":[go/"tagged-pair.exe"]}
    logs={"coap-rs":rust/"build.log","libcoap":c/"build.log","go-coap":go/"build-2.log"}
    files=sources()
    info=o.identity()
    require(not info["dirty"] and b.git(ROOT,"status","--porcelain","--",*files)=="","uncommitted inputs")
    for name,cmd in commands.items():
        version,exe,log=PROGRAMS[name]
        if name!="aiocoap":
            require(b.digest(cmd[0])==exe and b.digest(logs[name])==log,"changed program or build")
        require(b.capture([*cmd,"version"])==version,"unexpected peer")
    log=logs["coap-rs"].read_text(encoding="utf-8-sig")
    targets={"coap":[],"coap_lite":["default","lru_time_cache","std"],"rs-tagged":[]}
    for line in log.splitlines():
        if not line.startswith("{"):
            continue
        row=json.loads(line)
        if row["reason"]=="compiler-artifact" and row["target"]["name"] in targets:
            require(row["fresh"] is False and row["profile"]["opt_level"]=="3" and
                    row["features"]==targets.pop(row["target"]["name"]),"wrong Rust build")
    require(not targets,"missing Rust dependency or example")
    deps=[line.strip() for line in logs["go-coap"].read_text().splitlines() if line.startswith("\tdep\t")]
    return commands,dict(**{k:info[k] for k in ("suite","python","executable_sha256","os","target")},
                         sources=files,policy=POLICY,flags=FLAGS,dependencies=deps,
                         programs={k:list(v) for k,v in PROGRAMS.items()})


def independent(rows):
    # Identical inbound transcripts cannot establish separate acquisitions.
    # Token widths here describe these adapters, never generic CoAP rules.
    seen=set()
    for name, actor in TRIALS.items():
        incoming=tuple(e["value"] for e in rows[name]["trace"]
                       if e["action"] in ("rx","admission") and e["value"])
        require(incoming and incoming not in seen, "duplicate client trace")
        seen.add(incoming)
        for raw in map(bytes.fromhex,incoming):
            if raw[1]!=3 or raw[0]>>4!=4:
                continue
            token=raw[4:4+(raw[0]&15)]
            if actor=="go-coap":
                require(len(token)==8, "wrong native Go token width")
            if actor=="coap-rs":
                _,_,tags,_,num,_,_,part=blocks.request(raw)
                mask=wire.LARGE_BODY[64*num]^part[0]
                index={0:0,0x55:1,0xaa:2,0xff:3}[mask]
                require(token==bytes([0x31,0x90+index]) and tags==[b"AB"[index%2:index%2+1]],
                        "wrong rs-tagged token")


def verify(doc,suite):
    files=sources()
    archived=suite=="5f195dad656ec1e5db03a007c9aab4ca4b22d56c"
    if archived:
        files["cross-library/benchmark/tag_overlap.py"]=(
            "0455c49b2e7c1a74e06c463baff80879693b63159dcce39b594b7ae4ac821692")
    require(doc["suite"]==suite and re.fullmatch("[0-9a-f]{40}",suite) and doc["sources"]==files
            and doc["programs"]=={k:list(v) for k,v in PROGRAMS.items()} and doc["flags"]==FLAGS
            and doc["policy"]==POLICY and list(doc["rows"])==list(TRIALS)
            and re.fullmatch("[0-9a-f]{64}",doc["executable_sha256"])
            and all(type(doc[k]) is str and doc[k].strip() for k in ("python","os","target"))
            and datetime.fromisoformat(doc["finished"]).utcoffset() is not None,"wrong overlap inputs")
    require("dep\tgithub.com/plgd-dev/go-coap/v3\tv3.6.0\th1:GczDqDxS2ZKBfaXD4LkCOuJ8WH+1HLJd3igqgtPNeQI="
            in doc["dependencies"], "wrong Go module")
    require(sha256(json.dumps(doc["dependencies"],sort_keys=True).encode()).hexdigest()==
            "4221e9db5b769edcfe05f41e84e1081a721d7844f415a33ad7cb321a94e0047a",
            "wrong Go dependency graph")
    results={}
    prior=0
    for name,actor in TRIALS.items():
        row=doc["rows"][name]
        require(row["binary"]==PROGRAMS[actor][1] and type(row["start"]) is type(row["end"]) is int
                and prior<row["start"]<row["end"] and row["end"]-row["start"]>=row["trace"][-1]["end"]
                and row["command"]==("watch-pair" if name=="pair" else "watch"),"wrong actor or interval")
        prior=row["end"]
        results[name]=replay(row)
        require(results[name]==row["verdict"], "changed outcome")
    independent(doc["rows"])
    if archived:
        raw=json.dumps(doc,sort_keys=True,separators=(",",":"),allow_nan=False).encode()
        require(sha256(raw).hexdigest()=="44be3204c8ed06103da763b4559946431d78378e817779b32a87c4efd3cb9cd7",
                "substituted upload acquisition")
    return results


def collect(stage, path):
    failed=path.with_suffix(".incomplete.json")
    require(not path.exists() and not failed.exists(),"choose a fresh file")
    commands,info=identity(stage)
    rows={}
    try:
        for name,actor in TRIALS.items():
            mode="watch-pair" if name=="pair" else "watch"
            row=rows[name]=dict(trace=[],start=clock(),binary=PROGRAMS[actor][1],command=mode)
            capture(commands[actor],row,mode)
            row["end"]=clock()
            print(name,row["verdict"]["status"],flush=True)
        require(identity(stage)==(commands,info),"changed build")
        doc=dict(**info,rows=rows,finished=datetime.now(timezone.utc).isoformat())
        verify(doc,info["suite"])
    except Exception as exc:
        with failed.open("x",encoding="utf8") as stream:
            json.dump(dict(**info,rows=rows,incomplete=type(exc).__name__),stream,indent=2)
        raise
    with path.open("x",encoding="utf8",newline="\n") as stream:
        json.dump(doc,stream,indent=2,allow_nan=False)
        stream.write("\n")


if __name__=="__main__":
    parser=ArgumentParser(description=__doc__)
    parser.add_argument("record",type=Path)
    parser.add_argument("--capture",type=Path)
    parser.add_argument("--suite")
    args=parser.parse_args()
    if args.capture:
        collect(args.capture,args.record)
    print(verify(json.loads(args.record.read_bytes()),args.suite or b.git(ROOT,"rev-parse","HEAD")))
    print(o.digest(args.record))
