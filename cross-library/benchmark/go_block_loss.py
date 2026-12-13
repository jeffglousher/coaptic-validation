"""Exercise the second-request drop even after a Go Block2 M-bit violation."""
import argparse
from contextlib import ExitStack
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import select
import sys
from time import perf_counter_ns as clock

from audit_release import load_archive
import benchmark as b
import observe_peer as o
from replay import require
import wire

ORIGINS = ("reference","coaptic","libcoap","coap-rs","aiocoap")
PROGRAMS = {"coaptic":"coaptic-udp", "go-coap":"common-coap", "coap-rs":"coap-rs-peer",
            "libcoap":"common-libcoap"}
POLICY = dict(
    cases=["R-BLOCK2-LOSS","I-BLOCK2-LOSS"], client="go-coap",
    rfc=["7959#section-2.3","7959#section-2.4","7252#section-4.2"],
    obligation="Conditional. Block2 request M MUST be zero. Receivers ignore it.",
    procedure="Use original five binaries. One native GET /large per server and reference. "
              "IPv4 loopback, unprotected CON, 16 x 64 B. Drop request for block 1 once. "
              "Ignore request M only at the reference and when inspecting transfer progress. "
              "Never alter a packet. A dropped request with no retry never reaches the origin.",
    expected="Retry identical request after 1–6 s on same socket, exact relay traffic and verified "
             "1024-byte receipt. Any request M violation or missed retry window still fails.",
    oracle="Separate M-bit violation count from retransmission and delivery. Check raw datagrams "
           "and native application output. Watch 12.5 s through the native 12 s deadline for a late retry.",
    limits="Diagnostic after a sender violation. Configured 12 s client deadline. Exit time not measured. "
           "Single transfer. No ranking, capacity or endpoint-wide compliance inference.",
    budget="100 ms between driver steps, 24 s total trace, 3 s per ordinary wire operation.",
    seed="Original LARGE_BODY pattern. Native random MID and token.")
NS = 1_000_000_000


def sources():
    paths = [Path(__file__), b.PEERS/"aiocoap_peer.py",
             *(b.HERE/(name+".py") for name in ("wire","observe_peer","benchmark","replay"))]
    return {p.name:o.digest(p) for p in paths}


def request(data, index):
    # Compare against two reference images. This permits precisely the M-bit
    # diagnostic without teaching the strict common decoder to accept it.
    require(len(data) >= 12 and data[0:2] == b"\x48\x01", "unexpected native header")
    mid, token = data[2:4], data[4:12]
    for more in (False,True):
        opt = wire.block2_option(index,more,2,previous=11)
        if data == wire.request("large",mid=mid,token=token,extra_options=opt):
            return mid,token,more
    raise ValueError("wrong block number, resource or size")


def transfer(origin, event):
    mids, violations, metadata = set(), [], {}
    retry = None
    assembled = bytearray()
    for index in range(16):
        raw, at = event("client")
        mid, token, more = request(raw,index)
        require(mid not in mids, "reused MID")
        mids.add(mid)
        if more:
            violations.append(index)
        if index == 1:
            second, when = event("retry")
            if second is None:
                require(when-at >= 12_500_000_000, "incomplete retry observation")
                event("timeout","context deadline exceeded")
                event("quiet")
                return dict(status="FAIL", m_set=violations, drop=1, retry_ns=None,
                            timely=False, delivered=False, blocks=1, useful=0)
            require(raw == second, "retry bytes changed")
            retry = when-at
            require(0 < retry <= 13*NS, "missing retry")
        body = wire.LARGE_BODY[index*64:index*64+64]
        if origin == "reference":
            reply = wire.response(wire.ACK,69,mid,token,body,
                                  options=wire.block2_option(index,index<15,2))
        else:
            event("forward",raw)
            reply, _ = event("server")
        event("deliver",reply)
        parsed = wire.decode(reply)
        require((parsed.type, parsed.code, parsed.mid, parsed.token, parsed.body) ==
                (wire.ACK,69,mid,token,body) and wire.block2(parsed) == (index,index<15,2),
                "incorrect block response")
        if index == 0:
            # A provenance check for these original binaries only. RFC 7959
            # does not prescribe the fixture ETag, format or optional Size2.
            options = [(23,b"\x0a")]
            if origin == "libcoap":
                options = [(4,b"\x01"),(12,b"*"),*options,(28,b"\x04\x00")]
            elif origin != "reference":
                options = [(4,b"large-v1"),(12,b"*"),*options]
            require(parsed.options == options, "different initial representation metadata")
        b.check_metadata(parsed, metadata)
        assembled.extend(parsed.body)
    require(assembled == wire.LARGE_BODY, "incorrect assembly")
    event("receipt",f"RESULT 69 {assembled.hex()}")
    event("quiet")
    return dict(status="FAIL" if violations or not NS <= retry <= 6*NS else "PASS",
                m_set=violations, drop=1, retry_ns=retry, timely=NS <= retry <= 6*NS,
                delivered=True, blocks=len(mids), useful=len(assembled))


def endpoints(origin):
    pairs = {"client":("down","client"),"retry":("down","client"),"deliver":("down","client")}
    if origin != "reference":
        pairs.update(forward=("up","server"),server=("up","server"))
    return pairs


def replay(origin, row):
    ports = row["ports"]
    pairs = endpoints(origin)
    require(set(ports)==set(k for pair in pairs.values() for k in pair)
            and len(set(ports.values())) == len(ports)
            and all(type(v) is int and 0 < v < 65536 for v in ports.values()), "wrong port set")
    require(isinstance(row["trace"],list) and all(type(e) is dict for e in row["trace"]),
            "unexpected trace")
    events, previous = iter(row["trace"]), 0

    def event(action, expected=None):
        nonlocal previous
        e = next(events,None)
        require(e and e["action"]==action, "missing, repeated or reordered event")
        keys = {"action","start","end","value"}
        silence = action=="retry" and e["value"] is None
        if action in pairs and not silence:
            keys |= {"local","peer"}
            a,z = pairs[action]
            require((e["local"],e["peer"])==(ports[a],ports[z]),"changed port")
        require(set(e)==keys and type(e["start"]) is type(e["end"]) is int and
                previous <= e["start"] <= previous+100_000_000 and e["start"]<=e["end"]<=24*NS and
                e["end"]-e["start"] <= (13 if action=="retry" else 8 if action=="receipt" else 3)*NS,
                "unexpected timing or fields")
        previous=e["end"]
        if silence:
            require(e["end"]-e["start"]>=12_500_000_000, "incomplete listening interval")
            return None,previous
        if action=="timeout":
            require(e["value"]==expected and type(row["exit"]) is int and row["exit"]==1,
                    "missing application timeout")
        elif action=="quiet":
            require(e["value"] is None and e["end"]-e["start"]>=120_000_000,"short watch")
        elif action=="receipt":
            require(e["value"]==expected and type(row["exit"]) is int and row["exit"]==0,
                    "missing delivery")
        else:
            data=bytes.fromhex(e["value"])
            require(data.hex()==e["value"] and (expected is None or data==expected),"changed bytes")
            return data,previous
    result=transfer(origin,event)
    require(next(events,None) is None,"trailing packet")
    return result


def capture(origin, commands, row):
    with ExitStack() as stack:
        ports=row["ports"]={}
        sockets={}
        for key in ("down",) if origin=="reference" else ("down","up"):
            sock=sockets[key]=stack.enter_context(b.datagram_socket())
            ports[key]=sock.getsockname()[1]
        if origin!="reference":
            ports["server"]=stack.enter_context(b.server(commands[origin], row))
        client=stack.enter_context(b.client(commands["go-coap"],ports["down"],"large"))
        pairs=endpoints(origin)
        start=clock()
        def event(action, expected=None):
            e=dict(start=clock()-start,action=action,value=None)
            row["trace"].append(e)
            if action in pairs:
                a,z=pairs[action]
                sock=sockets[a]
                if expected is None:
                    data,addr=o.receive_for(sock,12_500_000_000 if action=="retry" else 3*NS)
                    if addr is None and action=="retry":
                        e["end"]=clock()-start
                        return None,e["end"]
                    require(addr and addr[0]==b.LOOPBACK and addr[1]==ports.setdefault(z,addr[1]),
                            "missing packet or changed endpoint")
                else:
                    data=expected
                    require(sock.sendto(data,(b.LOOPBACK,ports[z]))==len(data),"short transmission")
                e.update(value=data.hex(),local=ports[a],peer=ports[z],end=clock()-start)
                return data,e["end"]
            if action=="timeout":
                out, err=client.communicate(timeout=2)
                row["exit"]=client.returncode
                require(not out and err==expected+"\n","unexpected exit reason")
                e["value"]=err.rstrip("\n")
            elif action=="receipt":
                out, err=client.communicate(timeout=8)
                row["exit"]=client.returncode
                require(not err and out.strip()==expected,"failed native receipt")
                e["value"]=expected
            elif action=="quiet":
                while (left:=start+e["start"]+120_000_000-clock())>0:
                    require(not select.select(list(sockets.values()),[],[],left/NS)[0],"extra datagram")
            e["end"]=clock()-start
        row["verdict"]=transfer(origin,event)
    require("server_stderr" not in row and replay(origin,row)==row["verdict"], "different replay")


def expected(base):
    common=base["candidate_common"]
    require(common["suite_checkout"]["dirty"] is False and common["coaptic_checkout"]["dirty"] is False,
            "unknown original")
    peers=common["implementations"]
    return dict(core=common["coaptic_checkout"]["candidate_commit"],
                original=common["suite_checkout"]["commit"],
                versions={k:peers[k]["version"] for k in (*PROGRAMS,"aiocoap")},
                binaries={k:peers[k]["executable_sha256"] for k in (*PROGRAMS,"aiocoap")},
                adapter=peers["aiocoap"]["bundled_adapter_source_sha256"],
                package_sha256=o.PACKAGE_SHA256,
                policy=POLICY,sources=sources())


def verify(doc, suite, base):
    require(doc["suite"]==suite and doc["diagnostic"] is False,
            "wrong acquisition")
    for key,value in expected(base).items():
        require(doc[key]==value, "wrong input "+key)
    require(set(doc["rows"])==set(ORIGINS),"incomplete coverage")
    require(set(doc)==set(expected(base)) | {"rows","diagnostic","suite","started","python","driver_sha256"}
            and list(doc["rows"])==list(ORIGINS), "unexpected report fields or order")
    prior=0
    seen=set()
    for name,row in doc["rows"].items():
        require(set(row)=={"ports","trace","exit","verdict","start","stop","origin","server_sha256"}
                and row["origin"]==name and row["server_sha256"]==doc["binaries"].get(name)
                and type(row["start"]) is type(row["stop"]) is int
                and prior < row["start"] < row["stop"]
                and row["stop"]-row["start"]>=row["trace"][-1]["end"],"reused capture")
        prior=row["stop"]
        fingerprint=row["trace"][0]["value"]
        require(fingerprint not in seen,"reused datagram")
        seen.add(fingerprint)
        require(replay(name,row)==row["verdict"],"incorrect grade")


def collect(path, stage, python, diagnostic):
    incomplete=path.with_suffix(".incomplete.json")
    require(not path.exists() and not incomplete.exists(),"choose fresh output")
    base=load_archive()
    doc=expected(base)
    commands={k:[stage/(v+".exe")] for k,v in PROGRAMS.items()}
    commands["aiocoap"]=[python,"-I","-B",b.PEERS/"aiocoap_peer.py"]
    suite=b.git(b.SUITE,"rev-parse","HEAD")
    def check():
        require(suite and (diagnostic or b.git(b.SUITE,"status","--porcelain")=="")
                and suite==b.git(b.SUITE,"rev-parse","HEAD") and sources()==doc["sources"],
                "changed suite")
        require(all(b.digest(c[0])==doc["binaries"][k] for k,c in commands.items())
                and b.digest(commands["aiocoap"][-1])==doc["adapter"],"wrong original peers")
        require(b.capture(commands["aiocoap"]+["version"])==doc["versions"]["aiocoap"],"Python version")
        root=Path(b.capture([python,"-I","-B","-c","import aiocoap; print(aiocoap.__file__)"])).parent
        files={p.relative_to(root).as_posix(): o.digest(p) for p in sorted(root.rglob("*.py"))}
        require(sha256(json.dumps(files,sort_keys=True).encode()).hexdigest()==doc["package_sha256"],
                "different server package")
    check()
    doc.update(suite=suite,diagnostic=diagnostic,rows={},python=sys.version,
               driver_sha256=b.digest(Path(sys.executable)),started=datetime.now(timezone.utc).isoformat())
    try:
        for name in ORIGINS:
            row=doc["rows"][name]=dict(trace=[],start=clock(),origin=name,
                                      server_sha256=doc["binaries"].get(name))
            capture(name,commands,row)
            row["stop"]=clock()
            print(name,row["verdict"],flush=True)
        check()
        if not diagnostic:
            verify(doc,suite,base)
    except Exception as exc:
        for row in doc["rows"].values():
            row.pop("server_stderr",None)
        with incomplete.open("x",encoding="utf8") as f:
            json.dump(dict(**doc,issue=type(exc).__name__),f)
        raise
    with path.open("x",encoding="utf8",newline="\n") as f:
        json.dump(doc,f,indent=2)
        f.write("\n")


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output",type=Path)
    parser.add_argument("stage",type=Path)
    parser.add_argument("python",type=Path)
    parser.add_argument("--diagnostic",action="store_true")
    args=parser.parse_args()
    collect(args.output,args.stage,args.python,args.diagnostic)
