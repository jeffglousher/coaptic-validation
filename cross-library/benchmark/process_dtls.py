"""Recognize the specific DTLS 1.2 record layouts saved by the Windows suite.

No protected record is decrypted here. Visible types and lengths cannot
establish successful authentication, CoAP responses or application effects.
"""
from collections import Counter
from hashlib import sha256
from itertools import groupby

import process_cap as cap
import tls_references
from replay import require

LABEL="DTLS records"
RUST="vendored webrtc-dtls 0.12.0"
C="mbedTLS 3.6.7"
TREE="4c15adefdb41e6b6afd07b2381fd6ff3c10b8b1b"
C_REV="a871a4fd927a44be0e6d6b596989a6997457da1e"
C_PEER="ed6799c9994759038771080fce553e8688e1173b"
SUITES={"c0a8":"TLS_PSK_WITH_AES_128_CCM_8","00a8":"TLS_PSK_WITH_AES_128_GCM_SHA256"}
REUSE="main.reconnect"
CHURN="main.churn"
CLEAN="main.c_server_reconnect"
IP6="main.ipv6_dtls"
PLAN={
    **{f"dtls-reconnect:{client}->{server}":REUSE for client in ("coaptic","coap-rs","libcoap")
       for server in ("coaptic","coap-rs")},
    **{"dtls-churn:coaptic->"+server:CHURN for server in ("coaptic","coap-rs")},
    "dtls-clean-reconnect:coaptic->libcoap":CLEAN,
    **{"ipv6-dtls:"+pair:IP6 for pair in ("coaptic->coaptic","coaptic->coap-rs","coap-rs->coaptic",
                                          "coaptic->libcoap","libcoap->coaptic")},
}
VERSION=bytes.fromhex("fefd")


def profile(p):
    fn=PLAN[p["id"]]
    c="libcoap" in (p["client"],p["server"])
    require(p["id"].split(":")[1]==p["client"]+"->"+p["server"]
            and p["executable"]=="tools/interop/run.py:"+fn and p["security"]=="psk-dtls"
            and p["transport"]=="dtls" and p["requires"]==(["libcoap-dtls"] if c else [])
            and p["address_family"]==("ipv6-loopback" if fn==IP6 else "ipv4-loopback"),"wrong DTLS declaration")
    return fn


def number(raw):
    return int.from_bytes(raw,"big")


def vector(data,at,width=1):
    pos=at+width
    end=pos+number(data[at:pos])
    require(end<=len(data),"truncated DTLS vector")
    return data[pos:end],end


def records(event,owner,previous,seq):
    """Every datagram is a concatenation of complete records for this fixture."""
    request=event["direction"]=="request"
    a,b,r=("client","server","back") if request else ("server","client","front")
    require(set(event)==cap.FIELDS and event["direction"] in ("request","response")
            and cap.same([event[k] for k in ("source","destination","relay")],[owner[a],owner[b],owner[r]])
            and type(event["time_ns"]) is int and previous<event["time_ns"]
            and event["action"]=="forward","wrong DTLS relay action, route or timestamp")
    require(type(event["hex"]) is str and 28<=len(event["hex"])<=2944,"DTLS datagram size")
    raw=bytes.fromhex(event["hex"])
    require(raw.hex()==event["hex"]==event["forwarded_hex"],"changed DTLS relay datagram")
    result=[]
    while raw:
        require(len(raw)>13 and raw[1:3]==VERSION,"different or truncated DTLS record")
        kind,epoch,index=raw[0],number(raw[3:5]),number(raw[5:11])
        data,end=vector(raw,11,2)
        require(data and epoch in (0,1) and index==seq[request,epoch],"unexpected record number or length")
        seq[request,epoch]+=1
        raw=raw[end:]
        if epoch==0 and kind==22:
            # Only unfragmented handshake messages appear in these archives.
            require(len(data)>=12 and number(data[1:4])==number(data[9:12])==len(data)-12
                    and number(data[6:9])==0 and number(data[4:6])==seq[request,"handshake"],
                    "wrong handshake header")
            seq[request,"handshake"]+=1
            kind=f"hello-{data[0]}"
            data=data[12:]
        elif kind==20:
            require(epoch==0 and data==b"\x01","unexpected ChangeCipherSpec")
        result.append((kind,epoch,data))
    return request,result


def extensions(body,pos):
    if pos==len(body):
        return
    ext,end=vector(body,pos,2)
    require(end==len(body),"trailing DTLS hello bytes")
    seen=set()
    at=0
    while at<len(ext):
        kind=ext[at:at+2]
        require(len(kind)==2 and kind not in seen,"invalid or duplicate extension")
        seen.add(kind)
        _,at=vector(ext,at+2,2)


def hello(records,c_client,c_server,seen):
    first,verify,repeat,server=[r[0][2] for r in records[:4]]
    require(all(x[:2]==VERSION for x in (first,verify,repeat,server)),"different hello version")
    require(len(first)>=36 and first[34:36]==b"\x00\x00","unexpected initial session or cookie")
    cookie,end=vector(verify,2)
    supplied,next_pos=vector(repeat,35)
    require(len(cookie)==(32 if c_server else 20) and end==len(verify) and supplied==cookie
            and first[:35]+first[36:]==repeat[:35]+repeat[next_pos:],"different repeated ClientHello")
    suites,at=vector(first,36,2)
    offered=[suites[i:i+2].hex() for i in range(0,len(suites),2)]
    require(len(suites)==(126 if c_client else 4) and set(SUITES)<=set(offered),"wrong PSK offer")
    compression,at=vector(first,at)
    require(compression==b"\x00","different compression offer")
    extensions(first,at)
    session,at=vector(server,34)
    chosen=server[at:at+2].hex()
    require(len(session)==(32 if c_server else 0) and chosen==("00a8" if c_client or c_server else "c0a8")
            and chosen in offered and server[at+2:at+3]==b"\x00","wrong server selection")
    extensions(server,at+3)
    for value in (first[2:34],server[2:34]):
        digest=sha256(value).digest()
        require(digest not in seen,"repeated hello random in archive")
        seen.add(digest)
    return chosen,len(offered),verify[:2].hex(),server[:2].hex()


def schedule(fn,i):
    if fn in (CLEAN,CHURN):
        return "POST /counter" if i<140 else "GET /counter"
    if i==3:
        return "Wrong-key control"
    if fn==IP6 and i in (1,2):
        return "GET /missing" if i==1 else "GET /large"
    return "GET /test"


def flight(groups,client,server,step,seen):
    c_client,c_server=client=="libcoap",server=="libcoap"
    control=step=="Wrong-key control"
    extra=step=="GET /large"
    kinds=[[(k,ep) for k,ep,v in rows] for request,rows in groups]
    # The fixed fixture has no losses. Verify each record's sender before
    # interpreting any cleartext handshake field.
    def hand(n):
        return ("hello-"+str(n),0)
    change=[(20,0),(22,1)]
    alert=[(21,1)]
    app=[(23,1)]
    initial=[[hand(1)],[hand(3)],[hand(1)],[hand(2)]+([] if c_server else [hand(12)])+[hand(14)],
             [hand(16),*change]]
    if control:
        expected=initial+[[(21,0)]]+([] if c_client else [alert])
    else:
        expected=initial+[change]+[app,app]*(2 if extra else 1)+[alert,alert]+([] if c_server else [alert])
    require(kinds==expected and all(req==(j%2==0 and (j<len(expected)-1 or (control and not c_client)))
                                    for j,(req,_) in enumerate(groups)),"different DTLS flight or owner")
    rows=[r for req,r in groups]
    suite,offered,verify_version,server_version=hello(rows,c_client,c_server,seen)
    overhead=16 if suite=="c0a8" else 24
    require(len(rows[4][2][2])==24+overhead and rows[3][-1][2]==b"","unexpected handshake lengths")
    # Both PSK handshake vectors carry a two-byte length. Leave the
    # identity and any server hint local to the reader.
    for vector_body in [rows[4][0][2]]+([] if c_server else [rows[3][1][2]]):
        _,end=vector(vector_body,0,2)
        require(end==len(vector_body),"wrong PSK vector size")
    sizes=[]
    for packet in rows:
        for k,_,value in packet:
            if k==23:
                key=("application",sha256(value).digest())
                require(key not in seen,"copied opaque application fragment")
                seen.add(key)
                sizes.append(len(value))
    if control:
        require(rows[5][0][2]==b"\x02\x14" and (c_client or len(rows[6][0][2])==2),
                "wrong visible server alert or terminal record length")
    else:
        require(len(rows[5][1][2])==24+overhead and all(n>=overhead+4 for n in sizes)
                and all(len(v)==overhead+2 for packet in rows for k,ep,v in packet if k==21),
                "inconsistent protected record size")
        if extra:
            # A necessary bound only. Ignore tokens and options to give the
            # alleged payload every available byte after a fixed CoAP header.
            require(sum(size-overhead-4 for size in sizes[1::2])>=len(cap.LARGE),
                    "insufficient response space for the large transfer")
    return dict(suite=suite,offered_suite_count=offered,hello_verify_version=verify_version,
                server_hello_version=server_version,records=sum(map(len,rows)),application_lengths=sizes,
                alert_0214=control,short_client_alert=control and not c_client)


def sessions(e,v6):
    if v6:
        require(type(e["traces"]) is list and len(e["traces"])==5,"IPv6 attempt count")
        return e["traces"]
    trace=e["trace"]
    require(type(trace) is list and 1<=len(trace)<=1551,"IPv4 trace outside capture bounds")
    def endpoint(r):
        return r["source"] if r["direction"]=="request" else r["destination"]
    return [list(g) for k,g in groupby(trace,endpoint)]


def check_fields(p,e,fn,server,back,negative):
    if fn==IP6:
        peer=p["server"]
        stack={"coaptic":"webrtc-dtls 0.12.0","coap-rs":"coap 0.28.1 / webrtc-dtls 0.12.0","libcoap":"libcoap 4.3.5b"}[peer]
        ready=dict(event="ready",peer=peer,port=server[1],schema="coaptic-peer/2",stack=stack,transport="dtls")
        if peer=="libcoap":
            ready["libcoap_patch_sha256"]="none"
        expect=dict(server=ready,address="::1",relay_family="AF_INET6",ipv6_only=True)
        trace="traces"
    else:
        expect=dict(server_endpoint=back)
        trace="trace"
        if fn==REUSE:
            expect["successful_connections"]=4
        else:
            expect["connections"]=141
        if fn==CLEAN:
            expect["client_alert_records"]=141
    if negative:
        expect["wrong_key_result"]=negative
    require(cap.same(expect,{k:v for k,v in e.items() if k!=trace}),"wrong DTLS host declaration")


def check_error(result,c_client,traces,seen):
    cap.relay.process_time(result,1500)
    message="request timed out" if c_client else "Alert is Fatal or Close Notify"
    key=cap.methods.old.digest(result)
    require(set(result)=={"event","message","schema","exit_code","host_total_ns","host_total_us"}
            and result["schema"]=="coaptic-peer/2" and result["event"]=="error"
            and type(result["exit_code"]) is int and result["exit_code"]==1 and result["message"]==message,
            "wrong DTLS client error type")
    duration=result["host_total_ns"]
    require(traces[3][-1]["time_ns"]-traces[3][0]["time_ns"]<=duration<1_500_000_000
            and duration<=traces[4][0]["time_ns"]-traces[2][-1]["time_ns"] and key not in seen,
            "copied error or impossible DTLS process duration")
    seen.add(key)


def campaign(p,e,seen):
    fn=profile(p)
    v6=fn==IP6
    short=fn in (REUSE,IP6)
    traces=sessions(e,v6)
    require(len(traces)==(5 if short else 141),"missing DTLS attempt")
    previous=0
    total=0
    used=set()
    attempts=[]
    for j,trace in enumerate(traces):
        require(type(trace) is list and 6<=len(trace)<=13,"changed attempt size")
        owner=cap.separate.topology(trace,v6)
        if j==0:
            server,front,back=owner["server"],owner["front"],owner["back"]
            start=trace[0]["time_ns"]
        require(owner["server"]==server and (v6 or (owner["front"],owner["back"])==(front,back)),
                "wrong server-visible DTLS endpoint")
        ports={owner["client"][1]}
        if v6:
            ports.update((owner["front"][1],owner["back"][1]))
        require(not ports.intersection(used),"non-fresh DTLS attempt")
        used.update(ports)
        groups=[]
        seq=Counter()
        for row in trace:
            groups.append(records(row,owner,previous,seq))
            previous=row["time_ns"]
        step=schedule(fn,j)
        checked=flight(groups,p["client"],p["server"],step,seen)
        times=tuple(r["time_ns"]-trace[0]["time_ns"] for r in trace)
        if not checked["alert_0214"]:
            # Both pinned runners allow 6 s + 4 s for the client process.
            # Late terminal records can outlive the last required response.
            final=5+len(checked["application_lengths"])
            require(times[final]<=10_000_000_000,"DTLS response outside outer runner budget")
        require(times not in seen,"repeated DTLS timing history")
        seen.add(times)
        attempts.append(dict(step=step,first=total if not v6 else 0,count=len(trace),span_ns=times[-1],
                             start_ns=trace[0]["time_ns"]-start,digest=cap.methods.old.digest(trace),**checked))
        total+=len(trace)
    negative=None
    if short:
        negative=e["wrong_key_result"]
        check_error(negative,p["client"]=="libcoap",traces,seen)
    check_fields(p,e,fn,server,back,negative)
    return dict(attempts=attempts,error=negative,packets=total,records=sum(t["records"] for t in attempts))


def review(data,source):
    require({k:b["suite"] for k,b in data["builds"].items()}==cap.RUNNERS
            and all(b["c_fixture"]==C_REV for b in data["builds"].values())
            and source["process_campaign"]["build"]["backend"]==C,"changed DTLS build declaration")
    rows=[]
    seen=set()
    for i,r in enumerate(data["rows"]):
        p=data["manifest"]["cases"][r["schedule"]]
        if p["id"] not in PLAN:
            continue
        item=source[r["archive"]]["capture"]["cases"][r["executed"]]
        require(r["name"]==p["id"]==item["name"] and r["review"]=="Roster only" and not r["linked"]
                and r["matches"]==[i] and r["sha256"]==cap.methods.old.digest(item["evidence"]),
                "different DTLS row")
        rows.append(dict(process=i,archive=r["archive"],name=r["name"],**campaign(p,item["evidence"],seen)))
    require(len(rows)==28 and {(r["archive"],r["name"]) for r in rows}=={(a,n) for a in cap.RUNNERS for n in PLAN}
            and len(seen)==956*3+22+1888 and sum(r["packets"] for r in rows)==10152
            and sum(r["records"] for r in rows)==14618,"incomplete DTLS histories")
    return dict(vendor_tree=TREE,backend=C,c_peer_blob=C_PEER,workflows=rows,references=tls_references.current())
