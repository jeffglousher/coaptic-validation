"""Directed Observe /counter exchanges through an unchanged-datagram loopback relay."""
from pathlib import Path

import roles_watch_run as run
from roles_watch_run import io,profile,servers
from roles_watch_io import expect,CampaignMiss,NS
from roles_observe_server import wire,require,o

FIRST="4b0d2e4bdf7d7c7f2d0cffb44c450dc50e3d037f"
FIRST_PIN="53c372fc2dd665da392ab7a574ed862560616003d111d89274151ebc1883fe0d"
SCHEDULE=[(client,server) for server in servers.SLOTS for client in servers.SLOTS if client!=server]
GAP=servers.GAP
POLICY=dict(id="counter-pairs-1",case="I-OBSERVE",schedule=[list(s) for s in SCHEDULE],
            related=["P-OBSERVE","OBS_01","OBS_02","OBS_06","OBS_09","OBS_12"],
            rfc=["7641/2","7641/3.1","7641/3.4","7641/3.5","7641/3.6","7641/4.1","7641/4.2",
                 "7641/4.4","7641/4.5","7641/4.5.1","7252/5.2.2","7252/5.2.3"],
            topology="Unprotected IPv4 UDP loopback with one client, a byte-preserving UDP relay, a separate "
            "writer and an independent server process. One attempt per cross-library ordered pair.",
            expected="Register with Observe zero. Require application receipts for 0, 1 and 2 in order, a "
            "matching token and fresh serial on each notification, and ACKs for CONs. Check the selected "
            "cancellation mechanism. After change 3, observe for five seconds and verify a fresh client GET "
            "of 3, no extra callbacks and successful exit. Preserve any missing ACK independently.",
            procedure="Use the common counter and native watch programs. Wait at least 3.2 s before each "
            "nonce-bound writer POST. Allow 3 seconds per request and 5 seconds per update from POST dispatch. Inspect "
            "both relay queues before stimulation and all sockets for 120 ms after client exit.",
            limits="A pair failure does not assign a library fault. No performance, general RFC or Plugtest "
            "claim. A short quiet period cannot prove permanent removal. aiocoap requests local cancellation. "
            "A subsequent CON requires Reset for this profile. A NON need not be rejected. The Go server "
            "uses an application-owned relation list. coap-rs uses an internal PUT per change. Its client "
            "shows callback termination without reporting the cancellation reply.",
            gap_ns=GAP,max_ns=540*NS,max_bytes=8*1024**2,closing_ns=servers.window.SPAN)


def inputs(stage,roles,folder,observer=None):
    plan,clients,server_cmd=run.inputs(stage,roles,folder,observer)
    require(plan["observer"]!=run.FIRST,"wrong pair collector")
    proof,_=servers.inputs(stage,roles)
    plan.update(policy=POLICY,servers=proof["hashes"],pair_reader=run.build.pins.code_hash(Path(__file__)))
    if observer==FIRST:
        plan["readers"]["roles_watch_io"]="3f7765e2ec7ad58dc42c7c46e0453786fdde692d677cd51c03cc7cbc58b3ceba"
        plan["pair_reader"]="7b8cf630ed3f0b19f1297ffcca2cbf5665dbc18fb024eee76304176c589c6735"
    return plan,clients,server_cmd


def decode(raw):
    expect(raw is not None,"Missing datagram")
    try:
        return wire.decode(raw)
    except wire.Mismatch:
        raise CampaignMiss("Response outside counter wire profile") from None


def writer(row,n):
    token=bytes.fromhex(row["nonce"])[:6]+bytes([n])
    return o.counter.coap_message(2,0x6100+n,token,o.counter.PATH)


def deregistration(raw,token,mid):
    # RFC 7641 §3.6 excepts the ETag set only. Preserve the native packet
    # for forwarding and reject non-GETs, payloads and unrelated options.
    msg=decode(raw)
    expect(msg.type==wire.CON and msg.code==1 and msg.token==token and msg.mid!=mid and not msg.body,
           "Wrong deregistration type, method, token, MID or body")
    rest=[(k,v) for k,v in msg.options if k!=4]
    expect(rest==[(6,bytes([1])),*o.counter.PATH],"Wrong deregistration options")
    return msg.mid,[v.hex() for k,v in msg.options if k==4]


def corrected(row,step):
    return drive(row,step,True)


def exercise(row,step):
    return drive(row,step,False)


def drive(row,step,revised):
    actor=row["client"]
    require((actor,row["mode"]) in SCHEDULE,"unknown direction")
    explicit=actor!="aiocoap"
    notes,serials,values,issues,seen=[],[],[],[],set()
    data=dict(delivered=values,notifications=notes,serials=serials,issues=issues,registration=None,
              cancel_mode="explicit" if explicit else "local",cancellation=False,post_cancel=None,
              readback=False,missing_ack=False,size2=[],writer_receipts=[],tags=[])
    def from_server(budget=3*NS):
        packet=step("rx",channel="origin",budget=budget)
        msg=decode(packet)
        if msg.type in (wire.NON,wire.CON):
            expect(msg.mid not in seen,"Repeated server MID")
            seen.add(msg.mid)
        return packet,msg

    def forward(raw):
        step("tx",raw,channel="origin")

    def output(label,raw):
        line=profile.callback(label,raw)
        actual=step("line",(raw,line))
        expect(actual==line,"Missing or different "+label+" callback")

    def change(n):
        expect(step("quiet",channel="origin",budget=GAP) is None,"Unscheduled server traffic before POST")
        for channel in ("client","counter","origin"):
            expect(step("quiet",channel=channel,budget=1_000_000) is None,"Queued datagram before POST")
        post=writer(row,n)
        step("tx",post,channel="counter")
        reply=decode(step("rx",channel="counter"))
        expect(reply.type==wire.ACK and reply.mid==post[2:4] and reply.token==post[4:11] and
               reply.code==68 and not reply.options and not reply.body,"Wrong writer receipt")
        data["writer_receipts"].append(n)

    def content(msg,n,token,observed):
        expect(msg.code==69 and msg.body==str(n).encode() and msg.token==token,
               "Counter code, value or token mismatch")
        opts=dict(msg.options)
        expect(len(opts)==len(msg.options) and set(opts)<={4,6,12,14,28} and (6 in opts)==observed and
               (6 not in opts or len(opts[6])<=3),"Unexpected response options")
        if 28 in opts:
            expect(int.from_bytes(opts[28],"big")==1,"Wrong Size2 indication")
            data["size2"].append(n)
        if observed:
            fmt=int.from_bytes(opts[12],"big") if 12 in opts else None
            expect(data.setdefault("format",fmt)==fmt,"Changed notification format")
            serial=int.from_bytes(opts[6],"big")
            expect(not serials or o.counter.newer(serials[-1],serial),"Out-of-order serial")
            serials.append(serial)
            expect(sum((b-a)%(1<<24) for a,b in zip(serials,serials[1:]))<=1<<23,"Excessive serial advance")

    def reply_control(msg):
        reply=step("rx")
        pending=None
        if reply and reply[1:2]==b"\x01":
            pending=reply
            reply=step("rx")
        expect(reply==b"\x60\x00"+msg.mid,"Missing or incorrect notification ACK")
        forward(reply)
        return pending

    def run_pair():
        req=step("rx")
        initial,tags=profile.tagged(req)
        token=profile.get(initial,True)
        data["tags"].append(tags)
        forward(req)
        packet,msg=from_server()
        empty=b"\x60\x00"+req[2:4]
        early=packet==empty
        if early:
            step("tx",packet)
            packet,msg=from_server()
        content(msg,0,token,True)
        expect(msg.type in (wire.CON,wire.NON) or (msg.type==wire.ACK and msg.mid==req[2:4] and not early),
               "Incorrect registration envelope")
        data["registration"]={wire.CON:"CON",wire.NON:"NON",wire.ACK:"ACK"}[msg.type]
        step("tx",packet)
        need_server=msg.type!=wire.ACK and not early
        need_client=msg.type==wire.CON
        if need_server and need_client:
            channel,control=step("either",budget=2*NS)
            if channel=="client" and control is not None:
                expect(control==b"\x60\x00"+msg.mid,"Invalid separate CON receipt")
                forward(control)
                need_client=False
            elif control is not None:
                expect(control==empty,"Incorrect separate registration ACK")
                step("tx",control)
                need_server=False
            else:
                data["missing_ack"]=True
                issues.append("Missing Empty ACK within two seconds")
                raise CampaignMiss("Missing separate CON acknowledgment within two seconds")
        if need_server:
            ack=step("quiet",channel="origin",budget=2*NS)
            if ack is None:
                data["missing_ack"]=True
                issues.append("Separate registration response without an observed Empty ACK")
            else:
                expect(ack==empty,"Incorrect separate registration ACK")
                step("tx",ack)
        if need_client:
            expect(reply_control(msg) is None,"Early deregistration")
        output("INITIAL",packet)
        values.append(0)

        pending=None
        for n in (1,2):
            change(n)
            packet,msg=from_server(5*NS)
            content(msg,n,token,True)
            expect(msg.type in (wire.CON,wire.NON),"Wrong notification type")
            notes.append("CON" if msg.type==wire.CON else "NON")
            step("tx",packet)
            if msg.type==wire.CON:
                pending=reply_control(msg)
                expect(not pending or (explicit and n==2),"Unexpected cancellation before second delivery")
            output("UPDATE",packet)
            values.append(n)

        last_note=packet
        stopped=None
        if explicit:
            request=pending or step("rx")
            normal,current=profile.tagged(request)
            data["tags"].append(current)
            if revised:
                stopped,data["cancel_etags"]=deregistration(normal,token,req[2:4])
            else:
                stopped=profile.cancel(normal,token,req[2:4])
            if current!=tags:
                issues.append("Deregistration changed Request-Tag list")
            forward(request)
            packet,msg=from_server()
            content(msg,2,token,False)
            expect(msg.type==wire.ACK and msg.mid==stopped,"Incorrect cancellation ACK")
            step("tx",packet)
            if actor=="libcoap":
                output("DEREG",packet)
        cause=last_note if actor=="coap-rs" else packet
        expect(step("line",(cause,"CANCEL 2"))=="CANCEL 2","Missing application cancellation")
        data["cancellation"]=True
        change(3)
        if explicit:
            expect(step("quiet",channel="origin",budget=5*NS) is None,"Datagram after explicit cancellation")
            data["post_cancel"]="quiet"
        else:
            packet,msg=from_server(5*NS)
            content(msg,3,token,True)
            expect(msg.type in (wire.CON,wire.NON),"Late notification envelope")
            step("tx",packet)
            response=step("quiet",budget=NS)
            if response is not None:
                expect(response in (b"\x70\x00"+msg.mid,b"\x60\x00"+msg.mid),"Unmatched reactive response")
                forward(response)
            data["post_cancel"]="silent" if response is None else ("RST" if response[0]==0x70 else "ACK")
            if msg.type==wire.CON and data["post_cancel"]!="RST":
                issues.append("No immediate Reset after local cancellation")
            if msg.type==wire.NON and data["post_cancel"]=="ACK":
                issues.append("ACK to NON")
            expect(step("quiet",channel="origin",budget=5*NS) is None,"More traffic after reactive probe")
        expect(step("quiet",channel="client",budget=1_000_000) is None,"Client traffic queued before READ")
        expect(step("command")=="READ","Client exited before readback")
        read=step("rx")
        final,tags=profile.tagged(read)
        data["tags"].append(tags)
        key=profile.get(final,False)
        expect(key!=token and final[2:4] not in (req[2:4],stopped),"Reused final GET identity")
        forward(read)
        packet,msg=from_server()
        content(msg,3,key,False)
        expect(msg.type==wire.ACK and msg.mid==read[2:4],"Final readback ACK")
        step("tx",packet)
        output("FINAL",packet)
        data["readback"]=True
        expect(step("line",(packet,"COUNT 2"))=="COUNT 2","Additional callbacks or missing count")
        expect(step("exit")==0,"Client exit failure")

    try:
        run_pair()
    except CampaignMiss as error:
        issues.append(str(error))
    return dict(data,status="FAIL" if issues else "PASS",
                reason=" · ".join(issues) if issues else "Ordered updates, selected cancellation and verified final GET")


if __name__=="__main__":
    run.main(inputs,SCHEDULE,exercise)
