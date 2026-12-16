"""Challenge fresh, reordered, cancelled and resumed Observe delivery via native APIs."""
from hashlib import sha256
import re

from replay import require
from roles_observe_server import o,wire,SLOTS
from roles_watch_io import CampaignMiss,expect,NS

SCHEDULE = [(client,mode) for mode in ("ordered","stale") for client in SLOTS]
GUARD = 300_000_000
POLICY = dict(id="counter-clients-1",case="P-OBSERVE",schedule=[list(s) for s in SCHEDULE],
              related=["OBS_01","OBS_06","OBS_11","OBS_12"],rfc=["7641/3.1","7641/3.4","7641/3.5","7641/3.6"],
              topology="IPv4 loopback, unprotected UDP, one new native application per setting.",
              procedure="Use the observe_peer, observe_native and watch_rs counter schedules with distinct "
              "7-byte challenge bodies. Registration 16777214 and updates 16777215 and 0. In stale mode insert "
              "16777213 between the updates. Collect every callback, matching CON ACK and explicit cancellation. "
              "aiocoap cancels locally. After 300 ms inject two late CONs. Wait five seconds before a plain GET.",
              expected="Application values 0, 1, 2 only before cancellation. Ack recognized CONs including stale "
              "ones. Reject delivery of 9 or post-cancel callbacks. Complete the selected cancellation mode. "
              "Read 4 with a distinct token and MID. Require successful exit, no diagnostics or extra traffic.",
              scope="Service profile. A callback may expose stale data without evidence of its later use. "
              "Distinguish ACK from Reset after cancellation. Explicit cancellation and late-message behavior "
              "are separate. coap-rs reports termination of the callback stream, not the cancellation response. "
              "An artificial late transmission is not a server trial. Three seconds per action, one attempt.",
              guard_ns=GUARD,quiet_ns=5*NS,closing_ns=120_000_000,max_ns=300*NS,max_bytes=4*1024**2)


def body(row,n):
    return str(n).encode()+sha256(bytes.fromhex(row["nonce"])+bytes([n])).digest()[:6]


def callback(label,packet):
    msg=wire.decode(packet)
    obs=dict(msg.options).get(6)
    seq="None" if obs is None else str(int.from_bytes(obs,"big"))
    return f"{label} {msg.code} {msg.token.hex()} {seq} {msg.body.hex()}"


def get(packet,observed):
    expect(packet is not None,"Missing GET")
    try:
        return o.read_get(packet,observed)
    except (ValueError,AssertionError):
        raise CampaignMiss("GET outside the counter profile") from None


def cancel(packet,token,mid):
    expect(packet is not None and len(packet)>=4,"Missing deregistration")
    expected=o.counter.coap_message(1,int.from_bytes(packet[2:4],"big"),token,[(6,b"\x01"),*o.counter.PATH])
    expect(packet==expected and packet[2:4]!=mid,"Wrong deregistration options, MID or token")
    return packet[2:4]


def tagged(packet):
    """Project the expected GET after recording its complete Request-Tag list."""
    if not packet:
        return packet,[]
    try:
        msg=wire.decode(packet)
    except wire.Mismatch:
        return packet,[]
    tags=[value.hex() for k,value in msg.options if k==292]
    if not tags or msg.code!=1 or msg.type!=wire.CON or msg.body or not msg.token:
        return packet,[]
    opts=[(k,v) for k,v in msg.options if k!=292]
    return o.counter.coap_message(1,int.from_bytes(msg.mid,"big"),msg.token,opts),tags


def final_body(row):
    return b"4"+sha256(bytes.fromhex(row["nonce"])+b"readback").digest()[:6]


def repeat(row,step):
    tags=[]
    registration=None
    changed=False
    def observe(kind,arg=None,channel="client",budget=3*NS):
        nonlocal registration,changed
        packet=step(kind,arg,channel=channel,budget=budget)
        if kind=="rx" and packet and packet[1:2]==b"\x01":
            packet,values=tagged(packet)
            if registration is None:
                registration=packet
            elif len(tags)==1 and row["client"]!="aiocoap":
                try:
                    cancel(packet,get(registration,True),registration[2:4])
                except CampaignMiss:
                    # Let the underlying oracle report the failed identity.
                    return packet
                changed=tags[0]!=values
            tags.append(values)
        return packet

    result=attempt(row,observe,final_body(row))
    if changed:
        reason="Request-Tag list changed between registration and explicit cancellation"
        if result["status"]=="FAIL":
            reason=result["reason"]+" · "+reason
        result.update(status="FAIL",reason=reason)
    return dict(result,tags=tags,immediate_resets=result["late"]==["RST","RST"] if len(result["late"])==2 else None)


def exercise(row,step):
    return attempt(row,step,body(row,4))


def attempt(row,step,read_body):
    client,mode=row["client"],row["mode"]
    require((client,mode) in SCHEDULE and re.fullmatch("[0-9a-f]{32}",row["nonce"]),"unscheduled client")
    explicit=client!="aiocoap"
    delivered,controls,late=[],[],[]
    cancel_mid=None
    data=dict(delivered=delivered,controls=controls,late=late,mode="explicit" if explicit else "local",
              cancelled=False,final=False)
    def miss(message):
        return dict(data,status="FAIL",reason=message)

    def app(label,packet,value):
        actual=step("line",(packet,callback(label,packet)))
        expect(actual==callback(label,packet),"Missing or incorrect "+label+" receipt")
        delivered.append(value)

    try:
        req=step("rx")
        token=get(req,True)
        base=int(row["nonce"][:4],16)
        def respond(n,serial=None,ack=None):
            mid=int.from_bytes(ack,"big") if ack else (base+n)%65536
            packet=o.response(mid,token,body(row,n),serial,ack=ack is not None)
            step("tx",packet)
            return packet

        packet=respond(0,0xfffffe,req[2:4])
        app("INITIAL",packet,0)
        for n,seq in ((1,0xffffff),(9,0xfffffd),(2,0)):
            if n==9 and mode=="ordered":
                continue
            packet=respond(n,seq)
            reply=step("rx")
            if explicit and reply and reply[1:2]==b"\x01" and n in (9,2):
                cancel_mid=cancel(reply,token,req[2:4])
                reply=step("rx")
            expect(reply==b"\x60\x00"+packet[2:4],"Missed matching notification ACK")
            controls.append(n)
            if n==9:
                line=step("line",(packet,callback("UPDATE",packet)),budget=GUARD)
                if line is None and not cancel_mid:
                    continue
                expect(line==callback("UPDATE",packet),"Unexpected callback during stale guard")
                delivered.append(9)
                break
            app("UPDATE",packet,n)

        last_notification=packet
        if explicit:
            if not cancel_mid:
                cancel_mid=cancel(step("rx"),token,req[2:4])
            packet=respond(1 if delivered[-1]==9 else 2,ack=cancel_mid)
            if client=="libcoap":
                expect(step("line",(packet,callback("DEREG",packet)))==callback("DEREG",packet),"Missing cancellation response callback")
        expect(step("line",(last_notification if client=="coap-rs" else packet,"CANCEL 2"))=="CANCEL 2","No cancellation receipt")
        data["cancelled"]=True
        expect(step("quiet",budget=GUARD) is None,"Unexpected pre-probe traffic")
        for n in (3,4):
            packet=respond(n,n-2)
            reply=step("rx")
            expect(reply in (b"\x60\x00"+packet[2:4],b"\x70\x00"+packet[2:4]),"Unmatched late reply")
            late.append("ACK" if reply[0]==0x60 else "RST")
        expect(step("quiet",budget=5*NS) is None,"Unexpected wire after probes")
        expect(step("command")=="READ","Client exited before readback command")
        final=step("rx")
        read_token=get(final,False)
        expect(read_token!=token and final[2:4] not in (req[2:4],cancel_mid),"Reused final identity")
        packet=o.response(int.from_bytes(final[2:4],"big"),read_token,read_body,ack=True)
        step("tx",packet)
        expect(step("line",(packet,callback("FINAL",packet)))==callback("FINAL",packet),"Extra callback or wrong final receipt")
        data["final"]=True
        expect(step("line",(packet,"COUNT 2"))=="COUNT 2","Extra updates or missing count")
        expect(step("exit")==0,"Unsuccessful client exit")
        if delivered!=[0,1,2]:
            return miss("Stale representation delivered to application")
        if not explicit and late!=["RST","RST"]:
            return miss("Immediate reactive cancellation missed at least one CON")
        return dict(data,status="PASS",reason="Ordered delivery, selected cancellation and fresh read completed")
    except CampaignMiss as error:
        return miss(str(error))
