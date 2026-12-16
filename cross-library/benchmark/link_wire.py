"""Exact bytes and relationships for the finite LINK fixture, independent of the Rust grader."""
from hashlib import sha256
from itertools import islice

import conditional_wire
import wire
from replay import require

LEGACY = (
    '</test>;rt="Type1 Type2";if="If1";sz=123',
    '</link1>;rt="Type2 Type3";if="If2"',
    '</link2>;rt="Type1 Type3";if="foo"',
    '</link3>;rt=""',
    '</path>;ct=40',
    '</large>;sz=1024',
)
TYPED = (
    '</test>;rt="type1 type2";if="if1";sz=123',
    '</link1>;rt="type2 type3";if="if2"',
    '</link2>;rt="type1 type3";if="foo"',
    '</link3>;rt="other"',
    '</path>;ct=40',
    '</large>;sz=2000',
)
# Membership is specified independently of application filtering.
CHOICES = [
    ("","012345"),("rt=Type1","02"),("rt=*","0123"),("rt=Type2","01"),
    ("if=If*","01"),("sz=*","05"),("href=/link1","1"),("href=/link*","123"),("","012345")]
WORK = {f"TD_COAP_LINK_{i:02}":v for i,v in enumerate(CHOICES,1)}
SIZE = {"SIZE_SHORT":("sz=12",""),"SIZE_PREFIX":("sz=12*","0"),"SIZE_EXACT":("sz=123","0"),
        "SIZE_1024":("sz=1024","5"),"SIZE_2000":("sz=2000","")}
DIRECTORY = ".well-known/core"
CHILDREN = "</path/sub1>,</path/sub2>"
ERROR = b"num=0, block_size=64"
BAD_OPTIONS = b"\xc1\x28\x00\xff"+ERROR


def expected(case,profile):
    require(profile in ("historical","typed","plain") and
            (case in SIZE or case in WORK and profile!="plain"),"unscheduled discovery case")
    q,ids = (WORK|SIZE)[case]
    if profile!="historical":
        q = q.lower()
        ids = {"SIZE_1024":"","SIZE_2000":"5"}.get(case,ids)
    catalog = LEGACY if profile=="historical" else TYPED
    return q,ids,",".join(catalog[int(i)] for i in ids)


def inspect(records,profile,case,client,server):
    require(client in ("coaptic","coap-rs") and server in ("coaptic","coap-rs"),"unexpected pair")
    query,ids,want = expected(case,profile)
    dual = client==server=="coaptic"
    require(records and len(records)%(4 if dual else 2)==0,"partial or absent taps")
    n = len(records)//(2 if dual else 1)
    log = conditional_wire.taps(records,n,dual)
    destination = log[0][2]
    clients,owners,steps = {},set(),[]
    status = "PASS"
    issue = ""
    payload = b""
    block = 0
    operation = 0
    paths = [DIRECTORY]+(["path","path/sub1"] if case=="TD_COAP_LINK_09" else [])
    for j in range(0,n,2):
        require(operation<len(paths),"unexpected exchange")
        path = paths[operation]
        _,src,dst,raw = log[j]
        _,origin,peer,reply = log[j+1]
        require(dst==destination==origin and src==peer and src!=dst,"endpoint mismatch")
        req = wire.decode(raw)
        require(req.type==wire.CON and req.code==1 and not req.body and
                len(req.token)==(8 if client=="coaptic" else 0),"wrong GET")
        require((src,req.mid) not in owners,"reused MID")
        owners.add((src,req.mid))
        if block:
            require((src,req.token)==owner,"changed blockwise owner")
        else:
            owner = src,req.token
            started = log[j][0]
        require(log[j+1][0]-started<1_500_000,"inconclusive multi-block request budget")
        opts = [(11,x.encode()) for x in path.split("/")]
        if operation==0 and query:
            opts.append((15,query.encode()))
        blocked = operation==0 and profile!="plain"
        if blocked:
            opts.append((23,bytes([16*block+2])))
        require(req.options==opts,"wrong target, filter or Block2 request")
        head = bytes([96+len(req.token)])
        require(reply[:1]==head and reply[2:4+len(req.token)]==req.mid+req.token,"unmatched ACK")
        # Keep this exact malformed datagram as a failure. The ordinary
        # decoder must continue to reject repeated Content-Format.
        if reply==head+b"\x80"+req.mid+req.token+BAD_OPTIONS:
            require(server=="coap-rs" and blocked and not block and
                    (not want or profile=="historical" and case=="SIZE_PREFIX"),"unrelated error")
            code,formats,part,more = "4.00",[40,0],ERROR,False
            status,issue = "FAIL","4.00 with repeated Content-Format (40, 0)"
        else:
            resp = wire.decode(reply)
            require(resp.type==wire.ACK and resp.code==69,"unexpected status or type")
            code,part = "2.05",resp.body
            fields = resp.block2_fields
            more = bool(fields and fields[1])
            formats = [40] if operation<2 else []
            options = [(12,b"\x28")] if formats else []
            if blocked:
                require(fields==(block,more,2) and len(part)<=64 and (block==0 or part),"invalid block train")
                options.append((23,bytes([16*block+8*more+2])))
            if not part and not block and not want and operation==0 and (12,b"\x28") not in resp.options:
                options = [x for x in options if x[0]!=12]
                formats = []
            require(resp.options==options,"wrong response options or format")
        def times(offset):
            return [p[0]-log[0][0] for p in islice(records,j+offset,None,n)]
        steps.append(dict(index=len(steps)+1,path="/"+path,query=query if not operation else "",
            source=clients.setdefault(src,len(clients)+1),mid=req.mid.hex(),token=req.token.hex(),
            request=raw.hex(),response=reply.hex(),request_us=times(0),response_us=times(1),
            code=code,formats=formats,requested=block if blocked else None,
            number=block if blocked and code=="2.05" else None,more=more,body=part.decode("ascii")))
        if operation:
            require(part==(CHILDREN if operation==1 else "/path/sub1").encode(),"wrong hierarchy")
        else:
            payload += part
        if more:
            block += 1
        else:
            operation += 1
            block = 0
    require(operation==len(paths) and not block,"missing final block or child read")
    actual = payload.decode("ascii")
    if actual!=want and status!="FAIL":
        require(profile=="historical" and ((case=="SIZE_SHORT" and actual==LEGACY[0]) or
                (case=="SIZE_PREFIX" and not actual)),"unexpected, missing, reordered or duplicate link")
        status,issue = "FAIL","Nonmatching size included" if actual else "Prefix match missing"
    return dict(case=case,profile=profile,client=client,server=server,status=status,issue=issue,
                query=query,indices=ids,expected=want,actual=actual,steps=steps,
                taps="both" if dual else "client" if client=="coaptic" else "server",
                copies=2 if dual else 1,start=log[0][0],end=log[-1][0])


def decode(raw,job,profile,key):
    records = conditional_wire.packets(raw,job["start_ns"]//1000,job["end_ns"]//1000)
    return dict(**inspect(records,profile,*key),pcap=sha256(raw).hexdigest())
