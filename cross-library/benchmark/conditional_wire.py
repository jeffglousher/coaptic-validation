"""Byte oracle for the direct, unprotected conditional fixture.

No dependency on either peer's codec or the Rust grader. These are exact
fixture constraints. Other message forms may be perfectly legal CoAP.
"""
from hashlib import sha256

from plug_observe_view import packets
from replay import require

BASE = b"core-test-payload"
XML = b"<value>core-test-payload</value>"
FIRST = b"atomic-update-one"
NEXT = b"concurrent-update-two"
STALE = b"refused-update-three"
# method, request body, response code, response body
INITIAL = (1,b"",69,BASE)
UPDATE = (3,FIRST,68,b"")
CHANGED = (1,b"",69,FIRST)
REFUSE = (3,STALE,140,b"")
WORK = {
    "20": [INITIAL,(1,b"",69,XML)],
    "21": [INITIAL,(1,b"",67,b""),UPDATE,CHANGED],
    "22": [INITIAL,UPDATE,CHANGED,(3,NEXT,68,b""),REFUSE,(1,b"",69,NEXT)],
    "23": [(3,FIRST,65,b""),REFUSE,CHANGED],
}
NAMED = {"20":[0,1],"21":[0,1,3],"22":[0,1,2,3],"23":[0,1]}


def parse(data,kind,code,length):
    require(len(data)>=4+length and data[:2]==bytes([kind+length,code]),"type, version, code or token length")
    mid = int.from_bytes(data[2:4],"big")
    token = data[4:4+length]
    pos = 4+length
    opts = {}
    number = 0
    # All of these fixture options have a delta and length below 13.
    while pos<len(data) and data[pos]!=255:
        delta,size = divmod(data[pos],16)
        pos += 1
        number += delta
        require(0<delta<13 and size<13 and pos+size<=len(data),"unexpected, repeated or truncated option")
        opts[number] = data[pos:pos+size]
        pos += size
    require(pos==len(data) or pos+1<len(data),"empty payload marker")
    return mid,token,opts,data[pos+1:]


def taps(records,n,dual):
    require(len(records)==n*(2 if dual else 1),"wrong tap count")
    primary = records[:n]
    for i in range(0,len(records),n):
        log = records[i:i+n]
        require([p[1:] for p in log]==[p[1:] for p in primary] and
                all(a[0]<b[0] for a,b in zip(log,log[1:])),"inconclusive timing or tap disagreement")
    if dual:
        require(primary!=records[n:],"copied tap")
        # A rigid time shift can be synthesized from a single tap. Treat
        # identical absolute offsets as inconclusive, never proof of copying.
        require(len({abs(a[0]-b[0]) for a,b in zip(primary,records[n:],strict=True)})>1,
                "inconclusive constant tap offset")
        for j,(a,b) in enumerate(zip(primary,records[n:],strict=True)):
            require(a[0]<b[0] if j%2==0 else b[0]<a[0],"inconclusive tap timing")
    require(all(b[0]-a[0]<1_500_000 for a,b in zip(primary[::2],primary[1::2],strict=True)),
            "inconclusive request budget")
    require(primary[-1][0]-primary[0][0]<247_000_000,"outside short workflow")
    return primary


def distinct_exchanges(rows):
    """Detect reused wire pairs even under changed timestamps, ports or tap counts."""
    seen = set()
    for row in rows:
        for step in row["steps"]:
            key = (step["request"],step["response"])
            require(key not in seen,"inconclusive repeated request and response bytes")
            seen.add(key)


def request_options(case,i,put,padded,tags):
    path = {"20":b"multi-format","23":b"create1"}.get(case,b"validate")
    opts = {11:path}
    if put:
        opts[12] = b"\0\0" if padded else b""
    if case=="20":
        opts[17] = (41*i).to_bytes(2 if padded else i,"big")
    elif case=="21" and i in (1,3):
        opts[4] = tags[0]
    elif case=="22" and i in (1,4):
        opts[1] = tags[0 if i==1 else 2]
    elif case=="23" and put:
        opts[5] = b""
    return opts


def response_options(case,i,code,tags,received):
    opts = {}
    if code==69:
        opts[12] = b"\x29" if case=="20" and i==1 else b""
        if case in ("21","22"):
            tag = received.get(4,b"")
            require(1<=len(tag)<=8 and tag not in tags.values(),"absent, reused or malformed representation ETag")
            tags[i] = opts[4] = tag
    elif code==67:
        opts[4] = tags[0]
    return opts


def inspect(records,case,client,server):
    require(client in ("coaptic","coap-rs") and server in ("coaptic","coap-rs"),"unrecognized pair")
    dual = client=="coaptic"
    length = 8 if dual else 0
    n = 2*len(WORK[case])
    log = taps(records,n,dual)
    destination = log[0][2]
    clients,owners,tags,steps = {},set(),{},[]
    result = "PASS"
    for i,(method,body,code,expected) in enumerate(WORK[case]):
        qstamp,src,dst,req = log[i*2]
        astamp,origin,peer,ack = log[i*2+1]
        require(destination==dst==origin and src==peer and src!=dst,"endpoint ownership")
        mid,token,opts,payload = parse(req,64,method,length)
        require((src,mid) not in owners,"reused MID on one endpoint pair")
        owners.add((src,mid))
        require(opts==request_options(case,i,method==3,not dual,tags) and payload==body,"request options or body")
        reply,echo,values,actual = parse(ack,96,code,length)
        require((reply,echo)==(mid,token),"ACK or token mismatch")
        want = response_options(case,i,code,tags,values)
        if case=="20" and i==1 and values=={12:b""} and actual==BASE:
            result = "FAIL"
        else:
            require(want==values and actual==expected,"reply options or representation")
        def times(offset):
            return [p[0]-log[0][0] for p in records[2*i+offset::n]]
        steps.append(dict(index=i+1,source=clients.setdefault(src,len(clients)+1),mid=mid,
                          request=req.hex(),response=ack.hex(),request_us=times(0),response_us=times(1),
                          method="GET" if method==1 else "PUT",code=f"{code//32}.{code%32:02}",
                          accept=opts.get(17,b"").hex() if 17 in opts else None,
                          format=int.from_bytes(values[12],"big") if 12 in values else None,
                          tag=values.get(4,b"").hex(),condition=opts.get(1,opts.get(4,b"")).hex(),
                          absent=5 in opts,body=actual.decode("ascii"),sent=payload.decode("ascii")))
    same_token = log[6][3][4:4+length]==log[8][3][4:4+length] if case=="22" else None
    named = [steps[i]["mid"] for i in NAMED[case]]
    return dict(case=case,client=client,server=server,status=result,steps=steps,
                named_distinct=len(set(named))==len(named),ports=len(clients),
                repeat_token_four=same_token,repeat_four=steps[3]["mid"]==steps[4]["mid"] if case=="22" else None,
                copies=2 if dual else 1,start=log[0][0],end=log[-1][0])


def decode(raw,run,key):
    records = packets(raw,run["start_ns"]//1000,run["end_ns"]//1000)
    return dict(**inspect(records,*key),pcap=sha256(raw).hexdigest())
