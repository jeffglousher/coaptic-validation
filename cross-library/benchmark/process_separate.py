"""Independent wire and receipt checks for the historical /separate schedules."""
from hashlib import sha256
from pathlib import Path

import historical_methods as methods
import process_reliability as relay
from replay import require

LABEL = "Separate trace"
BODY = b"separate-payload"
IPV6 = "ipv6-separate-loss:coaptic->coap-rs"
PROBE = {"request_hex":"410176608db474657374","response_hex":"614576608dff636f72652d746573742d7061796c6f6164"}
MODES = ("loss","permanent","fresh")
PROOF = {"complete","drops","retransmissions","delivered_bytes","ownership","endpoints","trace"}


def plan():
    items = {f"separate-client:{a}->{b}":(a,b,"direct","separate_client") for a,b in methods.DIRECTIONS}
    for a,b in methods.DIRECTIONS:
        if "libcoap" not in (a,b):
            items[f"separate-loss:{a}->{b}"] = (a,b,"loss","separate_loss_client")
    items[IPV6] = ("coaptic","coap-rs","ipv6","separate_ipv6_loss")
    return items


def identify(p):
    client,server,mode,fn = plan()[p["id"]]
    extras = ["confirmable","retransmission","ipv6","protocol-timeout"] if mode=="ipv6" else []
    require((p["client"],p["server"],p["transport"],p["security"])==(client,server,"udp","none")
            and p["address_family"]==("ipv6-loopback" if mode=="ipv6" else "ipv4-loopback")
            and p["features"]==["separate-response"]+extras and p["requires"]==[]
            and p["executable"]=="tools/interop/run.py:"+fn,"different separate response declaration")
    return client,server,mode


def summary(p,e):
    require(p["server"] in ("coaptic","coap-rs") and p["id"]=="separate:"+p["server"]
            and p["executable"]=="tools/interop/run.py:separate_response"
            and (p["transport"],p["security"],p["address_family"])==("udp","none","ipv4-loopback")
            and methods.old.digest(e)==methods.old.digest(dict(ack_mid=33,payload=BODY.decode())),
            "different Python separate summary")
    return e


def topology(trace,v6):
    first=trace[0]
    sockets=dict(client=first["source"],server=first["destination"],back=first["relay"],front=trace[1]["relay"])
    for s in sockets.values():
        require(type(s) is list and len(s)==(4 if v6 else 2) and s[0]==("::1" if v6 else "127.0.0.1")
                and type(s[1]) is int and 0<s[1]<=65535 and all(type(x) is int and x==0 for x in s[2:]),
                "unexpected loopback address")
    require(len({s[1] for s in sockets.values()})==4,"aliased separate sockets")
    return sockets


def schedule(mode,retry):
    steps=[("request","forward","GET"),("response","forward","Empty ACK")]
    if mode in ("loss","permanent"):
        steps.append(("response","drop","CON"))
    if retry:
        steps.extend(steps[:2])
    if mode=="permanent":
        steps.append(("response","drop","CON"))
    else:
        steps.extend([("response","forward","CON"),("request","forward","Final ACK")])
    return steps


def messages(trace,client):
    n=relay.TAGS[client]
    request=bytes.fromhex(trace[0]["hex"])
    prefix=b"\xb8separate"
    tail=request[4+n:]
    require(request[:2]==bytes([64+n,1]) and tail.startswith(prefix),"different separate GET")
    # The archived C client adds a four-byte Request-Tag after Uri-Path.
    require((len(tail)==len(prefix)+7 and tail[len(prefix):-4]==b"\xe4\x00\x0c")
            if client=="libcoap" else tail==prefix,"different separate options")
    reply=bytes.fromhex(trace[2]["hex"])
    require(reply[:2]==bytes([64+n,69]) and reply[2:4]!=request[2:4]
            and reply[4:4+n]==request[4:4+n],"different separate MID, token or code")
    body=reply[4+n:]
    require(body in (b"\xff"+BODY,b"\xc0\xff"+BODY),"different separate options or payload")
    return {"GET":request,"Empty ACK":b"\x60\x00"+request[2:4],"CON":reply,
            "Final ACK":b"\x60\x00"+reply[2:4]},(0 if body[0]==192 else None)


def replay(trace,client,mode,v6,seen):
    require(mode in (*MODES,"direct") and type(trace) is list and 4<=len(trace)<=7,"unexpected trace")
    retry=mode=="loss" and len(trace)==7
    order=schedule(mode,retry)
    require(len(order)==len(trace),"wrong separate schedule length")
    sockets=topology(trace,v6)
    wanted,fmt=messages(trace,client)
    last=0
    events=[]
    for q,(direction,action,step) in zip(trace,order,strict=True):
        roles=("client","server","back") if direction=="request" else ("server","client","front")
        require(set(q)=={"source","destination","relay","direction","action","time_ns","hex","forwarded_hex"}
                and (q["direction"],q["action"])==(direction,action)
                and methods.old.digest([q[k] for k in ("source","destination","relay")])==
                    methods.old.digest([sockets[k] for k in roles]),"wrong separate action or route")
        stamp=q["time_ns"]
        require(type(stamp) is int and stamp>last and q["forwarded_hex"]==q["hex"]==wanted[step].hex(),
                "missing, changed, early or repeated separate message")
        last=stamp
        events.append(dict(ns=stamp-trace[0]["time_ns"],direction=direction,action=action,step=step,wire=q["hex"]))
    # Pin the observed clock history independently of socket aliases, token and MID.
    deltas=tuple(x["ns"] for x in events)
    require(deltas not in seen,"repeated separate clock history")
    seen.add(deltas)
    gap=None
    if mode in ("loss","permanent"):
        gap=events[-1 if mode=="permanent" else -2]["ns"]-events[2]["ns"]
        require(2_000_000_000<=gap<=45_000_000_000,"separate retry outside default envelope")
    return dict(mode=mode,events=events,content_format=fmt,token_bytes=relay.TAGS[client],
                repeated_get=retry,response_retry_ns=gap,receipt=None),sockets


def ipv4(e,client,mode,seen):
    t,_=replay(e["trace"],client,mode,False,seen)
    n=int(t["repeated_get"])
    expected=dict(requests=2+n,responses=2+n)
    if mode=="loss":
        expected.update(drops=1,retransmissions=1,request_retries=n,fresh_client_recovery=True)
    require(methods.old.digest({k:v for k,v in e.items() if k!="trace"})==methods.old.digest(expected),
            "different historical separate counters")
    return [t]


def receipt(result,mode,events,budget):
    if mode=="permanent":
        relay.process_time(result,budget)
        require(set(result)=={"schema","event","message","exit_code","host_total_ns","host_total_us"}
                and result["event"]=="error" and result["schema"]=="coaptic-peer/2"
                and type(result["exit_code"]) is int and result["exit_code"]==1
                and result["message"]=="request timed out" and result["host_total_ns"]>=budget*1_000_000,
                "different separate timeout")
    else:
        relay.response(result,"coaptic",69,BODY,budget)
        require(events[-2]["ns"]<=result["elapsed_ns"]<=budget*1_000_000,"delivery outside receipt")
    require(events[-1]["ns"]<=result["host_total_ns"],"trace exceeds host duration")


def ipv6(e,seen):
    require(set(e)=={"probe","schedules"} and set(e["schedules"])==set(MODES),"missing separate schedule")
    cases=[]
    used=set()
    last=next_start=0
    for mode in MODES:
        s=e["schedules"][mode]
        budget=12000 if mode=="loss" else 6000
        proof=s["proof"]
        require(set(s)=={"proof","result","deadline_ms"} and set(proof)==PROOF
                and type(s["deadline_ms"]) is int and s["deadline_ms"]==budget,"changed IPv6 run")
        trace=proof["trace"]
        t,owner=replay(trace,"coaptic",mode,True,seen)
        require(t["content_format"]==0,"missing IPv6 text/plain format")
        require(not t["repeated_get"] and trace[0]["time_ns"]>last and trace[0]["time_ns"]>=next_start,
                "wrong IPv6 trace order or overlapping schedules")
        # Both archived runs have a longer start-to-start interval than the
        # previous host call. This consistency check is specific to this
        # input. Neither relay timestamp measures process launch or exit.
        next_start=trace[0]["time_ns"]+s["result"]["host_total_ns"]
        last=trace[-1]["time_ns"]
        fresh={owner[k][1] for k in ("client","front","back")}
        require(not fresh.intersection(used),"reused IPv6 relay or client")
        used.update(fresh)
        endpoints=dict(family="AF_INET6",v6only=[1,1],**{k:owner[k] for k in ("front","back","server")})
        observed=dict(complete=mode!="permanent",delivered_bytes=0 if mode=="permanent" else len(BODY),
                      retransmissions=int(mode!="fresh"),drops=sum(x["action"]=="drop" for x in t["events"]),
                      ownership=owner,endpoints=endpoints)
        require(methods.old.digest({k:v for k,v in proof.items() if k!="trace"})==methods.old.digest(observed)
                and methods.old.digest(e["probe"])==methods.old.digest(dict(PROBE,sender=owner["server"])),
                "different IPv6 probe, ownership or loss summary")
        receipt(s["result"],mode,t["events"],budget)
        cases.append(dict(t,receipt=s["result"],deadline_ms=budget))
    return cases


def check_basis():
    root=Path(__file__).resolve().parents[2]
    for name,pin in [
        ("tests/plugtest/td-coap4/base.yml","7cd74a9cf223ac18e9394f20db88f72a481fafde6919189e0ef247a2b7acbdc4"),
        ("crates/coaptic-plugtest/expectations/catalog.json","ed294936b752ebe226eeae06487e28b77a1ff3bb83a0765a801734ea30df34d2")]:
        require(sha256((root/name).read_bytes().replace(b"\r\n",b"\n")).hexdigest()==pin,
                "review updated separate Plugtest descriptions and local catalog")


def review(data,records):
    check_basis()
    expected=plan()
    seen=set()
    rows=[]
    for archive in methods.ARCHIVES:
        matched=set()
        for j,r in enumerate(data["rows"]):
            name=r["name"]
            if r["archive"]!=archive or name not in expected:
                continue
            p=data["manifest"]["cases"][r["schedule"]]
            raw=records[archive]["capture"]["cases"][r["executed"]]
            require(name==raw["name"]==p["id"] and name not in matched and r["review"]=="Roster only"
                    and len(r["matches"])==1 and r["sha256"]==methods.old.digest(raw["evidence"]),
                    "different separate record")
            matched.add(name)
            client,server,mode=identify(p)
            evidence=raw["evidence"]
            cases=ipv6(evidence,seen) if mode=="ipv6" else ipv4(evidence,client,mode,seen)
            rows.append(dict(process=j,name=name,archive=archive,cases=cases))
        require(matched==expected.keys(),"missing separate record")
    require(len(seen)==22,"missing separate traces")
    return rows
