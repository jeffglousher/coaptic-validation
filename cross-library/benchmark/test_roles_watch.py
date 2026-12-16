"""Client-side counter replay checks with in-memory wire and application events."""
from copy import deepcopy
import unittest

import roles_watch_io as io
import roles_watch_profile as p
from roles_observe_server import o


def sample(client="coaptic",mode="stale",leak=False,*,repeat=False,different=False):
    events=[]
    token=b"\x12"
    row=dict(client=client,mode=mode,nonce="0001"+"02"*14,events=events,exit=0,killed=False,
             remaining=[],stderr=io.EMPTY,server_stderr=io.EMPTY,
             window=dict(ports=dict(client=[30000,30001]),extra=[],ns=io.window.SPAN))
    t=10
    def add(kind,value=None,elapsed=1000):
        nonlocal t
        events.append(dict(kind=kind,channel="client",port=30000,remote=30001,at=t,end=t+elapsed,
                           produced=t+20 if kind=="line" and value is not None else None,
                           value=value.hex() if isinstance(value,bytes) else value))
        t+=elapsed+100

    def req(mid,observed,tok=token):
        opts=[] if observed is None else [(6,observed)]
        tags=[(292,b"r" if not different or mid!=10 else b"s")] if repeat else []
        add("rx",o.counter.coap_message(1,mid,tok,opts+o.counter.PATH+tags))

    def write(n,serial,mid=None,tok=token):
        body=p.final_body(row) if mid==11 and repeat else p.body(row,n)
        msg=o.response(mid or 1+n,tok,body,serial,ack=mid is not None)
        add("tx",msg)
        return msg
    req(9,b"")
    add("line",p.callback("INITIAL",write(0,0xfffffe,9)))
    for n,serial in ((1,0xffffff),(9,0xfffffd),(2,0)):
        if n==9 and mode=="ordered":
            continue
        msg=write(n,serial)
        add("rx",b"\x60\x00"+msg[2:4])
        if n==9 and not leak:
            add("line",elapsed=p.GUARD)
        else:
            add("line",p.callback("UPDATE",msg))
            if n==9:
                break
    if client!="aiocoap":
        req(10,b"\x01")
        msg=write(1 if leak else 2,None,10)
        if client=="libcoap":
            add("line",p.callback("DEREG",msg))
    add("line","CANCEL 2")
    add("quiet",elapsed=p.GUARD)
    for n in (3,4):
        msg=write(n,n-2)
        add("rx",b"\x70\x00"+msg[2:4])
    add("quiet",elapsed=5*io.NS)
    add("command","READ")
    req(11,None,b"\x21")
    add("line",p.callback("FINAL",write(4,None,11,b"\x21")))
    add("line","COUNT 2")
    add("exit",0)
    row["ns"]=t
    it=iter(events)
    def fixture(kind,arg=None,channel="client",budget=io.DEADLINE):
        event=next(it)
        assert event["kind"]==kind
        value=event["value"]
        return bytes.fromhex(value) if kind in ("tx","rx") else value
    row["observation"]=(p.repeat if repeat else p.exercise)(row,fixture)
    return row


class TestWatch(unittest.TestCase):
    def test_roster(self):
        self.assertEqual(len(set(p.SCHEDULE)),10)
        for slot in p.SCHEDULE:
            row=sample(*slot)
            self.assertEqual(io.replay(row,p.exercise)["status"],"PASS")
            self.assertEqual(row["observation"]["delivered"],[0,1,2])
        row=sample(client="coap-rs",leak=True)
        self.assertEqual(io.replay(row,p.exercise)["status"],"FAIL")
        self.assertTrue(row["observation"]["final"])

    def test_changed(self):
        initial=sample()
        for i,k,v in [(0,"remote",30000),(1,"value","60000001"),(2,"produced",1),(4,"value","60000005"),
                      (8,"end",initial["events"][8]["end"]-1),(-2,"value","COUNT 3"),(-1,"value",1)]:
            row=deepcopy(initial)
            row["events"][i][k]=v
            with self.subTest(i=i),self.assertRaises(ValueError):
                io.replay(row,p.exercise)
        row=deepcopy(initial)
        row["nonce"]="01"*16
        with self.assertRaises(ValueError):
            io.replay(row,p.exercise)

    def test_extra_output(self):
        row=sample()
        row["remaining"]=[[row["ns"],"trailing"]]
        self.assertEqual(io.replay(row,p.exercise)["status"],"PARTIAL")
        row=sample()
        row["window"]["extra"]=[dict(channel="client",at=100,packet="70000010")]
        self.assertEqual(io.replay(row,p.exercise)["status"],"PARTIAL")
        row=sample()
        row["events"].pop()
        with self.assertRaises(ValueError):
            io.replay(row,p.exercise)

    def test_challenge(self):
        row=sample("libcoap")
        self.assertNotEqual(p.body(row,4),p.final_body(row))
        req=bytes.fromhex("4101c6d3016057636f756e746572e4000c129384d5")
        packet,tags=p.tagged(req)
        self.assertEqual(tags,["129384d5"])
        self.assertEqual(p.get(packet,True),b"\x01")
        self.assertEqual(p.tagged(req+b"\x00")[1],["129384d5",""])
        self.assertEqual(p.tagged(req+b"\xffa")[1],[])

    def test_queued_update_is_a_service_miss(self):
        for slot in p.SCHEDULE:
            row=sample(*slot)
            steps=row["events"]
            i=next(i for i,e in enumerate(steps) if e["kind"]=="line" and str(e["value"]).startswith("FINAL"))
            j=max(j for j,e in enumerate(steps[:i-1]) if e["kind"]=="tx")
            steps[i].update(produced=steps[j]["end"]+1,value=p.callback("UPDATE",bytes.fromhex(steps[j]["value"])))
            row["events"]=steps[:i+1]
            row["observation"].update(final=False,status="FAIL",reason="Extra callback or wrong final receipt")
            row["killed"]=True
            self.assertEqual(io.replay(row,p.exercise)["status"],"FAIL")

    def test_early_exit(self):
        row=sample()
        steps=row["events"]
        i=next(i for i,e in enumerate(steps) if e["kind"]=="command")
        steps[i]["value"]=row["exit"]=4
        row["events"]=steps[:i+1]
        row["ns"]=steps[i]["end"]+10
        row["observation"].update(final=False,status="FAIL",reason="Client exited before readback command")
        self.assertEqual(io.replay(row,p.exercise)["status"],"FAIL")
        row["exit"]=0
        with self.assertRaisesRegex(ValueError,"early exit"):
            io.replay(row,p.exercise)

    def test_repeated_profile(self):
        for slot in p.SCHEDULE:
            row=sample(*slot,repeat=True)
            result=io.replay(row,p.repeat)
            self.assertEqual(result["status"],"PASS")
            self.assertEqual(result["tags"],[["72"]]*(2 if slot[0]=="aiocoap" else 3))
        row=sample("libcoap",repeat=True,different=True)
        result=io.replay(row,p.repeat)
        self.assertIn("Request-Tag list changed",result["reason"])
        self.assertTrue(result["final"])
        self.assertEqual(result["status"],"FAIL")

    def test_invalid_cancellation_does_not_claim_tag_change(self):
        for slot in p.SCHEDULE:
            if slot[0]=="aiocoap":
                continue
            row=sample(*slot,repeat=True)
            it=iter(row["events"])
            def step(kind,arg=None,channel="client",budget=io.DEADLINE):
                event=next(it)
                self.assertEqual(event["kind"],kind)
                value=event["value"]
                if kind in ("tx","rx"):
                    raw=bytes.fromhex(value)
                    if raw[:4].hex()=="4101000a":
                        return raw+bytes([255,1])
                    return raw
                return value
            result=p.repeat(row,step)
            self.assertEqual(result["status"],"FAIL")
            self.assertIn("deregistration",result["reason"])
            self.assertNotIn("Request-Tag",result["reason"])
