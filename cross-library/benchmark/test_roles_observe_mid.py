"""No subprocess or socket. Rebuild each wire trace, including a repeated server MID."""
from copy import deepcopy
import unittest

import roles_observe_mid as m
from roles_observe_mid import o,wire,NS


def sample(mid=1,first="ACK",ack="none",late=False,missing=False,malformed=False,refuse=False,formats=False,ack_delay=None):
    ports={"watch":[501,503],"write":[502,503]}
    r=dict(mid=mid,nonce="000102030405",events=[],diagnostics=m.sha256(b"").hexdigest(),
           window=dict(ns=m.window.SPAN,ports=ports,extra=[]))
    nonce=bytes.fromhex(r["nonce"])
    empty=wire.header(wire.ACK,0,mid.to_bytes(2,"big"))
    initial=o.response(mid,nonce+b"\x00",b"0",0,True)
    if refuse:
        initial=wire.header(wire.ACK,132,mid.to_bytes(2,"big"),nonce+b"\x00")
    if first!="ACK":
        initial=bytes([0x47 if first=="CON" else 0x57])+initial[1:]
    observe=([empty] if ack=="early" else [])+[initial]
    if first!="ACK" and ack!="early":
        observe.append(empty if ack=="late" else None)
    observe.extend(o.response(n,nonce+b"\x00",str(n).encode(),n) for n in (1,2))
    writer=[wire.header(wire.ACK,68,bytes([0x71,n]),nonce+bytes([n])) for n in (1,2)]
    writer.append(None if missing else o.response(0x7103,nonce+b"\x03",b"2",ack=True))
    if formats:
        for i,raw in enumerate(observe):
            opt=b"\x60" if i==0 else b"\x61\x00"
            observe[i]=raw[:-2]+opt+raw[-2:]
        writer[-1]=writer[-1][:-2]+b"\xd1\x0f\x01"+writer[-1][-2:]
    time=0
    def step(channel,action,arg):
        nonlocal time
        if action=="guard":
            raw=None
        elif action=="tx":
            raw=arg
        else:
            raw=(writer if channel=="write" else observe).pop(0)
            if malformed:
                raw=b"\x01"
        time+=100
        duration=arg if raw is None else (3*NS if late and len(r["events"])==1 else 500)
        if ack_delay and action=="rx" and arg==2*NS:
            duration=ack_delay
        r["events"].append(dict(channel=channel,action=action,packet=None if raw is None else raw.hex(),
                                port=ports[channel][0] if channel in ports else None,server=503,
                                at=time,end=time+duration))
        time+=duration
        return raw
    r["observation"]=m.exercise(r,step)
    r["ns"]=time
    return r


class TestMids(unittest.TestCase):
    def test_roster(self):
        self.assertEqual(len(m.SCHEDULE),30)
        self.assertEqual({(a,n) for _,a,n in m.SCHEDULE[:15]},
                         {(a,n) for a in m.base.SLOTS for n in (1,2,64)})
        self.assertEqual([k[1:] for k in m.SCHEDULE[:15]], [k[1:] for k in reversed(m.SCHEDULE[15:])])

    def test_echoed_identifier_is_not_sender_reuse(self):
        for n in m.MIDS:
            with self.subTest(n=n):
                result=m.replay(sample(n))
                self.assertEqual(result["status"],"PASS")
                self.assertEqual(result["repeats"],[])
                self.assertTrue(result["readback"])

    def test_reuse_and_ack_are_independent(self):
        for kind in ("NON","CON"):
            for n in m.MIDS:
                for ack in ("none","early","late"):
                    with self.subTest(kind=kind,n=n,ack=ack):
                        result=m.replay(sample(n,kind,ack))
                        self.assertEqual(result["status"],"PASS" if n==64 and ack!="none" else "FAIL")
                        self.assertEqual(result["ack"],"missing" if ack=="none" else "empty")
                        self.assertEqual(result["repeats"],[dict(mid=n,previous=0,current=n)] if n!=64 else [])
                        self.assertEqual(result["writer_receipts"],[1,2])
                        self.assertTrue(result["readback"])

    def test_equivalent_format(self):
        result=m.replay(sample(formats=True))
        self.assertEqual(result["status"],"PASS")
        self.assertEqual(result["readback_size2"],1)
        self.assertEqual([r["format"] for r in result["messages"]],[0,0,0])

    def test_ack_boundaries(self):
        for interval,grade in [(2*NS,"PASS"),(2*NS+1,"PARTIAL"),(5*NS//2,"PARTIAL")]:
            result=m.replay(sample(64,"NON","late",ack_delay=interval))
            self.assertEqual(result["status"],grade)
        result=m.replay(sample(refuse=True))
        self.assertEqual(result["status"],"FAIL")
        self.assertEqual(result["ack"],"piggyback")
        self.assertEqual(result["messages"],[])
        with self.assertRaises(ValueError):
            m.replay(dict(sample(),error={}))

    def test_incomplete(self):
        self.assertEqual(m.replay(sample(late=True))["status"],"PARTIAL")
        self.assertEqual(m.replay(sample(missing=True))["status"],"FAIL")
        self.assertEqual(m.replay(sample(malformed=True))["status"],"FAIL")
        row=sample()
        row["window"]["extra"]=[dict(channel="watch",at=1,packet="40001234")]
        self.assertEqual(m.replay(row)["status"],"PARTIAL")

    def test_tampering(self):
        row=sample()
        for i,key,value in [(0,"packet","40000001"),(1,"server",504),(1,"port",502),(1,"action","tx"),
                            (2,"end",row["events"][2]["end"]-1),(2,"channel","watch"),(-1,"at",0)]:
            test=deepcopy(row)
            test["events"][i][key]=value
            with self.subTest(i=i,key=key),self.assertRaises(ValueError):
                m.replay(test)
        row["nonce"]="020304050607"
        with self.assertRaises(ValueError):
            m.replay(row)
