"""Exercise every directed path without native programs or sockets."""
from copy import deepcopy
import unittest

import roles_observe_pairs as p
from roles_observe_pairs import o,io


def sample(actor="go-coap",server="libcoap",*,non=False,separate=False,ack=False,wrong=False):
    events=[]
    ports=dict(client=[1010,1011],origin=[1012,1013],counter=[1014,1013])
    row=dict(client=actor,mode=server,nonce="01"*16,events=events,remaining=[],exit=0,killed=False,
             stderr=io.EMPTY,server_stderr=io.EMPTY,window=dict(ports=ports,ns=io.window.SPAN,extra=[]))
    tag=[(292,b"\x37")] if actor=="libcoap" else []
    reg=o.counter.coap_message(1,1,b"\x12",[(6,b""),*o.counter.PATH,*tag])
    stop=o.counter.coap_message(1,2,b"\x12",[(6,b"\x01"),*o.counter.PATH,*tag])
    final=o.counter.coap_message(1,3,b"\x23",o.counter.PATH+tag)
    initial=o.response(1,b"\x12",b"0",0,True)
    client=[reg]
    if separate:
        initial=(b"\x41" if separate in ("server","client") else b"\x51")+initial[1:]
        if separate=="server":
            client.append(b"\x60\x00\x00\x01")
    origin=[initial]
    for n in range(1,4 if actor=="aiocoap" else 3):
        note=o.response(500+n,b"\x12",str(n).encode(),n)
        if non:
            note=b"\x51"+note[1:]
        elif n<3:
            client.append(b"\x60\x00"+note[2:4])
        origin.append(note)
    if actor!="aiocoap":
        client.append(stop)
        origin.append(o.response(2,b"\x12",b"2",ack=True))
    client.append(final)
    origin.append(o.response(3,b"\x23",b"3",ack=True))
    t=100
    count=0
    def step(kind,arg=None,channel="client",budget=io.DEADLINE):
        nonlocal t,count
        value=arg
        if kind=="either":
            channel="origin" if separate=="server" else "client"
            value=b"\x60\x00\x00\x01"
        elif kind=="rx":
            if channel=="counter":
                count+=1
                tx=p.writer(row,count)
                value=b"\x67\x44"+tx[2:11]
            else:
                value=(client if channel=="client" else origin).pop(0)
        elif kind=="line":
            value=arg[1]
            if wrong and value.startswith("FINAL"):
                value=value[:-1]+"5"
        elif kind=="quiet":
            if channel=="client" and budget==io.NS and not non:
                value=b"\x70\x00"+(503).to_bytes(2,"big")
            if channel=="origin" and budget==2*io.NS and ack:
                value=b"\x60\x00\x00\x01"
        elif kind=="command":
            value="READ"
        elif kind=="exit":
            value=0
        end=t+(budget if value is None else 2000)
        events.append(dict(channel=channel,kind=kind,value=value.hex() if isinstance(value,bytes) else value,
                           at=t,end=end,produced=t+1 if kind=="line" else None,port=ports[channel][0],
                           remote=ports[channel][1]))
        t=end+10
        return (channel,value) if kind=="either" else value
    row["observation"]=p.exercise(row,step)
    row["ns"]=t
    return row


def check(row):
    return io.replay(row,p.exercise,True)


class TestDirected(unittest.TestCase):
    def test_entire_roster(self):
        self.assertEqual(len(set(p.SCHEDULE)),20)
        self.assertEqual(sum("coaptic" not in slot for slot in p.SCHEDULE),12)
        for slot in p.SCHEDULE:
            for non in (False,True):
                result=check(sample(*slot,non=non))
                self.assertEqual(result["status"],"PASS")
                self.assertEqual(result["delivered"],[0,1,2])
                self.assertEqual(result["writer_receipts"],[1,2,3])
                self.assertTrue(result["readback"])

    def test_independent_results(self):
        result=check(sample(separate=True))
        self.assertEqual(result["status"],"FAIL")
        self.assertTrue(result["missing_ack"] and result["readback"])
        self.assertEqual(check(sample(separate=True,ack=True))["status"],"PASS")
        self.assertEqual(check(sample(wrong=True))["status"],"FAIL")

    def test_separate_control_order(self):
        for first in ("client","server"):
            row=sample(separate=first,ack=True)
            self.assertEqual(check(row)["status"],"PASS")
            events=row["events"]
            line=next(i for i,e in enumerate(events) if e["kind"]=="line")
            self.assertEqual(sum(e["kind"]=="tx" for e in events[:line]),4)
            i=next(i for i,e in enumerate(events) if e["kind"]=="command")
            self.assertEqual((events[i-1]["kind"],events[i-1]["channel"]),("quiet","client"))
            for e in events[i:]:
                e["at"]+=25_000_000
                e["end"]+=25_000_000
                if e["produced"]:
                    e["produced"]+=25_000_000
            row["ns"]+=25_000_000
            with self.assertRaisesRegex(ValueError,"unbounded read"):
                check(row)

    def test_update_deadline_from_post(self):
        row=sample()
        elapsed=0
        for event in row["events"]:
            event["at"]+=elapsed
            if event["produced"]:
                event["produced"]+=elapsed
            if event["kind"]=="rx":
                if event["channel"]=="counter" and not elapsed:
                    elapsed=2_900_000_000
                elif event["channel"]=="origin" and elapsed==2_900_000_000:
                    elapsed+=4_900_000_000
            event["end"]+=elapsed
        row["ns"]+=elapsed
        result=check(row)
        self.assertNotEqual(result["status"],"PASS")
        self.assertIn("notification after five seconds",result["late_steps"])

    def test_absent_registration_budget(self):
        for first in (True,"client","server"):
            row=sample(separate=first,ack=True)
            delay=0
            for e in row["events"]:
                e["at"]+=delay
                if e["channel"]=="origin":
                    if e["kind"]=="rx" and delay==0:
                        delay=2_900_000_000
                    elif e["kind"] in ("quiet","either") and delay==2_900_000_000:
                        delay+=1_800_000_000
                if e["produced"]:
                    e["produced"]+=delay
                e["end"]+=delay
            row["ns"]+=delay
            result=check(row)
            self.assertEqual(result["status"],"PARTIAL")
            self.assertIn("Empty ACK after three seconds",result["late_steps"])

    def test_cancellation_etags(self):
        token=b"t"
        mid=bytes([0,1])
        for tags in ([],[(4,b"tag")],[(4,b"x"),(4,b"y")]):
            packet=o.counter.coap_message(1,2,token,[*tags,(6,bytes([1])),*o.counter.PATH,(292,b"a")])
            plain,rt=p.profile.tagged(packet)
            self.assertEqual(rt,["61"])
            self.assertEqual(p.deregistration(plain,token,mid),(bytes([0,2]),[v.hex() for k,v in tags]))
            for raw in (plain+b"\xffa",plain[:4]+b"k"+plain[5:],plain[:2]+mid+plain[4:],plain+b"\x60"):
                with self.assertRaises(io.CampaignMiss):
                    p.deregistration(raw,token,mid)

    def test_tamper(self):
        baseline=sample()
        for i,event in enumerate(baseline["events"]):
            if event["kind"] in ("tx","quiet","line"):
                row=deepcopy(baseline)
                e=row["events"][i]
                if e["kind"]=="tx":
                    e["value"]+="00"
                elif e["kind"]=="line":
                    e["produced"]=1
                else:
                    e["end"]-=1
                with self.subTest(i=i),self.assertRaises(ValueError):
                    check(row)
        row=sample()
        row["window"]["ports"]["counter"][1]+=2
        with self.assertRaises(ValueError):
            check(row)
