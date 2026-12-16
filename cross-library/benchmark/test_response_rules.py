"""Replay the No-Response decision table without a network or endpoint library."""
from copy import deepcopy
import unittest

from directory_capture import compact
import response_capture as capture
import response_rules as rules
import wire

NONCE = "833c1faa"


def reply(case,tx):
    kind = wire.ACK if case["kind"] == "CON" else wire.NON
    found = case["path"] == "test"
    mid = tx[2:4] if kind == wire.ACK else bytes([0x98,tx[3]])
    return wire.response(kind,69 if found else 132,mid,tx[4:12],b"qualification" if found else b"")


def pass_row(spec):
    port = 11111
    times = [5,3_000_000_000_000]
    start = dict(owner="a"*64,image="b"*64,port=port,at=times[0])
    end = dict(start,at=times[1])
    for marker in (start,end):
        marker["binding"] = compact.binding("server",marker)
    row = dict(spec=spec,start=3,end=end["at"]+2,server=start,final=end,sockets=[],diagnostic={})
    for i,case in enumerate(spec["order"]):
        tx = rules.request(NONCE,spec,i)
        base = (1+i)*10**9
        item = dict(tx=tx.hex(),start=base,sent=base+100,end=base+200_000_000,
                    rx=[dict(at=base+500,source=port,ack="",data=reply(case,tx).hex())],
                    drained=[],checked=100_000_000_000+i*1000)
        client = port+1+i
        row["sockets"].append(dict(client=client,group=[item],binding=capture.binding(client,item)))
    row["results"] = capture.grade(spec,NONCE,row)
    return row


class MaskTests(unittest.TestCase):
    def test_roster(self):
        seen,ids = set(),set()
        for spec in rules.schedule():
            for i,c in enumerate(spec["order"]):
                tx = wire.decode(rules.request(NONCE,spec,i))
                self.assertEqual(tx.code,1)
                self.assertEqual(tx.type,0 if c["kind"]=="CON" else 1)
                mask = c["mask"]
                opts = [(11,c["path"].encode())]
                if mask is not None:
                    opts.append((258,bytes([mask]) if mask else b""))
                self.assertEqual(tx.options,opts)
                seen.add(tx.token)
                ids.add(tx.mid)
            for j in range(4):
                masks = [c["mask"] for c in spec["order"][j::4]]
                self.assertEqual(masks[0],None)
                self.assertEqual(masks[-1],None)
                self.assertEqual(sorted(masks[1:-1]),[0,2,8,10,16,18,24,26])
        self.assertEqual((len(seen),len(ids)),(400,400))

    def test_every_reply_can_be_permitted_but_silence_never_proves_delivery(self):
        for spec in rules.schedule():
            for i,c in enumerate(spec["order"]):
                tx = rules.request(NONCE,spec,i)
                r = rules.inspect(c,tx,[reply(c,tx)],[])
                self.assertEqual(r["verdict"],"PASS")
                self.assertEqual(r["expected_class_masked"],c["mask"] in (
                    (2,10,18,26) if c["path"]=="test" else (8,10,24,26)))
                self.assertEqual(rules.inspect(c,tx,[],[])["verdict"],"PARTIAL")
                ack = wire.header(wire.ACK,0,tx[2:4])
                self.assertEqual(rules.inspect(c,tx,[ack],[])["verdict"],
                                 "FAIL" if c["kind"]=="NON" else "PARTIAL")

    def test_delivery_and_attribution(self):
        spec = rules.schedule()[0]
        c = spec["order"][8]
        tx = rules.request(NONCE,spec,8)
        ok = reply(c,tx)
        ack = wire.header(wire.ACK,0,tx[2:4])
        separate = wire.response(wire.CON,69,b"ab",tx[4:12],b"qualification")
        wrong = wire.response(wire.ACK,69,tx[2:4],tx[4:12],b"wrong")
        other = reply(c,rules.request(NONCE,spec,12))
        illegal = wire.response(wire.ACK,69,tx[2:4],tx[4:12],b"qualification",b"\xd1\xf5\x02")
        for frames,late,expected in [([ack,separate],[],"PASS"),([separate,ack],[],"PASS"),
                ([separate],[],"PARTIAL"),([ok,ok],[],"PARTIAL"),([ack,ok],[],"FAIL"),
                ([ok],[other],"PARTIAL"),([other],[],"PARTIAL"),([wrong,b""],[],"FAIL"),
                ([],[wrong],"FAIL"),([illegal],[],"FAIL"),([b""],[],"PARTIAL")]:
            self.assertEqual(rules.inspect(c,tx,frames,late)["verdict"],expected)

    def test_wrong_class_and_format(self):
        spec = rules.schedule()[0]
        c = spec["order"][8]
        tx = rules.request(NONCE,spec,8)
        other = wire.response(wire.ACK,132,tx[2:4],tx[4:12])
        result = rules.inspect(c,tx,[other],[])
        self.assertTrue(result["expected_class_masked"])
        self.assertEqual(result["verdict"],"FAIL")
        self.assertEqual(result["actual"],[dict(code="4.04",response_class=4,class_masked=False,kind="ACK",formats=[])])
        self.assertEqual(rules.inspect(c,tx,[],[])["actual"],[])
        for option,expected in ((b"\xc0","PASS"),(b"\xc1*","PASS"),(b"\xc1\x32","PARTIAL")):
            frame = wire.response(wire.ACK,69,tx[2:4],tx[4:12],b"qualification",option)
            self.assertEqual(rules.inspect(c,tx,[frame],[])["verdict"],expected)

    def test_unusual_metadata_needs_review(self):
        spec = rules.schedule()[0]
        for i,option in [(8,b"\x81x"),(8,b"\xd0\x33"),(10,b"\x41v")]:
            c = spec["order"][i]
            tx = rules.request(NONCE,spec,i)
            frame = wire.response(wire.ACK,69 if i==8 else 132,tx[2:4],tx[4:12],
                                  b"qualification" if i==8 else b"",option)
            self.assertEqual(rules.inspect(c,tx,[frame],[])["verdict"],"PARTIAL")

    def test_arrivals_outside_planned_wait(self):
        spec = rules.schedule()[0]
        plan = dict(servers=dict(images={spec["actor"]:"b"*64}),nonce=NONCE)
        for initial,delay,expected in [(False,2_000_000_001,"PARTIAL"),(True,120_000_000,"PASS"),
                                       (True,120_000_001,"PARTIAL"),(True,179_999_500,"PARTIAL")]:
            row = pass_row(spec)
            trace = row["sockets"][8]
            event = trace["group"][0]
            tx = bytes.fromhex(event["tx"])
            first = event["rx"][0]
            if initial:
                first["data"] = wire.header(wire.ACK,0,tx[2:4]).hex()
                extra = wire.response(wire.NON,69,b"ab",tx[4:12],b"qualification")
                event["rx"].append(dict(first,at=first["at"]+delay,data=extra.hex()))
            else:
                first["at"] = event["sent"]+delay
                event["end"] = first["at"]+130_000_000
            trace["binding"] = capture.binding(trace["client"],event)
            row["results"] = capture.grade(spec,NONCE,row)
            self.assertEqual(row["results"][8]["verdict"],expected)
            self.assertEqual(row["results"][8]["late"],int(expected=="PARTIAL"))
            if initial:
                self.assertEqual(capture.check_row(plan,spec,row,set(),0),row["end"])

    def test_receipt_and_controls(self):
        spec = rules.schedule()[0]
        plan = dict(servers=dict(images={spec["actor"]:"b"*64}),nonce=NONCE)
        row = pass_row(spec)
        self.assertEqual(capture.check_row(plan,spec,row,set(),0),row["end"])
        for field in ("client","tx","result","owner","image","drain","early","missing","trace"):
            data = deepcopy(row)
            slots = data["sockets"]
            event = slots[4]["group"][0]
            if field=="tx":
                event["tx"] = slots[0]["group"][0]["tx"]
            elif field=="client":
                slots[4]["client"] = 999
            elif field=="owner":
                data["final"]["owner"] = "c"*64
            elif field=="image":
                data["server"]["image"] = "c"*64
            elif field=="drain":
                event["checked"] = 9
            elif field=="result":
                data["results"][0]["verdict"]="FAIL"
            elif field=="early":
                event["end"] = event["sent"]+1000
            elif field=="trace":
                event["rx"] = slots[0]["group"][0]["rx"]
            else:
                slots.pop()
            if field in ("tx","early","drain","trace"):
                slots[4]["binding"] = capture.binding(slots[4]["client"],event)
            with self.assertRaises(ValueError,msg=field):
                capture.check_row(plan,spec,data,set(),0)
        row["sockets"][36]["group"][0]["rx"] = []
        results = capture.grade(spec,NONCE,row)
        self.assertEqual(sum(r["verdict"]=="PARTIAL" for r in results),9)
        self.assertTrue(all(r["verdict"]=="PASS" for r in results[1::4]))
