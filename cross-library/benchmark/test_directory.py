"""Synthetic trials for the compact directory and Block2 campaign."""
from copy import deepcopy
import unittest

import directory_capture as capture
import directory_oracle as d
import wire

NONCE = "01020304"
BASE = b"</test>,</nested/test>,</large>"


def synth(spec,filtered,answer=None):
    trials = []
    for pos,(offer,name) in enumerate(spec["order"]):
        query,term = d.QUERIES[name]
        target = {"one":d.ONE,"none":b"","all":BASE}[term] if filtered else BASE
        body = answer.get((offer,name),target) if answer else target
        size = offer or 64
        events = []
        for i in range(max(1,(len(body)+size-1)//size)):
            tx = d.request(NONCE,30*spec["index"]+pos,i,query,offer)
            start = size*i
            block = wire.block2_option(i,len(body)>start+size,{16:0,64:2}[size],12) if offer else b""
            response = wire.response(wire.ACK,69,tx[2:4],tx[4:12],body[start:start+size],b"\xc1("+block)
            events.append(dict(tx=tx.hex(),rx=[dict(data=response.hex())]))
        trials.append(events)
    return trials


class Directory(unittest.TestCase):
    def test_all_orders_challenges_and_modes(self):
        seen = set()
        for spec in d.schedule():
            for filtered in (False,True):
                trials = synth(spec,filtered)
                rows = d.grade(spec,NONCE,trials)
                self.assertEqual([r["verdict"] for r in rows],["PASS"]*30)
                for events,row in zip(trials,rows,strict=True):
                    if row["case"]=="any":
                        self.assertEqual(row["mode"],"All targets")
                    if row["case"]=="near":
                        self.assertEqual(row["mode"],"Selected" if filtered else "Full")
                    for step,item in enumerate(events):
                        msg = wire.decode(bytes.fromhex(item["tx"]))
                        self.assertEqual([v for n,v in msg.options if n==15],
                                         [row["query"].encode()] if row["query"] else [])
                        self.assertEqual(msg.block2_fields,(step,False,0 if row["offer"]==16 else 2)
                                         if row["offer"] else None)
                        if not filtered:
                            self.assertNotIn(msg.token,seen)
                            seen.add(msg.token)
        self.assertEqual(len(seen),400)

    def test_mismatch_truncation_and_recovery(self):
        spec = d.schedule()[0]
        mixed = d.grade(spec,NONCE,synth(spec,True,{(None,"near"):BASE}))
        self.assertEqual([(r["case"],r["offer"]) for r in mixed if r["verdict"]=="PARTIAL"],[("near",None)])
        self.assertTrue(all(r["verdict"]=="PASS" for r in mixed if r["mode"]=="Selected"))
        invalid = d.grade(spec,NONCE,synth(spec,True,{(16,"case"):b"</wrong>"}))
        self.assertEqual([r["case"] for r in invalid if r["verdict"]=="FAIL"],["case"])
        trials = synth(spec,True)
        trials[9][0]["rx"] = []
        rows = d.grade(spec,NONCE,trials)
        self.assertEqual(rows[9]["verdict"],"PARTIAL")
        self.assertEqual(rows[12]["verdict"],"PARTIAL")
        for change in ("missing","duplicate","different","tail"):
            bad = deepcopy(trials)
            if change=="missing":
                bad.pop()
            elif change=="duplicate":
                bad[1]=bad[0]
            elif change=="different":
                bad[1][0]["tx"]=bad[-1][0]["tx"]
            else:
                bad[20].pop()
            with self.assertRaises(ValueError):
                d.grade(spec,NONCE,bad)

    def test_response_controls(self):
        spec = d.schedule()[0]
        trials = synth(spec,True)
        for bad in ("token","mid","repeated","size","absent","wrong-port","wrong-code"):
            changed = deepcopy(trials)
            item = changed[10][0]
            packet = bytes.fromhex(item["rx"][0]["data"])
            first = packet[:12]
            if bad=="absent":
                packet = packet.replace(b"\xb1\x02",b"")
            elif bad=="repeated":
                packet = packet.replace(b"\xc1(",b"\xc1(\x00")
            elif bad=="size":
                packet = packet.replace(b"\xb1\x02",b"\xb1\x03")
            elif bad=="wrong-port":
                self.assertRaises(ValueError,capture.check_event,
                    dict(tx=item["tx"],start=2,sent=3,end=4+d.WINDOW,
                         rx=[dict(at=4,data=packet.hex(),source=43)]),1,44)
                continue
            else:
                offset = {"token":4,"mid":2,"wrong-code":1}[bad]
                packet = first[:offset]+bytes([packet[offset]^1])+packet[offset+1:]
            item["rx"][0]["data"]=packet.hex()
            result = d.grade(spec,NONCE,changed)
            self.assertEqual(result[10]["verdict"],"PARTIAL" if bad=="absent" else "FAIL")

    def test_window(self):
        response = dict(data="60450000",at=5,source=6,ack="")
        item = dict(tx="40010000",start=3,sent=4,rx=[response],end=d.WINDOW+5)
        capture.check_event(item,2,6)
        for bad in (dict(item,end=item["end"]-1),dict(item,start=2),dict(item,sent=5),
                    dict(item,rx=[]),dict(item,rx=[response]*2)):
            with self.assertRaises(ValueError):
                capture.check_event(bad,2,6)

    def test_clock(self):
        record = dict(begin=1,end=48*d.NS+1,started="2026-12-16T09:10:00.000001+00:00",
                      finished="2026-12-16T09:10:48.000001+00:00")
        capture.envelope(record)
        with self.assertRaises(ValueError):
            capture.envelope(dict(record,finished="2026-12-16T09:10:00.000002+00:00"))

    def test_separate_and_late(self):
        spec = d.schedule()[0]
        trials = synth(spec,True)
        item = trials[1][0]
        tx = bytes.fromhex(item["tx"])
        empty = dict(data=wire.header(wire.ACK,0,tx[2:4]).hex())
        for kind in (wire.NON,wire.CON):
            raw = wire.response(kind,69,b"xy",tx[4:12],d.ONE,b"\xc1(")
            ack = b"" if kind==wire.NON else wire.header(wire.ACK,0,b"xy")
            self.assertEqual(capture.acknowledgment(raw,[item]),ack)
            extra = dict(data=raw.hex())
            for packets in ([empty,extra],[extra,empty],[extra],[empty]):
                item["rx"] = packets
                self.assertEqual(d.operation(spec,1,NONCE,[item])["verdict"],"PARTIAL")
        late = [[] for _ in trials]
        late[3].append(extra)
        rows = d.grade(spec,NONCE,synth(spec,True),late)
        self.assertEqual([i for i,r in enumerate(rows) if r["verdict"]!="PASS"],[3])

    def test_size2_offsets_and_self(self):
        spec = d.schedule()[0]
        trials = synth(spec,True)
        for pos in (0,10):
            item = trials[pos][0]
            tx = bytes.fromhex(item["tx"])
            opts = b"\xc1("+(b"\xb1\x02\x51" if pos else b"\xd1\x03")+bytes([len(BASE)+1])
            item["rx"][0]["data"] = wire.response(wire.ACK,69,tx[2:4],tx[4:12],BASE,opts).hex()
            result = d.operation(spec,pos,NONCE,[item])
            self.assertEqual(result["estimate_errors"],[1])
            self.assertEqual(result["verdict"],"PASS" if pos else "PARTIAL")
        packet = wire.response(wire.ACK,69,tx[2:4],tx[4:12],b"x"*16,b"\xc1(\xb1\x18")
        self.assertRaises(wire.Mismatch,d.answer,tx,packet,1,32,32)
        selflink = BASE+b",</.well-known/core>;ct="
        self.assertEqual(d.complete("start",selflink+b"40")[1],d.complete("recovery",selflink+b'"40"')[1])

    def test_mixed_partial_keeps_other_results(self):
        spec = d.schedule()[0]
        trials = synth(spec,True,{(64,"exact"):BASE})
        reply = trials[11][0]["rx"][0]
        reply["data"] = reply["data"].replace("b102ff","ff")
        rows = d.grade(spec,NONCE,trials)
        self.assertEqual(sum(row["mixed"] for row in rows),15)
        self.assertEqual([r["verdict"] for r in rows if r["verdict"]!="PASS"],["PARTIAL"])
        self.assertIn("without explicit",rows[11]["reason"])

    def test_impossible_body_and_conflicts(self):
        spec = d.schedule()[0]
        trials = synth(spec,True)
        event = trials[0][0]
        tx = bytes.fromhex(event["tx"])
        empty = dict(data=wire.header(wire.ACK,0,tx[2:4]).hex())
        extra = [[] for _ in trials]
        extra[0] = [empty]
        self.assertEqual(d.grade(spec,NONCE,trials,extra)[0]["verdict"],"FAIL")
        good = event["rx"][0]
        for packets in ([empty,good],[good,empty]):
            event["rx"] = packets
            self.assertEqual(d.operation(spec,0,NONCE,[event])["verdict"],"FAIL")
        for body,opts in [(b"x"*128,b"\xb1\x0b"),(b"bad",b"\xd1\x03\x05")]:
            event["rx"] = [dict(data=wire.response(wire.ACK,69,tx[2:4],tx[4:12],body,b"\xc1("+opts).hex())]
            rows = d.grade(spec,NONCE,trials)
            self.assertEqual(rows[0]["verdict"],"FAIL")
            self.assertEqual(rows[9]["verdict"],"PASS")

    def test_late_block_negotiation(self):
        body = BASE+b',</.well-known/core>;ct="40"'
        self.assertEqual(len(body),d.MAX_BODY)
        events = []
        for i,(offset,offer,exp) in enumerate([(0,None,1),(32,32,0),(48,16,0)]):
            tx = d.request(NONCE,0,i,"",offer,offset)
            part = body[offset:offset+(16<<exp)]
            opts = b"\xc1("+wire.block2_option(offset//(16<<exp),i<2,exp,12)
            rx = wire.response(wire.ACK,69,tx[2:4],tx[4:12],part,opts)
            events.append(dict(tx=tx.hex(),rx=[dict(data=rx.hex())]))
        row = d.operation(d.schedule()[0],0,NONCE,events)
        self.assertEqual(row["body"],body.hex())
        self.assertEqual(row["verdict"],"PARTIAL")
