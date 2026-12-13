"""Synthetic transcripts only. No worker, build, native invocation or socket."""
from copy import deepcopy
from hashlib import sha256
import json
import unittest

import q1_small as a

SUITE = "c"*40
DECLINE = b"\xc0\xffunknown critical option(s): 19"


def example(arm, mode, image):
    i = int(arm=="q1")+1
    start, pid = i*10*a.q.NS, 4000+i
    seed = sha256(arm.encode()).digest()
    row = dict(start=start,ready=start+1,seed=seed.hex(),issue=None,events=[],
               binding=dict(worker=pid,launcher=pid,image=image,birth_us=1797173970000000+start//1000),
               peer=45000+i,reader=46000+i,origin=47000+i)
    count = 0
    at = start+10
    early = mode in ("decline","bad","empty402","smaller","early","timeout","continue")
    names = [f"block-{n}" for n in range(1 if early else 15)]
    names.append("between")
    if not early:
        names.append("block-15")
    for step in ["before",*names,"after","ordinary","recovery"]:
        tx = a.request(seed,arm,step)
        block = step.startswith("block-")
        local = row["origin"] if block or step=="ordinary" else row["reader"]
        event = dict(step=step,request=tx.hex(),local=local,port=row["peer"],start=at,
                     owned=dict(port=row["peer"],worker=pid,at=at+1), sent=at+2,
                     received=at+3,end=at+a.q.DRAIN+10)
        def ack(code, suffix):
            return b"\x68"+bytes([code])+tx[2:12]+suffix
        if step=="ordinary" or step=="block-15":
            count += 1
            echo = b"\xd1\x02\xf2" if arm=="classic" and step!="ordinary" else b""
            reply = ack(68,b"\xc0"+echo+b"\xffstored")
        elif not block:
            reply = ack(69,b"\xc0\xff"+str(count).encode())
        elif mode=="timeout":
            event.update(port=None,received=at+2+2*a.q.NS,end=at+2*a.q.NS+10,reply=None)
            row["issue"] = "timeout"
            row["events"].append(event)
            at = event["end"]+10
            break
        elif mode=="decline":
            reply = ack(130,DECLINE)
        elif mode in ("bad","empty402"):
            reply = ack(128 if mode=="bad" else 130,b"")
        elif mode=="smaller":
            reply = ack(95,b"\xd1\x0e\x09")
        elif mode=="continue":
            reply = ack(95,b"\xd1\x06\x0a")
        elif mode=="early":
            reply = ack(68,b"\xc0\xffstored")
            count += 1
        elif arm=="classic":
            n = int(step.split("-")[1])
            reply = ack(95,b"\xd1\x0e"+bytes([16*n+10]))
        else:
            reply = b"\x60\x00"+tx[2:4]
        event["reply"] = reply.hex()
        row["events"].append(event)
        at = event["end"]+10
    row.update(rechecked=dict(worker=pid,port=row["peer"],at=at),end=at+1)
    return row


def fixture(q1="decline", classic="success"):
    doc = a.header(SUITE,True)
    image = doc["inputs"]["server"][a.NAME]
    pair = dict(classic=example("classic",classic,image),q1=example("q1",q1,image))
    pair["result"] = a.grade(pair,doc["inputs"])
    doc.update(start=10,end=30*a.q.NS,finished="2026-12-13T15:00:00+00:00",rows={a.NAME:pair})
    return json.loads(json.dumps(doc))


def verify(doc):
    return a.verify(doc,SUITE,True)[a.NAME]


def flip(event, field, offset):
    raw = bytearray.fromhex(event[field])
    raw[offset] ^= 1
    event[field] = raw.hex()


class SmallServer(unittest.TestCase):
    def test_fragment_bytes(self):
        seed = bytes(range(32))
        self.assertEqual(a.request(seed,"classic","block-0")[:19],a.request(seed,"q1","block-0")[:19])
        for arm in ("classic","q1"):
            body = bytearray()
            mids, tokens = set(), set()
            for n in range(16):
                tx = a.request(seed,arm,f"block-{n}")
                val = bytes([n*16+(10 if n<15 else 2)])
                block = (b"\xd1\x02"+val+b"\xd2\x14" if arm=="classic" else
                         b"\x71"+val+b"\xd2\x1c")
                self.assertEqual(tx[:2],b"\x48\x03")
                self.assertEqual(tx[12:-64],b"\xb4sink\x11*"+block+b"\x04\x00\xd4\xdb\x02\x03\x04A\xff")
                body.extend(tx[-64:])
                mids.add(tx[2:4])
                tokens.add(tx[4:12])
            self.assertEqual(len(mids),16)
            self.assertEqual(len(tokens),1 if arm=="classic" else 16)
            self.assertNotIn(a.request(seed,arm,"ordinary")[4:12],tokens)
            self.assertEqual(bytes(body),a.q.BODY)
            self.assertEqual(len(body),1024)
            self.assertEqual(a.request(seed,arm,"ordinary")[12:],
                             b"\xb4sink\x11*\xd2\x23\x04\x00\xd4\xdb\x02\x03\x04B\xff"+a.q.BODY)

    def test_effects_and_scope(self):
        doc = fixture()
        result = verify(doc)
        self.assertEqual(result["status"],"NOT IMPLEMENTED")
        self.assertTrue(result["comparable"])
        self.assertEqual(result["classic"]["status"],"PASS")
        self.assertEqual(result["classic"]["counts"],[0,0,1,2])
        self.assertEqual(result["classic"]["fragments_sent"],16)
        self.assertEqual(result["q1"]["fragments_sent"],1)
        self.assertTrue(result["q1"]["explicit_refusal"])
        self.assertEqual(result["counts"],[0,0,0,1])
        self.assertEqual(result["first_code"],130)
        self.assertEqual(result["full_transfer"],"NOT TESTED")
        positive = verify(fixture("success"))
        self.assertEqual(positive["status"],"PASS")
        self.assertEqual(positive["counts"],[0,0,1,2])
        self.assertEqual(positive["q1"]["fragments_sent"],16)
        self.assertEqual(positive["full_transfer"],"NOT TESTED")

    def test_no_unsupported_inference(self):
        for mode, expected in [("timeout","PARTIAL"),("bad","FAIL"),("empty402","PARTIAL"),
                               ("early","FAIL"),("continue","PARTIAL")]:
            with self.subTest(mode=mode):
                grade = verify(fixture(mode))
                self.assertEqual(grade["status"],expected)
                self.assertFalse(grade["q1"]["explicit_refusal"])
        for status in ("success","decline"):
            grade = verify(fixture(status,"smaller"))
            self.assertFalse(grade["comparable"])
            self.assertEqual(grade["classic"]["offered_bytes"],32)
            self.assertEqual(grade["status"],"PARTIAL")

    def test_mutated_or_missing_exchange(self):
        base = fixture()
        for arm,i,field,j in [
            ("classic",2,"request",5),("classic",1,"request",21),("classic",7,"request",30),("classic",15,"request",-2),
            ("classic",8,"reply",-1),("classic",17,"reply",15),("classic",17,"reply",3),
            ("classic",16,"reply",-1),("classic",18,"reply",-1),("classic",20,"reply",-1),
            ("q1",1,"request",19),("q1",1,"request",20),("q1",1,"request",-1),
            ("q1",1,"reply",5),("q1",1,"reply",-1),("q1",3,"reply",-1),
            ("q1",4,"request",-1026),("q1",5,"reply",-1)]:
            with self.subTest(arm=arm,i=i,field=field,j=j):
                doc = deepcopy(base)
                flip(doc["rows"][a.NAME][arm]["events"][i],field,j)
                with self.assertRaises(ValueError):
                    verify(doc)
        for i in (0,1,7,15,16,17,19,20):
            doc = deepcopy(base)
            del doc["rows"][a.NAME]["classic"]["events"][i]
            with self.assertRaises(ValueError):
                verify(doc)

    def test_utc_anchor_and_policy_isolation(self):
        header = a.header(SUITE,True)
        header["policy"]["trial_ns"] = 0
        self.assertNotEqual(header["policy"],a.POLICY)
        for change in ("finish","shift"):
            doc = fixture()
            if change=="finish":
                doc["finished"] = "2000-01-01T00:00:00+00:00"
            else:
                for arm in a.q.ARMS:
                    doc["rows"][a.NAME][arm]["binding"]["birth_us"] += 5_000_000
            with self.assertRaises(ValueError):
                verify(doc)

    def test_identity_budgets_and_provenance(self):
        base = fixture()
        with self.assertRaises(ValueError):
            a.verify(base,SUITE)
        for what in ("image","birth","owner","quiet","port","reader","repeat","tag","overlap",
                     "step","source","policy","result","stale","suite","missing recovery"):
            with self.subTest(what=what):
                doc = deepcopy(base)
                pair = doc["rows"][a.NAME]
                row = pair["q1"]
                event = row["events"][1]
                if what=="image":
                    row["binding"]["image"] = "ff"
                elif what=="birth":
                    row["binding"]["birth_us"] += 100_000
                elif what=="owner":
                    event["owned"]["worker"] += 1
                elif what=="quiet":
                    event["end"] = event["received"]+1
                elif what=="port":
                    event["port"] += 1
                elif what=="reader":
                    event["local"] = row["reader"]
                elif what=="repeat":
                    pair["classic"]["events"][8] = deepcopy(pair["classic"]["events"][7])
                elif what=="tag":
                    row["seed"] = pair["classic"]["seed"]
                elif what=="overlap":
                    row["start"] = pair["classic"]["end"]-1
                elif what=="step":
                    event["step"] = "block-1"
                elif what=="source":
                    doc["sources"]["q_clock.py"] = "b"*64
                elif what=="policy":
                    doc["policy"]["trial_ns"] += 1
                elif what=="result":
                    pair["result"]["status"] = "PASS"
                elif what=="stale":
                    row["rechecked"]["worker"] += 1
                elif what=="suite":
                    doc["suite"] = "b"*40
                else:
                    row["events"].pop()
                with self.assertRaises(ValueError):
                    verify(doc)


if __name__=="__main__":
    unittest.main()
