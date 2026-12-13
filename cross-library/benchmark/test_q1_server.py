"""Offline direct Q1 control and replay tests. No native builds, processes or sockets."""
from copy import deepcopy
import hashlib
import json
import unittest

import q1_server as a

SUITE = "a"*40
INPUTS = dict(server={"go-coap":"ee"},python_image="ff")


def answer(step, mode, arm, count):
    if step == "first":
        if mode == "decline":
            return 130, a.UNKNOWN, [], count
        if mode == "bad":
            return 128, b"", [], count
        if mode == "early":
            return 68, b"stored", [], count+1
        if mode == "smaller":
            return 95, b"", [(27,b"\x0a")], count
        if mode == "m0":
            return 95, b"", [(27,b"\x05")], count
        if arm == "q1":
            return 0, b"", [], count
        return 95, b"", [(27,b"\x0d")], count
    if step in ("last","ordinary"):
        opts = [(27,b"\x15")] if step == "last" and arm == "classic" else []
        return 68, b"stored", opts, count+1
    return 69, str(count).encode(), [], count


def fixture(status="success", classic="success", base=1):
    pair = {}
    for counter,arm in enumerate(a.ARMS):
        mode = status if arm == "q1" else classic
        prefix = counter+base*100
        seed = hashlib.sha256(str(prefix).encode("ascii")).digest()
        worker = 910+prefix
        trial = dict(start=prefix*10*a.NS,end=None,seed=seed.hex(),
                     binding=dict(launcher=worker,worker=worker,birth_us=1800000000000000+prefix*10_000_000,image="ee"),
                     peer=45000+prefix,origin=48000+prefix,reader=49000+prefix,
                     events=[],ready=None,rechecked=None,issue=None)
        trial["ready"] = trial["start"]+5
        at = trial["ready"]+2
        count = 0
        for step in ("before","first","between","last","after","ordinary","recovery"):
            if step == "last" and mode in ("decline","bad","early","smaller"):
                continue
            tx = a.request(seed,arm,step)
            local = trial["origin"] if step in ("first","last","ordinary") else trial["reader"]
            code,body,options,count = answer(step,mode,arm,count)
            event = dict(step=step,request=tx.hex(),start=at,
                         owned=dict(worker=worker,port=trial["peer"],at=at+1),
                         sent=at+2,received=at+3,port=trial["peer"],local=local,end=at+a.DRAIN+10)
            if step == "first" and mode == "timeout":
                trial["issue"] = "timeout"
                event.update(port=None,received=at+2+2*a.NS,reply=None,end=at+2*a.NS+10)
            else:
                reply = bytes([0x68 if code else 0x60,code])+tx[2:12 if code else 4]
                reply += a.x.q.run.coap_options(options)
                if body:
                    reply += b"\xff"+body
                event["reply"] = reply.hex()
            at = event["end"]+10
            trial["events"].append(event)
            if trial["issue"]:
                break
        trial.update(end=at+1,rechecked=dict(port=trial["peer"],worker=worker,at=at))
        pair[arm] = trial
    return pair


def grade(pair):
    return a.grade(pair,"go-coap",INPUTS,set(),set())


def cohort():
    doc = a.header(SUITE, True)
    doc.update(rows={},start=2,end=5000*a.NS,finished="2026-12-13T14:00:00+00:00")
    modes = [("decline","smaller"),("bad","m0"),("bad","success")]
    for i,(peer,mode) in enumerate(zip(a.x.PEERS,modes,strict=True),1):
        pair = fixture(*mode,base=i)
        for arm in a.ARMS:
            binding = pair[arm]["binding"]
            if peer == "aiocoap":
                binding.update(image=doc["inputs"]["python_image"],launcher=binding["launcher"]+1000)
            else:
                binding["image"] = doc["inputs"]["server"][peer]
        pair["result"] = a.grade(pair,peer,doc["inputs"],set(),set())
        doc["rows"][peer] = pair
    return json.loads(json.dumps(doc))


class Q1Server(unittest.TestCase):
    def test_wire_stimulus_and_identity(self):
        # Independent literal encoding. Both arms share the same application and block shape.
        for arm in a.ARMS:
            seed = bytes(range(32))
            stimuli = [a.request(seed,arm,step) for step in a.STEPS]
            self.assertEqual(len({v[2:4] for v in stimuli}),7)
            self.assertEqual(len({v[4:12] for v in stimuli}),7)
            body = bytes((i+53*(i//256))%256 for i in range(1024))
            for i,step in enumerate(("first","last")):
                put = a.request(seed,arm,step)
                block = bytes([0x15 if i else 0x0d])
                opts = (b"\x71"+block+b"\xd2\x1c" if arm == "q1" else b"\xd1\x02"+block+b"\xd2\x14")
                self.assertEqual(put[:2],b"\x48\x03")
                self.assertEqual(put[12:],b"\xb4sink\x11*"+opts+b"\x04\0\xd4\xdb\x02\x03\x04A\xff"
                                 +body[512*i:512*(i+1)])
            self.assertTrue(stimuli[-2].endswith(b"\xd4\xdb\x02\x03\x04B\xff"+body))

    def test_scoped_status(self):
        for target,control,want in (
            ("success","success","PASS"), ("bad","success","FAIL"),
            ("decline","success","NOT IMPLEMENTED"), ("early","success","FAIL"),
            ("timeout","success","PARTIAL"), ("decline","smaller","PARTIAL"),
            ("success","m0","PARTIAL"), ("success","timeout","PARTIAL"),
        ):
            with self.subTest(target=target,control=control):
                result = grade(fixture(target,control))
                self.assertEqual(result["status"],want)
                self.assertEqual(result["full_transfer"],"NOT TESTED")
                self.assertEqual(result["q1"]["explicit_refusal"],target=="decline")
        normal = grade(fixture())
        self.assertEqual(normal["counts"],[0,0,1,2])
        self.assertTrue(normal["comparable"])
        self.assertEqual(grade(fixture("early"))["counts"],[0,1,1,2])

    def test_preserve_negotiation_and_effects_separately(self):
        negotiated = grade(fixture("decline","smaller"))
        self.assertEqual(negotiated["classic"]["offered_bytes"],64)
        self.assertEqual(negotiated["classic"]["fragments_sent"],1)
        self.assertEqual(negotiated["classic"]["status"],"PARTIAL")
        self.assertFalse(negotiated["comparable"])
        self.assertEqual(negotiated["q1"]["status"],"NOT IMPLEMENTED")
        atomic = grade(fixture("bad","m0"))
        self.assertEqual(atomic["classic"]["first_fields"],[0,False,5])
        self.assertEqual(atomic["classic"]["counts"],[0,0,1,2])
        self.assertEqual(atomic["classic"]["status"],"FAIL")
        self.assertEqual(atomic["q1"]["counts"],[0,0,0,1])
        self.assertEqual(atomic["q1"]["first_code"],128)
        self.assertFalse(atomic["q1"]["explicit_refusal"])

    def test_reject_mismatched_capture(self):
        for change in (
            lambda t: t["events"].pop(3),
            lambda t: t["events"][0].update(reply=t["events"][1]["reply"]),
            lambda t: t["events"][1].update(request=t["events"][3]["request"]),
            lambda t: t["events"][2].update(local=t["origin"]),
            lambda t: t["events"][2]["owned"].update(worker=True),
            lambda t: t.update(seed="0"*64),
            lambda t: t.update(rechecked=None),
            lambda t: t.update(reader=t["origin"]),
            lambda t: t["events"][3].update(port=t["reader"]),
            lambda t: t["events"][0].update(end=t["events"][0]["received"]+1),
        ):
            with self.subTest(line=change.__code__.co_firstlineno):
                pair = fixture()
                change(pair["q1"])
                with self.assertRaises(ValueError):
                    grade(pair)

    def test_whole_record(self):
        data = cohort()
        result = a.verify(data,SUITE,True)
        self.assertEqual({k:v["status"] for k,v in result.items()},
                         {"go-coap":"PARTIAL","coap-rs":"FAIL","aiocoap":"FAIL"})
        for change in (
            lambda t: t["rows"]["go-coap"]["result"].update(status="PASS"),
            lambda t: t.update(diagnostic=False),
            lambda t: t["rows"]["aiocoap"]["classic"]["binding"].update(birth_us=1800000000000000),
            lambda t: t["rows"]["aiocoap"]["classic"]["binding"].update(image=t["inputs"]["server"]["aiocoap"]),
            lambda t: t["rows"]["coap-rs"]["q1"]["events"][1].update(
                owned=t["rows"]["aiocoap"]["q1"]["events"][1]["owned"]),
            lambda t: t["rows"]["go-coap"]["q1"]["events"][1].update(reply="60000001"),
            lambda t: t["inputs"].update(python_package="0"*64),
            lambda t: t["policy"].update(ready_ns=10),
            lambda t: t["sources"].update({"q_ext.py":"a"*64}),
        ):
            with self.subTest(line=change.__code__.co_firstlineno):
                edited = deepcopy(data)
                change(edited)
                with self.assertRaises(ValueError):
                    a.verify(edited,SUITE,True)


if __name__ == "__main__":
    unittest.main()
