"""Offline controls for independent effects, duplicate replies and reuse."""
import unittest

import block1_retry as r
import wire


def response(step,tx):
    mid,token=tx[2:4],tx[4:4+(tx[0]&15)]
    if step in r.COUNTS:
        return wire.response(wire.ACK,69,mid,token,str(r.COUNTS[step]).encode())
    if step in ("A15","B15","duplicate"):
        return wire.response(wire.ACK,68,mid,token,b"stored")
    option=bytes([0xd1,14,16*int(step[1:])+10])
    return wire.response(wire.ACK,95,mid,token,b"",option)


def example(arm="block1"):
    binding=dict(worker=3,launcher=3,birth_us=1_800_000_000_000_000,image="a"*64)
    row=dict(arm=arm, name="coaptic", peer=123,origin=124,reader=125,binding=binding,issue=None,
             start=1,ready=2000,events=[])
    t=3000
    for step in r.PLANS[arm]:
        tx=r.request(step,arm)
        if step=="duplicate":
            t=first+r.WAIT
        e=dict(step=step,request=tx.hex(),start=t,checked=t+3,sent=t+4,received=t+50,
               owned=dict(worker=3,port=123,at=t+2),reply=response(step,tx).hex(),port=123,
               local=125 if step in r.COUNTS else 124,withheld=step=="A15",
               end=t+55+r.drain(step))
        if step=="A15":
            first=e["sent"]
        row["events"].append(e)
        t=e["end"]+100
    row.update(rechecked=dict(worker=3,port=123,at=t),end=t+50)
    return row,{e["step"]:e for e in row["events"]}


def grade(row):
    return r.grade(row,"coaptic",row["arm"],{"server":{"coaptic":"a"*64}},set())


class Retry(unittest.TestCase):
    def test_arms(self):
        self.assertEqual([len(plan) for plan in r.PLANS.values()],[7,39,6,38])
        for arm in r.PLANS:
            row,e=example(arm)
            self.assertEqual(e["A15"]["request"],e["duplicate"]["request"])
            self.assertNotEqual(e["A15"]["request"],e["B15"]["request"])
            self.assertEqual("written" in e,not arm.endswith("-alone"))
            self.assertEqual(grade(row)["status"],"PASS")

    def test_ack_is_not_an_effect_oracle(self):
        for arm in r.PLANS:
            row,e=example(arm)
            for step,n in (("replayed",2),("reused",2),("complete",3)):
                if step in e:
                    e[step]["reply"]=e[step]["reply"][:-2]+str(n).encode().hex()
            v=grade(row)
            self.assertEqual(v["status"],"FAIL")
            self.assertTrue(v["same_ack"])
            self.assertFalse(v["counts_match"])
            self.assertTrue(v["recovered"])

    def test_duplicate_response_and_fresh_completion(self):
        for ack in ("6000500f","6280500fa10fd10ef2","6244500fa10fff00"):
            row,e=example()
            e["duplicate"]["reply"]=ack
            v=grade(row)
            self.assertEqual(v["status"],"FAIL")
            self.assertTrue(v["counts_match"] and v["recovered"])
            if ack.startswith("60"):
                self.assertEqual(v["duplicate_reply"],"Empty ACK")
        row,e=example()
        e["B15"]["reply"]=e["A15"]["reply"]
        self.assertFalse(grade(row)["recovered"])
        self.assertEqual(grade(row)["status"],"FAIL")

    def test_invalid_evidence(self):
        for kind in ("count","origin","phase","delay","late","port","tag","quiet","socket","checked"):
            row,e=example()
            retry=e["duplicate"]
            if kind=="count":
                row["events"].remove(e["replayed"])
            elif kind=="origin":
                retry["local"]=125
            elif kind=="phase":
                e["A15"]["withheld"]=False
            elif kind=="delay":
                retry["start"]-=1
            elif kind=="late":
                retry["sent"]+=300_000_000
            elif kind=="port":
                retry["port"]=122
            elif kind=="tag":
                retry["request"]=e["B15"]["request"]
            elif kind=="quiet":
                retry["end"]-=10
            elif kind=="socket":
                retry["owned"]["worker"]=42
            else:
                retry["checked"]=retry["sent"]
            with self.subTest(kind=kind),self.assertRaises(ValueError):
                grade(row)

    def test_continue_signal_separate_from_retry(self):
        row,e=example()
        e["A0"]["reply"]=e["A0"]["reply"][:-2]+"02"
        self.assertEqual(grade(row)["continue_m_clear"],["A0"])
        e["A0"]["reply"]=e["A0"]["reply"][:-2]+"12"
        self.assertEqual(grade(row)["status"],"FAIL")
