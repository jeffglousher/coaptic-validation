"""Adversarial tests for the Reset diagnostic, without opening a socket."""
import unittest

import roles_reset as d
from test_roles_token_pairs import msg


def row():
    tx = msg()
    return dict(client="coaptic",length=9,ns=1000,killed=False,exit=101,
                events=[dict(tx=tx.hex(),rx="7000000f",at=20,end=30)],
                window=dict(ports=dict(client=[456,789]),ns=130_000_000,extra=[]))


class TestReset(unittest.TestCase):
    def test_roster_and_reset(self):
        self.assertEqual(len(d.SLOTS),16)
        self.assertEqual({c for c,_ in d.SLOTS},set(d.base.server.u.STACKS))
        self.assertEqual(d.answer("coaptic",9,msg()),b"\x70\x00\x00\x0f")
        request = msg(13)
        self.assertIsNone(d.answer("coap-rs",13,request[:4]+request[5:]))

    def test_discovery(self):
        self.assertEqual(d.answer("libcoap",9,msg(32,probe=True))[1],132)
        r = row()
        r.update(client="libcoap")
        r["events"][0]["tx"]=msg(9,client="libcoap").hex()
        with self.assertRaises(ValueError):
            d.review(r,(b"",b""))

    def test_misattribution(self):
        first = d.review(row(),(b"",b"arbitrary error"))
        self.assertEqual(first["observation"],"abnormal exit")
        self.assertEqual(first["diagnostic"],"other diagnostic")
        log = b"thread 'main' panicked at path/coaptic-extended.rs:107:4:\nGET result: Reset\n"
        result = d.review(row(),(b"",log))
        self.assertIn("GET result",result["diagnostic"])
        self.assertNotIn("path/",str(result))
        self.assertIn("response output",d.review(row(),(b"RESULT 69 ff",b""))["observation"])
        with self.assertRaisesRegex(ValueError,"not attributable"):
            d.review(row(),(b"RESULT 69 ff",log))
        for fields in (dict(exit=0),dict(client="coap-rs"),dict(events=[])):
            with self.assertRaisesRegex(ValueError,"not attributable"):
                d.review(dict(row(),**fields),(b"",log))
        with self.assertRaisesRegex(ValueError,"not attributable"):
            d.review(row(),(b"",log.replace(b":107:",b":111:")))
        with self.assertRaisesRegex(ValueError,"timer"):
            d.review(dict(row(),client="coap-rs",exit=0),(b"TIMEOUT\n",b""))
        self.assertEqual(d.diagnosis(b"",log.replace(b"Reset",b"Arbitrary"))["diagnostic"],"panic")

    def test_early_stop_and_substituted_id(self):
        for change in ("kill","id","span","missing"):
            r = row()
            if change=="kill":
                r["killed"]=True
            elif change=="id":
                r["events"][0]["rx"]="70000000"
            elif change=="span":
                r["events"][0]["end"]=1001
            else:
                r["events"][0]["rx"]=None
            with self.assertRaises(ValueError):
                d.review(r,(b"",b""))

    def test_after_reset(self):
        r = row()
        r["events"].append(dict(r["events"][0],at=55,end=57))
        self.assertEqual(d.review(r,(b"",b""))["observation"],"additional traffic")
