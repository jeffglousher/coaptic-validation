"""Offline mutations of the private Q capability controls. Never invoke a peer."""
from copy import deepcopy
from hashlib import sha256, shake_256
import json
import unittest

import q_ext as q

from release_progress import PINS


class CriticalOptions(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        pin,cls.suite=PINS["q-critical-1"]
        raw=(q.BASE/"q-critical-1.json").read_bytes().replace(b"\r\n",b"\n")
        if sha256(raw).hexdigest()!=pin:
            raise AssertionError("changed critical-option evidence")
        cls.doc=json.loads(raw)
        cls.results=q.verify(cls.doc,cls.suite)

    def test_diagnostic_separation(self):
        doc=deepcopy(self.doc)
        doc["diagnostic"]=True
        with self.assertRaisesRegex(ValueError,"wrong acquisition"):
            q.verify(doc,self.suite)

    def trial(self,key):
        row=deepcopy(self.doc["rows"][key])
        row.pop("result")
        return row

    def grade(self,key,row):
        actor,role=key.split("/")
        return q.grade(row,role,actor,self.doc["inputs"])

    def test_scope_and_real_losses(self):
        self.assertEqual(len(self.results),6)
        for key,v in self.results.items():
            self.assertEqual(v["status"],"PASS" if key=="go-coap/server" else "FAIL")
            self.assertEqual(v["full_transfer"],"NOT TESTED")

    def test_q1_incomplete_input_rebuilt_independently(self):
        body=bytes((i+53*(i//256))%256 for i in range(1024))
        for actor in q.PEERS:
            key=actor+"/server"
            row=self.trial(key)
            first=row["events"][1]
            packet=bytes.fromhex(first["request"])
            self.assertEqual(packet,bytes.fromhex("420311022202b473696e6b112a710ed21c07d0d1db51ff")+body)
            self.assertEqual(self.results[key]["counts"],[0,0,1] if actor=="go-coap" else [0,1,2])
            for i in (14,18,21,len(packet)-1):
                first["request"]=(packet[:i]+bytes([packet[i]^1])+packet[i+1:]).hex()
                with self.assertRaises(ValueError):
                    self.grade(key,row)

    def test_false_counter_pass_requires_wire_and_control(self):
        for actor in ("aiocoap","coap-rs"):
            key=actor+"/server"
            row=self.trial(key)
            e=row["events"][1]
            # Even an apparent 4.02 cannot erase a real subsequent effect.
            e["reply"]="628211022202"
            self.assertEqual(self.grade(key,row)["status"],"FAIL")
            row["events"][2]["reply"]="624511032203ff30"
            with self.assertRaisesRegex(ValueError,"control counts"):
                self.grade(key,row)

    def test_unrecognized_refusal_is_not_a_transfer(self):
        key="go-coap/server"
        row=self.trial(key)
        row["events"][1]["reply"]="628011022202"
        result=self.grade(key,row)
        self.assertEqual(result["status"],"PARTIAL")
        self.assertEqual(result["full_transfer"],"NOT TESTED")

    def test_q2_without_opt_in_and_exact_prefix(self):
        for actor in q.PEERS:
            key=actor+"/client"
            row=self.trial(key)
            e=row["events"][1]
            raw=bytes.fromhex(e["request"])
            size=raw[0]&15
            self.assertEqual(raw[4+size:],b"\xb4test")
            body=shake_256(bytes.fromhex(row["seed"])+b"\x02"+raw).digest(16)
            expected=bytes([0x60+size,69])+raw[2:4+size]+b"\x44"+body[:4]+b"\xd1\x0b\x20\x31\x08\xff"+body
            self.assertEqual(bytes.fromhex(e["reply"]),expected)
            self.assertEqual(e["receipt"],"RESULT 2 69 "+body.hex())
            for idx in (2,4,-21,-19,-18,-1):
                e["reply"]=(expected[:idx]+bytes([expected[idx]^1])+expected[(idx%len(expected))+1:]).hex()
                with self.assertRaises(ValueError):
                    self.grade(key,row)

    def test_truncated_success_remains_a_failure(self):
        for actor in q.PEERS:
            key=actor+"/client"
            row=self.trial(key)
            e=row["events"][1]
            for receipt in ("RESULT 2 69 1234","RESULT 2 69 ","RESULT 2 68 "):
                e["receipt"]=receipt
                result=self.grade(key,row)
                self.assertEqual(result["status"],"FAIL")
                self.assertTrue(result["premature_success"])
                self.assertFalse(result["delivered_prefix"])
            for receipt in ("RESULT 2 999 ","RESULT 2 1 ","RESULT 2 69 a","RESULT 2 69 "+"aa"*17):
                e["receipt"]=receipt
                with self.assertRaisesRegex(ValueError,"malformed application"):
                    self.grade(key,row)

    def test_refusal_must_be_contextual_and_well_formed(self):
        key="go-coap/server"
        row=self.trial(key)
        e=row["events"][1]
        initial=bytes.fromhex(e["reply"])
        self.assertTrue(initial.endswith(b"unknown critical option(s): 19"))
        e["reply"]=(initial[:-2]+b"292").hex()
        self.assertEqual(self.grade(key,row)["status"],"PARTIAL")
        for response in ("62ff11022202","60001102ff20","60001102c0","620111022202"):
            e["reply"]=response
            with self.assertRaisesRegex(ValueError,"ACK shape"):
                self.grade(key,row)
        e["reply"]="60001102"
        self.assertEqual(self.grade(key,row)["status"],"PARTIAL")

    def test_runtime_identity_and_challenges(self):
        for field,value in (("python",None),("system","Windows-bogus"),("target","x86"),("psutil",0)):
            doc=deepcopy(self.doc)
            doc[field]=value
            with self.assertRaisesRegex(ValueError,"wrong host"):
                q.verify(doc,self.suite)
        for key in ("aiocoap/server","aiocoap/client"):
            row=self.trial(key)
            row["binding"]["launcher"]=row["binding"]["worker"]
            with self.assertRaisesRegex(ValueError,"wrong process"):
                self.grade(key,row)
        doc=deepcopy(self.doc)
        doc["rows"]["go-coap/client"]["seed"]=doc["rows"]["coap-rs/client"]["seed"]
        with self.assertRaisesRegex(ValueError,"repeated seed"):
            q.verify(doc,self.suite)

    def test_q2_repeated_etag_is_not_a_fresh_control(self):
        from unittest.mock import patch
        key="aiocoap/client"
        row=self.trial(key)
        fake=shake_256(b"constant")
        with patch.object(q,"shake_256",return_value=fake):
            for n,e in enumerate(row["events"],1):
                reply,body=q.reply(n,bytes.fromhex(row["seed"]),bytes.fromhex(e["request"]))
                e.update(reply=reply.hex(),receipt=f"RESULT {n} 69 "+body.hex())
            with self.assertRaisesRegex(ValueError,"repeated ETag"):
                self.grade(key,row)

    def test_receipt_alone_cannot_be_a_positive_result(self):
        key="aiocoap/client"
        row=self.trial(key)
        row["events"][1]["receipt"]="RESULT 2 130 "
        self.assertEqual(self.grade(key,row)["status"],"PARTIAL")
        row["events"][0]["receipt"]="RESULT 1 69 00"
        with self.assertRaisesRegex(ValueError,"ordinary receipt"):
            self.grade(key,row)

    def test_reject_swapped_bindings_and_shortened_evidence(self):
        for key in self.results:
            for change in ("port","owner","missing","clock","drain","image"):
                row=self.trial(key)
                e=row["events"][1]
                if change=="port":
                    e["port"]=row["local"]
                elif change=="owner":
                    e["owned"]["worker"]+=1
                elif change=="image":
                    row["binding"]["image"]="0"*64
                elif change=="missing":
                    row["events"].pop()
                elif change=="clock":
                    e["sent"]=e["received"]
                else:
                    e["end"]=e.get("at",e["received"])+q.DRAIN-1
                with self.assertRaises(ValueError):
                    self.grade(key,row)

    def test_canonical_verdict_cannot_hide_failures(self):
        doc=deepcopy(self.doc)
        doc["rows"]["coap-rs/server"]["result"]["status"]="PASS"
        with self.assertRaisesRegex(ValueError,"changed verdict"):
            q.verify(doc,self.suite)
        doc=deepcopy(self.doc)
        doc["rows"]["go-coap/server"]["result"]["full_transfer"]="PASS"
        with self.assertRaisesRegex(ValueError,"changed verdict"):
            q.verify(doc,self.suite)
        doc=deepcopy(self.doc)
        doc["diagnostic"]=0
        with self.assertRaisesRegex(ValueError,"wrong acquisition"):
            q.verify(doc,self.suite)


if __name__=="__main__":
    unittest.main()
