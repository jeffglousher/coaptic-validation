"""Offline counterexamples for the projected agreement and in-memory comparator."""
import json
from types import SimpleNamespace
import unittest

import py_agreement as m

SUITE = "e"*40


def fixture():
    doc = m.header(SUITE, True)
    doc.update(start=1000000000, utc_ns=1797180000000000000, rows=[])
    for i, direction in enumerate(m.ORDER):
        start = doc["start"] + 1000000000*i
        owner = dict(role=m.p.ROLES[i], pid=5000+i, image=m.p.BUILD["edhoc_peer"],
                     birth_us=doc["utc_ns"]//1000 + i*1000000 + 500)
        events = [dict(number=n, length=size, at=start+n*2000000,
                       sender="native" if n%2 != i else "aiocoap")
                  for n, size in enumerate([37,45,19,9],1)]
        doc["rows"].append(dict(direction=direction, start=start, ready=start+1000000,
                                owner=owner, events=events, compared=start+9000000,
                                session=dict(send_match=True, receive_match=True, iv_match=True),
                                exit=0, clean_streams=True, issue=None, end=start+10000000, status="PASS"))
    doc["end"] = doc["rows"][-1]["end"]
    return doc


def native(role):
    sender, recipient = m.native_ids(role)
    part = lambda j, a, b, c:dict(label=a, context=bytes(range(b)).hex(), length=c, hex=(bytes([j])*c).hex())
    return dict(complete=True, method=3, suite=2, message4=True, sender_id=sender.hex(),
                recipient_id=recipient.hex(), principal=m.p.PRINCIPAL[1-role],
                sender_key="aa"*16, recipient_key="bb"*16, common_iv="cc"*13,
                ead_received=[0]*4, ead_authenticated=0,
                exports=[part(i,*v) for i,v in enumerate(m.p.EXPORT,1)])


def verify(doc):
    return m.verify(doc, SUITE, diagnostic=True)


class Standalone(unittest.TestCase):
    def test_public_record(self):
        doc = fixture()
        raw = json.dumps(doc).encode()
        self.assertEqual(verify(doc), dict.fromkeys(m.ORDER, "PASS"))
        self.assertEqual(m.replay(raw, SUITE, m.p.digest(raw), diagnostic=True), verify(doc))
        with self.assertRaises(ValueError):
            m.replay(raw, SUITE, m.p.digest(b""), diagnostic=True)
        with self.assertRaises(ValueError):
            m.verify(doc, SUITE)
        doc["policy"]["independent"] = True
        self.assertIs(m.POLICY["independent"], False)
        with self.assertRaises(ValueError):
            verify(doc)

    def test_nothing_extra(self):
        for change in (lambda d:d["native"].update(core="b"*40),
                       lambda d:d["python_peer"].update(binding="c"*64),
                       lambda d:d["sources"].clear(), lambda d:d["rows"].reverse(),
                       lambda d:d["rows"].pop(), lambda d:d.update(utc_ns=d["utc_ns"]+10**12),
                       lambda d:d.update(raw="unexpected")):
            doc = fixture()
            change(doc)
            with self.assertRaises(ValueError):
                verify(doc)
        for change in (lambda r:r.update(issue="shutdown"), lambda r:r.update(exit=False),
                       lambda r:r.update(exit=1), lambda r:r.update(clean_streams=False),
                       lambda r:r.update(ready=r["start"]-1), lambda r:r.update(compared=r["start"]),
                       lambda r:r["events"].pop(), lambda r:r["events"].reverse(),
                       lambda r:r["events"][0].update(sender="native"),
                       lambda r:r["events"][1].update(length=44),
                       lambda r:r["events"][2].update(at=r["end"]+1),
                       lambda r:r["events"][2].update(at=r["events"][1]["at"]),
                       lambda r:r["events"][3].update(hash="x"),
                       lambda r:r["owner"].update(role="initiator"),
                       lambda r:r["owner"].update(pid=True),
                       lambda r:r["owner"].update(birth_us=10**15),
                       lambda r:r["owner"].update(image="9"*64),
                       lambda r:r["session"].update(send_match=1),
                       lambda r:r["session"].update(iv_match=False),
                       lambda r:r["session"].update(receive_match=False),
                       lambda r:r["session"].update(receipt="x"),
                       lambda r:r.update(status="FAIL")):
            doc = fixture()
            change(doc["rows"][1])
            with self.assertRaises(ValueError):
                verify(doc)

    def test_shared_process_birth_clock(self):
        doc=fixture()
        doc["rows"][0]["owner"]["birth_us"]+=5000
        with self.assertRaisesRegex(ValueError,"unmatched child birth"):
            verify(doc)

    def test_negative_results(self):
        doc = fixture()
        row = doc["rows"][1]
        row.update(end=row["start"]+m.BUDGET, issue="deadline")
        doc["end"] = row["end"]
        with self.assertRaises(ValueError):
            verify(doc)
        row["status"] = "PARTIAL"
        self.assertEqual(verify(doc)[m.ORDER[1]],"PARTIAL")
        row = doc["rows"][0]
        row["session"]["send_match"] = False
        row["status"] = "FAIL"
        self.assertEqual(verify(doc)[m.ORDER[0]],"FAIL")
        row.update(issue="shutdown",exit=1)
        self.assertEqual(verify(doc)[m.ORDER[0]],"FAIL")
        row.update(issue="exchange",session=None,compared=None,clean_streams=None,exit=1,status="PARTIAL")
        row["events"].pop()
        self.assertEqual(verify(doc)[m.ORDER[0]],"PARTIAL")

    def test_comparator_and_projection(self):
        ctx = SimpleNamespace(sender_key=b"\xbb"*16, recipient_key=b"\xaa"*16, common_iv=b"\xcc"*13)
        for role in range(2):
            correct = m.consume_rust(native(role), role, ctx)
            self.assertEqual(correct, dict.fromkeys(m.FIELDS, True))
            for key, flag in zip(("sender_key","recipient_key","common_iv"),m.FIELDS):
                item = native(role)
                item[key] = "01"+item[key][2:]
                self.assertEqual(m.consume_rust(item,role,ctx),dict(correct,**{flag:False}))
            for bad in (dict(sender_key="00"*16),dict(sender_key="bb"*16),
                        dict(principal=m.p.PRINCIPAL[role]),dict(receipt="extra"),
                        dict(complete=1),dict(message4=False),dict(recipient_id="03"),
                        dict(method=2),dict(suite=3),dict(exports=[])):
                with self.assertRaises(ValueError):
                    m.consume_rust(dict(native(role),**bad),role,ctx)

    def test_independent_kdf_against_rfc8613_c1(self):
        secret=bytes(range(1,17))
        salt=bytes.fromhex("9e7ca92223786340")
        for ident,label,expected in (
                (b"", "Key","f0910ed7295e6ad4b54fc793154302ff"),
                (b"\x01","Key","ffb14e093c94c9cac9471648b4f98710"),
                (b"","IV","4622d4dd6d944168eefb54987c")):
            result=m.derive(secret,salt,ident,label,len(expected)//2)
            self.assertEqual(result.hex(),expected)

    def test_separate_native_implementations(self):
        doc=fixture()
        doc.update(m.header(SUITE,True,True))
        for role,row in enumerate(doc["rows"]):
            row["direction"]=m.C_ORDER[role]
            row["owner"]["image"]=m.h.C_SHA
        self.assertEqual(m.verify(doc,SUITE,diagnostic=True,independent=True),
                         dict.fromkeys(m.C_ORDER,"PASS"))
        with self.assertRaises(ValueError):
            verify(doc)
        doc["rows"][1]["owner"]["image"]=m.p.BUILD["edhoc_peer"]
        with self.assertRaises(ValueError):
            m.verify(doc,SUITE,diagnostic=True,independent=True)

    def test_stream_boundary_and_backend(self):
        def take(stream):
            stream.read(1)
            return -24
        def eager(stream):
            stream.read()
            return -24
        self.assertEqual(m.framing(take),m.PROBE["python"])
        self.assertEqual(m.framing(eager),m.PROBE["native"])
        doc=fixture()
        doc["decoder"]["selected"]="native"
        with self.assertRaises(ValueError):
            verify(doc)

    def test_native_frame_binding(self):
        for i in range(4):
            prefix = m.p.PREFIX[i]
            raw = prefix + bytes(m.p.LENGTHS[i]-len(prefix))
            event = dict(message=i+1,hex=raw.hex())
            self.assertEqual(m.h.frame(event, i+1), raw)
            with self.assertRaises(ValueError):
                m.h.frame(dict(event,hex=raw.hex() + "00"), i+1)
            with self.assertRaises(ValueError):
                m.h.frame(dict(event,message=0), i+1)


if __name__ == "__main__":
    unittest.main()
