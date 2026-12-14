from collections import Counter
from copy import deepcopy
import unittest

import block1_axis_view as view


class UploadIdentities(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.records = {name:view.h.phase.read(view.x.BASE/("block1-"+name+".json.gz"),pins[0])
                       for name,pins in view.RUNS.items()}

    def test_distinct_sender_and_tag_profiles(self):
        shared, separate = view.load(view.x.BASE)
        for result in (shared,separate):
            self.assertEqual(sum(row["requests"] for row in result["rows"]),2190)
            self.assertEqual(Counter(row["status"] for row in result["rows"]),{"PASS":24,"FAIL":6})
            for r in result["rows"]:
                self.assertTrue(r["reused"])
                self.assertEqual(r["m_clear"],60 if r["actor"]=="coap-rs" else 0)
                self.assertEqual(r["status"],"FAIL" if r["actor"]=="coap-rs" else "PASS")
        self.assertTrue(all(r["attributed"] for r in separate["rows"]))
        missed = [r for r in shared["rows"] if not r["attributed"]]
        self.assertEqual([r["index"] for r in missed],[3,8,21,26])
        for row in missed:
            self.assertNotEqual(row["selected"],row["lanes"][-1])
            self.assertEqual(row["replies"],["4.00"]*3+["stored"])
            self.assertEqual(row["counts"],[0]*8+[1])

    def test_wire_difference_is_only_the_planned_change(self):
        anchor=view.axis.reference
        control=view.h.phase.read(view.x.BASE/anchor.FILE,anchor.PACKED)
        changed={}
        for name,record in self.records.items():
            for r,base in zip(record["windows"],control["windows"],strict=True):
                for cur,old in zip(r["events"],base["events"],strict=True):
                    sender = old[0] if name=="shared-tag" or old[0]==3 else 0
                    self.assertEqual(cur[0],sender)
                    before,actual=bytes.fromhex(old[2]),bytes.fromhex(cur[2])
                    if name=="shared-tag" and old[0]!=3 and before[3]<48:
                        self.assertEqual(actual,before[:18]+bytes([1])+before[19:])
                    else:
                        self.assertEqual(actual,before)
                    if cur[4]!=old[4]:
                        changed[name,r["index"]]=True
        self.assertEqual(set(changed),{("shared-port",i) for i in [3,8,21,26]})

    def test_wrong_sender_and_tag_fail_closed(self):
        for name,doc in self.records.items():
            row=deepcopy(doc["windows"][0])
            if name=="shared-port":
                row["events"][17][0]=1
            else:
                raw=bytearray.fromhex(row["events"][17][2])
                raw[18]=2
                row["events"][17][2]=raw.hex()
            with self.subTest(name=name),self.assertRaises(ValueError):
                view.inspect_window(row,name)

    def test_fresh_effect_must_be_local_to_reuse(self):
        row=deepcopy(self.records["shared-port"]["windows"][3])
        self.assertTrue(view.inspect_window(row,"shared-port")["reused"])
        raw=row["events"][-1]
        raw[4]=raw[4][:-2]+"32"
        result=view.inspect_window(row,"shared-port")
        self.assertFalse(result["reused"])
        self.assertFalse(result["attributed"])
