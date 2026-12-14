from collections import Counter
from copy import deepcopy
import unittest

import block1_marked_view as v


class AttributedUploads(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc=v.h.phase.read(v.x.BASE/v.FILE,v.PACKED)
        cls.first=cls.doc["windows"][0]

    def test_all_roles_in_both_orders(self):
        data=v.load(v.x.BASE)
        rows=data["rows"]
        self.assertEqual(sum(r["requests"] for r in rows),2190)
        self.assertEqual(Counter((r["actor"],r["selected"],tuple(r["lanes"])) for r in rows),
                         Counter((name,lane,order) for name in data["versions"] for lane in range(3)
                                 for order in ((0,1,2),(2,1,0))))
        for r in rows:
            self.assertTrue(r["attributed"] and r["reused"])
            self.assertEqual(r["m_clear"],60 if r["actor"]=="coap-rs" else 0)
            self.assertEqual(r["status"],"FAIL" if r["actor"]=="coap-rs" else "PASS")

    def test_aggregate_count_can_hide_wrong_sender(self):
        row=deepcopy(self.first)
        data=row["events"]
        # Exchange the outcomes between two final blocks. Keep each response's
        # own MID and token. Move the effect to that same earlier sender.
        denied,stored=[bytes.fromhex(data[i][4]) for i in (51,53)]
        def bind(dest,outcome):
            return (dest[:1]+outcome[1:2]+dest[2:6]+outcome[6:]).hex()
        data[51][4]=bind(denied,stored)
        data[53][4]=bind(stored,denied)
        data[52][4]=data[52][4][:-2]+"31"
        old=v.inspect_window(self.first)
        new=v.inspect_window(row)
        self.assertEqual(new["counts"][-1],old["counts"][-1])
        self.assertCountEqual(new["replies"],old["replies"])
        self.assertTrue(new["reused"])
        self.assertFalse(new["attributed"])
        self.assertEqual(new["status"],"FAIL")

    def test_effect_must_follow_its_reply_and_reuse(self):
        for event in (16,50,54,70,72):
            row=deepcopy(self.first)
            reply=row["events"][event]
            reply[4]=reply[4][:-2]+"33"
            with self.subTest(event=event):
                self.assertEqual(v.inspect_window(row)["status"],"FAIL")

    def test_exact_prefix_and_schedule(self):
        for field in ("suffix","prefix","sender","order","selected","extra","time","sample"):
            row=deepcopy(self.first)
            messages=row["events"]
            if field in ("prefix","suffix"):
                event=messages[1 if field=="prefix" else 49]
                event[2]=event[2][:-2]+"00"
            elif field=="sender":messages[51][0]=2
            elif field=="order":row["lanes"].reverse()
            elif field=="selected":row["selected"]=1
            elif field=="extra":messages.append(messages[0])
            elif field=="time":messages[-1][3]=messages[-1][1]
            else:row["memory"][3][0]+=1
            with self.subTest(field=field),self.assertRaises(ValueError):
                v.inspect_window(row)
