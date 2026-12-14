import unittest
import block1_hold as h


class Offered(unittest.TestCase):
    def test_distinct_uploads_and_counter_boundaries(self):
        self.assertEqual(len(h.order()),10)
        for name, lanes in h.order():
            for refuse in (True, False):
                with self.subTest(name=name, lanes=lanes, refuse=refuse):
                    traffic, counters, samples = [], [], []

                    def visit(lane, message, step):
                        if step is None:
                            self.assertEqual(lane,3)
                            self.assertEqual(message,h.u.probe(len(counters)))
                            counters.append(len(traffic))
                            return 0
                        mid, token, tags, _, n, more, szx, payload = h.u.request(message)
                        self.assertEqual((n, more, szx, payload),
                                         (step, step<15, 2, h.u.BODY[64*n:64*n+64]))
                        traffic.append((lane, n, mid, token, tags[0]))
                        if refuse and len(traffic)==31:
                            return "4.13"
                        return "stored" if step==15 else "continue"

                    h.offer(lanes,visit,lambda:samples.append(len(traffic)+len(counters)))
                    self.assertEqual(samples, [1,17,33,35,39,57] if refuse else [1,17,33,49,55,73])
                    self.assertEqual(counters, [0,15,30,31,32,33,48,49] if refuse else
                                     [0,15,30,45,46,47,48,63,64])
                    for field in (2,3):
                        self.assertEqual(len({item[field] for item in traffic}),len(traffic))
                    self.assertEqual(len({item[-1] for item in traffic}),4)
                    self.assertEqual([lane for lane,n,*_ in traffic if n==15],
                                     list(reversed(lanes[:2] if refuse else lanes))+lanes[-1:])

    def test_retry_hint(self):
        req = h.pair.put(0,2,0)
        for raw,code in (("62a36020c020d10101","5.03"), ("628d6020c020d10101","4.13")):
            self.assertEqual(h.receipt(req,bytes.fromhex(raw),0,1), code)
            with self.assertRaises(ValueError):
                h.receipt(req,bytes.fromhex(raw.replace("c020","c021")),0,1)
            with self.assertRaises(h.wire.Mismatch):
                h.receipt(req,bytes.fromhex(raw+"0101"),0,1)


class Replay(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import block1_hold_view as view
        cls.view = view
        folder = h.x.BASE
        cls.data = h.phase.read(folder/view.FILE,view.PACKED)

    def row(self, i=0):
        from copy import deepcopy
        return deepcopy(self.data["windows"][i])

    def test_all_held_and_reused(self):
        results = self.view.load(h.x.BASE)["rows"]
        self.assertEqual(sum(r["requests"] for r in results),698)
        self.assertEqual(sum(r["complete"] for r in results),28)
        self.assertEqual([r["m_clear"] for r in results],[0,0,0,60,0,0,60,0,0,0])
        for r in results:
            self.assertTrue(r["reused"])
            self.assertEqual(r["held"],2 if r["actor"]=="coaptic" else 3)
            self.assertEqual(r["status"],"FAIL" if r["actor"]=="coap-rs" else "PASS")
            self.assertFalse(r["early"])

    def test_false_pass_on_storage_pressure(self):
        row = self.row()
        event = row["events"][33]
        self.assertTrue(event[4].startswith("628d6020c020c20101ff"))
        event[4] = event[4].replace("c20101ff","c20101d1020aff",1)
        self.assertEqual(self.view.replay(row)["status"],"FAIL")
        row = self.row()
        row["events"][33][4] = "62a36020c020d10101"
        self.assertEqual(self.view.replay(row)["status"],"PASS")
        row["events"][33][4] = "62886020c020"
        self.assertEqual(self.view.replay(row)["status"],"FAIL")

    def test_reject_early_effect_and_missing_reuse(self):
        for i,digit in ((16,"31"),(-1,"32")):
            row = self.row()
            item = row["events"][i]
            item[4] = item[4][:-2]+digit
            self.assertEqual(self.view.replay(row)["status"],"FAIL")

    def test_reject_different_sender_delayed_receipt_or_memory(self):
        for test in ("sender","sample","clock","reply","tag"):
            row = self.row()
            if test == "sender":
                row["events"][-2][0] = 1
            elif test == "sample":
                row["memory"][2][0] -= 1
            elif test == "clock":
                row["events"][2][3] += h.LIMIT
            elif test == "tag":
                row["events"][1][2] = h.pair.put(2,0,0).hex()
            else:
                row["events"][8][4] = row["events"][7][4]
            with self.assertRaises((ValueError,h.wire.Mismatch)):
                self.view.replay(row)


class Depth(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import block1_depth_view as depth
        cls.view = depth
        cls.result = depth.load(h.x.BASE)
        cls.raw = h.phase.read(h.x.BASE/depth.FILE,depth.PACKED)
        cls.control = h.phase.read(h.x.BASE/h.phase.REUSE_ARCHIVE,h.phase.REUSE_SHA)["plan"]

    def test_two_and_three_offers(self):
        rows = self.result["rows"]
        self.assertEqual(self.result["sizes"],dict(two=35552,three=40344,short=31128))
        self.assertEqual(sum(r["requests"] for r in rows),990)
        self.assertEqual(sum(r["complete"] for r in rows),40)
        for row in rows:
            self.assertTrue(row["reused"])
            self.assertEqual(row["status"],"FAIL" if row["actor"]=="coap-rs" else "PASS")
            self.assertEqual(row["three"],"FAIL" if row["arm"] in ("two","coap-rs") else "PASS")
            self.assertEqual(row["held"],2 if row["arm"]=="two" else 3)

    def test_reject_different_build(self):
        from copy import deepcopy
        for changed in ("feature","fresh","library","capacity","app"):
            build = deepcopy(self.raw["plan"]["build"])
            units = build["units"]
            if changed=="feature":
                units["coaptic"]["features"].remove("oscore")
            elif changed=="fresh":
                units["coaptic-upload-depth"]["fresh"] = True
            elif changed=="library":
                units["coaptic"]["files"][1] = "0"*64
            elif changed=="capacity":
                build["modes"]["short"] = [3,4096]
            else:
                build["sizes"]["three"] -= 1
            with self.assertRaises(ValueError):
                self.view.verify_build(build,self.control["build"])

    def test_reject_capacity_credit_on_a_different_worker(self):
        from copy import deepcopy
        raw = deepcopy(self.raw)
        build = raw["plan"]["build"]
        active = self.control["active"]
        active = dict(active,server=dict(active["server"],coaptic=build["binary"]))
        raw["windows"][2]["args"] = ["short","serve"]
        with self.assertRaisesRegex(ValueError,"different process"):
            self.view.base.trials(raw,active,self.view.study.build.MODES)
        row = self.result["rows"][2]
        for change in (dict(early=True),dict(m_clear=1),dict(complete=2),dict(reused=False)):
            self.assertEqual(self.view.grade(dict(row,**change)),"FAIL")
