from collections import Counter
from copy import deepcopy
import unittest

import block1_order_view as view


class UploadOrder(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.shared = view.prior.load(view.x.BASE)[0]
        cls.data = view.load(view.x.BASE,cls.shared)
        cls.runs = [cls.shared,*cls.data["extra"]]
        cls.middle = view.h.phase.read(view.x.BASE/"block1-middle-first.json.gz",
                                       view.RUNS["middle-first"][0])

    def test_balanced_trials_and_independent_totals(self):
        self.assertEqual(len(self.data["cells"]),45)
        checked = set()
        observed = Counter()
        for cell in self.data["cells"]:
            self.assertEqual(len(cell["trials"]),2)
            orders = set()
            for trial in cell["trials"]:
                run,i = trial["run"],trial["index"]
                checked.add((run,i))
                row = self.runs[run]["rows"][i]
                lanes = row["lanes"]
                orders.add(tuple(lanes))
                self.assertEqual(row["actor"],cell["actor"])
                self.assertEqual(lanes[cell["opened"]],row["selected"])
                order = ((2,1,0),(1,0,2),(0,2,1))[run]
                self.assertEqual(order[cell["finished"]],cell["opened"])
                self.assertEqual(row["requests"],73)
                self.assertTrue(row["reused"])
                rs = row["actor"]=="coap-rs"
                self.assertEqual(row["status"],"FAIL" if rs else "PASS")
                self.assertEqual(row["m_clear"],60 if rs else 0)
                expected = "correct"
                if rs:
                    if cell["opened"]!=2:
                        expected = "no effect"
                    elif cell["finished"]!=0:
                        expected = "wrong lane"
                self.assertEqual(trial["outcome"],expected)
                observed[expected] += 1
            self.assertEqual(orders,{(0,1,2),(2,1,0)})
        self.assertEqual(len(checked),90)
        self.assertEqual(observed,{"correct":74,"wrong lane":4,"no effect":12})

    def test_equal_counts_can_hide_misattribution(self):
        for i in (13,16):
            good,bad,other = [run["rows"][i] for run in self.runs]
            self.assertTrue(good["attributed"])
            for row in (bad,other):
                self.assertEqual(row["counts"],[0]*4+[1]*4+[2])
                self.assertEqual(row["counts"],good["counts"])
                self.assertEqual(row["replies"],good["replies"])
                self.assertFalse(row["attributed"])
                self.assertEqual(view.outcome(row),"wrong lane")
                # A 2.04 without a matching increase gets no such explanation.
                modified = deepcopy(row)
                modified["counts"][4]=0
                self.assertEqual(view.outcome(modified),"other mismatch")

    def test_wrong_order_rejected_even_below_hash_layer(self):
        row = self.middle["windows"][13]
        for order in ([2,1,0],[0,2,1],[1,0,0],[True,0,2]):
            with self.subTest(order=order),self.assertRaises(ValueError):
                view.inspect_original(row,"shared-port",order)

    def test_cross_run_substitution_rejected(self):
        changed = deepcopy(self.shared)
        changed["rows"][13] = self.runs[1]["rows"][13]
        with self.assertRaises(ValueError):
            view.load(view.x.BASE,changed)
        with self.assertRaises(ValueError):
            view.grid(self.runs[:-1])

    def test_grid_cannot_recount_or_relabel_a_run(self):
        for wrong in ([self.shared]*3,[self.shared,*self.runs[:0:-1]]):
            with self.assertRaises(ValueError):
                view.grid(wrong)
        for field in ("index","lanes","attributed","status","reused"):
            runs = deepcopy(self.runs)
            row = runs[1]["rows"][13]
            row[field] = {"index":16,"lanes":[2,1,0],"attributed":True,
                          "status":"PASS","reused":False}[field]
            with self.subTest(field=field),self.assertRaises(ValueError):
                view.grid(runs)

    def test_all_six_readings_remain_bound_to_the_server(self):
        groups = self.data["observations"]["groups"]
        self.assertEqual(len(groups),15)
        for group in groups:
            run = self.runs[group["run"]]
            pins = {"shared-port":view.prior.RUNS["shared-port"],**view.RUNS}
            name = run.get("rotation","shared-port")
            raw = view.h.phase.read(view.x.BASE/run["evidence"],pins[name][0])
            rows = [r for r in raw["windows"] if r["actor"]==group["actor"]]
            self.assertEqual(group["windows"],[r["index"] for r in rows])
            self.assertEqual(len(rows),6)
            self.assertEqual(len(group["private"]),6)
            for r in rows:
                values = r["memory"]
                self.assertEqual([sample[0] for sample in values],[1,17,33,49,55,73])
                actual = run["rows"][r["index"]]
                self.assertEqual(actual["private"],[sample[2] for sample in values])
                self.assertEqual(actual["peak"],[sample[3] for sample in values])
            for idx,field,bounds in [*( (j,2,g) for j,g in enumerate(group["private"]) ),
                                     (5,3,group["peak"])]:
                v = sorted(r["memory"][idx][field] for r in rows)
                self.assertEqual(bounds,[(v[2]+v[3])/2,v[0],v[5]])
        self.assertEqual(sum(g["atomic"] for g in groups),72)
        self.assertEqual(sum(g["attributed"] for g in groups),74)

    def test_bad_worker_samples_rejected(self):
        for col,bad in [(0,48),(1,0),(2,False),(2,-1),(3,1)]:
            r = deepcopy(self.middle["windows"][0])
            r["memory"][3][col] = bad
            with self.subTest(col=col,bad=bad),self.assertRaises(ValueError):
                view.inspect_original(r,"shared-port",[1,0,2])

    def test_profile_and_file_links(self):
        for run in self.runs:
            procedure = run["policy"]["procedure"]
            self.assertIn("logical uploads",procedure)
            self.assertIn("64-byte payloads",procedure)
            self.assertNotIn("among ports",procedure)
            self.assertNotIn("server and port order",procedure)
        report = view.prior.markdown(view.prior.load(view.x.BASE))
        for name in ("shared-tag","shared-port"):
            self.assertEqual(report.count(f"[receipts](block1-{name}.json.gz)"),1)
        self.assertNotIn("[receipts](block1-marked.json.gz)",report)
