from copy import deepcopy
import unittest

import q64_get_view as v
from plgd_report import ROOT
from test_q64 import alter


class Download(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = v.previous.read(ROOT/v.FILE,v.PACKED)
        cls.control = v.previous.read(ROOT/v.previous.FILE,v.previous.PACKED)

    def test_exact_totals(self):
        report = v.load(ROOT)
        self.assertEqual([(r["status"],r["blocks"],r["datagrams"],r["request"],r["response"])
                          for r in report["rows"]],
                         [("PASS",32,37,126,2788)]*2+[("PASS",32,64,155,2816)])
        self.assertIn(v.SUITE,"\n".join(v.markdown(report)))

    def test_every_observation(self):
        for name,st in self.doc["runs"].items():
            for index,event in enumerate(st["trace"]):
                msg = v.p.q.decode(bytes.fromhex(event["hex"]))
                with self.subTest(server=name,index=index):
                    obs = deepcopy(st)
                    # Alter both sides of the relay. Change data in every fragment,
                    # request selectors on GETs and message IDs on Empty ACKs.
                    alter(obs["trace"][index],-1 if msg.body else 20 if msg.code else 3)
                    with self.assertRaises(ValueError):
                        v.check(obs,name,0)

    def test_application_and_observer(self):
        first,last,c = v.source.ORDER
        for key in ("tag","token","stale","ack","path","order","end","relay","client",
                    "server","missing","repeated","archive","late","timing","wrong-size"):
            doc = deepcopy(self.doc)
            a = doc["runs"][last]
            b = doc["runs"][c]
            tx = a["trace"]
            with self.subTest(key=key):
                if key=="tag":
                    alter(tx[23],-1)
                if key=="token":
                    alter(tx[13],4)
                if key=="stale":
                    for e in tx[12:23]:
                        raw = e["hex"]
                        e["hex"] = e["forwarded_hex"] = raw[:8]+tx[0]["hex"][8:24]+raw[24:]
                if key=="ack":
                    del b["trace"][-1]
                if key=="path":
                    tx[3]["destination"][1] += 1
                if key=="order":
                    doc["runs"][first],doc["runs"][last] = a,doc["runs"][first]
                if key=="end":
                    a["drained"] = a["returned"]+v.plan.POLICY["drain_ns"]-1
                if key=="relay":
                    tx[3]["forwarded_hex"] = tx[4]["hex"]
                if key=="client":
                    b["result"]["line"] = b["result"]["line"][:-2]+"ff"
                if key=="server":
                    a["clean"] = False
                if key=="missing":
                    del doc["runs"][first]
                if key=="repeated":
                    doc["runs"][last] = doc["runs"][first]
                if key=="archive":
                    doc["finished"] = doc["started"]
                if key=="late":
                    b["trace"][-1]["time_ns"] = b["drained"]+1
                if key=="timing":
                    tx[4]["time_ns"] = tx[3]["time_ns"]
                if key=="wrong-size":
                    alter(tx[-1],20)
                with self.assertRaises(ValueError):
                    v.outcomes(doc)

    def test_post_exit_boundary(self):
        a,_,c = v.source.ORDER
        step = deepcopy(self.doc["runs"][c])
        self.assertFalse(v.check(step,c,0)[0]["after_return"])
        for timestamp in (step["returned"]+1,step["drained"]):
            step["trace"][-1]["time_ns"] = timestamp
            self.assertTrue(v.check(step,c,0)[0]["after_return"])
        step["trace"][-2]["time_ns"] = step["returned"]+1
        with self.assertRaisesRegex(ValueError,"data after client exit"):
            v.check(step,c,0)
        step = deepcopy(self.doc["runs"][a])
        step["trace"][-1]["time_ns"] = step["returned"]+1
        with self.assertRaisesRegex(ValueError,"data after client exit"):
            v.check(step,a,0)

    def test_build(self):
        for key in ("collector","control","policy","go"):
            d,control = deepcopy(self.doc),deepcopy(self.control)
            with self.subTest(key=key):
                if key=="collector":
                    d["inputs"]["collector"] = "0"*64
                if key=="control":
                    d["inputs"]["control"]["suite"] = v.previous.SUITE
                if key=="policy":
                    d["policy"]["drain_ns"] = 0
                if key=="go":
                    control["go"] = "0"*64
                with self.assertRaises(ValueError) as exc:
                    v.verify(d,control)
                self.assertNotIn("unsealed observation",str(exc.exception))
