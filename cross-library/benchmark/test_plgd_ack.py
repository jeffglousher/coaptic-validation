from copy import deepcopy
import unittest

import plgd_ack_view as view


class NativeWire(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = view.old.ROOT
        cls.wire = view.read(root/view.WIRE, view.ack.WIRE)
        cls.ack = view.read(root/view.ACK, view.SEAL)
        cls.prior = view.old.documents(root)[-1]

    def test_loss_not_replaced_by_followup(self):
        data = view.load(view.old.ROOT)
        self.assertEqual([v["id"] for v in data["rows"] if v["status"] != "PASS"], [view.ack.CASE])
        self.assertEqual(sum(v["datagrams"] for v in data["rows"]),83)
        self.assertEqual(sum(len(v["steps"]) for v in data["rows"]),28)
        self.assertEqual(data["observer"]["late"],0)
        self.assertEqual(len(data["observer"]["rows"]),24)
        self.assertEqual(data["observer"]["drain"],[102403200,100260900,139727200])
        self.assertEqual(data["observer"]["margin"],[10080700,3520900,105741600])

    def test_failed_wire_needs_separate_evidence_for_application(self):
        base = self.wire["runs"][view.ack.CASE]
        for i in range(3):
            row = deepcopy(base)
            row["steps"][i]["result"]["line"] = "unverified"
            with self.assertRaises(ValueError):
                view.failed_control(row)
        row = deepcopy(base)
        row["steps"][0]["trace"].pop()
        with self.assertRaises(ValueError):
            view.failed_control(row)

    def test_missing_or_late_control(self):
        data = deepcopy(self.ack)
        data["steps"].pop()
        with self.assertRaises(ValueError):
            view.replay_ack(data)
        step = deepcopy(self.ack["steps"][0])
        step["returned"] = step["trace"][-1]["time_ns"]-1
        self.assertTrue(view.check(step,0)["late"])
        step["trace"].pop()
        with self.assertRaises(ValueError):
            view.check(step,0)

    def test_record_integrity(self):
        step = self.ack["steps"][0]
        for k,v in [("returned",step["drained"]),("drained",step["returned"]+1),
                    ("finish",step["returned"]),("alive",False),("clean",False)]:
            with self.subTest(field=k),self.assertRaises(ValueError):
                view.check(dict(step,**{k:v}),0)
        data = deepcopy(self.wire)
        data["inputs"]["rust"]["units"]["coaptic"]["fresh"] = True
        with self.assertRaises(ValueError):
            view.wire(data,self.prior)
        data = deepcopy(self.wire)
        next(x for x in data["summary"] if x["id"] == view.ack.CASE)["status"] = "PASS"
        with self.assertRaises(ValueError):
            view.wire(data,self.prior)

    def test_loss_requires_exact_server_and_packet_prefix(self):
        base = self.wire["runs"][view.ack.CASE]
        row = deepcopy(base)
        row["server"]["stack"] = "different"
        with self.assertRaisesRegex(ValueError, "different server"):
            view.failed_control(row)
        row = deepcopy(base)
        trace = row["steps"][0]["trace"]
        for key in ("direction","relay","source","destination"):
            trace[1][key] = trace[0][key]
        with self.assertRaisesRegex(ValueError, "different loss"):
            view.failed_control(row)
        row = deepcopy(base)
        row["steps"].pop()
        with self.assertRaises(ValueError):
            view.failed_control(row)

    def test_unrecorded_fields(self):
        for name in ("root","step","packet"):
            data = deepcopy(self.ack)
            step = data["steps"][0]
            {"root":data,"step":step,"packet":step["trace"][1]}[name]["unknown"] = True
            with self.subTest(name=name),self.assertRaisesRegex(ValueError, "schema"):
                view.replay_ack(data)

        data = deepcopy(self.wire)
        data["runs"][data["summary"][0]["id"]]["unknown"] = True
        with self.assertRaisesRegex(ValueError, "row schema"):
            view.wire(data,self.prior)

    def test_campaign_clocks(self):
        for data, replay in [(self.ack,view.replay_ack),(self.wire,lambda v:view.wire(v,self.prior))]:
            for value in ["2031"+data["finished"][4:],data["finished"][:-6],data["finished"][:-6]+"+01:00",
                          data["started"]]:
                with self.subTest(finish=value),self.assertRaisesRegex(ValueError, "capture span"):
                    replay(dict(data,finished=value))
