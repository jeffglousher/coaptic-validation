"""Negative probes for the paired upload projection."""
from copy import deepcopy
import json
from pathlib import Path
import unittest

import block1_slot_view as view
from wire import Mismatch


class PairedUploads(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc=json.loads((Path(__file__).parent/"evidence/windows-20261211/extended/block1-current.json").read_bytes())
        cls.inputs=cls.doc["plan"]["active"]
        cls.row=cls.doc["windows"][1]

    def test_controls(self):
        result=view.verify("current",self.doc)
        arms={item["actor"]:item for item in result["summary"]}
        self.assertEqual((arms["one"]["atomic"],arms["one"]["refused"]),(60,48))
        self.assertEqual((arms["coap-rs"]["confirmed"],arms["coap-rs"]["atomic"]),(108,0))
        for arm in ("coaptic","repeat","libcoap","go-coap","aiocoap"):
            self.assertEqual((arms[arm]["atomic"],arms[arm]["requests"]),(108,6*309))
        self.assertEqual(arms["coaptic"]["app"]-arms["one"]["app"],4792)

    def test_replay_requires_work_clock_and_owner(self):
        for edit in (lambda row:row["events"].pop(),
                     lambda row:row["events"][1].__setitem__(2,row["events"][2][2]),
                     lambda row:row["events"][11].__setitem__(1,0),
                     lambda row:row["events"][20].__setitem__(5,row["elapsed_ns"]),
                     lambda row:row["events"].append(row["events"][-1]),
                     lambda row:row["events"][5].__setitem__(4,row["events"][6][4]),
                     lambda row:row["owned_after"]["driver"].pop(),
                     lambda row:row["binding"].update(image="broken"),
                     lambda row:row.update(driver=row["binding"]["worker"]),
                     lambda row:row["after"]["server"].__setitem__(1,0)):
            bad=deepcopy(self.row)
            edit(bad)
            with self.assertRaises((ValueError,Mismatch)):
                view.window(bad,"coaptic",self.inputs)

    def test_counter_and_confirmation_deadline(self):
        bad=deepcopy(self.row)
        final=bad["events"][-1]
        self.assertTrue(final[4].endswith("3138"))
        final[4]=final[4][:-2]+"37"
        self.assertEqual(view.window(bad,"coaptic",self.inputs)["atomic"],17)
        late=deepcopy(self.row)
        late["events"][-1][5]=10*view.STEP
        self.assertEqual(view.window(late,"coaptic",self.inputs)["missed"],1)

    def test_no_relabelled_number_of_slots(self):
        changed=deepcopy(self.doc)
        changed["plan"]["build"]["sizes"]["two"]=30760
        with self.assertRaises(ValueError):
            view.verify("current",changed)
