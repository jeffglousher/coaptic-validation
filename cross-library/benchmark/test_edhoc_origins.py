"""Cross-check the October records, including the unpaired codec failure."""
from collections import Counter
from copy import deepcopy
import json
import unittest

import current_ledger
import current_report as report
import edhoc_origins as controls


class Controls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = controls.collect()
        cls.agreement = controls.arc.collect(report.BASE,report.PIN)
        cls.profiles = report.independent_view.collect()
        index = controls.arc.sealed(controls.ROOT/"index.json",controls.INDEX)
        cls.docs = {r["file"]:controls.retained(r)[0] for r in index["records"]}

    def test_retained_builds_and_overlap(self):
        self.assertTrue(controls.check(self.data,self.agreement,self.profiles))
        builds = list(controls.manifest(self.data))
        self.assertEqual([r["suites"] for r in builds],[None,1,2,2])
        self.assertEqual([r["exit_code"] for r in builds],[1,0,0,0])
        self.assertEqual(len(set(r["image"] for r in builds)),4)
        self.assertFalse(builds[0]["linked"])
        self.assertIn("option overlap",builds[-1]["linked"])
        for mutation in ("duplicate","overlap","image","failure","order"):
            a,b,c = map(deepcopy,(self.data,self.agreement,self.profiles))
            if mutation == "duplicate":
                b["rows"][0]["trace_sha256"] = a["rows"][0]["trace_sha256"]
            elif mutation == "overlap":
                c["rows"] = [r for r in c["rows"] if controls.OPTIONS not in r["evidence"]]
            elif mutation == "image":
                a["runs"]["profiles-first"]["binaries"]["libedhoc"] = builds[3]["image"]
            elif mutation == "failure":
                next(r for r in a["rows"] if r["original"] == "FAIL")["original"] = "PASS"
            else:
                a["rows"].reverse()
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                controls.check(a,b,c)

    def test_comparison_and_data_boundaries(self):
        rows = list(controls.export(self.data))
        self.assertEqual(sum(r["datagrams"] for r in rows),214)
        self.assertEqual(sum(r["messages"] for r in rows),116)
        self.assertEqual(len({r["trace"] for r in rows}),46)
        self.assertEqual(Counter(r["original"] for r in rows),{"PASS":45,"FAIL":1})
        events = list(controls.trials(self.data,current_ledger.entry))
        self.assertEqual(Counter(r["verdict"] for r in events),{"PARTIAL":45,"FAIL":1})
        for event in events:
            self.assertEqual((event["client"],event["server"],event["role"]),("","","fixture"))
        first,repeat = [r for r in rows if r["case"] == "EDHOC-wire-09"]
        self.assertEqual((first["verdict"],repeat["verdict"]),("FAIL","PARTIAL"))
        self.assertNotEqual(first["request"],repeat["request"])
        self.assertEqual(first["response"],repeat["response"])
        self.assertEqual(first["coaptic_image"],repeat["coaptic_image"])
        self.assertNotEqual(first["peer_image"],repeat["peer_image"])
        self.assertIn("decoder receipt absent",first["checks"])
        encoded = json.dumps([self.data,events,rows])
        for key in ("hex","stdin","stdout","master_secret","master_salt","exports","command","original_path"):
            self.assertNotIn('"'+key+'":',encoded)
        self.assertNotIn("ordered_ead_presence_and_authentication",encoded)
        self.assertNotIn("Users",encoded)

    def test_fresh_and_original_message_checks(self):
        for name in controls.CASES[:2]:
            doc = self.docs[name]
            r = doc["cases"][1]
            args = next(r["inputs"] for r in self.data["rows"] if r["run"] == name[:-5] and r["ordinal"] == 2)
            for edit in ("role","receipt","relay","callback","vector"):
                item = deepcopy(r)
                first,second = item["processes"]
                if edit == "role":
                    first["role"] = second["role"]
                    with self.assertRaises(ValueError):
                        controls.peers(doc,item,"initiator")
                    continue
                if edit == "receipt":
                    item["validated"]["checks"].pop()
                elif edit == "relay":
                    first["stdin"].reverse()
                elif edit == "callback":
                    first["records"][-1]["ead_authenticated"] = 0
                else:
                    second["records"][-1]["exports"][0]["length"] += 1
                with self.subTest(edit=edit,name=name), self.assertRaises(ValueError):
                    controls.raw_handshake(item,args,first,second,name==controls.CASES[0])

    def test_original_refusals_and_recovery_trace(self):
        raw = self.docs[controls.CASES[0]]
        refused = 0
        for row in raw["cases"]:
            if row["critical_stage"]:
                for diagnostic in ("","  ","unrelated failure"):
                    item = deepcopy(row)
                    item["processes"][0]["stderr"] = diagnostic
                    with self.assertRaisesRegex(ValueError,"refusal"):
                        controls.raw_handshake(item,item,*item["processes"],first=True)
                for args in ([],["--critical-stage","0"]):
                    item = deepcopy(row)
                    item["processes"][1]["command"][-2:] = args
                    with self.assertRaisesRegex(ValueError,"EAD stage"):
                        controls.raw_handshake(item,item,*item["processes"],first=True)
                self.assertIn("cause unverified",controls.raw_handshake(row,row,*row["processes"],first=True))
                refused += 1
        self.assertEqual(refused,8)
        recovery = 0
        for name in controls.CASES[2:]:
            for row in self.docs[name]["cases"][1::2]:
                for edit in ("truncate","different response","clock","repeat","event"):
                    item = deepcopy(row)
                    ds = item["datagrams"]
                    if edit == "truncate":
                        item["datagrams"] = [p for p in ds if p["label"].startswith("message-")]
                    elif edit == "different response":
                        data = bytearray.fromhex(ds[-1]["hex"])
                        data[3] ^= 1
                        ds[-1]["hex"] = data.hex()
                    elif edit == "clock":
                        item["wall_ns"] = ds[-1]["elapsed_ns"]-1
                    elif edit == "repeat":
                        i = 4 if row["coaptic_role"]=="initiator" else 3
                        ds[i]["hex"] = "ff"+ds[i]["hex"][2:]
                    else:
                        item["handled_events"][0]["count"] = 4
                    with self.subTest(name=name,edit=edit), self.assertRaises(ValueError):
                        controls.protected(item,row["coaptic_role"],*item["processes"])
                recovery += 1
        self.assertEqual(recovery,7)

    def test_october_presentation_and_build_links(self):
        rows = list(controls.summary(self.data))
        self.assertEqual([r[0] for r in rows],["profiles-first","wire-errors-first","wire-error2-recovery","profiles-receipts"])
        self.assertEqual([r[4] for r in rows],["0","1","0","0"])
        records = list(controls.arc.export(self.agreement))
        self.assertEqual(Counter(r["peer_link"] for r in records),
                         {"native manifest and image":128,"native image match only":130})
        data = deepcopy(self.agreement)
        data["runs"]["Earlier profiles"]["native"]["configuration"].popitem()
        with self.assertRaisesRegex(ValueError,"October manifest"):
            controls.check(self.data,data,self.profiles)

    def test_exact_error_and_protected_completion(self):
        doc = self.docs[controls.CASES[-1]]
        error,app = doc["cases"]
        for what in ("typed","process","body","token"):
            copy = deepcopy(error)
            if what == "typed":
                copy["error_codec"]["exit_code"] = False
            elif what == "process":
                copy["error_codec"]["stdin"].clear()
            else:
                p = copy["datagrams"][-1]
                data = bytearray.fromhex(p["hex"])
                data[-1 if what=="body" else 4] ^= 1
                p["hex"] = data.hex()
            with self.subTest(what=what), self.assertRaises(ValueError):
                controls.error_case(doc,copy,next(r["inputs"] for r in self.data["rows"] if r["run"] == "wire-error2-recovery"),copy["processes"][0],
                                    [controls.ed.packet(d) for d in copy["datagrams"]],False)
        for edit in ("handshake","body","count"):
            copy = deepcopy(app)
            if edit == "handshake":
                copy["messages"][0]["hex"] = ""
            elif edit == "body":
                copy["independent_application_responses"][1]["payload"] = ""
            else:
                copy["stats"]["handled_count"] = 4
            with self.subTest(edit=edit), self.assertRaises(ValueError):
                controls.protected(copy,"responder",*copy["processes"])
