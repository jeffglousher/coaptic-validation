"""Historical selectors cannot silently replace failed attempts."""
from collections import Counter
from copy import deepcopy
import json
from pathlib import Path
import tempfile
import unittest

import profile_history as h


class History(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.spec=h.read(h.ROOT/h.SPEC,h.PIN)
        cls.docs={name:h.read(h.ROOT/d["path"],d["sha256"],name.startswith("windows-"))
                  for name,d in cls.spec["receipts"].items()}

    def test_all_attempts(self):
        result=h.load()
        self.assertEqual(result["selectors"],18)
        rows=result["rows"]
        self.assertEqual(Counter(r["status"] for r in rows),{"PASS":18,"FAIL":15})
        self.assertEqual(sum(r["selected"] for r in rows),18)
        self.assertEqual(len({(r["evidence"],r["case_index"]) for r in rows}),33)
        reverse=[r for r in rows if r["id"]=="observe-con-q:libcoap->coaptic"]
        self.assertEqual([r["status"] for r in reverse],["FAIL"]*5+["PASS"])
        self.assertEqual(len({(r["core"],r["suite"]) for r in reverse[-2:]}),1)
        self.assertIn("115",reverse[-2]["actual"])
        for r in rows:
            p,_,name=r["evidence"].partition("#/receipts/")
            self.assertEqual(name,r["receipt"])
            self.assertEqual(p,"../../../../../"+h.SPEC)
            self.assertTrue((h.ROOT/"cross-library/benchmark/evidence/windows-20261211/extended"/p).is_file())
            self.assertIn(r["case_index"],range(len(self.docs[name]["cases"])))
        self.assertEqual(sum(r["group"]==h.OPTIONS for r in rows),11)
        for forbidden in ("master_secret","local_credential","master_salt","Users","payload_hex","commands","server_stderr"):
            self.assertNotIn(forbidden,json.dumps(result))

    def test_restore_original_endings_only(self):
        for name in ("original-profiles","windows-q-controls","bootstrap-options"):
            meta=self.spec["receipts"][name]
            raw=(h.ROOT/meta["path"]).read_bytes().replace(b"\r\n",b"\n")
            with tempfile.TemporaryDirectory() as folder:
                path=Path(folder)/"copy"
                for v in (raw,raw.replace(b"\n",b"\r\n")):
                    path.write_bytes(v)
                    self.assertEqual(h.read(path,meta["sha256"],name.startswith("windows-")),self.docs[name])
                path.write_bytes(raw+b" ")
                with self.assertRaises(ValueError):
                    h.read(path,meta["sha256"],name.startswith("windows-"))

    def test_changed_history(self):
        for name,mutate in (
                ("windows-first",lambda x:x.update(dirty=True)),
                ("windows-four",lambda x:x["source_after"].update(dirty=True)),
                ("windows-first",lambda x:x["cases"][0]["evidence"]["server_ready"].update(peer="coaptic")),
                ("windows-first",lambda x:x["cases"][0]["evidence"]["result"].update(payload_hex="")),
                ("windows-first",lambda x:x["cases"][0]["evidence"].update(selection="fetch")),
                ("bootstrap-options",lambda x:x["cases"][0]["independent_application_responses"][0].update(code=128)),
                ("original-profiles",lambda x:x["cases"][-1]["evidence"]["cases"][0]["native"]["event"].update(exit_code=1)),
                ("windows-four",lambda x:x.update(source="0"*40)),
                ("windows-q-first",lambda x:x["cases"].pop()),
                ("windows-q-reverse",lambda x:x["cases"].append(x["cases"][0])),
                ("windows-q-reverse",lambda x:x["cases"][0]["evidence"]["fresh"].update(code=128)),
                ("windows-q-controls",lambda x:x["cases"][0]["evidence"].update(negotiated_szx=6)),
                ("windows-first",lambda x:x["cases"][0]["evidence"]["independent_control"].update(passed=False)),
                ("original-profiles",lambda x:x["cases"][-1]["evidence"]["cases"][1].update(capacity_refusal=False)),
                ("original-profiles",lambda x:x["cases"][-1]["evidence"]["cases"][1]["readback"].update(payload_hex="32")),
                ("windows-q-controls",lambda x:x["cases"][-1].update(commands=[])),
                ("bootstrap-options",lambda x:x["cases"][0].update(response_type=False)),
                ("bootstrap-options",lambda x:x["cases"][0].update(handled_events=[]))):
            d=deepcopy(self.docs[name])
            mutate(d)
            with self.subTest(receipt=name),self.assertRaises(ValueError):
                h.index(self.spec,{**self.docs,name:d})

    def test_cannot_select_the_failed_q_attempt(self):
        spec=deepcopy(self.spec)
        reverse=next(c for c in spec["cases"] if c["id"]=="observe-con-q:libcoap->coaptic")
        reverse["receipt"]="windows-q-controls"
        with self.assertRaises(ValueError):
            h.index(spec,self.docs)
