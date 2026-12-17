"""Use portable suite captures as fixtures for Windows interruption diagnostics."""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import unittest
from unittest.mock import patch

import host_attempts as host
import schedule_comparison as schedule


class Interrupted(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root=Path(__file__).resolve().parent
        cls.rows=json.loads((root/"evidence/windows-20261211/extended/common-392.json").read_bytes())["results"]
        cls.rules={r["id"]:r for r in json.loads((root/"cases.json").read_bytes())["cases"]}

    def fixture(self,case,client=None):
        row=deepcopy(next(r for r in self.rows if r["case"]==case and r["role"]!="client"
                          and r.get("server",r.get("implementation"))=="aiocoap" and r.get("client")==client))
        row.update(status="BLOCKED",reason="[WinError 32] interrupted test fixture")
        return row

    def test_reconstruction_leaves_original_digest_missing(self):
        r=self.fixture("P-BLOCK2")
        rule=self.rules[r["case"]]
        obs=r["observed"]
        original=obs.pop("assembled_body_sha256")
        before=deepcopy(r)
        result=host.blocked(r,rule)
        self.assertEqual(before,r)
        self.assertEqual(result,dict(finding=host.WIRE,fault="",derived_body_sha256=original))
        self.assertEqual(original,sha256(host.wire.LARGE_BODY).hexdigest())
        for index in (1,15,31):
            changed=deepcopy(r)
            packet=changed["observed"]["datagrams"][index]
            packet["hex"]=packet["hex"][:-2]+("01" if packet["hex"][-2:]=="00" else "00")
            with self.assertRaises(ValueError):
                host.blocked(changed,rule)
        obs["datagrams"].pop()
        with self.assertRaises(ValueError):
            host.blocked(r,rule)

    def test_replay_fault_evidence_without_host_credit(self):
        for case in ("I-FIRST-LOSS","I-BLOCK2-LOSS","I-BLOCK2"):
            r=self.fixture(case,"coaptic")
            rule=self.rules[case]
            before=deepcopy(r)
            result=host.blocked(r,rule)
            self.assertEqual(before,r)
            self.assertEqual(result["finding"],host.FULL)
            self.assertEqual(result["fault"],"injected" if case.endswith("LOSS") else "")
            for change in (dict(status="PASS"),dict(server="coaptic"),dict(reason="no receipt")):
                with self.assertRaises(ValueError):
                    host.blocked(dict(r,**change),rule)
            r["observed"]["client_stdout"]="RESULT 69 00"
            with self.assertRaises(ValueError):
                host.blocked(r,rule)

    def test_invalid_request_cannot_claim_injection(self):
        for case in ("I-BLOCK2","I-BLOCK2-LOSS"):
            r=self.fixture(case,"go-coap")
            rule=self.rules[case]
            result=host.blocked(r,rule)
            self.assertEqual((r["status"],result["finding"]),("BLOCKED",host.INVALID))
            self.assertEqual(result["fault"],"not reached" if case.endswith("LOSS") else "")
            r["observed"]["dropped_request"]=2
            with self.assertRaises(ValueError):
                host.blocked(r,rule)
            del r["observed"]["dropped_request"]
            last=r["observed"]["datagrams"][-1]
            last["hex"]=last["hex"][:-2]+"12"
            with self.assertRaises(ValueError):
                host.blocked(r,rule)

    def test_clock_overlap_uses_corresponding_slots(self):
        sample=dict(index=1,wire_sha256="a"*64,elapsed_ms=42)
        data={n:[dict(sample),dict(sample,index=2,wire_sha256="b"*64)] for n in host.ORDER}
        data[host.CLEAN][0]["elapsed_ms"]=43
        data[host.CLEAN][1]["wire_sha256"]="c"*64
        self.assertEqual([row[2:] for row in host.repeats(data)],[(2,2),(1,0),(1,0)])
        data[host.PREBUILT].pop()
        with self.assertRaises(ValueError):
            list(host.repeats(data))

    def test_metadata_bound_separately_from_rows(self):
        fields=dict(images={"aiocoap":{"sha256":"a"*64}},generated="earlier",dependencies={"test":"version"})
        r=dict(fields,counts={"PASS":1},rows=[dict(status="PASS")])
        with patch.dict(host.IDENTITIES,{host.CLEAN:host.gate.seal(fields)}):
            host.identity(host.CLEAN,r)
            for change in (dict(counts={"PASS":True}),dict(counts={"PASS":370}),
                           dict(generated="later"),dict(images={}),dict(dependencies={})):
                with self.assertRaises(ValueError):
                    host.identity(host.CLEAN,dict(r,**change))

    def test_position_links_require_both_case_and_role(self):
        first=dict(case="P-OBSERVE",campaign="Observe clients",role="client",
                   client="coaptic",server="",verdict="FAIL")
        second=dict(first,campaign="Observe client repeat",verdict="PASS")
        other=dict(first,role="server",client="",server="coaptic",campaign="Observe servers")
        cases=[first,second,other,dict(first,case="R-CAPACITY"),dict(first,role="pair",server="libcoap"),
               dict(first,campaign="Historical"),dict(first,role="derivation")]
        links=schedule.companion(cases)
        self.assertEqual(len(links),2)
        self.assertEqual(links[schedule.target(first)],[first,second])
        self.assertTrue(schedule.mixed(links[schedule.target(first)]))
        self.assertFalse(schedule.mixed(links[schedule.target(other)]))
        with self.assertRaises(ValueError):
            schedule.companion([dict(first,server="libcoap")])
        self.assertIn("derivation inputs",schedule.label(("S-OSCORE-KAT","server","libcoap","")))

    def test_link_replacement_with_same_total(self):
        first=dict(case="P-REQUEST-TAG",position="coaptic · server",profile="Stable",
                   common_pointer="#/common/Clean rebuild/rows/1",role="server",
                   pointer="#/atomic/isolation/coaptic/stable",verdict="PASS",evidence="a")
        second=dict(first,profile="Rotating",pointer="#/atomic/isolation/coaptic/rotating",evidence="b")
        with patch.object(schedule,"RELATED_SEAL",host.gate.seal([second,first])):
            schedule.verify_links([first,second])
            with self.assertRaisesRegex(ValueError,"duplicate related"):
                schedule.verify_links([first,first])
            for k in first:
                with self.assertRaisesRegex(ValueError,"changed related"):
                    schedule.verify_links([first,dict(second,**{k:"changed"})])

    def test_per_position_prerequisites(self):
        for status,drop,reason in (("PASS",None,""),("FAIL",None,""),("BLOCKED",None,"pending"),
                                   ("NOT TESTED",None,"pending"),("FAIL","not reached","Verify recovery")):
            x=dict(clean=dict(status=status,loss=drop,reason="pending"))
            if reason:
                self.assertIn(reason,schedule.purpose(x))
            else:
                self.assertEqual(schedule.purpose(x),"")
