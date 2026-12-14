from copy import deepcopy
from itertools import groupby
import unittest

import block1_field_view as v
from block1_field_view import f, slots, N
from plgd_report import ROOT


class FivePairedServers(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = v.current.phase.read(ROOT/v.FILE,v.SHA)
        cls.meta = v.metadata(ROOT)
        cls.doc = v.load(ROOT)

    def test_schedule(self):
        rows = self.doc["windows"]
        self.assertEqual([r["actor"] for r in rows[:5]],f.ARMS)
        self.assertTrue(all(r["arm"]=="pilot" for r in rows[:5]))
        self.assertEqual(len(rows),55)
        self.assertEqual(sum(r["exchanges"] for r in rows),957495)
        for turn,group in groupby(rows[5:],key=lambda r:r["round"]):
            arms = [r["actor"] for r in group]
            names = f.ARMS[turn:]+f.ARMS[:turn]
            self.assertEqual(arms,names+names[::-1])
        for r in self.doc["results"]:
            self.assertEqual((r["confirmed"],r["groups"]),(10240,5120))
            raw = [w for w in self.data["windows"][5:] if w["actor"]==r["actor"]]
            late = sum(t>=(i+1)*10**9//97 for w in raw for i,(_,_,t) in enumerate(w["groups"]))
            self.assertEqual(late,r["misses"])
            self.assertEqual(late,r["late_start"]+r["late_finish"])
            self.assertEqual(r["timing"],"FAIL" if r["m_clear"] or late else "PASS")
            self.assertEqual(r["m_clear"],153600 if r["actor"]=="coap-rs" else 0)

    def test_deadline_edges_and_streak_reset(self):
        tick = 10**9//97
        # The third slot has one extra ns. A constant rounded period would
        # classify the third interval as full, despite its late start.
        times = [(0,1,2*tick), (2*tick,2*tick,2*tick+1),
                 (2*tick+1,2*tick+2,3*tick+1), (3*tick+1,3*tick+2,3*tick+3),
                 (5*tick+1,5*tick+2,5*tick+3)]
        self.assertEqual(v.deadline_trace(times),
                         dict(previous=1,first=1,second=0,full=1,short=1,longest=3))
        self.assertEqual(v.deadline_trace([(0,tick,tick+1)])["second"],1)
        self.assertEqual(v.deadline_trace([(0,1,tick)])["full"],1)
        self.assertEqual(v.deadline_trace([(0,1,tick-1)])["longest"],0)

    def test_first_send_and_private_series(self):
        for row,raw in zip(self.doc["windows"],self.data["windows"],strict=True):
            self.assertEqual(row["sent_p99"],sorted(t-a for a,_,t in raw["groups"])[506])
            self.assertLessEqual(row["sent_p99"],row["p99"])
            self.assertEqual(row["private_change"],raw["after"]["server"][2]-raw["before"]["server"][2])

    def test_independent_reply_totals(self):
        for n,size in zip(f.ARMS,[164789,161717,166838,164789,164789],strict=True):
            reply = f.reference(n)
            self.assertEqual((reply["exchanges"],reply["sent"],reply["received"]),(17409,1403915,size))
        self.assertEqual(f.EXPECTED["coaptic"],f.EXPECTED["aiocoap"])
        self.assertNotEqual(f.EXPECTED["coaptic"],f.EXPECTED["coap-rs"])

    def test_reject_resealed_changes(self):
        for case in ("image","digest","lane","arg","timing","renumber","phase",
                     "role","partial","counter","substitute","child","driver"):
            with self.subTest(case=case):
                data = deepcopy(self.data)
                r = data["windows"][5]
                if case=="image":
                    r["binding"]["image"] = self.meta["python"]
                if case=="digest":
                    r["transcript"] = f.EXPECTED["coap-rs"]
                if case=="lane":
                    r["owned"]["server"] = r["ports"][:1]
                if case=="arg":
                    r["args"][0] = "two"
                if case=="timing":
                    r["groups"][2][0] = 1
                if case=="renumber":
                    r["round"] = 1
                if case=="phase":
                    r["label"] = "pilot"
                if case=="role":
                    r["actor"] = "aiocoap"
                if case=="partial":
                    r["exchanges"] -= 1
                if case=="counter":
                    r["after"]["server"][0] += 1
                if case=="substitute":
                    r["groups"][0][0] += 1
                if case=="child":
                    data["windows"][4]["after"].pop("launcher")
                if case=="driver":
                    r["driver"] += 1
                data["finish"]["hashes"] = [slots.digest(w,True) for w in data["windows"]]
                with self.assertRaises(ValueError):
                    v.replay(data,self.meta)

    def test_floor_noise_and_missed_deadline(self):
        rows = deepcopy(self.doc["windows"])
        for w in rows:
            is_c = w["actor"]=="libcoap"
            w["server"].update(cpu_ns=(30 if is_c else 21)*15625000,at_floor=True)
        def pair():
            return v.comparisons(rows)[0]["server_time"]
        self.assertEqual(pair(),"LOWER")
        rows[5]["server"]["at_floor"] = False
        self.assertEqual(pair(),"UNRESOLVED")
        rows[5]["server"]["at_floor"] = True
        rows[5]["server"]["cpu_ns"] = 31*15625000
        self.assertEqual(pair(),"UNRESOLVED")
        rows[6]["misses"] = 1
        self.assertEqual(pair(),"INELIGIBLE")

    def test_no_filtered_or_unmatched_rank(self):
        rows = self.doc["windows"]
        self.assertEqual([c["eligible"] for c in v.comparisons(rows)],[True,False,False,False])
        for reduced in ([],rows[:-1],[r for r in rows if not r["misses"]],
                        [r for r in rows if r["actor"]!="coap-rs"]):
            with self.assertRaises(ValueError):
                v.comparisons(reduced)
        for row in self.doc["results"]:
            rates = sorted(1024*10**9/r["elapsed_ns"] for r in rows[5:] if r["actor"]==row["actor"])
            self.assertEqual(row["per_s"],[(rates[4]+rates[5])/2,rates[0],rates[-1]])

    def test_stale_resolution_flag_and_skewed_denominators(self):
        rows = deepcopy(self.doc["windows"])
        for r in rows:
            if r["actor"]=="coaptic":
                r["server"].update(cpu_ns=19*15625000,at_floor=True)
        self.assertEqual(v.comparisons(rows)[0]["server_time"],"UNRESOLVED")
        self.assertEqual(v.summary(rows,"coaptic")["server"]["at_floor"],0)
        rows[5]["verified"],rows[14]["verified"] = 1,2047
        with self.assertRaisesRegex(ValueError,"unequal work"):
            v.comparisons(rows)
        with self.assertRaisesRegex(ValueError,"unequal work"):
            v.paired(rows,"libcoap","server","cpu_ns")

    def test_cpu_pairs(self):
        for cmp in self.doc["comparisons"]:
            if cmp["peer"]=="coap-rs":
                self.assertFalse(cmp["eligible"])
            for t in cmp["controls"]:
                for turn,group in enumerate(t["rounds"]):
                    trial = [self.doc["windows"][i] for i in group["indices"]]
                    self.assertEqual([w["round"] for w in trial],[turn]*4)
                    self.assertEqual([w["actor"] for w in trial],["coaptic",cmp["peer"]]*2)
                    a,b,c,d = [w[t["process"]][t["metric"]] for w in trial]
                    self.assertEqual((group["primary"],group["repeat"]),(a-b,c-d))
                    self.assertEqual((group["coaptic"],group["peer"]),(abs(a-c),abs(b-d)))
