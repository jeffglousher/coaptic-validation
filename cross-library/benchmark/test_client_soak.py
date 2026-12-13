"""Attack the archived and semantic client endurance checks separately."""
import base64
from copy import deepcopy
import gzip
import json
import unittest

import check_clients as audit
import release_progress
import wire


def get(run):
    name = "clients-"+str(run)
    return release_progress.pinned(name,(release_progress.ROOT/(name+".json")).read_bytes())


def edit_epoch(record, index, action):
    point = audit.unpack(record["epochs"][index])
    action(point)
    record["epochs"][index] = base64.b64encode(gzip.compress(json.dumps(point).encode())).decode()


class LongClients(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.one, cls.two = get(1),get(2)

    def test_counterexample(self):
        old, new = map(audit.verify,(self.one,self.two))
        rejected = old["aiocoap"]
        self.assertEqual(rejected["status"], "NOT TESTED")
        for field in ("cpu_seconds","peak_private_growth","peak_rss","private_at_first_end"):
            self.assertNotIn(field,rejected)
        self.assertTrue(all("end_private" not in p for p in rejected["epochs"]))
        for metrics in new.values():
            self.assertEqual((metrics["verified"],metrics["recovered"],metrics["owner_checks"],
                              len(metrics["epochs"])),(1620,120,60,60))
        for stats in (old,new):
            self.assertGreater(stats["go-coap"]["faults"]["retry_late"],0)
            self.assertEqual(stats["go-coap"]["status"],"FAIL")
        self.assertGreater(new["aiocoap"]["separate_launcher_peak_private"],0)

    def test_precommit_and_release_integrity(self):
        for change in ("seed","pilot","source","shutdown","stable","monitor","probe","seal"):
            doc = deepcopy(self.one if change=="probe" else self.two)
            t = doc["trial"]
            if change=="seed": t["seed"]="ff"*32
            if change=="pilot": t["plan"]["pilot"]=True
            if change=="source": t["plan"]["source"]["logs"]["go"]="a"*64
            if change=="shutdown": t["clients"]["aiocoap"]["exit"]=False
            if change=="stable": t["stable"]=1
            if change=="monitor": t["monitor_error"]="ValueError"
            if change=="probe": doc["probe"]["rows"]["aiocoap"]["processes"][0]["port_owned"]=True
            if change=="seal": t["clients"]["coaptic"]["final"]["private"]+=4096
            with self.subTest(change=change), self.assertRaises(ValueError):
                if change=="seal":
                    release_progress.pinned("clients-2",json.dumps(doc).encode())
                else:
                    audit.verify(doc)

    def test_process_substitutions(self):
        for change in ("launcher","image","port","epoch","order","time","missing","parent","cpu"):
            trial = deepcopy(self.two["trial"])
            entries = trial["bindings"]
            py = entries["aiocoap"]
            check = py["checks"][0]
            if change=="launcher": py["worker"]=py["launcher"]
            if change=="image": py["image"]=trial["plan"]["source"]["executable_sha256"]
            if change=="port": check["port"]=trial["clients"]["aiocoap"]["port"]
            if change=="epoch": py["checks"][0]=py["checks"][1]
            if change=="order": entries["coaptic"]["checks"][0]["at"]=check["at"]+1
            if change=="time":
                check["at"] += 16*audit.NS
                check["launcher"]["at"] += 16*audit.NS
            if change=="missing": py["checks"].pop()
            if change=="parent": check["launcher"]["at"]=check["at"]-1
            if change=="cpu": check["launcher"]["cpu_seconds"]=float("nan")
            with self.subTest(change=change), self.assertRaises(ValueError):
                audit.owners(trial)

    def test_inconsistent_work(self):
        trial = self.two["trial"]
        seed = bytes.fromhex(trial["seed"])
        def measure(r):
            return audit.measure(r, "coaptic", seed, set(), 1810*audit.NS)
        for change in ("mids","duplicate","lost","changed","early","body","receipt","omit",
                       "port","trailing","time","cpu","same","actor","start"):
            r = deepcopy(trial["clients"]["coaptic"])
            def mutate(e):
                reads=e["reads"]
                first, drop = reads[0], reads[24]
                if change=="mids": reads[1]["rx"][0]["hex"]=first["rx"][0]["hex"]
                if change=="duplicate": first["rx"]*=2
                if change=="lost": drop["rx"].pop()
                if change=="changed": drop["rx"][1]["hex"]="4101000011b474657374"
                if change=="early": drop["rx"][1]["at"]=drop["rx"][0]["at"]
                if change=="body": first["reply"]=reads[1]["reply"]
                if change=="receipt": first["result"]=reads[1]["result"]
                if change=="omit": reads.pop()
                if change=="port": first["rx"][0]["port"]=r["port"]
                if change=="trailing": first["ignored"]=True
                if change=="time": first["end"]=first["send"]
                if change=="cpu": e["after"]["cpu_seconds"]=-1
                if change=="start": first["start"]=0
            edit_epoch(r,1,mutate)
            if change=="same": r["epochs"][1]=r["epochs"][0]
            if change=="actor": r["epochs"][1]=trial["clients"]["go-coap"]["epochs"][1]
            with self.subTest(change=change), self.assertRaises((ValueError,wire.Mismatch)):
                measure(r)

    def test_budgets_are_verdicts(self):
        trial = self.two["trial"]
        for fault in ("retry_early","slow","growth","drift","late"):
            record = deepcopy(trial["clients"]["coaptic"])
            def alter(e):
                first, drop=e["reads"][0],e["reads"][24]
                if fault=="retry_early": drop["rx"][1]["at"]=e["loss"]["at"]+1
                if fault=="slow": first["end"]=first["start"]+audit.POLICY["service_ns"]+1
                if fault=="growth": e["loss"]["private"]+=2*audit.POLICY["growth_bytes"]
                if fault=="drift":
                    for read in e["reads"][:20]:
                        read["end"]+=20_000_000
                if fault=="late":
                    for read in e["reads"][20:24]:
                        for field in ("start","send","end"):
                            read[field]+=audit.NS+1
                        read["rx"][0]["at"]+=audit.NS+1
                    # Keep the next command causal across the adjacent slot.
                    delta = e["reads"][23]["end"] - drop["start"]+1
                    for field in ("start","send","end"):
                        drop[field]+=delta
                    for packet in drop["rx"]:
                        packet["at"]+=delta
                    e["loss"]["at"]+=delta
            edit_epoch(record,59,alter)
            stats = audit.measure(record,"coaptic",bytes.fromhex(trial["seed"]),set(),1810*audit.NS)
            self.assertEqual(stats["status"],"FAIL")
            self.assertGreater(stats["faults"][fault],0)
