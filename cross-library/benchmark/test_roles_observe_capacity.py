"""The legacy oracle must see the original identities only after challenge and timing checks."""
import unittest

import roles_observe_capacity as c
from test_observe_capacity import sample as legacy


def sample(actor="coaptic",size=2,missing=False):
    row=legacy(size,missing)
    nonce=bytes.fromhex("001122334455")
    time=100
    for step in row["steps"]:
        gap=c.GAP if c.guard_for(step["action"],step["who"]) else 0
        start=step["start"]
        step["guard"]=time
        step["request"]=c.challenge(bytes.fromhex(step["request"]),nonce).hex()
        step["start"]=time+gap
        step["sent"]=step["start"]+10
        step["end"]+=step["start"]-start
        for e in step["events"]:
            e["time"]+=step["start"]-start
            e["wire"]=c.challenge(bytes.fromhex(e["wire"]),nonce).hex()
        time=step["end"]+100
    ports={name:[p,row["port"]] for name,p in row["clients"].items()}
    return dict(row,ns=time,diagnostics=c.sha256(b"").hexdigest(),nonce=nonce.hex(),actor=actor,
                window=dict(ports=ports,ns=c.window.SPAN,extra=[]))


class TestCapacity(unittest.TestCase):
    def test_old_results_preserved(self):
        for actor in c.base.SLOTS:
            n=c.LIMITS[actor] or 3
            result=c.replay(sample(actor,n))
            prior=c.original.grade(actor,legacy(n))
            self.assertEqual({k:result[k] for k in prior},prior)
            self.assertEqual(result["status"],"PASS" if n==2 else "PARTIAL")
        result=c.replay(sample("coap-rs",3,True))
        self.assertEqual(result["status"],"FAIL")
        self.assertEqual(result["demonstrated"],3)
        self.assertEqual(len(result["missing_ack_mids"]),6)

    def test_reuse(self):
        row=sample()
        row["steps"][12]["events"].pop()
        self.assertEqual(c.replay(row)["status"],"FAIL")
        row=sample()
        row["window"]["extra"]=[dict(channel="a",at=10,packet="40001234")]
        self.assertEqual(c.replay(row)["status"],"FAIL")

    def test_late_or_diagnostic(self):
        row=sample()
        packet=row["steps"][3]["events"][1]["wire"]
        row["window"]["extra"]=[dict(channel="a",at=10,packet=packet)]
        v=c.replay(row)
        self.assertEqual((v["status"],v["capacity_status"]),("FAIL","FAIL"))
        v=c.replay(dict(sample(),diagnostics="1"*64))
        self.assertEqual((v["status"],v["capacity_status"]),("PARTIAL","PARTIAL"))

    def test_missing_quiet_change(self):
        row=sample("go-coap")
        row["steps"][7]["events"]=[]
        result=c.replay(row)
        self.assertEqual(result["status"],"FAIL")
        self.assertEqual(result["waves"][0]["no_op"],["c"])
        self.assertEqual(result["waves"][0]["cancelled"],["a","b"])
        self.assertIn("missing quiet for writer",result["errors"])

    def test_confirmation_clock(self):
        for late in (False,True):
            row=sample()
            step=row["steps"][7]
            step["events"][0]["time"]=step["start"]+300_000_000
            step["end"]=step["events"][0]["time"]+c.WAIT
            for s in row["steps"][8:]:
                for k in ("guard","start","sent","end"):
                    s[k]+=300_000_000
                for e in s["events"]:
                    e["time"]+=300_000_000
            row["ns"]+=300_000_000
            if late:
                e=row["steps"][3]["events"][1]
                step["events"].append(dict(e,time=step["start"]+2_050_000_000,
                                           wire=e["wire"][:4]+"0002"+e["wire"][8:]))
            v=c.replay(row)
            self.assertEqual(v["status"],"FAIL" if late else "PASS")
            self.assertEqual(v["waves"][0]["quiet_ns"],c.WAIT)
            self.assertEqual(v["waves"][0]["late"],["a"] if late else [])
        step["events"][0]["time"]=step["start"]+c.WAIT+1
        with self.assertRaises(ValueError):
            c.replay(row)

    def test_unconfirmed(self):
        for missing in (False,True):
            row=sample()
            row["steps"][0]["events"]=[]
            row["steps"][3]["events"].pop(1)
            if missing:
                row["steps"][7]["events"]=[]
            result=c.replay(row)
            self.assertEqual(result["status"],"FAIL")
            self.assertEqual(result["waves"][0]["unconfirmed"],["a"])

    def test_broken_proof(self):
        for k in ("guard","nonce","identity","end","receipt","alias","interrupt"):
            row=sample()
            if k=="guard":
                row["steps"][3]["guard"]+=1
            elif k=="nonce":
                row["nonce"]="22"*6
            elif k=="identity":
                e=row["steps"][3]["events"][1]
                e["wire"]=e["wire"].replace(row["nonce"],"dd"*6)
            elif k=="end":
                row["steps"][7]["end"]-=1
            elif k=="receipt":
                row["steps"][0]["events"][0]["acked"]=110
            elif k=="alias":
                row["window"]["ports"]["e"][0]=row["clients"]["a"]
            else:
                row["error"]={}
            with self.subTest(k=k),self.assertRaises(ValueError):
                c.replay(row)
