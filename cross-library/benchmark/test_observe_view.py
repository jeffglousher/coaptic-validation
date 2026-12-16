"""Distinguish evidence of callbacks, application completion and a fixture refusal."""
import unittest
from unittest.mock import patch

import observe_view as view
from observe_view import ev
from test_roles_watch import sample


class TrialChecks(unittest.TestCase):
    def test_extra(self):
        row=sample("libcoap",repeat=True)
        self.assertEqual(ev.extra_callbacks(row),([],True))
        late=[e for e in row["events"] if e["kind"]=="tx"][-3]
        packet=bytes.fromhex(late["value"])
        label=ev.profile.callback("UPDATE",packet)
        row["remaining"]=[[row["ns"],label+"0"]]
        self.assertEqual(ev.extra_callbacks(row),([],True))
        row["remaining"].append([row["ns"],label])
        self.assertEqual(ev.extra_callbacks(row),([1],True))
        row["result"]={"delivered":[0,1,2]}
        self.assertEqual(ev.adjudicate(ev.CLIENT,row)[0],"FAIL")
        row["remaining"][-1][0]=late["at"]-1
        with self.assertRaisesRegex(ValueError,"impossible"):
            ev.extra_callbacks(row)

    def test_partial_output(self):
        row=sample("libcoap",repeat=True)
        final=row["events"].pop(-3)
        self.assertEqual(ev.extra_callbacks(row),([],False))
        row["remaining"]=[[final["produced"],final["value"]]]
        self.assertEqual(ev.extra_callbacks(row),([],True))

    def test_rejected_request(self):
        def first(tag):
            row=sample("libcoap",repeat=tag)
            return dict(row,events=row["events"][:1],result={"status":"FAIL"})
        row=first(True)
        self.assertEqual(ev.adjudicate(ev.PREVIOUS,row)[0],"NOT TESTED")
        with self.assertRaises(ValueError):
            ev.adjudicate(ev.PREVIOUS,first(False))
        row["events"].append(row["events"][0])
        with self.assertRaises(ValueError):
            ev.adjudicate(ev.PREVIOUS,row)

    def test_cancel(self):
        row=dict(client="go-coap",mode="coap-rs",result=dict(missing_ack=True,status="FAIL",reason="missed ACK"))
        self.assertIn("fixture error",ev.adjudicate(ev.PILOT,row)[1])
        self.assertEqual(ev.adjudicate(ev.PAIRS,row),("FAIL","missed ACK"))
        row["result"]["missing_ack"]=False
        with self.assertRaises(ValueError):
            ev.adjudicate(ev.PILOT,row)

    def test_missing_pair(self):
        rows=[dict(client=c,mode=s,result=dict(status="PASS",readback=True)) for c,s in ev.pairs.SCHEDULE]
        data={ev.PAIRS:dict(rows=rows)}
        self.assertIn("12 without Coaptic",view.counts(data))
        rows[4]=rows[0]
        with self.assertRaises(ValueError):
            view.counts(data)

    def test_scrub(self):
        row=sample(repeat=True)
        after=ev.redact({ev.CLIENT:dict(rows=[row])})[ev.CLIENT]["rows"][0]
        self.assertEqual(after["window"]["ports"]["client"],[1,2])
        self.assertTrue(all((e["port"],e["remote"])==(1,2) for e in after["events"]))
        self.assertEqual(ev.io.replay(after,ev.profile.repeat)["status"],"PASS")
        with patch.object(ev,"CLEAN","0"*64),self.assertRaisesRegex(ValueError,"changed Observe"):
            ev.check({})
