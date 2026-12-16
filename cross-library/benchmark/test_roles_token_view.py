"""Check the separate direction, discovery, output and capability populations."""
from collections import Counter
import unittest

import roles_token_view as view
from test_roles_token_pairs import frame, msg, sample


def simulated():
    rows = []
    for client,server,profile,n in view.pairs.SLOTS:
        r = sample(client,n or 2,server)
        r.update(length=n,profile=profile)
        r["result"]=view.pairs.verified(r)
        rows.append(r)
    return dict(directions=dict(rows=rows))


class TestTokenDisplay(unittest.TestCase):
    def test_grid(self):
        rows=list(view.coverage(simulated()))
        self.assertEqual((len(rows),sum(t["scheduled"] for t in rows)),(146,86))
        auto=[r for r in rows if r["requested_bytes"]=="automatic"]
        self.assertEqual(len(auto),6)
        self.assertTrue(all(t["observed_test_bytes"]==2 for t in auto))
        missing=Counter(r["client"] for r in rows if not r["scheduled"])
        self.assertEqual(missing,{"coap-rs":6,"aiocoap":30,"go-coap":24})
        self.assertTrue(all(not r["pointer"] and not r["get_forwarded"] and r["verdict"]=="NOT TESTED"
                            and r["observed_test_bytes"] is None for r in rows if not r["scheduled"]))

    def test_discovery_only(self):
        r = sample("libcoap",8,"coaptic")
        r["events"].pop()
        r["events"].pop()
        r["output"].update(first=None,stdout="")
        r["result"] = view.pairs.verified(r)
        self.assertIsNone(view.observed(dict(event=r)))
        self.assertIn("32-byte discovery",view.outcome(r))
        self.assertIn("No output observed",view.outcome(r))
        self.assertNotIn("None ns",view.outcome(r))
        self.assertIn("No /test",view.describe(r))

    def test_malformed_is_not_delivery(self):
        r = sample("coap-rs",13,"libcoap")
        tx = msg(13)
        r["events"]=[frame("client",tx[:4]+tx[5:],100,None)]
        r["result"] = view.pairs.verified(r)
        self.assertIsNone(view.observed(dict(event=r)))
        self.assertIn("Withheld",view.describe(r))
        self.assertIn("No /test",view.describe(r))

    def test_reset_exit(self):
        r = sample()
        rst = b"\x70\x00\x00\x0f"
        r["events"][1]=frame("server",rst,150,rst)
        r.update(exit=101)
        r["output"].update(stdout="",first=None,stderr="1"*64)
        r["result"] = view.pairs.verified(r)
        self.assertEqual(r["result"]["status"],"PARTIAL")
        self.assertIn("exited 101",view.describe(r))
        self.assertIn("unverified",view.describe(r))
