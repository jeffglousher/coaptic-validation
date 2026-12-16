"""Adversarial controls for empty-prefix filtering."""
from copy import deepcopy
import unittest

import directory_search as s
import wire

NONCE = "11223344"
BASE = b"</test>,</nested/test>,</large>"
SELF = b'</.well-known/core>;ct="40"'


def samples(spec,filtering,advertised):
    base = BASE+b","+SELF if advertised else BASE
    out = []
    for i,q in enumerate(spec["order"]):
        body = base
        if q and filtering:
            body = SELF if advertised and q in ("ct=40","ct=4*","ct=*") else b""
            if q=="href=/nested/test":
                body = b"</nested/test>"
        tx = s.request(NONCE,spec,i)
        rx = wire.response(wire.ACK,69,tx[2:4],tx[4:12],body,b"\xc1(")
        out.append([dict(tx=tx.hex(),rx=[dict(data=rx.hex())])])
    return out


def verdicts(spec,events):
    return s.grade(spec,NONCE,events,[[] for _ in events])


class Search(unittest.TestCase):
    def test_orders_and_uris(self):
        seen = set()
        for spec in s.schedule():
            for filtering in (True,False):
                for advertised in (True,False):
                    raw = samples(spec,filtering,advertised)
                    rows = verdicts(spec,raw)
                    self.assertEqual([r["verdict"] for r in rows],["PASS"]*18)
                    self.assertEqual({r["mode"] for r in rows[1:-1]},{"Selected","Empty match"} if filtering else {"Full"})
            for q,events in zip(spec["order"],raw,strict=True):
                tx = wire.decode(bytes.fromhex(events[0]["tx"]))
                self.assertEqual(tx.options,[(11,b".well-known"),(11,b"core")]+([(15,q.encode())] if q else []))
                self.assertNotIn(tx.token,seen)
                seen.add(tx.token)
        self.assertEqual(len(seen),180)

    def test_empty_prefix_must_have_an_attribute(self):
        for spec in s.schedule():
            raw = samples(spec,True,True)
            fallback = samples(spec,False,True)
            for i,q in enumerate(spec["order"]):
                if q.endswith("=*") and q!="sz=*":
                    raw[i] = fallback[i]
            rows = verdicts(spec,raw)
            self.assertEqual({r["query"] for r in rows if r["verdict"]=="FAIL"},{"ct=*","rt=*","if=*"})
            self.assertEqual(sum(r["mixed"] for r in rows),11)
            self.assertEqual(next(r["target"] for r in rows if r["query"]=="ct=*"),[s.SELF])
            self.assertEqual(next(r["target"] for r in rows if r["query"]=="rt=*"),[])
            self.assertEqual(next(r["target"] for r in rows if r["query"]=="ct=4"),[])

    def test_fallback_is_not_selection(self):
        spec = s.schedule()[0]
        full = samples(spec,False,True)
        filtered = samples(spec,True,True)
        for i,q in enumerate(spec["order"]):
            if q.startswith("rt="):
                filtered[i] = full[i]
        rows = verdicts(spec,filtered)
        self.assertTrue(all(r["verdict"]=="PASS" for r in rows))
        self.assertEqual([r["query"] for r in rows if r["mode"]=="Full"],["rt=*","rt=x","rt=x*"])
        filtered[-1][0]["rx"] = []
        self.assertTrue(all(r["verdict"]=="PARTIAL" for r in verdicts(spec,filtered)[1:]))

    def test_missing_or_copied(self):
        spec = s.schedule()[0]
        raw = samples(spec,True,True)
        for damage in (raw[1:],raw+[raw[-1]],[raw[0]]+raw[:-1]):
            self.assertRaises(ValueError,verdicts,spec,damage)
        copy = deepcopy(raw)
        copy[1][0]["rx"] = raw[2][0]["rx"]
        self.assertEqual(verdicts(spec,copy)[1]["verdict"],"FAIL")
        copy = deepcopy(raw)
        copy[-1] = samples(spec,True,False)[-1]
        self.assertEqual(verdicts(spec,copy)[-1]["verdict"],"FAIL")

    def test_transport_limit_does_not_mask_selection(self):
        spec = s.schedule()[0]
        for issue in ("duplicate","size2"):
            raw = samples(spec,True,True)
            full = samples(spec,False,True)
            late = [[] for _ in raw]
            for i,q in enumerate(spec["order"]):
                if q=="rt=*":
                    raw[i] = full[i]
                if q in ("ct=40","rt=x","rt=x*"):
                    tx = bytes.fromhex(raw[i][0]["tx"])
                    response = wire.response(wire.ACK,69,tx[2:4],tx[4:12],b"",
                        b"\xd1\x0f\x01" if issue=="size2" else b"")
                    raw[i][0]["rx"] = [dict(data=response.hex())]
                    if issue=="duplicate":
                        late[i].append(dict(data=response.hex()))
            rows = s.grade(spec,NONCE,raw,late)
            self.assertEqual({r["query"] for r in rows if r["verdict"]=="FAIL"},{"ct=40","rt=*"})
            self.assertTrue(all(r["transport"]=="PARTIAL" for r in rows if r["query"] in ("rt=x","rt=x*","ct=40")))

    def test_empty_everywhere_cannot_pass_positive_control(self):
        spec = s.schedule()[0]
        raw = samples(spec,True,False)
        i = spec["order"].index("href=/nested/test")
        tx = bytes.fromhex(raw[i][0]["tx"])
        raw[i][0]["rx"] = [dict(data=wire.response(wire.ACK,69,tx[2:4],tx[4:12]).hex())]
        rows = verdicts(spec,raw)
        self.assertEqual(rows[i]["verdict"],"FAIL")
        self.assertNotIn("Selected",{r["mode"] for r in rows})
