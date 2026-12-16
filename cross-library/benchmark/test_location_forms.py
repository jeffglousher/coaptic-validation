"""Adversarial checks for response forms. Empty ACK and piggybacked ACK are different."""
from copy import deepcopy
from hashlib import sha256
import unittest

import forms_replay as check
import location_forms as live


def example(case):
    raw = bytes.fromhex("420212343192b6637265617465")
    body = (case["slot"]+1).to_bytes(16, "big")
    empty, response = live.exchange(case, live.con.request(raw), body)
    accept = case["group"] == "accept"
    packets = [] if accept or case["form"] == "ACK" else [dict(at_ns=51_000_000, data="7000"+response[2:4].hex())]
    return dict(**case, request=raw.hex(), response=response.hex(), empty=empty.hex(), challenge=body.hex(),
                elapsed_ns=3_060_000_000 if not accept and case["actor"] == "libcoap" else 100_000_000, request_ns=3_000_000, empty_ns=4_000_000 if empty else None,
                response_ns=50_000_000, rx=packets, drained=True, exit=0, client_port=32400, reference_port=32401,
                stdout="RESULT 65 "+body.hex()+"\r\n" if accept else "NO_RESULT\n", stderr=sha256(b"").hexdigest())


class Forms(unittest.TestCase):
    def setUp(self):
        self.rows = [example(case) for case in live.schedule()]
        self.ack, self.non = [next(r for r in self.rows if r["form"] == form and r["group"] == "EID 4949")
                              for form in ("ACK", "NON")]

    def verdict(self, row):
        return check.grades(self.rows)[row["slot"]]["status"]

    def test_no_success_for_silence_or_retries(self):
        grades = check.grades(self.rows)
        self.assertEqual(sum(r["status"] == "PASS" for r in grades), 155)
        self.assertEqual(self.verdict(self.ack), "PARTIAL")
        self.assertEqual(self.verdict(self.non), "PASS")
        self.non["rx"] = []
        self.assertEqual(self.verdict(self.non), "PARTIAL")
        self.ack["rx"] = [dict(at_ns=51_000_000, data=self.ack["request"])]
        self.assertEqual(self.verdict(self.ack), "PARTIAL")

    def test_forbidden_acceptance(self):
        self.ack["rx"] = [dict(at_ns=51_000_000, data="70001234")]
        self.assertEqual(self.verdict(self.ack), "FAIL")
        self.non["rx"].append(dict(at_ns=52_000_000, data="6000"+self.non["response"][4:8]))
        self.assertEqual(self.verdict(self.non), "FAIL")
        for probe in (self.ack, self.non):
            probe.update(rx=[], stdout="RESULT 65 "+probe["challenge"]+"\n")
            self.assertEqual(self.verdict(probe), "FAIL")

    def test_control_applies_only_to_matching_form_actor_shape(self):
        base = next(row for row in self.rows if not row["option"] and row["form"] == "NON"
                    and row["actor"] == self.non["actor"] and row["location"] == self.non["location"])
        base["stdout"] = "NO_RESULT\n"
        self.assertEqual(self.verdict(self.non), "BLOCKED")
        self.assertEqual(self.verdict(self.ack), "PARTIAL")

    def test_refuse_forged_datagrams_timing_and_duplicates(self):
        n = self.non
        for mutation in (dict(request=n["request"]+"43613d31"), dict(empty=""), dict(form="ACK"),
                         dict(request_ns=0), dict(response_ns=30_000_000), dict(elapsed_ns=81_000_000),
                         dict(reference_port=n["client_port"]), dict(response=self.ack["response"]),
                         dict(challenge=self.ack["challenge"]), dict(slot=False), dict(empty_ns=True)):
            altered = deepcopy(self.rows)
            altered[n["slot"]].update(mutation)
            with self.assertRaises(ValueError):
                check.grades(altered)
        with self.assertRaises(ValueError):
            check.grades(self.rows[:-1])

    def test_short_clean_timeout_receipt(self):
        for i in (52, 53):
            row = dict(self.rows[i], elapsed_ns=100_000_000)
            with self.assertRaisesRegex(ValueError, "libcoap"):
                check.confirm(row)
        self.assertEqual(self.verdict(self.rows[50]), "PASS")

    def test_controls_do_not_describe_loss_or_rejection(self):
        import current_ledger
        import forms_view
        inputs = dict(images={k: "client" for k in live.con.ACTORS}, source=dict(builder="builder", libcoap="libcoap"),
                      python="python", aiocoap="package")
        data = dict(raw=dict(rows=self.rows, plan=dict(inputs=inputs, policy=live.POLICY)),
                    rows=check.grades(self.rows))
        trials = list(forms_view.trials(data, current_ledger.entry))
        self.assertEqual(len(trials), 220)
        self.assertFalse(any(t["stimulus"] for t in trials))
        for row, trial in zip(self.rows, trials, strict=True):
            self.assertIn(live.POLICY["seed"], trial["applicability"])
            self.assertEqual("Delivery contradicts" in trial["oracle"], row["group"] != "accept")

    def test_drain_must_start_below_receive_guard(self):
        self.ack.update(response_ns=6_100_000_000, elapsed_ns=6_200_000_000)
        with self.assertRaises(ValueError):
            check.confirm(self.ack)
        self.non["rx"][0]["at_ns"] = 6_003_000_000
        self.non.update(elapsed_ns=6_087_000_000)
        with self.assertRaises(ValueError):
            check.confirm(self.non)

    def test_nonempty_ack_and_unambiguous_reset_survive_other_traffic(self):
        self.ack["rx"] = [dict(at_ns=51_000_000, data="60441234")]
        self.assertEqual(self.verdict(self.ack), "FAIL")
        self.non["rx"][0]["data"] += "cc"
        self.assertEqual(self.verdict(self.non), "FAIL")
        base = next(r for r in self.rows if r["form"] == "NON" and not r["option"])
        base.update(drained=False, rx=[dict(at_ns=51_000_000, data="7000"+base["response"][4:8])])
        self.assertEqual(self.verdict(base), "FAIL")

    def test_no_credit_for_diagnostic_or_truncated_observation(self):
        self.non["drained"] = False
        self.assertEqual(self.verdict(self.non), "PARTIAL")
        self.non.update(drained=True, stdout="NO_RESULT\nNO_RESULT\n")
        self.assertEqual(self.verdict(self.non), "BLOCKED")


if __name__ == "__main__":
    unittest.main()
