"""Adversarial controls for the bounded Observe server probe."""
import unittest

import observe_capacity as c


def sample(count=2, no_ack=False):
    clients = {who: 21001 + i for i, who in enumerate("abcdef")}
    clients["writer"] = 21007
    row = dict(port=21000, clients=clients, steps=[])
    for index, (wave, action, who, request) in enumerate(c.plan()):
        start = 1 + index * 3_000_000_000
        step = dict(who=who, action=action, request=request.hex(), start=start,
                    end=start + 2_000_000_000 + (100 if action == 'quiet' else 0), events=[])
        row["steps"].append(step)

        def receive(name, data):
            step["events"].append(dict(local=clients[name], origin=["127.0.0.1", 21000],
                                       who=name, wire=data.hex(), time=start+100+len(step["events"])))

        group = ("abc", "def")[wave]
        if action in ("change", "quiet"):
            receive("writer", b"\x62\x44" + request[2:6])
            if action == "change":
                for name in group[:count]:
                    token = bytes([0xa1 + "abcdef".index(name)])
                    receive(name, b"\x51\x45\x00\x01" + token + b"\x61\x01\xff" + str(2*wave+1).encode())
        elif action == "read":
            receive("writer", b"\x62\x45" + request[2:6] + b"\xff" + str(2*wave+2).encode())
        else:
            admitted = action == "register" and who in group[:count]
            header = b"\x51\x45" if no_ack and admitted else b"\x61\x45"
            body = str(2*wave + int(action == "cancel")).encode()
            receive(who, header + request[2:5] + (b"\x60" if admitted else b"") + b"\xff" + body)
    return row


class CapacityTests(unittest.TestCase):
    def test_known_and_unknown_are_separate(self):
        bounded = c.grade("coaptic", sample())
        self.assertEqual(bounded["status"], "PASS")
        self.assertEqual(bounded["demonstrated"], 2)
        self.assertEqual([w["admitted"] for w in bounded["waves"]], [["a", "b"], ["d", "e"]])
        self.assertEqual(bounded["waves"][0]["declined"], {"c": "2.05 without Observe"})
        self.assertEqual(bounded["waves"][0]["cancelled"], ["a","b"])
        self.assertEqual(bounded["waves"][0]["no_op"], ["c"])
        self.assertEqual(bounded["waves"][0]["quiet_ns"], c.BUDGET)
        self.assertEqual(bounded, c.grade("go-coap", sample()))
        for name in ("libcoap", "coap-rs", "aiocoap"):
            free = c.grade(name, sample(3))
            self.assertEqual(free["status"], "PARTIAL")
            self.assertIsNone(free["declared"])
            self.assertEqual(free["demonstrated"], 3)

    def test_missing_ack_preserves_the_actual_delivery_count(self):
        result = c.grade("coap-rs", sample(3, no_ack=True))
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["capacity_status"], "PARTIAL")
        self.assertEqual(len(result["missing_ack_mids"]), 6)
        self.assertEqual(result["demonstrated"], 3)

    def test_admission_is_not_delivery_or_reuse(self):
        for count in (1, 3):
            self.assertEqual(c.grade("coaptic", sample(count))["status"], "FAIL")
        row = sample()
        row["steps"][12]["events"].pop()
        result = c.grade("coaptic", row)
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["demonstrated"], 1)
        self.assertEqual(result["waves"][1]["admitted"], ["d", "e"])
        self.assertEqual(result["waves"][1]["notified"], ["d"])

    def test_post_cancellation_leaks(self):
        row = sample()
        late = row["steps"][3]["events"][1]
        step = row["steps"][7]
        step["events"].append(dict(late, wire="51450009a16102ff32", time=step["start"]+200))
        result = c.grade("coaptic", row)
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["waves"][0]["late"], ["a"])

    def test_aliasing_short_guards_and_forged_receipts(self):
        for mutate in (
            lambda row: row["clients"].update(c=row["clients"]["b"]),
            lambda row: row["steps"][0]["events"][0].update(origin=["127.0.0.1", 21001]),
            lambda row: row["steps"][4].update(request=row["steps"][0]["request"]),
            lambda row: row["steps"][7].update(end=row["steps"][7]["end"]-1),
            lambda row: row["steps"][3]["events"][1].update(wire="51450001a16100ff31"),
            lambda row: row["steps"][3]["events"][1].update(wire="51450001a26101ff31"),
            lambda row: row["steps"][3]["events"][1].update(wire="51450001a16101ff32"),
            lambda row: row["steps"][3]["events"][1].update(wire="41450001a16101ff31", ack="60000002"),
            lambda row: row["steps"][17]["events"][0].update(wire="624551115111ff32"),
        ):
            row = sample()
            mutate(row)
            with self.subTest(mutate=mutate), self.assertRaises(ValueError):
                c.grade("coaptic", row)


if __name__ == "__main__":
    unittest.main()
