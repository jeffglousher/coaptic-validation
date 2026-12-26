"""Counterexamples for the coap-rs native datagram boundary diagnostic."""
from copy import deepcopy
from hashlib import sha256, shake_256
import unittest

import rs_limit as limit


def fixture():
    seed = bytes(range(32))
    trial = dict(port=12000, peer=12001, steps=[], seed=seed.hex(), exit=0,
                 commitment=sha256(seed).hexdigest())
    for n, length in enumerate((25, 25, 0, 25, 1499, 1500, 1501, 25, 25), 1):
        t = n*150_000_000
        step = dict(start=t, command=f"GET {n}", quiet=t+3_000_000, end=t+125_000_000)
        if n != 3:
            ids = bytes([2, n, 0, n])
            get = b"\x42\x01" + ids + b"\xb4test"
            if n in (1, 2):
                get += b"\x4d\xef"+b"x"*252 + (b"\r\xef"+b"x"*252)*3
                get += bytes([13, 236+n]) + b"x"*(249+n)
            body = shake_256(seed+bytes([n])+get).digest(length-7)
            step.update(peer=trial["peer"], get=get.hex(), rx=t+1000, tx=t+2000,
                        reply=(b"\x62\x45"+ids+b"\xff"+body).hex())
        if n == 3:
            msg = b"CoAP error: invalid packet length, consider using BlockHandler"
            lines = ["ERROR 3 InvalidData 0 "+msg.hex()]
        elif n == 7:
            text = (b"A message sent on a datagram socket was larger than the internal message "
                    b"buffer or some other network limit, or the buffer used to receive a datagram "
                    b"into was smaller than the datagram itself. (os error 10040)")
            lines = ["ERROR 7 Uncategorized 0 "+text.hex()]
        else:
            lines = delivered(n, body)
        step["lines"] = [dict(at=t+4000+i, text=line) for i, line in enumerate(lines)]
        trial["steps"].append(step)
    trial.update(exit_at=t+126_000_000, closed=t+250_000_000)
    return trial


def delivered(n, body):
    return [f"RESULT {n} 69 {n:04x} {len(body)}"] + [
        f"BODY {n} {i//768} {body[i:i+768].hex()}" for i in range(0, len(body), 768)]


class DatagramLimits(unittest.TestCase):
    def test_success_requires_both_boundaries_and_recovery(self):
        row = fixture()
        self.assertEqual([len(limit.expected_get(n, b"ab")) for n in (1, 2, 3)],
                         [1279, 1280, 1281])
        verdict = limit.replay(row)
        self.assertEqual((verdict["status"], verdict["useful"], verdict["recovered"]),
                         ("PASS", 7, 2))

    def test_unknown_transport_error_and_impossible_timing(self):
        row = fixture()
        row["steps"][6]["lines"][0]["text"] = "ERROR 7 Uncategorized 0 "+b"fake (os error 10040)".hex()
        self.assertEqual(limit.replay(row)["rx"], "PARTIAL")
        row = fixture()
        first = row["steps"][0]
        first["lines"][0]["text"] = "RESULT 1 69 0001 00018"
        with self.assertRaises(ValueError):
            limit.replay(row)
        for late, early in (("rx","start"),("tx","rx"),("receipt","tx")):
            row = fixture()
            first = row["steps"][0]
            if late == "receipt":
                first["lines"][0]["at"] = first[early]
            else:
                first[late] = first[early]
            with self.assertRaises(ValueError):
                limit.replay(row)

    def test_request_and_receipt_have_independent_limits(self):
        for first_key, delay in (("rx",2_100_000_000), ("at",4_600_000_000), ("body",4_600_000_000)):
            row = fixture()
            for i, step in enumerate(row["steps"][4:]):
                for key in ("start","rx","tx","quiet","end"):
                    if i or key in ("quiet", "end") or (first_key=="rx" and key!="start"):
                        step[key] += delay
                for line in step["lines"][int(not i and first_key=="body"):]:
                    line["at"] += delay
            row["exit_at"] += delay
            row["closed"] += delay
            with self.assertRaises(ValueError):
                limit.replay(row)

    def test_failed_reuse_survives_replay(self):
        row = fixture()
        for n in (8, 9):
            step = row["steps"][n-1]
            error = row["steps"][6]["lines"][0]["text"].replace("ERROR 7", f"ERROR {n}")
            step["lines"] = [dict(at=step["start"]+1, text=error)]
        verdict = limit.replay(row)
        self.assertEqual((verdict["tx"], verdict["rx"], verdict["recovered"]), ("PASS", "FAIL", 0))

    def test_truncated_delivery_and_corruption_fail(self):
        for n in (6, 7):
            for altered in ("truncate", "alter"):
                row = fixture()
                step = row["steps"][n-1]
                body = bytes.fromhex(step["reply"])[7:]
                bad = body[:-1] if altered == "truncate" else bytes([body[0] ^ 1]) + body[1:]
                step["lines"] = [dict(at=step["tx"]+1+i, text=t) for i, t in enumerate(delivered(n, bad))]
                self.assertEqual(limit.replay(row)["rx"], "FAIL")

    def test_reject_forged_silence_ports_commands_and_receipts(self):
        base = fixture()
        for index, key, value in ((2, "get", "00"), (2, "end", base["steps"][2]["quiet"]+1),
                                  (5, "peer", 13000), (0, "get", base["steps"][1]["get"]),
                                  (5, "reply", base["steps"][4]["reply"]), (4, "command", "GET 6"),
                                  (6, "lines", base["steps"][5]["lines"])):
            with self.subTest(index=index, key=key):
                row = deepcopy(base)
                row["steps"][index][key] = value
                with self.assertRaises(ValueError):
                    limit.replay(row)
        for patch in (dict(exit=1), dict(commitment="0"*64), dict(closed=base["exit_at"]+1),
                      dict(steps=base["steps"][:-1])):
            with self.assertRaises(ValueError):
                limit.replay(dict(base, **patch))

    def test_timeout_is_not_an_explicit_refusal(self):
        row = fixture()
        step = row["steps"][6]
        step["lines"][0]["text"] = f"ERROR 7 TimedOut 0 {b'send timeout'.hex()}"
        with self.assertRaises(ValueError):
            limit.replay(row)
        step["lines"][0]["at"] += 2*limit.NS
        for key in ("quiet", "end"):
            step[key] += 2*limit.NS
        for later in row["steps"][7:]:
            for key in ("start", "rx", "tx", "quiet", "end"):
                later[key] += 2*limit.NS
            for line in later["lines"]:
                line["at"] += 2*limit.NS
        row["closed"] += 2*limit.NS
        row["exit_at"] += 2*limit.NS
        self.assertEqual(limit.replay(row)["rx"], "PARTIAL")


if __name__ == "__main__":
    unittest.main()
