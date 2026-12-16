"""Synthetic controls for the frozen Echo campaign and independent decoder."""
from copy import deepcopy
from hashlib import sha256
import unittest

import echo_campaign as live
import echo_replay as replay
import wire


def trial(case):
    data = live.draw(case["case"])
    events, mids = [], set()
    for i in range(len(data["receipts"])):
        token = bytes.fromhex("3192") if i == 0 and case["actor"] == "coap-rs" else bytes([i,7])
        req = wire.header(wire.CON,2,bytes([16,i]),token)+b"\xb6create"
        if i:
            opaque = bytes.fromhex(data["values"][i-1])
            n = len(opaque)
            req += (bytes([0xd0+n,228]) if n<=12 else bytes([0xdd,228,n-13]))+opaque
        msg = live.match(req,data,i,mids)
        mids.add(msg.mid)
        ack = live.answer(case["case"],data,i,msg)
        events.append(dict(rx=req.hex(),rx_ns=1000*i+1,tx=ack.hex(),tx_ns=1000*i+2,port=9234))
    output = f'RESULT {ack[1]} {data["receipts"][-1].encode().hex()}\n'.encode()
    return dict(**case, **data, server=7192, pid=55, exit=0, guard=False, elapsed_ns=200_000_000,
                ended_ns=100_000_000, events=events, stdout=output.hex(), stderr=sha256(b"").hexdigest())


class Echo(unittest.TestCase):
    def setUp(self):
        self.rows = [trial(case) for case in live.schedule()]
        self.last = self.rows[-1]

    def test_all_lengths_and_ack_forms(self):
        rows = replay.grades(self.rows)
        self.assertEqual(len(rows),80)
        self.assertTrue(all(r["status"]=="PASS" for r in rows))
        self.assertEqual(sum(r["retries"] for r in rows),60)
        self.assertEqual(sum(r["replies"] for r in rows),140)

    def test_delivered_second_challenge_is_partial(self):
        row = self.last
        row["events"].pop()
        row["stdout"] = f'RESULT 129 {row["receipts"][1].encode().hex()}\r\n'.encode().hex()
        result = replay.grades(self.rows)[-1]
        self.assertEqual((result["status"],result["application"],result["retries"]),("PARTIAL","4.01 receipt",1))
        row["stdout"] = self.rows[0]["stdout"]
        self.assertEqual(replay.outcome(row)["status"],"FAIL")

    def test_controls_gate_only_this_client_and_rotation(self):
        self.rows[0]["stdout"] = b"NO_RESULT\n".hex()
        results = replay.grades(self.rows)
        self.assertEqual(results[0]["status"],"PARTIAL")
        blocked = [r for r in results if r["status"]=="BLOCKED"]
        self.assertEqual(len(blocked),6)
        self.assertTrue(all(r["actor"] == "coaptic" and r["round"] == 1 for r in blocked))

    def test_wrong_mid_stale_echo_and_changed_peer(self):
        events = self.last["events"]
        for change in (dict(port=1234), dict(rx=events[1]["rx"]), dict(rx=events[2]["rx"]+"00"),
                       dict(rx=events[2]["rx"][:18]+events[1]["rx"][18:])):
            row = deepcopy(self.last)
            item = row["events"][2]
            item.update(change)
            with self.assertRaises(ValueError):
                replay.outcome(row)
            del item["tx"], item["tx_ns"]
            self.assertEqual(replay.outcome(row)["status"],"FAIL")

    def test_forged_reply_and_missing_proof(self):
        for field in ("tx","rx"):
            for position in (0,2,4,8,12,-1):
                row = deepcopy(self.last)
                event = row["events"][1]
                value = list(event[field])
                value[position] = "0" if value[position] != "0" else "1"
                event[field] = "".join(value)
                with self.subTest(field=field,position=position), self.assertRaises(ValueError):
                    replay.outcome(row)
        for change in (dict(elapsed_ns=120_000_000),dict(ended_ns=999),dict(guard=True),
                       dict(values=self.rows[-2]["values"]), dict(receipts=self.rows[-2]["receipts"]),
                       dict(slot=12),dict(server=9234)):
            with self.assertRaises(ValueError):
                replay.grades(self.rows[:-1]+[{**self.last,**change}])
        with self.assertRaises(ValueError):
            replay.grades(self.rows[:-1])

    def test_guard_exit_and_adapter_identity(self):
        rs = deepcopy(self.rows[3])
        self.assertEqual(rs["actor"],"coap-rs")
        for k in ("rx","tx"):
            rs["events"][0][k] = rs["events"][0][k].replace("3192","0007",1)
        with self.assertRaisesRegex(ValueError,"fixed coap-rs"):
            replay.outcome(rs)
        with self.assertRaisesRegex(ValueError,"libcoap"):
            replay.outcome({**self.rows[1],"stdout":b"NO_RESULT\n".hex(),
                            "ended_ns":20_000_000,"elapsed_ns":3_001_000_000})
        row = self.last
        row.update(ended_ns=7_100_000_000,elapsed_ns=7_200_000_000)
        self.assertEqual(replay.outcome(row)["status"],"BLOCKED")
        event = row["events"][-1]
        event.update(rx_ns=6_500_000_000,tx_ns=6_501_000_000)
        with self.assertRaisesRegex(ValueError,"after divergence"):
            replay.outcome(row)
        del event["tx"],event["tx_ns"]
        self.assertEqual(replay.outcome(row)["late"],1)
        row.update(ended_ns=5_100_000_000)
        self.assertEqual(replay.outcome(row)["status"],"FAIL")

    def test_limit_credit_for_noise_or_missing_receipt(self):
        item = self.last["events"][-1]
        self.assertEqual(replay.outcome({**self.last,"stdout":b"NO_RESULT\n".hex()})["status"],"PARTIAL")
        for change in (dict(exit=1),dict(stderr="0"*64),dict(stdout="")):
            self.assertEqual(replay.outcome({**self.last,**change})["status"],"BLOCKED")
        self.last["events"].append(dict(rx=item["rx"],rx_ns=4000,port=9234))
        self.assertEqual(replay.outcome(self.last)["status"],"FAIL")
        failed = replay.outcome({**self.last,"exit":1,"stdout":""})
        self.assertEqual(failed["status"],"BLOCKED")
        self.assertEqual(failed["application"],"missing process output")
        self.assertIn("Extra client traffic",failed["wire"])
