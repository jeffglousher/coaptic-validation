"""Model combined client transfers from wire observations in both directions."""
from pathlib import Path
import unittest

import q1_cancel as driver
import q1_combined as suite

T = b"q1tokens"
DATA = bytes(i % 251 for i in range(24213))
MESSAGE = driver.wire.coap_message


def train(numbers, fault, repair=False):
    frames = []
    for i in numbers:
        tag = b"B" if i == 12 and fault == "tag" else b"A"
        mid = 300+i if not repair or fault == "old-mid" else 330
        opts = [(11, b"sink"), (19, (16*i+(6 if i == 23 else 14)).to_bytes(1 if i < 16 else 2, "big")),
                (31, b"\x0e"), (60, b"\x5e\x95"), (292, tag)]
        if fault == "missing-q2" and i == 0:
            opts.pop(2)
        frame = MESSAGE(3, mid, T, opts, DATA[1024*i:1024*i+1024], non=True)
        frames.append(frame[:-1]+b"!" if fault == "corrupt" and i == 23 else frame)
    return frames


def visible(datagram, body, fault):
    opts, data = driver.q.envelope(datagram)

    def value(key):
        if key not in opts:
            return "None"
        return f"Some({int.from_bytes(opts[key][0], 'big')})"

    result = [f"CODE Code({datagram[1]})", "CALL "+driver.wire.packet_token(datagram).hex(),
              "PEER true Some(NonConfirmable)", f"MID Some({int.from_bytes(datagram[2:4], 'big')})",
              "META "+value(12)+" "+value(14), "ETAG "+(opts[4][0].hex() if 4 in opts else "absent"),
              f"PAYLOAD {len(data)} false "+("true" if body else "false"),
              "DATA "+data.hex(), "BODY "+body.hex()]
    if fault.startswith("field"):
        result[int(fault[5:])] += "!"
    if fault == "empty-tag":
        result[5] = "ETAG "
    if fault == "mixed":
        result[3] = "MID Some(21504)"
    return result


class Combined(unittest.TestCase):
    def run_case(self, case, fault=""):
        stimuli, pieces = [], {}
        result = ["PENDING"]

        def step(action, tick, packet=None, channel=0):
            nonlocal result
            stimuli.append((action, tick, packet, channel))
            if action == "take":
                return [], result
            if tick in (0, 50, 100):
                if tick:
                    self.assertEqual(packet.hex(), "585f51007131746f6b656e73d1069e" if tick == 50
                                     else "585f51017131746f6b656e73d206013e")
                start = tick//5
                events = ["WRONG_PEER"] if not tick and fault == "misdirected" else []
                return train(range(start, min(start+10, 24)), fault), events
            if tick == 5100:
                self.assertEqual(packet.hex(), "588852017131746f6b656e73c20110ff15")
                return train([21], fault, repair=True), []
            if tick == 10006 and (result == ["PENDING"] or fault == "post-error"):
                mid = 312 if fault == "reuse" else 331
                opts = [(11, b"sink"), (31, b"\x10"), (292, b"B" if fault == "wrong" else b"A")]
                selector = MESSAGE(3, mid, T, opts, non=True)
                return [] if fault == "silent" else [selector], []
            if not packet:
                if tick == 14008 and fault == "late":
                    return train([1], fault), []
                return [], []
            if packet[1] == 68:
                options, data = driver.q.envelope(packet)
                block = options[31][0][0] >> 4
                self.assertEqual(options, {4: [b"v1"], 12: [b"*"], 14: [b"%"], 28: [b"0"],
                                           31: [bytes([(8, 24, 32)[block]])]})
                self.assertEqual(data, bytes(17+3*i for i in range(16*block, 16*block+16)))
                pieces[block] = data
                if len(pieces) == 3:
                    result = visible(packet, b"".join(pieces[n] for n in range(3)), fault)
            elif packet[2:4] == b"\x55\x00" or fault == "early":
                result = visible(packet, b"", fault)
            elif fault == "wrong-peer":
                return [], ["POLL_ERROR", "WRONG_PEER"]
            elif fault == "block-error":
                return [], ["BLOCK_ERROR Example"]
            elif fault == "poll-error":
                return [], ["POLL_ERROR"]
            elif fault == "reset":
                return [b"\x70\x00"+packet[2:4]], []
            return [], []

        status, marks = driver.judge({"role": "combined", "case": case}, step)
        return status, marks, tuple(stimuli)

    def test_distinct_schedules(self):
        plan = driver.plan([Path(__file__)], combined=True)
        order = plan["order"]
        self.assertEqual(len(plan["helpers"]), 4)
        self.assertEqual(plan["profile"], suite.PROFILE)
        self.assertEqual(len(order), 46)
        self.assertEqual(order[:23], order[23:][::-1])
        inputs = set()
        for side, role, case in order:
            self.assertEqual((side, role), (0, "combined"))
            status, marks, stimuli = self.run_case(case)
            self.assertEqual(status, "PASS", (case, marks))
            inputs.add(stimuli)
        self.assertEqual(len(inputs), 23)
        with self.assertRaises(ValueError):
            driver.plan([Path(__file__)], combined=True, reply_isolation=True)

    def test_delayed_feedback(self):
        for case, ticks in (("both", [6100, 6101]), ("prefix-report", [6004]),
                            ("selected-continue", [10007]), ("other-token", [6100])):
            self.assertEqual(self.run_case(case, "reset")[1]["feedback"], ticks)
            self.assertEqual(self.run_case(case, "early")[0], "FAIL")
        self.assertEqual(self.run_case("both", "early")[1]["feedback"], [6100])
        self.assertEqual(self.run_case("other-port")[2][10][3], 1)

    def test_integrity(self):
        for fault in ("tag", "old-mid", "corrupt", "reuse", "wrong", "silent", "late", "mixed"):
            self.assertEqual(self.run_case("report", fault)[0], "FAIL", fault)
        self.assertEqual(self.run_case("clean", "missing-q2")[0], "INCOMPLETE")

    def test_outcome_precedence(self):
        self.assertEqual(self.run_case("clean", "misdirected")[0], "FAIL")
        self.assertEqual(self.run_case("other-port", "wrong-peer")[0], "FAIL")
        self.assertEqual(self.run_case("duplicate", "block-error")[0], "FAIL")
        self.assertEqual(self.run_case("duplicate", "poll-error")[0], "INCOMPLETE")

    def test_caller_fields(self):
        for case in ("clean", "plain-incomplete", "text-incomplete", "binary-136"):
            for n in range(9):
                self.assertEqual(self.run_case(case, f"field{n}")[0], "FAIL", (case, n))
        self.assertEqual(self.run_case("bad-request", "post-error")[0], "FAIL")
        self.assertEqual(self.run_case("not-found", "empty-tag")[0], "FAIL")

    def test_terminal_inputs(self):
        expected = {"bad-request": 128, "not-found": 132, "plain-incomplete": 136, "server-error": 160}
        for key, code in expected.items():
            for label in (key, f"binary-{code}"):
                frame = suite.terminal(label)
                self.assertEqual(frame[:12], bytes([88, code, 85, 0])+T)
                opts, data = driver.q.envelope(frame)
                self.assertEqual(opts, {} if label == key else {12: [b"*"], 14: [b"\x17"]})
                self.assertEqual(data, b"" if label == key else b"\x00\xffpayload"+bytes([code]))
        self.assertEqual(driver.q.envelope(suite.terminal("text-incomplete")), ({12: [b""]}, b"denied"))
