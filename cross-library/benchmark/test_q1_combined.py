"""Model combined client transfers from wire observations in both directions."""
from pathlib import Path
import unittest

import q1_cancel as driver
import q1_combined as suite

T = b"q1tokens"
DATA = bytes(i % 251 for i in range(24213))
MESSAGE = driver.wire.coap_message


def train(numbers, fault, repair=False, full=False):
    frames = []
    for i in numbers:
        tag = b"B" if i == 12 and fault == "tag" else b"A"
        mid = 300+i if not repair or fault == "old-mid" else 330
        opts = [(11, b"sink"), (19, (16*i+(6 if i == 23 else 14)).to_bytes(1 if i < 16 else 2, "big")),
                (31, b"\x0e"), (60, b"\x5c\x01" if full else b"\x5e\x95"), (292, tag)]
        if fault == "missing-q2" and i == 0:
            opts.pop(2)
        upload = DATA[:23553] if full else DATA
        frame = MESSAGE(3, mid, T, opts, upload[1024*i:1024*i+1024], non=True)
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
        result[3] = "MID Some(21505)"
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
                pieces[block] = packet
                if len(pieces) == 3:
                    body = b"".join(driver.q.envelope(pieces[n])[1] for n in range(3))
                    header = packet if fault == "repaired" else pieces[0]
                    result = visible(header, body, fault)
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

    def test_first_reply_metadata(self):
        status, marks, _ = self.run_case("clean", "repaired")
        self.assertEqual(status, "FAIL")
        self.assertEqual(marks["reason"], "caller snapshot")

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


class Delivery(unittest.TestCase):
    def simulate(self, case, fault=""):
        full = not case.startswith("delivery-")
        api = case.split("-")[0] if full else "take"
        size = 11267 if full else int(case.split("-")[1])
        block, szx = (1024, 6) if full else (256, 4)
        expected = bytes((17 + 3*i + 11*(i//block)) & 255 for i in range(size))
        writes, pieces = [], {}
        result = ["PENDING"]

        def observation(part, body):
            lines = visible(part, body, fault)
            if not full:
                return lines
            data = body or driver.q.envelope(part)[1]
            lines = lines[:6] + [f"PAYLOAD {len(data)} false {str(bool(body)).lower()}"]
            for label, buf in (("DATA", data), ("BODY", body), ("COPY", data if api == "take" else b"")):
                while buf:
                    lines.append(label+" "+buf[:4096].hex())
                    buf = buf[4096:]
                if fault == label:
                    lines[-1] += "00"
            return lines

        def select(mid, option):
            return [MESSAGE(3, mid, T, [(11, b"sink"), (31, bytes([option])), (292, b"A")], non=True)], []

        def step(action, tick, packet=None, channel=0):
            nonlocal result
            writes.append((action, tick, packet, channel))
            if action == "short":
                self.assertTrue(full)
                self.assertEqual(tick, 13009)
                self.assertEqual(len(pieces), 12)
                if fault == "consumed":
                    result = ["PENDING"]
                if fault == "short-ok":
                    return [], result
                unchanged = "false" if fault == "overwrite" else "true"
                needed = 11264 if fault == "needed" else 11267
                return [], [f"BUFFER TooSmall {{ required: {needed}, available: 11266 }} {unchanged}"]
            if action == api:
                self.assertGreaterEqual(tick, 10006)
                return [], result
            if tick == 0:
                return train(range(10), fault, full=full), []
            if tick in ((1999,) if full else (2000, 2624)):
                return (train([10], fault) if fault == "early-upload" else []), []
            if tick == (2000 if full else 2625):
                self.assertIsNone(packet)
                return train(range(10, 20), fault, full=full), []
            if tick == (2002 if full else 2627):
                self.assertEqual(packet.hex(), "585f51017131746f6b656e73d206013e")
                return train(range(20, 24), fault, full=full), []
            if tick == 6003:
                self.assertEqual(packet.hex(), "588852017131746f6b656e73c20110ff15")
                return train([21], fault, repair=True, full=full), []
            if tick == 6007:
                if packet and packet[2:4] == b"\x55\x00":
                    result = observation(packet, b"stale" if fault == "stale" else b"")
                if fault == "obsolete":
                    result = visible(packet, b"", fault)
                if fault == "reset":
                    return [b"\x70\x00\x51\x00"], []
                return [], []
            if tick == 10006:
                if result == ["PENDING"] or fault == "post-error":
                    return select(331, 0x1c if fault == "range" else 16+szx)
                return [], []
            if not packet:
                if tick in (14006, 17009) and fault == "late":
                    return select(334, 0x14)
                return [], []

            opts, data = driver.q.envelope(packet)
            number, flags = divmod(int.from_bytes(opts[31][0], "big"), 16)
            self.assertEqual(tick, 10008 if number == 1 else 6006 if number < 10 else 13009)
            self.assertEqual(packet[:12], bytes([0x58, 68, 0x54, number])+T)
            self.assertEqual(flags, 8+szx if number < (size-1)//block else szx)
            self.assertEqual(opts, {4: [b"v1"], 12: [b"*"], 14: [b"%"], 28: [size.to_bytes(2, "big")],
                                    31: [bytes([number*16+flags])]})
            self.assertEqual(data, expected[number*block:(number+1)*block])
            self.assertNotIn(number, pieces)
            pieces[number] = packet
            if number == 1 and fault != "no-continue":
                return select(331 if fault == "reuse" else 332, 0xa4 if fault == "single" else 168+szx)
            if flags == szx or fault == "early" and number == 10:
                order = sorted(pieces)
                if fault == "swapped":
                    order[1], order[2] = order[2], order[1]
                body = b"".join(driver.q.envelope(pieces[i])[1] for i in order)
                part = pieces[{"end": number, "repaired": 1}.get(fault, 0)]
                payload = driver.q.envelope(part)[1]
                result = observation(part, body)
                if len(payload) == 256:
                    result[6] = "PAYLOAD 256 true true"
                    result[7] = "DATA "+payload[:128].hex()
                if fault == "flag":
                    result[6] = "PAYLOAD 256 false true"
                if fault == "tail":
                    result[-1] = result[-1][:-2]
            return [], []

        role = "combined-full" if full else "combined"
        verdict, marks = driver.judge({"role": role, "case": case}, step)
        return verdict, marks, writes

    def test_two_orders(self):
        plan = driver.plan([Path(__file__)], combined_delivery=True)
        first, second = plan["order"][:14], plan["order"][14:]
        self.assertEqual(plan["profile"], suite.DELIVERY)
        self.assertEqual(first, second[::-1])
        self.assertEqual(len(first), 14)
        with self.assertRaises(ValueError):
            driver.plan([Path(__file__)], combined=True, combined_delivery=True)
        schedules = set()
        for side, role, case in first:
            self.assertEqual((side, role), (0, "combined"))
            verdict, marks, events = self.simulate(case)
            self.assertEqual(verdict, "PASS", (case, marks))
            schedules.add(tuple(events))
            feedback, = [e for e in events if e[1] == 6007]
            self.assertEqual(feedback[3], int(case.endswith("-other-port")))
            if case.endswith("-clean"):
                self.assertIsNone(feedback[2])
            elif case.endswith(("-other-port", "-continue")):
                self.assertEqual(feedback[2].hex(), "585f51007131746f6b656e73d1069e")
            elif case.endswith("-report-copy"):
                self.assertEqual(feedback[2].hex(), "588852017131746f6b656e73c20110ff15")
            else:
                self.assertEqual(feedback[2][2:4], b"\x55\x00")
        self.assertEqual(len(schedules), 14)

    def test_first_reply_metadata(self):
        # A later datagram can provide a consistent MID and preview while
        # silently replacing the first accepted response header.
        for size in (2819, 4096):
            for fault in ("repaired", "end"):
                with self.subTest(size=size, fault=fault):
                    status, marks, _ = self.simulate(f"delivery-{size}-clean", fault)
                    self.assertEqual(status, "FAIL")
                    self.assertEqual(marks["reason"], "multi-set caller snapshot")

    def test_selector_and_feedback(self):
        for size in (2819, 4096):
            prefix = f"delivery-{size}-"
            for fault in ("early-upload", "old-mid", "range", "reuse", "single", "late", "obsolete"):
                self.assertEqual(self.simulate(prefix+"continue", fault)[0], "FAIL", fault)
            self.assertEqual(self.simulate(prefix+"other-port", "reset")[0], "PASS")
            self.assertEqual(self.simulate(prefix+"report-copy", "no-continue")[0], "PASS")

    def test_caller_integrity(self):
        for size in (2819, 4096):
            case = f"delivery-{size}-clean"
            for fault in ("mixed", "tail", "swapped", "early", "flag", *(f"field{i}" for i in (0, 1, 2, 4, 5))):
                self.assertEqual(self.simulate(case, fault)[0], "FAIL", fault)
            for error in ("plain-incomplete", "text-incomplete", "binary-136"):
                for fault in ("stale", "post-error", "late", *(f"field{i}" for i in range(9))):
                    self.assertEqual(self.simulate(f"delivery-{size}-{error}", fault)[0], "FAIL", fault)

    def test_full_response_schedule(self):
        plan = driver.plan([Path(__file__)], combined_full=True)
        self.assertEqual(plan["profile"], suite.FULL)
        order = plan["order"]
        self.assertEqual(len(order), 28)
        self.assertEqual(order[:14], order[:13:-1])
        with self.assertRaises(ValueError):
            driver.plan([Path(__file__)], combined_delivery=True, combined_full=True)
        controls = set()
        for side, role, case in order[:14]:
            api, name = case.split("-", 1)
            self.assertEqual((side, role), (0, "combined-full"))
            verdict, marks, events = self.simulate(case)
            self.assertEqual(verdict, "PASS", (case, marks))
            controls.add((api, name))
            self.assertEqual([t for a, t, _, _ in events if a == "short"],
                             [] if name in suite.ERRORS else [13009])
            self.assertEqual({a for a, *_ in events if a in ("take", "visit")}, {api})
            self.assertEqual([t for _, t, _, _ in events[:5]], [0, 1999, 2000, 2002, 6003])
        self.assertEqual(controls, {(a, n) for a in ("take", "visit") for n in suite.DELIVERY_PROBES})

    def test_full_response_faults(self):
        for api in ("take", "visit"):
            for fault in ("overwrite", "consumed", "short-ok", "needed", "early", "swapped",
                          "tail", "repaired", "end", "BODY", "DATA", "range", "old-mid", "corrupt",
                          "obsolete", "late", "flag", "single", "early-upload"):
                with self.subTest(api=api, fault=fault):
                    self.assertEqual(self.simulate(api+"-continue", fault)[0], "FAIL")
            for error in ("plain-incomplete", "text-incomplete", "binary-136"):
                for fault in ("stale", "post-error", "late", "field4", "field5", "DATA"):
                    self.assertEqual(self.simulate(f"{api}-{error}", fault)[0], "FAIL", fault)
            self.assertEqual(self.simulate(api+"-clean", "no-continue")[0], "PASS")
        for case in ("take-clean", "take-binary-136"):
            self.assertEqual(self.simulate(case, "COPY")[0], "FAIL")
