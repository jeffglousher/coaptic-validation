"""Model the paired profile without sockets, process launches or recorded pass fixtures."""
import copy
import gzip
from hashlib import sha256
from pathlib import Path
import tempfile
import unittest

import q1_pair as pair


def sample(case, resume=None):
    backing, api, feedback, drop = case
    row = pair.trial(0, case, "binary")
    row["start"] = clock = 10
    put = bytes(i % 251 for i in range(23553))
    reply = bytes((17+3*i+11*(i >> 10)) & 255 for i in range(11267))
    token = b"q1tokens"

    def packet(code, mid, options, body=b""):
        return pair.wire.coap_message(code, mid, token, options, body, non=True)

    def send(n, mid):
        q1 = (16*n + (14 if n < 23 else 6)).to_bytes(1 if n < 16 else 2, "big")
        return packet(3, mid, [(11, b"sink"), (19, q1), (31, b"\x0e"), (60, b"\x5c\x01"), (292, b"A")],
                      put[1024*n:1024*(n+1)])

    def response(n, mid):
        flag = bytes([16*n + (14 if n < 11 else 6)])
        return packet(68, mid, [(4, b"v1"), (12, b"*"), (14, b"%"), (28, b"\x2c\x03"), (31, flag)],
                      reply[1024*n:1024*(n+1)])

    def request(values, mid):
        return packet(3, mid, [(11, b"sink"), *((31, bytes([v])) for v in values), (292, b"A")])

    def parts(name, body):
        return [name+" "+body[i:i+4096].hex() for i in range(0, len(body), 4096)]

    c, s = row["client"], row["server"]
    for i, side in enumerate((c, s)):
        identity = [i+1, 42, 300+i]
        side.update(ports=[310+i, 320+i], worker=identity, after=identity[:], exit=0)

    def add(side, t, incoming=None, out=(), action="poll", effects=()):
        nonlocal clock
        port = side["ports"][0]
        lines = [f"RX {port} "+incoming.hex()] if incoming else []
        lines.extend(effects)
        lines.extend(f"TX {port} "+msg.hex() for msg in out)
        event = dict(cmd=[action, t], start=clock, end=clock+1, lines=lines,
                     out=[[0, msg.hex()] for msg in out])
        event["in"] = [0, incoming.hex()] if incoming else None
        side["steps"].append(event)
        clock += 2

    acks = [packet(95, 500, [(19, b"\x9e")]), packet(95, 501, [(19, b"\x01\x3e")])]
    train = [send(i, i) for i in range(24)]
    add(c, 0, out=train[:10], action="start")
    for j in range(2):
        if j:
            add(c, 1999)
            add(c, 2000, out=train[10:20])
        for i in range(10):
            add(s, 1+j*2000, train[j*10+i], [acks[j]] if i == 9 else [])
    add(c, 2002, acks[1], train[20:])
    for i in (23, 20, 22):
        add(s, 2003, train[i])
    add(s, 6002, action="count", effects=["COUNT 0"])
    loss = packet(136, 502, [(12, b"\x01\x10")], b"\x15")
    add(s, 6003, out=[loss])
    fix = send(21, 24)
    add(c, 6004, loss, [fix])
    head = [response(i, 503+i) for i in range(10)]
    add(s, 6005, fix, head, effects=["DISPATCH 1 "+backing]+parts("WRITE", put))
    for i in (0, *range(2, 10)):
        add(c, 6006, head[i])
    add(c, 6007, {"clean": None, "continue": acks[0], "report": loss}[feedback])
    add(c, 10005)
    selector = request([22], 25)
    add(c, 10006, out=[selector])
    add(c, 10006, action=api, effects=["PENDING"])
    repaired = response(1, 513)
    add(s, 10007, selector, [repaired])
    proceed = request([174], 26)
    add(c, 10008, repaired, [proceed])
    add(c, 10008, action=api, effects=["PENDING"])
    tail = [response(10, 514), response(11, 515)]
    if drop:
        add(s, 12006)
        add(s, 12007, out=tail if resume == 12007 else [])
        if resume != 12007:
            add(s, 13007, out=tail if resume == 13007 else [])
        if not resume:
            add(c, 14007)
            need = request([166, 182], 27)
            add(c, 14008, out=[need])
            add(s, 14009, need, tail)
        t = resume+1 if resume else 14010
    else:
        add(s, 10009, proceed, tail)
        t = 10010
    add(c, t, tail[0])
    add(c, t, action=api, effects=["PENDING"])
    add(c, t, tail[1])
    add(c, t, action="short", effects=["BUFFER TooSmall { required: 11267, available: 11266 } true"])
    lines = ["CODE Code(68)", "CALL "+token.hex(), "PEER true Some(NonConfirmable)", "MID Some(503)",
             "META Some(42) Some(37)", "ETAG 7631", "PAYLOAD 11267 false true"]
    add(c, t, action=api, effects=lines+parts("DATA", reply)+parts("BODY", reply)
        + (parts("COPY", reply) if api == "take" else []))
    add(c, t+4000)
    add(s, t+4000)
    add(s, t+4000, action="count", effects=["COUNT 1"])
    recovery = "forwarded" if not drop else "paced" if resume else "requested"
    row.update(end=clock, result=dict(status="PASS", delivered=11267, dispatches=1, recovery=recovery))
    return row


class Paired(unittest.TestCase):
    def check(self, row, workers=None):
        return pair.replay(row, 0, row["case"], "binary", set() if workers is None else workers, 0)

    def test_schedule(self):
        order = pair.plan(Path(__file__))["order"]
        self.assertEqual(len(order), 48)
        self.assertEqual(len(set(map(tuple, order))), 24)
        self.assertEqual(order[:24], order[:23:-1])
        for case in order[:24]:
            with self.subTest(case=case):
                self.assertEqual(self.check(sample(case)), "PASS")
        for t in (12007, 13007):
            self.assertEqual(self.check(sample(["borrowed", "visit", "continue", True], t)), "PASS")

    def test_relay_integrity(self):
        case = ["static", "take", "report", True]
        original = sample(case)
        seen = set()
        self.check(original, seen)
        with self.assertRaisesRegex(ValueError, "repeated process"):
            self.check(original, seen)
        for fault in ("clock", "role", "source", "omitted", "reordered", "dispatch", "write",
                      "forward", "report", "external", "copy", "retry", "grade", "backing", "count"):
            with self.subTest(fault=fault), self.assertRaises(ValueError):
                row = copy.deepcopy(original)
                c, s = (row[k]["steps"] for k in ("client", "server"))
                write = next(e for e in s if e["cmd"][1] == 6005)
                if fault == "clock":
                    s[0]["start"] = c[0]["start"]
                if fault == "role":
                    row["server"]["role"] = "pair-borrowed"
                if fault == "source":
                    row["server"]["binary"] = "substitute"
                if fault == "omitted":
                    s.pop()
                if fault == "reordered":
                    write["lines"][1], write["lines"][-1] = write["lines"][-1], write["lines"][1]
                if fault == "dispatch":
                    write["lines"][1] = "DISPATCH 2 static"
                if fault == "write":
                    write["lines"][3] = write["lines"][2]
                if fault == "forward":
                    s[-3]["in"] = s[-4]["in"]
                if fault == "report":
                    next(e for e in c if e["cmd"][1] == 6007)["in"] = None
                if fault == "external":
                    c[0]["out"].pop()
                if fault == "copy":
                    c[-2]["lines"][-1] += "00"
                if fault == "retry":
                    c[-3]["lines"][0] += "!"
                if fault == "grade":
                    row["result"]["dispatches"] = True
                if fault == "backing":
                    write["lines"][1] = "DISPATCH 1 borrowed"
                if fault == "count":
                    s[-1]["lines"] = ["COUNT 2"]
                self.check(row)

    def test_service_failure(self):
        row = sample(["borrowed", "visit", "clean", False])
        row["server"]["steps"][-1]["lines"] = ["COUNT 2"]
        row["result"] = dict(status="FAIL", reason="server count at 14010")
        self.assertEqual(self.check(row), "FAIL")
        row["result"] = dict(status="INCOMPLETE", error="masked")
        with self.assertRaises(ValueError):
            self.check(row)

    def test_archive(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)/"trial.gz"
            for data in (b'{"a":1,"a":2}\n', b" "*(pair.LIMIT+1)):
                raw = gzip.compress(data)
                path.write_bytes(raw)
                with self.assertRaises(ValueError):
                    pair.read_trial(path, sha256(raw).hexdigest())
