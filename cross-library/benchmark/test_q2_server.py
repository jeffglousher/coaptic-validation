"""Synthetic replay only. No executable, endpoint or native evidence is needed."""
from copy import deepcopy
from hashlib import sha256
import unittest

import q2_server as q

SUITE = "f"*40


def packet(data, at, port):
    return dict(at=at, port=port, size=len(data), hex=data.hex(), sha256=sha256(data).hexdigest())


def event(name, phase, n, mode, start, port):
    """A second encoder with fixed synthetic options and distinct MID spaces."""
    group = ("before","q-first","q-repeat","after").index(phase)
    mid = 0x1000 + q.PEERS.index(name)*64 + 16*group + n
    request = mid.to_bytes(2,"big")
    token = (mid ^ 0xa5a5).to_bytes(2,"big")
    use_q = phase.startswith("q-")
    command = (b"\x42\x01" + request + token + b"\xb5large"
               + (b"\xd1\x07" if use_q else b"\xc1") + bytes([16*n+2]))
    value = bytes([16*n+(10 if n<15 else 2)])
    options = b"\x42AB\x81*"
    body = bytes((i+53*(i//256))%256 for i in range(n*64, (n+1)*64))
    response = b"\x62\x45" + request + token
    if use_q and mode in ("refused","echo","ambiguous"):
        response = b"\x62\x82" + request + token
        options = b"\xc0"
        body = b"unknown critical option(s): 31"
        if mode == "echo":
            options, body = b"\xd1\x12\x02", b"Bad Option"
        if mode == "ambiguous":
            body = b"unknown critical option(s): 19"
    elif use_q and mode != "fallback":
        options += b"\xd2\x03\x04\x00\x31" + value
    else:
        options += b"\xb1" + value
    raw = response+options+b"\xff"+body
    rx = [packet(raw,start+10,port)]
    if use_q and mode == "separate":
        # Numeric overlap with a client MID is legal. Server MIDs must
        # still be distinct across both Q2 attempts.
        non = b"\x52\x45"+(mid+1).to_bytes(2,"big")+token+options+b"\xff"+body
        data = [b"\x60\x00"+request, non]
        if n%2:
            data.reverse()
        rx = [packet(raw,start+10+delta,port) for delta,raw in enumerate(data)]
    end = rx[-1]["at"]+q.QUIET+1
    return dict(phase=phase, number=n, request=command.hex(), start=start, sent=start+1, rx=rx, end=end)


def proof(mode):
    doc = dict(q.header(SUITE,True), start=100, utc="2026-12-13T00:00:00+00:00", rows=[])
    t = 101
    for i,name in enumerate(q.PEERS):
        owner = dict(driver=479,pid=500+i,birth_us=1700000000000000+t//1000,image=doc["inputs"]["hashes"][name],
                     port=49000+i,local=50100+i)
        row = dict(peer=name,start=t,ready=t+1,before=owner,after=deepcopy(owner),issue=None,
                   events=[],status=None,actual=None)
        t += 4
        for phase in q.PHASES:
            for n in range(16):
                e = event(name, phase, n, mode, t, owner["port"])
                t = e["end"]+1
                row["events"].append(e)
                if phase.startswith("q-") and mode not in ("q","separate"):
                    break
        row.update(end=t+1, rechecked=t)
        t += 3
        row["status"],row["actual"] = q.grade(row,name,owner["image"])
        doc["rows"].append(row)
    doc["end"] = t
    return doc


class Q2Server(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ok = proof("q")
        cls.separate = proof("separate")

    def reject(self, doc):
        with self.assertRaises(ValueError):
            q.verify(doc, SUITE, True)

    def test_clock_and_error_evidence(self):
        doc = deepcopy(self.ok)
        for end in ("before","after"):
            doc["rows"][0][end]["birth_us"] += 5_000_000
        self.reject(doc)
        doc = deepcopy(self.ok)
        row = doc["rows"][2]
        # Delay readiness by one ns past budget while preserving event order.
        for r in doc["rows"][2:]:
            for field in ("ready","rechecked","end"):
                r[field] += 5*q.NS
            if r is not row:
                r["start"] += 5*q.NS
                for field in ("before","after"):
                    r[field]["birth_us"] += 5_000_000
            for e in r["events"]:
                for field in ("start","sent","end"):
                    e[field] += 5*q.NS
                for p in e["rx"]:
                    p["at"] += 5*q.NS
        doc["end"] += 5*q.NS
        self.reject(doc)
        row["ready"] -= 1
        q.verify(doc,SUITE,True)
        doc = proof("refused")
        rx = doc["rows"][0]["events"][16]["rx"]
        raw = bytes.fromhex(rx[0]["hex"])[:6] + b"\xff\xff\xfe"
        rx[0] = packet(raw,rx[0]["at"],rx[0]["port"])
        self.reject(doc)

    def test_both_reply_modes_and_provenance(self):
        for doc in (self.ok,self.separate):
            raw = q.encoded(doc).encode()
            self.assertEqual(q.replay(raw,SUITE,sha256(raw).hexdigest(),True),["PASS"]*5)
            self.assertTrue(all(r["actual"]["useful_bytes"]==2048
                                and r["actual"]["transfer"]=="PASS" for r in doc["rows"]))
            with self.assertRaises(ValueError):
                q.verify(doc,SUITE)
            with self.assertRaises(ValueError):
                q.replay(raw,SUITE,"0"*64,True)
            with self.assertRaises(ValueError):
                q.verify(doc,"e"*40,True)

    def test_refusals_are_not_transfers(self):
        denied = proof("refused")
        self.assertEqual(q.verify(denied,SUITE,True),["PASS"]*5)
        for row in denied["rows"]:
            self.assertEqual(row["actual"]["useful_bytes"],0)
            self.assertEqual(row["actual"]["transfer"],
                             "NOT IMPLEMENTED" if row["peer"]=="go-coap" else "NOT TESTED")
        self.assertEqual(proof("ambiguous")["rows"][q.PEERS.index("go-coap")]["status"],"PARTIAL")
        echo = proof("echo")
        self.assertEqual(q.verify(echo,SUITE,True),["PARTIAL"]*5)
        self.assertEqual(echo["rows"][1]["actual"]["attempts"][0]["outcome"],"4.02-echo-no-size2")
        self.assertEqual(q.verify(proof("fallback"),SUITE,True),["FAIL"]*5)

    def test_changed_packet_even_with_new_digest(self):
        for pos in (0,1,2,4,6,7,10,11,13,15,16,20,31,64,73):
            with self.subTest(pos=pos):
                doc = deepcopy(self.ok)
                rx = doc["rows"][2]["events"][16]["rx"]
                v = bytearray.fromhex(rx[0]["hex"])
                v[pos] ^= 1
                rx[0] = packet(v,rx[0]["at"],rx[0]["port"])
                self.reject(doc)

    def test_identity_and_schedule(self):
        for key in ("port","at","size","hex","sha256"):
            doc = deepcopy(self.ok)
            p = doc["rows"][1]["events"][16]["rx"][0]
            p[key] = 1 if type(p[key]) is int else "00"
            self.reject(doc)
        for mode in range(5):
            doc = deepcopy(self.ok)
            row = doc["rows"][2]
            e = row["events"][16]
            if mode == 0:
                e["rx"].append(dict(e["rx"][0],at=e["rx"][0]["at"]+3))
            if mode == 1:
                e["end"] = e["sent"]+100
            if mode == 2:
                row["events"][16:18] = row["events"][17:15:-1]
            if mode == 3:
                row["after"]["pid"] += 1
            if mode == 4:
                row["events"].pop()
            self.reject(doc)

    def test_separate_requires_both_and_quiet_after_last(self):
        for mode in ("empty","non","token","missing","duplicate","quiet","mid","late","piggyback"):
            with self.subTest(mode=mode):
                doc = deepcopy(self.separate)
                events = doc["rows"][0]["events"]
                e = events[16]
                rx = e["rx"]
                if mode in ("empty","non","token","mid","piggyback"):
                    idx = int(mode != "empty")
                    v = bytearray.fromhex(rx[idx]["hex"])
                    if mode == "mid":
                        v[2:4] = bytes.fromhex(events[17]["rx"][0]["hex"])[2:4]
                    elif mode == "piggyback":
                        v[0] = 0x62
                    else:
                        v[{"empty":2,"non":0,"token":4}[mode]] ^= 1
                    rx[idx] = packet(v,rx[idx]["at"],rx[idx]["port"])
                if mode == "missing":
                    rx.pop()
                if mode == "duplicate":
                    rx.append(dict(rx[-1],at=rx[-1]["at"]+1))
                if mode == "quiet":
                    e["end"] = rx[-1]["at"]+q.QUIET-1
                if mode == "late":
                    rx[-1]["at"] = e["sent"]+q.TIMEOUT+1
                self.reject(doc)


if __name__ == "__main__":
    unittest.main()
