"""Synthetic ACK evidence. No peers, hardware, network sockets or keys required."""
from copy import deepcopy
import json
import unittest
from unittest.mock import Mock, patch

import ack_recheck as a

p = a.provider
MS = 1_000_000
SUITE = "e" * 40
CANDIDATE = dict(core="c"*40, build="d"*64, executable="f"*64)


def clean(index, arm, start, image):
    ports = [47001, 47002, 47003]
    events = []
    for n in range(1, 7):
        exchange = 100 * index + (n + 1)//2
        wire = p.wire(n, exchange, f"{exchange:016x}", ports)
        digest = p.digest(bytes((index, n)))
        events.append(dict(number=n, wire=wire, size=wire["size"], xor_last=0,
                           input_sha256=digest, output_sha256=digest,
                           seen_ns=2*n*MS, sent_ns=(2*n+1)*MS))
    control = dict(transport="udp", initiator=p.RUST, responder=p.GO, fault=0,
                   ports=ports, events=events, issue=None, status="PASS",
                   elapsed_ns=14*MS, work=p.expected(*a.CONTROL, events))
    return dict(arm=arm, mode="clean", start=start, end=start+15*MS, image=image, control=control)


def datagrams(index):
    # Syntactically valid fixture shapes only. Neither represents live cryptography.
    exchange = index.to_bytes(2, "big") + bytes([index])*8
    first = b"\x48\x02"+exchange+p.OPTIONS[0]+b"\x03\x02\x58\x20"+bytes([index])*32+b"\0"
    ack = b"\x68\x44"+exchange+b"\xff\x58\x2b"+bytes([index])*43
    return first, ack


def sample(index, arm, mode, start, image):
    def at(ms):
        return start+ms*MS

    first, ack = datagrams(index)
    request = a.mapping.packet(first, "coaptic", at(10))
    packets = [request, a.mapping.packet(ack, "aiocoap", at(15))]
    if mode == "held" or arm == "before":
        packets.append(dict(request, at=at(2360)))
    release = 2361 if mode == "held" else 16
    sent = release+1

    def probe(offset, command="stats"):
        return dict(command=command, start=at(sent+offset), at=at(sent+offset+1),
                    result=dict(a.STOPS))

    return dict(arm=arm, mode=mode, start=start, spawn=at(2), ready=at(7),
                owner=dict(pid=1000+index, birth_us=1_800_000_000_000_000+index, image=image),
                packets=packets, forward=at(12), release=at(release), sent=at(sent),
                drained=at(sent+3501), stats=[probe(2), probe(2550), probe(3502), probe(3506, "stop")],
                rechecked=at(sent+3504), exit=0, applications=0, session_at=None,
                issue=None, end=at(sent+3510))


def fixture():
    doc = a.header(SUITE, True, CANDIDATE)
    rows = doc["rows"] = []
    for i, (arm, mode) in enumerate(a.ORDER, 1):
        image = doc["images"][arm]["executable"]
        start = i*10*a.NS
        rows.append(clean(i, arm, start, image) if mode == "clean"
                    else sample(i, arm, mode, start, image))
    doc["grade"] = a.evaluate(doc)
    return doc


def verify(doc):
    return a.verify(doc, SUITE, candidate=CANDIDATE, diagnostic=True)


class AckReplay(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.proof = fixture()

    def test_replay_bound_to_source_and_external_digest(self):
        raw = json.dumps(self.proof, sort_keys=True).encode("ascii")
        grade = a.replay(raw, SUITE, p.digest(raw), candidate=CANDIDATE, diagnostic=True)
        self.assertEqual(grade["results"], ["PASS"]*4 + ["FAIL", "PASS", "PASS", "FAIL"])
        self.assertEqual(grade["status"], "PASS")
        self.assertTrue(grade["repair_demonstrated"])
        self.assertIs(grade["mapping_credit"], False)
        for sha, suite, candidate, diagnostic in [
            ("1"*64, SUITE, CANDIDATE, True),
            (p.digest(raw), "5"*40, CANDIDATE, True),
            (p.digest(raw), SUITE, dict(CANDIDATE, core="1"*40), True),
            (p.digest(raw), SUITE, CANDIDATE, False),
        ]:
            with self.subTest(sha=sha, suite=suite, candidate=candidate, diagnostic=diagnostic):
                with self.assertRaises(ValueError):
                    a.replay(raw, suite, sha, candidate=candidate, diagnostic=diagnostic)

    def test_do_not_credit_a_different_trial(self):
        for mutation in (
            lambda d: d["rows"].reverse(),
            lambda d: d["rows"].pop(),
            lambda d: d["rows"][6].update(owner=d["rows"][5]["owner"]),
            lambda d: d["rows"][5]["owner"].update(image=d["images"]["before"]["executable"]),
            lambda d: d["rows"][2].update(packets=d["rows"][2]["packets"][:2]),
            lambda d: d["rows"][0]["control"]["work"]["stats"].update(response_count=True),
            lambda d: d["rows"][1]["control"]["work"]["applications"].clear(),
            lambda d: d["rows"][0]["control"]["events"][1]["wire"].update(mid=666),
            lambda d: d["rows"][0]["control"]["events"][0].update(
                input_sha256=p.digest(b""), output_sha256=p.digest(b"")),
            lambda d: d["grade"].update(mapping_credit=True),
            lambda d: d["policy"].update(hold_ns=1),
            lambda d: d["reference"].update(status={}),
        ):
            with self.subTest(line=mutation.__code__.co_firstlineno):
                forged = deepcopy(self.proof)
                mutation(forged)
                with self.assertRaises(ValueError):
                    verify(forged)

    def test_metadata_timestamp_and_commitment_rejections(self):
        for mutation in (
            lambda r: r.update(drained=r["sent"]+a.HOLD-1),
            lambda r: r.update(rechecked=r["stats"][-1]["at"]),
            lambda r: r["stats"].pop(1),
            lambda r: r["stats"][1].update(start=r["sent"]-1),
            lambda r: r["stats"][2].update(at=r["end"]),
            lambda r: r["stats"][-1].update(command="stats"),
            lambda r: r["owner"].update(pid=True),
            lambda r: r["packets"][1].update(exchange=p.digest(b"other")),
            lambda r: r["packets"][1].update(mid_sha256=p.digest(b"other")),
            lambda r: r["packets"][1].update(options=[12], format=64),
            lambda r: r["packets"][1].update(sha256=p.digest(b"")),
            lambda r: r["packets"][0].update(sha256=p.digest(b"")),
            lambda r: [v.update(mid_sha256=p.digest(b"")) for v in r["packets"]],
            lambda r: [v.update(exchange=p.digest(b"")) for v in r["packets"]],
            lambda r: r["packets"][0].update(tkl=7),
            lambda r: r["packets"][0].update(method3_suite2=False),
            lambda r: r["packets"][0].update(kind=False),
            lambda r: r["packets"][0].update(path=False),
            lambda r: r["packets"][1].update(at=r["sent"]),
            lambda r: r["packets"][1].update(code=69),
        ):
            with self.subTest(line=mutation.__code__.co_firstlineno):
                forged = deepcopy(self.proof)
                mutation(forged["rows"][5])
                with self.assertRaises(ValueError):
                    verify(forged)

    def test_control_liveness_and_adverse_observations(self):
        for index, mutation in (
            (2, lambda r: r["packets"][2].update(at=r["packets"][0]["at"]+MS)),
            (3, lambda r: r["stats"][0]["result"].update(complete=True)),
            (5, lambda r: r["stats"][1].update(at=r["stats"][1]["start"]+300*MS)),
            (5, lambda r: r["stats"][1].update(start=r["sent"]+100*MS, at=r["sent"]+101*MS)),
            (5, lambda r: r.update(applications=1)),
            (5, lambda r: r["stats"][1]["result"].update(handled_count=1)),
            (6, lambda r: r.update(exit=1)),
            (6, lambda r: r.update(issue="shutdown")),
            (6, lambda r: r.update(session_at=r["stats"][0]["start"]+1)),
            (6, lambda r: r["packets"].append(dict(r["packets"][0], at=r["sent"]+2200*MS))),
        ):
            with self.subTest(index=index, line=mutation.__code__.co_firstlineno):
                changed = deepcopy(self.proof)
                mutation(changed["rows"][index])
                with self.assertRaises(ValueError):
                    verify(changed)
                try:
                    value = a.evaluate(changed)
                except ValueError:
                    continue
                self.assertNotEqual(value["status"], "PASS")
                self.assertFalse(value["repair_demonstrated"])

    def test_old_failure_must_actually_be_the_retry(self):
        for mutation in (
            lambda r: r.update(session_at=r["stats"][0]["start"]+1),
            lambda r: r.update(applications=1),
            lambda r: r["stats"][0]["result"].update(response_count=1),
            lambda r: r.update(issue="shutdown"),
            lambda r: r["packets"][2].update(at=r["packets"][1]["at"]+100*MS),
        ):
            with self.subTest(line=mutation.__code__.co_firstlineno):
                changed = deepcopy(self.proof)
                mutation(changed["rows"][4])
                with self.assertRaises(ValueError):
                    verify(changed)
                try:
                    grade = a.evaluate(changed)
                except ValueError:
                    continue
                self.assertFalse(grade["original_repeated"])
                self.assertFalse(grade["repair_demonstrated"])


class AckQueue(unittest.IsolatedAsyncioTestCase):
    async def test_queued_datagram_consumed_before_scheduling_any_other_read(self):
        sock, row = Mock(), dict(packets=[])
        rust, python = ("127.0.0.1", 48001), ("127.0.0.1", 48002)
        raw = datagrams(3)[0]
        sock.recvfrom.return_value = (raw, rust)
        # Never race an in-flight receive against cancellation at the deadline.
        with patch.object(a.asyncio, "wait_for", side_effect=AssertionError("cancellable read")):
            observed = await a.incoming(sock, rust, python, row, a.clock()+a.NS)
        self.assertEqual(observed, (raw, rust))
        self.assertEqual(len(row["packets"]), 1)
        self.assertEqual(row["packets"][0]["sha256"], p.digest(raw))
        sock.recvfrom.assert_called_once_with(2049)


if __name__ == "__main__":
    unittest.main()
