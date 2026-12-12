"""Public RFC 8613 C.1 fixture ciphertexts with synthetic loopback identities and clocks."""
import unittest
from unittest.mock import patch

import replay_effects as r


class NativeTag(unittest.TestCase):
    def test_variable_width_counter(self):
        for width in range(5):
            r.process_audit.check_native_tag(bytes([1])*width)
        for invalid in (bytes([0]),bytes([0,1]),bytes([1])*5,None):
            with self.assertRaises(AssertionError):
                r.process_audit.check_native_tag(invalid)


# Inner operations and receipts are authenticated independently of this table.
# Only the outer request, reply, and the client-visible code/body are supplied.
PAIRS = {
    "baseline": ("420250cf629d920900ffae8e3d1a648259f3ccce00f71c2a41d48e",
                 "624450cf629d90ff18c28c631d7a684c5317e2", 69, b"0"),
    "accepted": ("42022ef93651920902ff8d492e60d7790f1d0f6df4d2be677d9923",
                 "62442ef9365190ff735d934bff3d3f63ee", 68, b""),
    "initial_read": ("420291ca56a9920903ff7ddbf433e8deed6af890c4cd7f8fa0bd7c",
                     "624491ca56a990ff2b8f8dadf0ccf8621027ef", 69, b"1"),
    "duplicate_read": ("420248df7d55920904ff162c14f236f11c7850c13144dbca7bf934",
                       "624448df7d5590fff34195bec1456faf328895", 69, b"1"),
    "replay_read": ("4202307f84a5920905ff60f047f96050211d097a35f31b4880b1b2",
                    "6244307f84a590ffd0a2c32746f7af9dde773c", 69, b"1"),
    "fresh": ("4202a54fa539920906ffeab6df370657e98d16cd13dfdfa82f55fb",
              "6244a54fa53990ffacee01f256c2c1fafe", 68, b""),
    "final": ("42020eaf8dc3920907ff84659e61e0abaef6e9e49066fa0206c280",
              "62440eaf8dc390ff9f9b4ee9173729e17c0e1e", 69, b"2"),
}
REPLAY = "42026ef9b651920902ff8d492e60d7790f1d0f6df4d2be677d9923"
DIRECTION = "aiocoap->coaptic"


def sample(replay_reply=None):
    row = dict(alive=True, packets=[0, 0], steps={},
               server=dict(schema="coaptic-peer/2", event="ready", port=21000,
                           transport="oscore", peer="coaptic", stack="coaptic OSCORE"))
    for i, name in enumerate(r.STEPS, 1):
        start = i * 1_000_000_000
        lane = int(name in ("replay", "replay_read", "fresh", "final"))
        client, server, front, back = (["127.0.0.1", 21000 + n] for n in (10 + i, 0, 1 + 2*lane, 2 + 2*lane))
        if name in PAIRS:
            request, reply, code, body = PAIRS[name]
            result = dict(event="response", code=code, payload_hex=body.hex(), elapsed_ns=30)
        else:
            request, reply = PAIRS["accepted"][:2] if name == "duplicate" else (REPLAY, replay_reply)
            result = dict(start_ns=start+1, end_ns=start+500_000_011, sent=len(request)//2,
                          received=[reply] if reply else [])
        trace = [dict(direction="request", action="forward", source=client, destination=server,
                      relay=back, hex=request, forwarded_hex=request, time_ns=start+10)]
        if reply:
            trace.append(dict(direction="response", action="forward", source=server, destination=client,
                              relay=front, hex=reply, forwarded_hex=reply, time_ns=start+20))
        row["packets"][lane] += len(trace)
        row["steps"][name] = dict(result=result, trace=trace, start_ns=start, end_ns=start+600_000_000)
    return row


def replace(step, index, raw):
    step["trace"][index].update(hex=raw, forwarded_hex=raw)


class ReplayEffectsTests(unittest.TestCase):
    def test_cached_reply_is_not_an_extra_effect(self):
        for reply, expected in ((None, "silent"), ("62816ef9b651d001", "4.01")):
            result = r.grade(DIRECTION, sample(reply))
            self.assertEqual(result["counters"], [0, 1, 1, 1, 2])
            self.assertEqual(result["duplicate"], "identical protected response")
            self.assertEqual(result["replay"], expected)

    def test_changed_envelope_cannot_return_a_cached_success(self):
        for reply in (PAIRS["accepted"][1], "62446ef9b65190ff735d934bff3d3f63ee",
                      "62812ef93651", "62806ef9b651"):
            with self.subTest(reply=reply), self.assertRaises(ValueError):
                r.grade(DIRECTION, sample(reply))

    def test_partial_replay_and_forged_receipts(self):
        for name, index, raw in (
            ("replay", 0, PAIRS["accepted"][0]),  # unchanged envelope
            ("duplicate", 0, REPLAY),             # changed envelope
            ("replay", 0, REPLAY[:-2] + "00"),   # damaged ciphertext
            ("fresh", 0, PAIRS["accepted"][0]),   # stale sequence for fresh work
            ("duplicate_read", 1, PAIRS["initial_read"][1]),
            ("replay_read", 1, "6244307f84a590ff2b8f8dadf0ccf8621027ef"),  # rebound stale body
            ("final", 1, PAIRS["final"][1][:-2] + "00"),
        ):
            row = sample()
            replace(row["steps"][name], index, raw)
            with self.subTest(name=name, raw=raw), self.assertRaises((ValueError, AssertionError)):
                r.grade(DIRECTION, row)

    def test_reachability_and_deadline_controls(self):
        for mutate in (
            lambda s: s.pop("duplicate_read"),
            lambda s: s["replay"]["trace"][0].update(relay=["127.0.0.1", 21002]),
            lambda s: s["duplicate"]["trace"][0].update(relay=["127.0.0.1", 21004]),
            lambda s: s["replay"]["trace"][0].update(action="drop"),
            lambda s: s["replay"]["result"].update(end_ns=6_500_000_000),  # one ns early
            lambda s: s["replay_read"]["result"].update(payload_hex="32"),
            lambda s: s["accepted"]["trace"][0].update(forwarded_hex="00"),
            lambda s: s["final"]["result"].update(payload_hex="31"),
        ):
            row = sample()
            mutate(row["steps"])
            with self.subTest(mutate=mutate), self.assertRaises((ValueError, AssertionError)):
                r.grade(DIRECTION, row)

    def test_short_socket_timeout_rechecks_deadline(self):
        class Relay:
            number = 21111

        with patch.object(r.socket, "socket") as factory, patch.object(r.time, "monotonic_ns",
                side_effect=[0, 1, 519_900_000, 520_000_000, 520_100_000]):
            sock = factory.return_value.__enter__.return_value
            sock.recvfrom.side_effect = TimeoutError
            result = r.probe(Relay(), bytes.fromhex(PAIRS["accepted"][0]), True)
            self.assertEqual(sock.recvfrom.call_count, 2)
            self.assertGreaterEqual(result["end_ns"] - result["start_ns"], 500_000_000)


if __name__ == "__main__":
    unittest.main()
