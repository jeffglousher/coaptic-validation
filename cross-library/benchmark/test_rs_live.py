"""Offline coap-rs live observer tests. No socket, endpoint or private keys needed."""
import asyncio
from hashlib import sha256
import json
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, patch

import rs_live as live


R, C = live.RUST, live.C
ADDRESS = ("127.0.0.1", 22111)
POST = b"\xbb.well-known\x05edhoc\x11\x41\xff"
ACK = b"\xc1\x40\xff"
BODIES = (b"\x03\x02\x58\x20" + bytes(range(32)) + b"\x00",
          b"\x58\x2b" + bytes(range(43)),
          b"\x52" + bytes(range(18)), b"\x48" + bytes(range(8)))


def wire(number, mid, token=b"", *, cr=b"\x37", code=None, body=None):
    post = number in (1, 3)
    if code is None:
        code = 2 if post else 68
    if body is None:
        body = BODIES[number - 1]
    prefix = (b"\xf5" if number == 1 else cr) if post else b""
    return (bytes([(0x40 if post else 0x60) | len(token), code]) + mid.to_bytes(2, "big")
            + token + (POST if post else ACK) + prefix + body)


def fixture(initiator=R, mid=4):
    row = dict(initiator=initiator, ci="00", cr="37", events=[], fault="clean")
    for n in (1, 2):
        event, _, _ = live.inspect_datagram(row, n, wire(n, mid, b"" if initiator == R else b"abcdefgh"), n)
        row["events"].append(event)
    return row


class Wire(unittest.TestCase):
    def test_successive_request_mid_including_wrap_for_both_adapters(self):
        # An adapter policy, not a general CoAP requirement.
        for initiator, token in ((R, b""), (C, b"ABCDEFGH")):
            for mid in (0, 11, 65535):
                row = fixture(initiator, mid)
                for delta in (2, 0, -1):
                    with self.subTest(initiator=initiator, mid=mid, delta=delta):
                        packet = wire(3, (mid+delta) % 65536, token)
                        with self.assertRaises(ValueError):
                            live.inspect_datagram(row, 3, packet, 3)
                packet = wire(3, (mid+1) % 65536, token)
                event, body, _ = live.inspect_datagram(row, 3, packet, 3)
                self.assertEqual(event["mid"], (mid+1) % 65536)
                self.assertEqual(body, BODIES[2])

    def test_crossed_ack_wrong_cid_token_and_metadata(self):
        row = fixture(C)
        valid = wire(3, 5, b"ABCDEFGH")
        for invalid in (wire(3, 5, b"abcdefgh"), wire(3, 5, b"ABCDEFGH", cr=b"\x00"),
                        valid.replace(POST, POST[:-3] + b"\xff"),
                        valid.replace(POST, POST[:-2] + b"\x40\xff"),
                        valid[:-1], valid+b"\x00", valid.replace(b"edhoc", b"other")):
            with self.assertRaises(ValueError):
                live.inspect_datagram(row, 3, invalid, 3)
        row["events"].append(live.inspect_datagram(row, 3, valid, 3)[0])
        for bad in (wire(4, 4, b"ABCDEFGH"), wire(4, 5, b"abcdefgh"), wire(4, 5),
                    wire(4, 5, b"ABCDEFGH", code=128, body=b"\x03\xf4"),
                    wire(4, 5, b"ABCDEFGH", code=68, body=b"\x03\xf5")):
            with self.assertRaises(ValueError):
                live.inspect_datagram(row, 4, bad, 4)
        for error, body in (("credential", b"\x03\xf5"),
                            ("authentication", b"\x01\x78\x22EDHOC error: MacVerificationFailed")):
            fourth = wire(4, 5, b"ABCDEFGH", code=128, body=body)
            event, _, _ = live.inspect_datagram(row, 4, fourth, 4)
            self.assertEqual(event["error"], error)
            self.assertEqual(event["body_sha256"], sha256(body).hexdigest())

    def test_native_receipt_cannot_supply_observer_fields_or_wrong_role(self):
        row = fixture()
        record = dict(complete=True, method=3, suite=2, message4=True, sender_id="37", recipient_id="00",
                      master_secret_sha256=sha256(b"x"*16).hexdigest(),
                      master_salt_sha256=sha256(b"y"*8).hexdigest())
        public, _ = live.rust_session(record.copy(), row)
        for key in ("master_secret_sha256", "master_salt_sha256"):
            self.assertNotIn(key, public)
            self.assertNotIn(record[key], json.dumps(public))
        for mutation in (dict(complete=1), dict(message4=1), dict(secret_equal=True),
                         dict(sender_id="00", recipient_id="37"),
                         dict(master_secret_sha256=sha256(bytes(16)).hexdigest()),
                         dict(master_salt_sha256=sha256(bytes(8)).hexdigest()),
                         dict(master_salt_sha256=record["master_secret_sha256"])):
            with self.assertRaises(ValueError):
                live.rust_session(dict(record, **mutation), row)
        for invalid in ("18", "1f", "38", "40", "20ff", "2F", "00"):
            with self.assertRaises(ValueError):
                live.peer_ids(dict(row, cr=invalid), R)


class Queue:
    """A simulated UDP queue shared by immediate and delayed completion paths."""
    def __init__(self, *packets):
        self.packets = list(packets)

    def recvfrom(self, size):
        if not self.packets:
            raise BlockingIOError
        data, source = self.packets.pop(0)
        return data[:size], source


class Exit(unittest.IsolatedAsyncioTestCase):
    async def test_child_exit_does_not_hide_a_racing_third_message(self):
        # Recreate IOCP handing bytes to the pending receive just as process
        # exit wakes the waiter. Cancelling its coroutine can lose the bytes.
        row = fixture()
        sock = Queue((wire(3, 5), ADDRESS))
        loop = asyncio.get_running_loop()
        pending = loop.create_future()

        async def outstanding(source, size):
            return await pending

        def delivered():
            if not pending.done():
                pending.set_result(sock.recvfrom(1281))

        async def exited():
            loop.call_soon(loop.call_soon, delivered)
            return 1

        child = SimpleNamespace(returncode=1, wait=exited)
        with patch.object(loop, "sock_recvfrom", outstanding):
            result = await live.third_or_exit(row, sock, ADDRESS, child)
        self.assertEqual(len(sock.packets), 0)
        self.assertIsNotNone(result, "a queued M3 was consumed and lost on child exit")
        self.assertEqual(result[0], BODIES[2])
        self.assertEqual([e["number"] for e in row["events"]], [1, 2, 3])
        self.assertEqual(row["events"][-1]["sender"], R)
        self.assertEqual(row["events"][-1]["recipient"], C)

    async def test_exit_without_packet_and_late_extra_datagram(self):
        row, sock = fixture(), Queue()
        child = SimpleNamespace(returncode=1)
        self.assertIsNone(await live.third_or_exit(row, sock, ADDRESS, child))
        sock.packets.append((wire(3, 5), ADDRESS))
        with self.assertRaises(ValueError):
            live.empty_socket(sock)

    async def test_unexpected_traffic_during_exit_is_not_a_refusal(self):
        for packet in ((wire(3, 5), ("127.0.0.1", 22112)), (wire(3, 6), ADDRESS),
                       (b"z"*1281, ADDRESS), (b"", ADDRESS)):
            with self.assertRaises(ValueError):
                await live.third_or_exit(fixture(), Queue(packet), ADDRESS, SimpleNamespace(returncode=1))

    async def test_explicit_refusal_needs_correct_exit_and_no_session_output(self):
        def stream(data):
            pipe = asyncio.StreamReader()
            pipe.feed_data(data)
            pipe.feed_eof()
            return pipe

        for code, out, err in ((1, b"", b""), (0, b"", b"ERROR credential\n"),
                               (1, b'{"complete":true}\n', b"ERROR authentication\n"),
                               (1, b"", b"ERROR credential\nunexpected\n"),
                               (1, b"", b"ERROR timeout\n"), (1, b"", b"input-eof failed: -1\n"),
                               (1, b"", b"ERROR credential\n")):
            proc = SimpleNamespace(wait=AsyncMock(return_value=code), stdout=stream(out), stderr=stream(err))
            work = dict(exits={})
            if code == 1 and not out and err == b"ERROR credential\n":
                await live.finish(work, {R:proc}, R, refused=True)
                self.assertEqual(work["exits"][R]["error"], "credential")
            else:
                with self.assertRaises(ValueError):
                    await live.finish(work, {R:proc}, R, refused=True)
                self.assertEqual(work["exits"], {})


if __name__ == "__main__":
    unittest.main()
