"""Offline tests of Block1 response grading. No binary launches."""
from copy import deepcopy
import json
from pathlib import Path
import struct
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import direct_post as post
import wire

from block1_server import grade, schedule, LIMIT_NS
from wire import Mismatch


def ideal(mode):
    events = []
    for i, (raw, code, counts, block) in enumerate(schedule(mode)):
        n = raw[0] & 15
        ack = bytes([0x60+n, code]) + raw[2:4+n]
        if counts:
            ack += b"\xff" + counts
        elif code == 95:
            ack += b"\xd1\x0e" + bytes([block])
        events.append(dict(start=i * 3_000_000_000, sent=raw.hex(), timeout=False,
                           replies=[dict(ns=900, data=ack.hex())], elapsed=1000, ack=None))
    return events


def post_history(*, length=3000, omit=False, resend=False, atomic=True, width=0):
    client = bytes((127, 0, 0, 1, 14, 1))
    server = bytes((127, 0, 0, 1, 14, 2))
    body = bytes(i % 251 for i in range(length))
    calls = [dict(path="large-post", body=list(body[:2000]), continuation=None)]
    path = b"\xbalarge-post" + bytes([16 + width]) + bytes(width)
    frames = []

    def exchange(number, options, payload, code, response, reply):
        mid = number.to_bytes(2, "big")

        def message(kind, method, extra, part):
            return wire.header(kind, method, mid, b"t") + extra + (b"\xff" + part if part else b"")

        frames.append((client, server, message(0, 2, options, payload)))
        frames.append((server, client, message(2, code, response, reply)))

    size = b"\xd2\x14\x07\xd0"
    exchange(1, path + b"\xd1\x02\x0e" + size, body[:1024], 95,
             b"\xd1\x0e" + bytes([14 if atomic else 6]), b"")
    exchange(2, path + b"\xd1\x02\x16" + size, body[1024:2000], 68, b"\xc0\xb1\x0e\x41\x16", body[:1024])
    for i in range(1, 2 if length == 2000 else 3):
        b = i * 16 + 6
        content = body[i*1024:(i+1)*1024]
        post = body[1024:2000] if resend else b""
        extra = b"" if omit else b"\xd2\x18\x07\xd0"
        exchange(2+i, path + bytes([177, b]) + extra, post, 68,
                 bytes([192, 177, b | (8 if len(content) == 1024 else 0)]), content)
        calls.append(dict(path="large-post", body=list(post), continuation=i))
    return frames, calls


class DirectPost(unittest.TestCase):
    def test_complete_or_cached_profiles(self):
        for length in (2000, 3000):
            for width in (0, 1, 2):
                frames, calls = post_history(length=length, width=width)
                for reported in (calls, calls[:1]):
                    result = post.transfer(frames, length, reported)
                    self.assertEqual(result["issues"], [])
                    self.assertEqual(result["format_widths"][0], width)
                    self.assertEqual([r["more"] for r in result["retrievals"]],
                                     [False] if length == 2000 else [True, False])

    def test_separate_fixture_failures_and_each_retrieval(self):
        for options, issues in [({"omit": True}, ["size1"]), ({"resend": True}, ["reposted"]),
                                ({"atomic": False}, ["continue_m"]),
                                ({"omit": True, "resend": True, "atomic": False},
                                 ["continue_m", "size1", "reposted"])]:
            frames, calls = post_history(**options)
            result = post.transfer(frames, 3000, calls)
            self.assertEqual(result["issues"], issues)
            for r in result["retrievals"]:
                self.assertEqual(r["posted"], 976 if options.get("resend") else 0)
                self.assertEqual(r["size1"], not options.get("omit"))

    def test_unrelated_post_and_get_are_rejected(self):
        frames, _ = post_history()
        with self.assertRaises(wire.Mismatch):
            wire.decode(frames[0][2])
        with self.assertRaises(wire.Mismatch):
            post.decode_upload(wire.request("test"), 2)
        for code in ("40020001d10e07", "40020001d10a0e", "40020001d10e060106",
                     "60020001", "40020001d40e01020304", "49020001", "40020001ff",
                     "40020001d20e01", "40020001f0", "40020001d10a07"):
            with self.assertRaises(wire.Mismatch):
                post.decode_upload(bytes.fromhex(code), 2)

    def test_body_identity_and_response_position(self):
        frames, calls = post_history()
        for i in range(len(frames)):
            src, dst, payload = frames[i]
            for j in (2, 4, len(payload)-1):
                altered = bytearray(payload)
                altered[j] ^= 1
                faulty = frames.copy()
                faulty[i] = src, dst, bytes(altered)
                with self.subTest(i=i, j=j), self.assertRaises((ValueError, wire.Mismatch)):
                    post.transfer(faulty, 3000, calls)

    def test_reject_extra_and_missing_datagrams_and_wrong_direction(self):
        frames, calls = post_history()
        for wrong in [frames[:-1], frames + frames[:2], frames[-2:] + frames[:-2],
                      [(frames[0][1], frames[0][0], frames[0][2])] + frames[1:]]:
            with self.assertRaises(ValueError):
                post.transfer(wrong, 3000, calls)

    def test_pinned_extended_batch(self):
        from test_observe_block_replay import record

        with TemporaryDirectory() as tmp:
            folder = Path(tmp)
            name = "intermediate-forward"
            root = folder / name
            root.mkdir()

            def save(path, value):
                raw = value if isinstance(value, bytes) else json.dumps(value).encode()
                path.write_bytes(raw)
                return post.digest(raw)

            def trace(port, microsecond):
                frames, _ = post_history(omit=True)
                return post.PCAP + b"".join(
                    struct.pack("<II", 1, microsecond) + record(f[2], i % 2, port)[8:]
                    for i, f in enumerate(frames)
                )

            rows, files = [], {}
            for td in post.EXTENDED:
                for client, server in post.PAIRS:
                    _, calls = post_history(omit=True)
                    capture = trace(31000 + len(rows), 10 * len(rows))
                    filename = f"{td}-{client}-{server}.pcap"
                    files[filename] = save(root / filename, capture)
                    rows.append(dict(id=td, client=client, server=server, status="FAIL",
                                     dropped_request=None, handler_calls=calls))
            result = dict(schema="direct-matrix/3", order="forward", profile="intermediate-retrieval",
                          block_response_bytes=3000, rows=rows)
            receipt = dict(image="interop", sha256="b" * 64, rc=101, start=10**9, end=2 * 10**9,
                           log=save(folder / (name + ".log"), b"log"), files=files,
                           args=["td_coap_retrievals", "--exact", "--ignored", "--test-threads=1", "--nocapture"])

            def replay(seen, previous_end=0):
                files["results.json"] = save(root / "results.json", result)
                pin = save(folder / (name + ".json"), receipt)
                return post.batch(folder, pin, "forward", True, "b" * 64, seen, previous_end)

            seen = set()
            found, end = replay(seen)
            self.assertEqual([r["issues"] for r in found], [["size1"]] * 4)
            with self.assertRaisesRegex(ValueError, "overlapping"):
                replay(set(), end)
            first, second = list(files)[4:6]
            # Refresh every digest after swapping otherwise compatible positions.
            files[first] = save(root / first, trace(31005, 50))
            files[second] = save(root / second, trace(31004, 40))
            with self.assertRaisesRegex(ValueError, "packet clock"):
                replay(set())
            files[first] = save(root / first, trace(31004, 40))
            files[second] = save(root / second, trace(31005, 50))
            # A copy with a different timestamp still repeats the same exchange.
            files[first] = save(root / first, trace(31004, 41))
            with self.assertRaisesRegex(ValueError, "duplicate"):
                replay(seen)
            rows[-1]["status"] = "PASS"
            with self.assertRaisesRegex(ValueError, "disagrees"):
                replay(set())
            rows.reverse()
            with self.assertRaisesRegex(ValueError, "changed position"):
                replay(set())
            (root / filename).unlink()
            with self.assertRaisesRegex(ValueError, "inventory"):
                replay(set())

    def test_packet_order_and_run_bounds_survive_time_rounding(self):
        frames, _ = post_history()

        def check(times, earliest_us=0):
            # Isolate the time check from the framing tests in observe_block_replay.
            raw = post.PCAP + b"".join(struct.pack("<IIII", 1, us, 0, 0) for us in times)
            with patch.object(post, "packets", return_value=frames[:len(times)]):
                return post.packet_train(raw, 1_000_001_900, 1_000_005_000, earliest_us)[0]
        self.assertEqual(check([1, 1, 5]), frames[:3])
        self.assertEqual(check([5], 1_000_005), frames[:1])
        for times in ([3, 2], [0, 2], [2, 6]):
            with self.assertRaisesRegex(ValueError, "packet clock"):
                check(times)

    def test_ordered_subset_of_handler_calls(self):
        frames, calls = post_history()
        for i in (1, 2):
            result = post.transfer(frames, 3000, [calls[0], calls[i]])
            self.assertEqual([r["number"] for r in result["retrievals"] if r["dispatched"]], [i])
        for wrong in ([calls[0], calls[2], calls[1]], [calls[0], calls[1], calls[1]]):
            with self.assertRaises(ValueError):
                post.transfer(frames, 3000, wrong)

    def test_literal_encoding_change_is_distinct_from_integer_value(self):
        frames, calls = post_history()
        frames[4] = post_history(width=2)[0][4]
        result = post.transfer(frames, 3000, calls)
        self.assertEqual(result["issues"], ["encoding"])
        self.assertEqual(result["format_widths"].count(2), 1)

    def test_handler_bodies_and_continuations_are_evidence(self):
        frames, calls = post_history(resend=True)
        for wrong in [[], [calls[0], None], calls[::-1], calls + calls[:1],
                      [dict(calls[0], body=[]), *calls[1:]], calls[:2] + [dict(calls[2], continuation=True)]]:
            with self.assertRaisesRegex(ValueError, "handler"):
                post.transfer(frames, 3000, wrong)


def get_history(size, length, *, late=False):
    client, server = b"\x7f\0\0\1\x44\xfe", b"\x7f\0\0\1\x44\xff"
    frames = []
    body = bytes(i % 251 for i in range(length))
    exponent = {16: 0, 64: 2, 1024: 6}[size]
    for i, offset in enumerate(range(0, length, size)):
        mid = (i + 1).to_bytes(2, "big")
        opt = b"" if late and i == 0 else wire.block2_option(i, False, exponent, 11)
        q = wire.request("large", mid=mid, extra_options=opt)
        response = b"\xc0" + wire.block2_option(i, offset + size < length, exponent, 12)
        a = wire.response(wire.ACK, 69, mid, wire.REQUEST_TOKEN, body[offset:offset+size], response)
        frames.extend([(client, server, q), (server, client, a)])
    return frames


def upload_history(create=False, atomic=True):
    frames, calls = post_history(length=2000, atomic=atomic)
    method, path = (2, b"large-create") if create else (3, b"large-update")
    for i in (0, 2):
        src, dst, data = frames[i]
        frames[i] = src, dst, data[:1] + bytes([method]) + data[2:].replace(b"\xbalarge-post", b"\xbc" + path)
    src, dst, data = frames[3]
    location = b"\x8clarge-create\x02ps\xd1\x06\x16"
    frames[3] = src, dst, data[:1] + (b"\x41" if create else b"\x44") + data[2:5] + (
        location if create else b"\xd1\x0e\x16")
    return frames[:4], [dict(calls[0], path=path.decode())]


class BlockProfiles(unittest.TestCase):
    def test_early_and_late_profiles(self):
        for index, size, length, count in ((0, 64, 2000, 32), (1, 1024, 2000, 2),
                                          (1, 1024, 3000, 3), (5, 16, 2000, 125)):
            frames = get_history(size, length, late=index == 1)
            result = post.transfer(frames, length, [], post.BLOCKS[index])
            self.assertEqual((result["block_size"], result["exchanges"], result["issues"]), (size, count, []))

    def test_negotiation_is_evidence(self):
        for i, size in [(0, 64), (1, 1024), (5, 16)]:
            with self.assertRaisesRegex(ValueError, "negotiation"):
                post.transfer(get_history(size, 2000, late=i != 1), 2000, [], post.BLOCKS[i])
        with self.assertRaises(ValueError):
            post.transfer(get_history(16, 2000), 2000, [{}], post.BLOCKS[5])

    def test_each_download_slice(self):
        for i, size in [(0, 64), (1, 1024), (5, 16)]:
            frames = get_history(size, 2000, late=i == 1)
            for j in range(1, len(frames), 2):
                bad = frames.copy()
                src, dst, data = bad[j]
                bad[j] = src, dst, data[:-1] + bytes([data[-1] ^ 1])
                with self.assertRaisesRegex(ValueError, "slice"):
                    post.transfer(bad, 2000, [], post.BLOCKS[i])

    def test_atomic_profiles(self):
        for create, index in [(False, 2), (True, 3)]:
            for atomic in (False, True):
                frames, calls = upload_history(create, atomic)
                result = post.transfer(frames, 2000, calls, post.BLOCKS[index])
                self.assertEqual(result["issues"], [] if atomic else ["continue_m"])
                self.assertEqual(result["location"], ["large-create", "ps"] if create else [])

    def test_wrong_location_or_response(self):
        frames, calls = upload_history(True)
        src, dst, data = frames[-1]
        for wrong in (data.replace(b"ps", b"PS"), data.replace(b"ps", b"/s"),
                      data.replace(b"large-create", b"large-update"), data[:1] + b"\x44" + data[2:]):
            with self.assertRaisesRegex(ValueError, "location"):
                post.transfer(frames[:-1] + [(src, dst, wrong)], 2000, calls, post.BLOCKS[3])

    def test_mismatched_uploads_or_handlers(self):
        for create, index in [(False, 2), (True, 3)]:
            frames, calls = upload_history(create)
            for wrong in ([], calls * 2, [dict(calls[0], body=[])], [dict(calls[0], continuation=1)]):
                with self.assertRaisesRegex(ValueError, "handler"):
                    post.transfer(frames, 2000, wrong, post.BLOCKS[index])
            with self.assertRaises(wire.Mismatch):
                post.transfer(frames, 2000, calls, post.BLOCKS[5 - index])
            with self.assertRaises(ValueError):
                post.transfer(frames, 3000, calls, post.BLOCKS[index])

    def test_scope_depends_on_case_and_length(self):
        for case in post.EXTENDED:
            self.assertIn("non-final retrieval", post.coverage(case, False))
            self.assertNotIn("non-final retrieval", post.coverage(case, True))
        for case in post.BLOCKS:
            self.assertEqual("middle upload" in post.coverage(case, False), case in post.UPLOADS)

    def test_report_separates_coverage_from_fixture_results(self):
        frames, calls = upload_history(True)
        details = post.transfer(frames, 2000, calls, post.BLOCKS[3])
        row = dict(details, case=post.BLOCKS[3], order="forward", client="coaptic", server="coap-rs",
                   harness="PASS", profile="direct", upload_payload_bytes=2000, retrieval_payload_bytes=0,
                   open_step=post.coverage(post.BLOCKS[3], False),
                   optional=post.OPTIONAL, status="PASS", capture="a" * 64, receipt="b" * 64)
        data = dict(schema="direct-blocks/1", rows=[row], criteria=post.RULES, scope=post.BLOCK_SCOPE,
                    suite="a"*40, library="b"*40, tree="c"*40, interop="d"*64,
                    plan="e"*64, build="f"*64, finish="1"*64)
        files = post.render(data)
        self.assertEqual(set(files), {"record.json", "transfers.csv", "summary.md", "index.html"})
        self.assertEqual(post.render(json.loads(files["record.json"])), files)
        for text in files.values():
            self.assertIn(b"Optional GET", text)
            self.assertIn(b"unverified", text)
        self.assertIn(b'data-client="coaptic" data-server="coap-rs"', files["index.html"])
        self.assertIn(b'scope="row"', files["index.html"])
        self.assertIn(b'aria-label="POST, 2 exchanges, TD_COAP_BLOCK_04, coaptic to coap-rs, direct, forward"',
                      files["index.html"])


class AtomicServer(unittest.TestCase):
    def test_reference(self):
        for mode, count in (("gap", 13), ("reduce", 17)):
            events = ideal(mode)
            self.assertEqual(len(events), count)
            self.assertEqual(grade(mode, events)["status"], "PASS")
        post = bytes.fromhex(ideal("reduce")[2]["sent"])
        self.assertTrue(post.endswith(bytes(i % 251 for i in range(256, 384))))
        self.assertIn(bytes.fromhex("d1022b"), post)

    def test_observed_failures(self):
        original = ideal("gap")
        for index, offset in ((0, -1), (1, 3), (1, 4), (1, -1), (2, 1), (3, -1), (11, 1), (12, -1)):
            events = deepcopy(original)
            packet = events[index]["replies"][0]
            data = bytearray.fromhex(packet["data"])
            data[offset] ^= 8
            packet["data"] = data.hex()
            self.assertEqual(grade("gap", events)["status"], "FAIL")
        events = ideal("reduce")
        events[2]["replies"][0]["data"] = events[2]["replies"][0]["data"][:-2]+"23"
        self.assertEqual(grade("reduce", events)["issues"][0][0], 2)

    def test_reserved_block1_on_gap_error(self):
        # 4.08 need not echo our requested block. Any Block1 it does carry
        # must still use a valid UDP SZX, including on a separate reply.
        for separate in (False, True):
            for option in ("d10e77", "d20e0077", "d30e000077", "d10e7f"):
                with self.subTest(separate=separate, option=option):
                    events = ideal("gap")
                    gap = events[2]
                    if separate:
                        gap["replies"] = [dict(ns=10, data="60000193"),
                                          dict(ns=100, data="4188123431")]
                        gap["ack"] = "60001234"
                    reply = gap["replies"][-1]
                    original = reply["data"]
                    reply["data"] = original + "d10e74"
                    self.assertEqual(grade("gap", events)["status"], "PASS")
                    reply["data"] = original + option
                    result = grade("gap", events)
                    self.assertEqual(result["status"], "FAIL")
                    self.assertEqual(result["issues"], [[2, "unexpected Block1 size exponent for UDP"]])
                    self.assertEqual(result["counts"], ["0:0", "0:0", "1:1"])

    def test_separate(self):
        events = ideal("gap")
        gap = events[2]
        gap["replies"] = [dict(ns=10, data="60000193")]
        gap.update(timeout=True, elapsed=LIMIT_NS)
        result = grade("gap", events)
        self.assertEqual(result["issues"], [[2, "no separate reply"]])
        self.assertEqual(result["counts"], ["0:0", "0:0", "1:1"])
        gap.update(timeout=False, ack="60001234")
        gap["replies"].append(dict(ns=100, data="4188123431"))
        self.assertEqual(grade("gap", events)["status"], "PASS")
        gap["ack"] = "60001235"
        with self.assertRaises(Mismatch):
            grade("gap", events)

    def test_counter_requires_correlated_content(self):
        events = ideal("gap")
        read = events[3]["replies"][0]
        read["data"] = "624501940194ff303a31"
        result = grade("gap", events)
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["counts"], ["0:0", "0:1", "1:1"])
        for header in ("624501950194", "624501940195", "624401940194",
                       "62450194019460", "624501940194c12a", "624501940194d10a04"):
            read["data"] = header + "ff303a31"
            result = grade("gap", events)
            self.assertEqual(result["status"], "FAIL")
            self.assertEqual(result["counts"][1], "unavailable", header)

    def test_reject_unsolicited_observe(self):
        events = ideal("reduce")
        response = events[2]["replies"][0]
        self.assertTrue(response["data"].endswith("d10e2b"))
        response["data"] = response["data"][:-6] + "60d1082b"
        self.assertEqual(grade("reduce", events)["issues"], [[2, "unexpected Observe"]])

    def test_clock_and_evidence(self):
        for edit in (
            lambda e: e.pop(),
            lambda e: e[2].update(start=0),
            lambda e: e[2].update(timeout=1),
            lambda e: e[2].update(elapsed=899),
            lambda e: e[2].update(replies=[], timeout=True),
            lambda e: e[2].update(sent=e[1]["sent"]),
            lambda e: e[2]["replies"].append(e[2]["replies"][0]),
        ):
            events = ideal("gap")
            edit(events)
            with self.assertRaises(Mismatch):
                grade("gap", events)


if __name__ == "__main__":
    unittest.main()
