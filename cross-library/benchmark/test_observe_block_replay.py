"""Synthetic OBS_13/14 evidence. No library, service or private capture required."""
import io
import json
import struct
import unittest
import zipfile

import observe_block_replay as audit


SUITE = "a" * 40
LIBRARY = "b" * 40
COUNTS = "observe-captures/TD_COAP_OBS_13-coaptic-counts.json"
TRACE = "observe-captures/obs-13-coaptic.pcap"
SOURCE = "validation-source.json"


def record(data, reverse, port):
    size = len(data) + 28
    addr = b"\x7f\0\0\1"
    ip = b"\x45\0" + struct.pack("!H", size) + b"\0\0\0\0\x40\x11"
    checksum = 65535 - sum(struct.unpack("!9H", ip + addr * 2)) % 65535
    ip += struct.pack("!H", checksum) + addr * 2
    ports = (5683, port) if reverse else (port, 5683)
    udp = struct.pack("!4H", *ports, size - 20, 0)
    return struct.pack("<4I", 1, 0, size, size) + ip + udp + data


def fixture(case, base, port=31000):
    path = b"obs-large" if case == 13 else b"obs-pumping"
    versions = [[0, 1, 2]] if case == 13 else [[0, 1, 2], [1, 2, 1]]
    history = []
    for run, series in enumerate(versions):
        tag = bytes([base + run])
        route = bytes([0x50 + len(path)]) + path
        mid = base + 10 * run
        history.append(record(b"\x41\x01\0" + bytes([mid]) + tag + b"\x60" + route, False, port))
        for seq, version in enumerate(series):
            body = bytes((j + version * 17) % 251 for j in range(2000))
            if case == 14 and version != 1:
                body = body[:32 if version == 0 else 64]
            label = b"\x42" + (b"L" if case == 13 else b"P") + bytes([48 + version])
            opts = label + (b"\x21" + bytes([seq]) if seq else b"\x20") + b"\x60\x21\x05"
            if len(body) == 2000:
                opts += b"\x91\x0e"
            num = bytes([mid + seq])
            hdr = (b"\x41" if seq else b"\x61") + b"\x45\0" + num + tag
            history.append(record(hdr + opts + b"\xff" + body[:1024], True, port))
            if seq:
                history.append(record(b"\x60\0\0" + num, False, port))
            if len(body) == 2000:
                follow = bytes([mid + 4 + seq, 99])
                get = b"\x41\x01\0" + follow + bytes([0xb0 + len(path)]) + path + b"\xc1\x16"
                tail = b"\x61\x45\0" + follow + label + b"\x80\x21\x05\x91\x16\xff"
                history.extend([record(get, False, port), record(tail + body[1024:], True, port)])
    return history


def inventory():
    source = dict(library_revision=LIBRARY, source=LIBRARY, suite_source=SUITE,
                  dirty=False, suite_dirty=True, private="do-not-export")
    files = {SOURCE: json.dumps(source).encode()}
    for client, base in [("coaptic", 32), ("coap-rs", 64)]:
        for case in (13, 14):
            counts = dict(registration_gets=case - 12, unique_datagrams=12 if case == 13 else 18,
                          block2_gets_matching_registration=0, block2_gets_distinct_from_registration=3,
                          block2_gets_without_registration=0, run_error=False, undecodable=0)
            files[f"observe-captures/TD_COAP_OBS_{case}-{client}-counts.json"] = json.dumps(counts).encode()
            files[f"observe-captures/obs-{case}-{client}.pcap"] = audit.PCAP + b"".join(fixture(case, base))
    return files


def evaluate(files, **pins):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as archive:
        for path, raw in files.items():
            archive.writestr(path, raw)
    data = buf.getvalue()
    return audit.audit(data, pins.get("expected", audit.digest(data)),
                       pins.get("suite", SUITE), pins.get("library", LIBRARY))


class ObserveReplay(unittest.TestCase):
    def test_both_profiles_are_replayed_without_exporting_packets(self):
        result = evaluate(inventory())
        self.assertIs(result["suite_dirty"], True)
        self.assertEqual([(r["case"], r["client"], r["status"]) for r in result["rows"]],
                         [(case, client, "WIRE_VERIFIED") for case in (13, 14)
                          for client in ("coap-rs", "coaptic")])
        for private in ("do-not-export", ": 31000", "obs-large", "127.0.0.1"):
            self.assertNotIn(private, json.dumps(result))

    def test_every_event_is_required_and_directional(self):
        for case in (13, 14):
            rows = fixture(case, 32)
            for i, entry in enumerate(rows):
                for change in ([], [entry, entry], [entry[:36] + entry[38:40] + entry[36:38] + entry[40:]]):
                    with self.subTest(case=case, index=i), self.assertRaises(ValueError):
                        audit.replay(audit.PCAP + b"".join(rows[:i] + change + rows[i + 1:]), case)

    def test_paired_token_substitution_never_earns_verification(self):
        for case, indices in [(13, [2, 6, 10]), (14, [4, 10, 16])]:
            for i in indices:
                rows = fixture(case, 32)
                for j in (i, i + 1):
                    self.assertEqual(rows[j][48], 99)
                    rows[j] = rows[j][:48] + bytes([32 + int(case == 14 and i >= 8)]) + rows[j][49:]
                with self.assertRaisesRegex(ValueError, "registration token reused"):
                    audit.replay(audit.PCAP + b"".join(rows), case)

    def test_bad_history_is_distinct_from_missing_or_failed_execution(self):
        files = inventory()
        for index, offset in [(0, 16), (0, 26), (1, 50), (1, -1), (2, 47), (3, 48),
                              (3, -1), (4, 52), (5, 47), (11, -1)]:
            rows = fixture(13, 32)
            changed = bytearray(rows[index])
            changed[offset] ^= 1
            rows[index] = changed
            files[TRACE] = audit.PCAP + b"".join(rows)
            result = evaluate(files)["rows"][1]
            self.assertEqual(result["status"], "TRACE_MISMATCH")
            # A fresh request MID becomes inconsistent only at the paired ACK.
            first = 4 if (index, offset) == (2, 47) else index + 1
            self.assertTrue(result["discrepancy"].startswith(f"packet {first}, "))
        del files[TRACE]
        self.assertEqual(evaluate(files)["rows"][1]["status"], "MISSING_CAPTURE")
        counts = json.loads(files[COUNTS])
        counts.update(run_error=True, block2_gets_distinct_from_registration=0,
                      block2_gets_matching_registration=3)
        files[COUNTS] = json.dumps(counts).encode()
        error = evaluate(files)["rows"][1]
        self.assertEqual(error["status"], "RUN_ERROR")
        self.assertIsNone(error["capture_sha256"])
        self.assertEqual(error["counts"], counts)
        del files[COUNTS]
        self.assertEqual(evaluate(files)["rows"][1]["status"], "MISSING_COUNTERS")

    def test_counter_types_and_claims(self):
        files = inventory()
        original = json.loads(files[COUNTS])
        for key, value in (("run_error", 0), ("undecodable", False), ("registration_gets", 1.0),
                           ("undecodable", -1), ("other", 0), ("registration_gets", 10)):
            files[COUNTS] = json.dumps(dict(original, **{key: value})).encode()
            with self.assertRaises(ValueError):
                evaluate(files)
        files[COUNTS] = json.dumps(dict(original, block2_gets_distinct_from_registration=2)).encode()
        row = evaluate(files)["rows"][1]
        self.assertEqual(row["status"], "COUNTER_MISMATCH")
        self.assertEqual(row["from_trace"]["block2_gets_distinct_from_registration"], 3)
        files[COUNTS] = files[COUNTS][:-1] + b', "run_error": false}'
        with self.assertRaises(ValueError):
            evaluate(files)

    def test_wrong_job_or_reused_capture(self):
        files = inventory()
        for field in ("suite", "library", "expected"):
            with self.assertRaises(ValueError):
                evaluate(files, **{field: "0" * 40})
        for key, value in (("dirty", True), ("suite_dirty", 1), ("library_revision", SUITE)):
            meta = dict(json.loads(files[SOURCE]), **{key: value})
            with self.assertRaises(ValueError):
                evaluate({**files, SOURCE: json.dumps(meta).encode()})
        for port in (31000, 32000):
            for sec in (1, 2):
                copied = [struct.pack("<I", sec) + r[4:] for r in fixture(13, 64, port)]
                files[TRACE] = audit.PCAP + b"".join(copied)
                with self.assertRaisesRegex(ValueError, "reused capture"):
                    evaluate(files)

    def test_archive_boundaries(self):
        files = inventory()
        files[TRACE] += b"short"
        self.assertEqual(evaluate(files)["rows"][1]["status"], "TRACE_MISMATCH")
        files[TRACE] = b""
        self.assertEqual(evaluate(files)["rows"][1]["status"], "TRACE_MISMATCH")
        files[TRACE] = audit.PCAP + b"".join(fixture(13, 32))
        with self.assertRaises(ValueError):
            evaluate({**files, TRACE.replace("coaptic", "other"): files[TRACE]})
        with self.assertRaises(ValueError):
            evaluate({**files, COUNTS: json.dumps(dict(json.loads(files[COUNTS]), run_error=True)).encode()})
