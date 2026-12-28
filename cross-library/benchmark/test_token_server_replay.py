import io
import json
import unittest
import zipfile

import token_server_replay as replay


SUITE = "1" * 40
LIBRARY = "2" * 40
IDENTITY = dict(suite=SUITE, library=LIBRARY, run="418", attempt="2")


def sample():
    core = dict(schema="plugtest-census/14", acquisition=IDENTITY.copy(), group="CORE",
                rows=[dict(id=n, client=c, server=s, status="PASS")
                      for n, c, s in replay.census.schedule()["CORE"]])
    controls = dict(schema="plugtest-census/14", acquisition=IDENTITY.copy(),
                    group="TOKEN_CONTROLS", rows=[])
    for number, t in [(10, b"\xc0\xc1\xc2\xc3"), (12, b"")]:
        for i, server in enumerate(("coaptic", "coap-rs")):
            mid = bytes([0, i])
            q = bytes([64 + len(t), 1]) + mid + t + b"\xb4test"
            a = bytes([96 + len(t), 69]) + mid + t + b"\xc0\xffcore-test-payload"
            controls["rows"].append(dict(id=f"TD_COAP_CORE_{number}", client="coap-rs",
                                         server=server, status="PASS", frames=[list(q), list(a)]))
    return {replay.CORE: core, replay.CONTROLS: controls}


def packed(files):
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as z:
        z.writestr("validation-source.json", json.dumps(dict(
            suite_source=SUITE, suite_dirty=True, library_revision=LIBRARY, source=LIBRARY, dirty=False)))
        for name, report in files.items():
            z.writestr(name, json.dumps(report))
    return data.getvalue()


def check(files):
    archive = packed(files)
    return replay.audit(archive, replay.digest(archive), SUITE, LIBRARY, acquisition="418.2")


class TokenControls(unittest.TestCase):
    def test_controls_do_not_replace_scheduled_results(self):
        data = sample()
        self.assertEqual(replay.exit_code(check(data)), 0)
        for group in (replay.CORE, replay.CONTROLS):
            data[group]["schema"] = "plugtest-census/16"
            with self.assertRaises(ValueError):
                check(data)
        raw = packed(data)
        current = replay.audit(raw, replay.digest(raw), SUITE, LIBRARY,
                               acquisition="418.2", receipt_version=16)
        self.assertEqual(current["controls"], check(sample())["controls"])
        for group in (replay.CORE, replay.CONTROLS):
            data[group]["schema"] = "plugtest-census/18"
        raw = packed(data)
        self.assertEqual(replay.audit(raw, replay.digest(raw), SUITE, LIBRARY,
                                      acquisition="418.2", receipt_version=18)["controls"],
                         current["controls"])
        for group in (replay.CORE, replay.CONTROLS):
            data[group]["schema"] = "plugtest-census/20"
        raw = packed(data)
        self.assertEqual(replay.audit(raw, replay.digest(raw), SUITE, LIBRARY,
                                      acquisition="418.2", receipt_version=20)["controls"],
                         current["controls"])
        data = sample()
        for r in data[replay.CORE]["rows"]:
            if r["id"] == "TD_COAP_CORE_12" and r["client"] == "coaptic":
                r["status"] = "WRONG_TOKEN_LENGTH"
        result = check(data)
        self.assertEqual(result["core_counts"], {"PASS": 70, "WRONG_TOKEN_LENGTH": 2})
        self.assertEqual(len(result["scheduled"]), 6)
        self.assertEqual([r["status"] for r in result["scheduled"]].count("WRONG_TOKEN_LENGTH"), 2)
        self.assertEqual([r["token_bytes"] for r in result["controls"]], [4, 4, 0, 0])
        self.assertTrue(all(r["wire"] == "VERIFIED" for r in result["controls"]))
        self.assertEqual(replay.exit_code(result), 1)

    def test_acquisition_and_source_must_match_both_receipts(self):
        for name in sample():
            for key in IDENTITY:
                data = sample()
                data[name]["acquisition"][key] = "419"
                with self.assertRaises(ValueError):
                    check(data)
        raw = packed(sample())
        for args in (("a" * 64, SUITE, LIBRARY, "418.2"), (replay.digest(raw), LIBRARY, SUITE, "418.2"),
                     (replay.digest(raw), SUITE, LIBRARY, None), (replay.digest(raw), SUITE, LIBRARY, "418.1")):
            with self.assertRaises(ValueError):
                replay.audit(raw, *args[:3], acquisition=args[3])

    def test_missing_positions_remain_visible_including_unrelated_core(self):
        result = check({})
        self.assertEqual(result["core_counts"], {"MISSING": 72})
        self.assertEqual([r["status"] for r in result["controls"]], ["MISSING"] * 4)
        for name in sample():
            data = sample()
            del data[name]["rows"][1]
            result = check(data)
            self.assertEqual(replay.exit_code(result), 1)
            if name == replay.CONTROLS:
                self.assertEqual(result["controls"][1]["status"], "MISSING")
            else:
                self.assertEqual(result["core_counts"]["MISSING"], 1)

    def test_duplicate_frames_wrong_roles_and_reordered_rows_are_rejected(self):
        for field in ("frames", "server", "id", "client"):
            data = sample()
            rows = data[replay.CONTROLS]["rows"]
            rows[1][field] = rows[0][field] if field in ("frames", "server") else "coaptic"
            with self.assertRaises(ValueError):
                check(data)
        data = sample()
        data[replay.CONTROLS]["rows"].reverse()
        with self.assertRaises(ValueError):
            check(data)

    def test_every_octet_is_required_except_a_consistently_echoed_mid(self):
        data = sample()
        for row in data[replay.CONTROLS]["rows"]:
            for f in row["frames"]:
                for i in range(len(f)):
                    f[i] ^= 1
                    with self.assertRaises(ValueError):
                        replay.controls(json.dumps(data[replay.CONTROLS]).encode(), IDENTITY)
                    f[i] ^= 1

    def test_exact_frame_types_and_counts(self):
        for bad in (None, True, 1.0, -1, 256, "1"):
            data = sample()
            data[replay.CONTROLS]["rows"][0]["frames"][0][1] = bad
            with self.assertRaises(ValueError):
                check(data)
        for frames in (None, [], [[64, 1, 0, 0]], [[], [], []]):
            data = sample()
            data[replay.CONTROLS]["rows"][0]["frames"] = frames
            with self.assertRaises(ValueError):
                check(data)

    def test_delivery_failure_with_matching_packets_stays_failed(self):
        data = sample()
        item = data[replay.CONTROLS]["rows"][2]
        item["status"] = "FAIL"
        result = check(data)
        self.assertEqual(result["controls"][2]["wire"], "VERIFIED")
        self.assertEqual(replay.exit_code(result), 1)
        for status in ("EMPTY_CAPTURE", "WRONG_TOKEN_LENGTH", "UNEXPECTED_SKIP", "SKIP"):
            item["status"] = status
            with self.assertRaises(ValueError):
                check(data)
        item.update(status="WRONG_TOKEN_LENGTH", frames=None)
        result = check(data)
        self.assertEqual(result["controls"][2]["wire"], "UNVERIFIED")
        self.assertEqual(replay.exit_code(result), 1)

    def test_no_local_fallback_or_unknown_fields(self):
        data = sample()
        report = data[replay.CONTROLS]
        report.pop("acquisition")
        report["schema"] = "plugtest-census/13"
        raw = json.dumps(report).encode()
        self.assertEqual(len(replay.controls(raw, None)), 4)
        with self.assertRaises(ValueError):
            check(data)
        with self.assertRaises(ValueError):
            replay.controls(raw.replace(b'"rows":', b'"rows": [], "rows":'), None)
        for item in (report, report["rows"][0]):
            item["extra"] = True
            with self.assertRaises(ValueError):
                replay.controls(json.dumps(report).encode(), None)
            del item["extra"]
