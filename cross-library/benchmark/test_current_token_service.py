"""Offline controls for the six-probe, fixed-capacity token service comparison."""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import unittest
from unittest.mock import patch

import current_token_service as service
from current_token_service import retained


def reply(index, code, body=b""):
    tx = retained.packet(index)
    return (bytes((tx[0]+32, code)) + tx[2:-5] + body).hex()


def trial(profile):
    events = []
    for index in range(6):
        refused = profile == "default" and 0 < index < 5
        rx = reply(index, 128) if refused else reply(index, 69, b"\xffqualification")
        events.append(dict(tx=retained.packet(index).hex(), rx=rx, ns=1_000_000))
    return discover(dict(events=events))


def discover(row):
    row["result"] = retained.token_result(row)
    return row


def cargo_events():
    # Replay Windows Cargo verbatim paths without requiring Windows or this directory.
    root = "C:/case/validation"
    core = root + "/coaptic-benchmark-source"
    peer = root + "/cross-library/peers/coaptic-udp"
    release = r"\\?\D:\target\release"
    for name, kind, source, relative, executable, features in (
            ("coaptic", "lib", core, "src/lib.rs", None, ["oscore", "std"]),
            ("coaptic-udp", "bin", peer, "src/main.rs", release+r"\coaptic-udp.exe", []),
            ("coaptic-extended", "example", peer, "examples/coaptic-extended.rs",
             release+r"\examples\coaptic-extended.exe", [])):
        files = [executable] if executable else [
            release + r"\deps\libcoaptic-013c" + ext for ext in (".rlib", ".rmeta")]
        package = "#coaptic@0.0.10" if kind == "lib" else "#0.1.0"
        yield dict(reason="compiler-artifact", manifest_path=source + "/Cargo.toml",
                   package_id="path+file:///" + source + package, filenames=files,
                   executable=executable, features=features,
                   target=dict(name=name, kind=[kind], src_path=source + "/" + relative),
                   profile=dict(test=False, opt_level="3", debuginfo=0,
                                debug_assertions=False, overflow_checks=False), fresh=False)
    yield dict(reason="build-finished", success=True)


def transcript(events):
    return "\n".join(json.dumps(row) for row in events).encode("utf-8-sig")


def build(events):
    return service.artifacts(transcript(events))


def mock_capture(*trials):
    info = dict(suite="1"*40, core="2"*40, sources=dict.fromkeys(service.SOURCES, "c"*64),
                binaries=dict(default="d"*64, wide="e"*64), cargo_sha256="f"*64,
                versions=dict(default="0.0.10", wide="0.0.10"), os="test", python="test",
                cargo="test", rustc="test", artifacts=build(cargo_events()))
    with patch.object(service, "identity", return_value=info), \
            patch.object(retained, "token_trial", side_effect=trials) as run:
        record = service.capture(Path("release"), Path("cargo.jsonl"))
        assert run.call_count == 2
        return record


class ServiceTest(unittest.TestCase):
    def test_historical_evidence_stays_separate(self):
        cases = service.historical()
        self.assertNotEqual(cases["default"]["core"], cases["wide"]["core"])
        for profile, generic in (("default", "PARTIAL"), ("wide", "PASS")):
            with self.subTest(profile=profile):
                result = cases[profile]["verdict"]
                self.assertEqual(result["status"], "PASS")
                self.assertEqual(result["discovery"], generic)
                self.assertEqual([c["length"] for c in result["checks"]], [8, 9, 12, 13, 32, 8])
                self.assertEqual([c["actual"] for c in result["checks"]],
                                 ["echo"] + (["4.00"] if profile == "default" else ["echo"])*4 + ["echo"])

    def test_wire_lengths_and_extended_prefix(self):
        self.assertEqual(retained.packet(3).hex(), "4d011303000405060708090a0b0c0d0e0f10b474657374")
        self.assertEqual(retained.packet(4).hex(),
                         "4d0113041305060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f2021222324b474657374")

    def test_a_wider_server_is_not_the_bounded_configuration(self):
        for profile, other in (("default", "wide"), ("wide", "default")):
            self.assertEqual(service.grade(profile, trial(profile))["status"], "PASS")
            self.assertEqual(service.grade(profile, trial(other))["status"], "FAIL")

    def test_refusal_is_permanent_and_correlated_on_every_probe(self):
        for i in range(1, 5):
            for kind, rx in (("temporary", reply(i, 163)), ("reset", f"7000130{i}"),
                             ("empty ACK", f"6000130{i}"), ("silence", None),
                             ("malformed", reply(i, 128, b"\xff"))):
                with self.subTest(i=i, kind=kind):
                    row = trial("default")
                    row["events"][i].update(rx=rx, ns=2_000_000_000)
                    result = service.grade("default", discover(row))
                    self.assertEqual((result["observer"], result["status"]), ("PASS", "FAIL"))
                    if kind == "temporary":
                        self.assertEqual(result["discovery"], "PARTIAL")
                        self.assertEqual(result["checks"][i]["actual"], "5.03")

    def test_refusals_must_be_bare_and_fit_the_datagram_slot(self):
        for tail, reason in ((b"\x60", "non-bare 4.00"), (b"\xffordinary", "non-bare 4.00"),
                             (b"\xff" + b"a"*1152, "oversized datagram")):
            with self.subTest(reason=reason):
                row = trial("default")
                row["events"][4]["rx"] = reply(4, 128, tail)
                result = service.grade("default", discover(row))
                self.assertEqual(result["status"], "FAIL")
                self.assertEqual(result["checks"][4]["actual"], reason)

    def test_correlation_and_delivery(self):
        for profile in service.SPECS:
            for offset in (0, 2, 4, 36):  # Type/TKL, MID, extension and last token byte.
                with self.subTest(profile=profile, offset=offset):
                    row = trial(profile)
                    data = bytearray.fromhex(row["events"][4]["rx"])
                    data[offset] ^= 1
                    row["events"][4]["rx"] = data.hex()
                    self.assertEqual(service.grade(profile, discover(row))["status"], "FAIL")
            for i in (0, 5):
                row = trial(profile)
                row["events"][i]["rx"] = reply(i, 69, b"\xffother")
                self.assertEqual(service.grade(profile, discover(row))["status"], "FAIL")
            row = trial(profile)
            row["events"][3]["ns"] = 2_000_000_001
            self.assertEqual(service.grade(profile, discover(row))["status"], "FAIL")

    def test_bad_evidence_cannot_be_a_measured_trial(self):
        for change in (lambda r: r["events"].pop(),
                       lambda r: r["events"].reverse(),
                       lambda r: r["events"][3].update(tx=retained.packet(2).hex()),
                       lambda r: r["events"][1].update(ns=True),
                       lambda r: r["events"][1].update(rx=None, ns=1),
                       lambda r: r["events"][2].update(rx=" ff"),
                       lambda r: r["result"].update(status="PASS")):
            row = trial("default")
            change(row)
            with self.assertRaises(ValueError):
                service.grade("default", row)

    def test_cargo_receipt_requires_both_peers_and_the_actual_local_library(self):
        for change in (lambda e: e.pop(), lambda e: e.pop(0), lambda e: e.pop(1), lambda e: e.pop(2),
                       lambda e: e.insert(0, e[0]), lambda e: e.append(e[1]),
                       lambda e: e[-1].update(success=False),
                       lambda e: e[1].update(executable=e[2]["executable"]),
                       lambda e: e[1].update(manifest_path=e[0]["manifest_path"]),
                       lambda e: e[2]["target"].update(src_path=e[1]["target"]["src_path"]),
                       lambda e: e[2]["profile"].update(test=True),
                       lambda e: e[0].update(features=["std"]),
                       lambda e: e[0].update(package_id="registry+test#coaptic@0.0.10"),
                       lambda e: e[2].update(package_id=e[0]["package_id"]),
                       lambda e: e[2].update(filenames=e[1]["filenames"]),
                       lambda e: e[1].update(filenames=[]),
                       lambda e: e[0]["filenames"].reverse(),
                       lambda e: e[2]["profile"].update(debug_assertions=True),
                       lambda e: e[0]["profile"].update(overflow_checks=True),
                       lambda e: e[1]["profile"].update(debuginfo=2),
                       lambda e: e[0].update(fresh=True), lambda e: e[2].update(fresh=True)):
            events = list(cargo_events())
            change(events)
            with self.assertRaises(ValueError):
                build(events)

    def test_blocked_observer_keeps_other_server_result(self):
        for error in (service.b.Blocked(), OSError()):
            result = service.verify(mock_capture(error, trial("wide")))
            self.assertEqual(result["default"]["status"], "BLOCKED")
            self.assertEqual(result["default"]["observer"], "BLOCKED")
            self.assertEqual(result["wide"]["status"], "PASS")

    def test_msvc_symbol_file_is_optional_and_must_match_its_binary(self):
        events = list(cargo_events())
        for entry in events[1:3]:
            name = entry["target"]["name"].replace("-", "_")
            entry["filenames"].append(entry["executable"].rsplit("\\", 1)[0]+"\\"+name+".pdb")
        self.assertEqual(build(events), build(cargo_events()))
        for extra in ("coaptic-udp.pdb", "other.exe", "wrong.pdb", r"..\coaptic_udp.pdb"):
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                events[1]["filenames"][1] = "D:/target/release/"+extra
                build(events)

    def test_optional_build_log_is_exact_and_needs_no_checkout(self):
        data = mock_capture(trial("default"), trial("wide"))
        raw = transcript(cargo_events())
        data["identity"]["cargo_sha256"] = sha256(raw).hexdigest()
        data["sha256"] = service.seal(data)
        with patch.object(Path, "read_bytes", side_effect=[raw, raw+b"\n"]):
            service.verify(data, Path("original.jsonl"))
            with self.assertRaisesRegex(ValueError, "mismatched build"):
                service.verify(data, Path("other.jsonl"))

    def test_a_matching_digest_does_not_establish_a_valid_build(self):
        data = mock_capture(trial("default"), trial("wide"))
        for events in ([dict(reason="build-finished", success=True)], list(cargo_events())[1:]):
            raw = transcript(events)
            data["identity"]["cargo_sha256"] = sha256(raw).hexdigest()
            data["sha256"] = service.seal(data)
            with patch.object(Path, "read_bytes", return_value=raw), self.assertRaises(ValueError):
                service.verify(data, Path("incomplete.jsonl"))

    def test_posix_build_replays_without_source_or_binaries(self):
        raw = transcript(cargo_events()).decode("utf-8-sig")
        raw = raw.replace("D:", "").replace("C:", "").replace(".exe", "")
        raw = raw.replace("path+file:////", "path+file:///")
        self.assertEqual(service.artifacts(raw.encode()), build(cargo_events()))

    def test_replay_exits_preserve_negative_evidence(self):
        for second, code in ((trial("wide"), 0), (trial("default"), 1), (OSError(), 2)):
            data = mock_capture(trial("default"), second)
            with patch.object(service.sys, "argv", ["service", "test.json"]), \
                    patch.object(Path, "read_bytes", return_value=json.dumps(data).encode()), \
                    patch("builtins.print") as output:
                if code:
                    with self.assertRaises(SystemExit) as stopped:
                        service.main()
                    self.assertEqual(stopped.exception.code, code)
                else:
                    service.main()
                self.assertEqual(output.call_count, 2)

    def test_failed_product_and_replay_survive_without_git_or_target(self):
        data = mock_capture(trial("default"), trial("default"))
        with patch.object(service.b, "git", side_effect=AssertionError):
            result = service.verify(json.loads(json.dumps(data)))
        self.assertEqual(result["default"]["status"], "PASS")
        self.assertEqual((result["wide"]["observer"], result["wide"]["status"]), ("PASS", "FAIL"))
        data["trials"]["default"]["events"][0]["ns"] += 1
        with self.assertRaisesRegex(ValueError, "changed record"):
            service.verify(data)
        for change in (lambda r: r["identity"]["binaries"].update(wide="d"*64),
                       lambda r: r["identity"]["versions"].update(default="unknown"),
                       lambda r: r["identity"]["artifacts"]["coaptic"].update(fresh=True),
                       lambda r: r["policy"]["profiles"]["default"].update(storage_bytes=32),
                       lambda r: r["trials"].pop("default"),
                       lambda r: r["verdicts"]["wide"].update(status="PASS")):
            other = deepcopy(data)
            change(other)
            other["sha256"] = service.seal(other)
            with self.assertRaises(ValueError):
                service.verify(other)


if __name__ == "__main__":
    unittest.main()
