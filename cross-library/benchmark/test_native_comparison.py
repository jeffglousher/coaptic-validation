"""Synthetic native register controls. No endpoint or capability verdicts."""

from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import native_comparison as nc


def sample():
    cell = dict(id=0, case="I-GET", role="pair", actor="north", version="1", server="south",
                server_version="2", grade="PASS", clean="NOT TESTED", exclusion=False, disposition="Recorded",
                expected="Verify the reply.", execution="", testability="", missing_native=[], capability="",
                next_step="", references="", profile="GET", original="PASS", followup="",
                actual="", limit="", evidence="")
    clean = dict(index=0, case="I-GET", role="pair", actor="north", server="south", status="NOT TESTED",
                 reason="Awaiting the paired build.", datagrams=0, pointer="#/common/Clean rebuild/rows/0",
                 evidence_type="No datagrams")
    first = dict(clean, status="PASS", reason="Body matched.", pointer="#/common/First/rows/0",
                 datagrams=2, evidence_type="Datagrams")
    trials = [dict(profile="GET", evidence="#/rows/0", status="PASS", reason="Body matched.")]
    versions = {"north": "1", "south": "2"}
    profiles = {k: dict(sha256=sha256(k.encode()).hexdigest(), configuration="UDP", version=versions[k]) for k in versions}
    row = dict(cell=cell, attempts={nc.CLEAN: clean, "First": first}, trials=trials,
               basis=dict(limit="test"), references=[], obligation="Conditional")
    register = dict(schema="native-history/1", rows=[row], versions=versions,
                    images={nc.CLEAN: profiles, "First": profiles})
    probe = dict(source="Repeat", pointer="rows", slot=0, outcome="PASS", observation="Body matched again.",
                 container="a"*64, sidecar="b"*64)
    item = dict(cell=0, case="I-GET", actor="north", role="pair", version="1", server="south",
                server_version="2", original="PASS", common="NOT TESTED", common_reason=clean["reason"],
                expected=cell["expected"], prior=[], state="supported", supplements=[probe])
    review = dict(schema="native-follow-up/1", rows=[item], control_sources=[],
                  evidence={nc.BASE: "c"*64, "Repeat": "a"*64}, other_findings=[], scope="example")
    return register, review


def compare(register, review):
    return nc.reconcile(register, review, "c"*64, "d"*64)


class Comparison(unittest.TestCase):
    def test_no_transfer_and_deterministic_exports(self):
        reg, review = sample()
        before = deepcopy((reg, review))
        record = compare(reg, review)
        files = nc.render(record)
        self.assertEqual(before, (reg, review))
        self.assertEqual(files, nc.render(json.loads(files["record.json"])))
        self.assertIn(b"| PASS | NOT TESTED | supported |", files["summary.md"])
        self.assertIn(b"Repeat,follow-up,PASS", files["evidence.csv"])

    def test_missing_or_relabelled_observations(self):
        for mutate in (lambda r: r["trials"].clear(),
                       lambda r: r["trials"].append(deepcopy(r["trials"][0])),
                       lambda r: r["trials"][0].update(status="FAIL"),
                       lambda r: r["attempts"].pop("First"),
                       lambda r: r["attempts"]["First"].update(server="north"),
                       lambda r: r["attempts"]["First"].update(datagrams=False),
                       lambda r: r["attempts"]["First"].update(datagrams=0, evidence_type="Local derivation"),
                       lambda r: r["attempts"]["First"].update(datagrams=1),
                       lambda r: r["cell"].update(id=False),
                       lambda r: r["cell"].update(exclusion=True),
                       lambda r: r["cell"].update(clean="PASS")):
            register, review = sample()
            mutate(register["rows"][0])
            with self.subTest(mutate=mutate), self.assertRaises(ValueError):
                compare(register, review)

    def test_controls_and_changed_evidence_cannot_support_a_claim(self):
        for mutate in (lambda s: s.update(control_sources=["Repeat"]),
                       lambda s: s["evidence"].update(Repeat="f"*64),
                       lambda s: s["evidence"].update({nc.BASE: "a"*64}),
                       lambda s: s["evidence"].update(Copy="a"*64),
                       lambda s: s["rows"].clear(),
                       lambda s: s["rows"][0].update(server="north"),
                       lambda s: s["rows"][0].update(common="PASS"),
                       lambda s: s["rows"][0].update(prior=[{}]),
                       lambda s: s["rows"][0]["supplements"].clear(),
                       lambda s: s["rows"][0]["supplements"][0].update(outcome="FAIL"),
                       lambda s: s["rows"][0]["supplements"].append(s["rows"][0]["supplements"][0])):
            register, review = sample()
            mutate(review)
            with self.subTest(mutate=mutate), self.assertRaises(ValueError):
                compare(register, review)

    def test_mixed_and_control_only_results(self):
        reg, review = sample()
        entry = review["rows"][0]
        entry["supplements"].append(dict(entry["supplements"][0], slot=1, outcome="FAIL"))
        entry["state"] = "partial"
        compare(reg, review)
        review["control_sources"] = ["Repeat"]
        entry["state"] = "pending"
        out = nc.render(compare(reg, review))
        self.assertIn(b"Repeat,control,FAIL", out["evidence.csv"])

    def test_blocked_physical_and_approved_are_disjoint(self):
        reg, review = sample()
        review["rows"].clear()
        row = reg["rows"][0]
        row["trials"][0]["status"] = "NOT TESTED"
        row["attempts"]["First"]["status"] = "NOT TESTED"
        cell = row["cell"]
        cell.update(disposition="Open", original="NOT TESTED", grade="NOT TESTED", execution="BLOCKED", capability="UNIMPLEMENTED",
                    testability="UNTESTABLE", missing_native=["south 2 feature"])
        compare(reg, review)
        cell.update(execution="AWAITING HARDWARE", testability="PHYSICAL TEST REQUIRED")
        with self.assertRaises(ValueError):
            compare(reg, review)
        cell.update(missing_native=[], capability="")
        row["attempts"]["First"]["status"] = "PASS"
        with self.assertRaises(ValueError):
            compare(reg, review)
        row["attempts"]["First"]["status"] = "NOT TESTED"
        compare(reg, review)
        cell.update(disposition="Approved exclusion", exclusion=True, execution="", testability="")
        compare(reg, review)
        cell.update(grade="FAIL")
        with self.assertRaises(ValueError):
            compare(reg, review)

    def test_unexecuted_and_failed_followups(self):
        for grade, state in (("BLOCKED", "pending"), ("NOT TESTED", "pending"),
                             ("NOT IMPLEMENTED", "pending"), ("FAIL", "failed")):
            reg, review = sample()
            item = review["rows"][0]
            item["supplements"][0]["outcome"] = grade
            item["state"] = state
            compare(reg, review)
            item["state"] = "partial"
            with self.assertRaises(ValueError):
                compare(reg, review)

    def test_state_and_build_conflicts(self):
        reg, review = sample()
        row = reg["rows"][0]
        for field in ("suite", "coaptic_core"):
            row["trials"][0][field] = 456
            with self.assertRaisesRegex(ValueError, "revision"):
                compare(reg, review)
            del row["trials"][0][field]
        image = reg["images"][nc.CLEAN]["north"]
        image["version"] = "9"
        with self.assertRaisesRegex(ValueError, "image version"):
            compare(reg, review)
        image["version"] = "1"
        review["rows"].clear()
        row["cell"]["grade"] = "BLOCKED"
        with self.assertRaisesRegex(ValueError, "blocked execution"):
            compare(reg, review)
        row["cell"].update(exclusion=True, disposition="Approved exclusion", grade="NOT TESTED",
                           original="NOT TESTED")
        row["attempts"]["First"].update(status="NOT TESTED", datagrams=0, evidence_type="No datagrams")
        with self.assertRaisesRegex(ValueError, "graded observation"):
            compare(reg, review)

    def test_qualified_historical_updates(self):
        reg, review = sample()
        review["rows"].clear()
        row = reg["rows"][0]
        row["trials"][0]["status"] = "NOT TESTED"
        row["attempts"]["First"].update(status="NOT TESTED", datagrams=0, evidence_type="No datagrams")
        cell = row["cell"]
        cell.update(original="NOT TESTED", followup="PARTIAL", grade="PARTIAL",
                    profile="Different peer build", actual="Matched two outputs",
                    limit="Shared engine", evidence="#/updates/1")
        row["references"] = [["#/updates/1", "e"*64]]
        files = nc.render(compare(reg, review))
        self.assertIn(b"e"*64, files["cells.csv"])
        for k in ("profile", "actual", "limit", "evidence"):
            for name in ("summary.md", "cells.csv"):
                self.assertIn(cell[k].encode(), files[name])
            self.assertIn(("c." + k + ");").encode(), files["index.html"])
            original, cell[k] = cell[k], ""
            with self.assertRaisesRegex(ValueError, "historical update"):
                compare(reg, review)
            cell[k] = original
        for bad in ([], [["#/updates/1", None]], [["#/updates/2", "b"*64]]):
            with self.assertRaises(ValueError):
                compare(dict(reg, rows=[dict(row, references=bad)]), review)
        copy = deepcopy(row)
        copy["cell"].update(id=1, case="I-OTHER")
        for name, trial in copy["attempts"].items():
            trial.update(index=1, case="I-OTHER", pointer=f"#/common/{name}/rows/1")
        copy["trials"][0]["evidence"] = "#/rows/1"
        two = dict(reg, rows=[row, copy])
        with self.assertRaisesRegex(ValueError, "reused historical update"):
            compare(two, review)
        copy["cell"]["evidence"] = copy["references"][0][0] = "#/updates/2"
        with self.assertRaisesRegex(ValueError, "reused historical update"):
            compare(two, review)
        copy["references"][0][1] = "f"*64
        compare(two, review)
        cell["followup"] = "PASS"
        with self.assertRaisesRegex(ValueError, "historical update"):
            compare(reg, review)

    def test_untrusted_text_stays_data(self):
        reg, review = sample()
        text = "  =X</script><script>alert(1)</script>"
        review["rows"][0]["supplements"][0]["observation"] = text
        output = nc.render(compare(reg, review))
        self.assertNotIn(text.encode(), output["index.html"])
        self.assertIn(b"'  =X", output["evidence.csv"])
        self.assertIn(text, output["record.json"].decode())

    def test_cli_pins_both_input_files_and_compares_every_output(self):
        reg, review = sample()
        with tempfile.TemporaryDirectory() as folder:
            first, second, out = (Path(folder) / n for n in ("register", "review", "export"))
            first.write_text(nc.encode(reg), encoding="utf-8")
            pin = sha256(first.read_bytes()).hexdigest()
            review["evidence"][nc.BASE] = pin
            second.write_text(nc.encode(review), encoding="utf-8")
            other = sha256(second.read_bytes()).hexdigest()
            args = ["native_comparison.py", str(first), str(second), "--register-sha256", pin,
                    "--review-sha256", other, "--out", str(out)]
            with patch("sys.argv", args), patch("builtins.print"):
                nc.main()
                with self.assertRaises(FileExistsError):
                    nc.main()
                args.append("--verify")
                nc.main()
                for file in out.iterdir():
                    original = file.read_bytes()
                    file.write_bytes(original + b"x")
                    with self.assertRaisesRegex(ValueError, "changed output"):
                        nc.main()
                    file.write_bytes(original)
                (out / "other").write_text("unplanned", encoding="utf-8")
                with self.assertRaisesRegex(ValueError, "inventory"):
                    nc.main()
                second.write_bytes(second.read_bytes() + b" ")
                with self.assertRaisesRegex(ValueError, "input digest"):
                    nc.main()

    def test_require_pinned_unambiguous_inputs(self):
        with tempfile.TemporaryDirectory() as folder:
            file = Path(folder) / "record.json"
            raw = b'{"claim":false,"claim":true}'
            file.write_bytes(raw)
            with self.assertRaisesRegex(ValueError, "duplicate JSON key"):
                nc.load(file, sha256(raw).hexdigest())
            with self.assertRaisesRegex(ValueError, "digest"):
                nc.load(file, "a"*64)
