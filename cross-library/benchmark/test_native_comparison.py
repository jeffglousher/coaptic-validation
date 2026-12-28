"""Synthetic native register controls. No endpoint or capability verdicts."""

from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile

import native_comparison as nc
import native_replay as replay
import native_repeat as repeat
import native_sources as refs
import wire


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


class Standards(unittest.TestCase):
    def setUp(self):
        self.record = compare(*sample())
        self.row = self.record["register"]["rows"][0]
        self.case = dict(role="pair", refs=["7252/4.2"], related=["TD_COAP_CORE_15"],
                         catalog=["7252/4.2"], supplemental=[])
        self.cases = {"I-GET": self.case}
        self.row["cell"]["references"] = "7252/4.2"
        self.row["basis"].update({k: self.case[k] for k in ("role", "refs", "related")})
        self.point = dict(section="7252/4.2", first=20, last=20, column=6, term="MAY",
                          correction=None, overlap=["1"])
        self.note = dict(kind="Scoped interpretation", role="client", interpretation="Example", limit="Unicast")
        self.review = dict(sections={"7252/4.2": dict(first=15, last=24, cases=["I-GET"])},
                           positions={"7252-20-1": self.point},
                           verified={"1": dict(section="7252/4.2"), "2": dict(section="7252/4")})

    def test_notes_are_frozen(self):
        notes = refs.reviewed_notes()
        self.assertEqual(len(notes), 313)
        self.assertTrue(all(set(x) == {"kind", "role", "interpretation", "limit"} for x in notes.values()))
        with patch.object(refs, "NOTES", "0"*64), self.assertRaisesRegex(ValueError, "different review notes"):
            refs.reviewed_notes()

    def test_directions_and_expectations_are_bound_separately_from_grades(self):
        fields = ("id", "case", "role", "actor", "server", "version", "server_version", "expected", "references")
        pin = refs.sources.fingerprint([[self.row["cell"][k] for k in fields] +
                                        [self.row["basis"], self.row["obligation"]]])
        with patch.object(refs, "PLAN", pin):
            self.row["cell"]["grade"] = "FAIL"
            refs.check_plan([self.row], self.cases)
            for field in ("actor", "server", "expected", "version", "server_version"):
                row = deepcopy(self.row)
                row["cell"][field] = "changed"
                with self.subTest(field=field), self.assertRaisesRegex(ValueError, "obligations or direction"):
                    refs.check_plan([row], self.cases)
            for field in ("obligation", "basis"):
                row = deepcopy(self.row)
                if field == "basis":
                    row["basis"]["limit"] = "different"
                else:
                    row["obligation"] = "optional"
                with self.assertRaises(ValueError):
                    refs.check_plan([row], self.cases)

    def test_citation_and_applicability_substitution(self):
        for field, value in (("refs", []), ("role", "both"), ("related", ["TD_COAP_CORE_01"])):
            case = dict(self.case, **{field: value})
            with self.assertRaisesRegex(ValueError, "changed case applicability"):
                refs.check_plan([self.row], {"I-GET": case})
        self.row["cell"]["role"] = "client"
        with self.assertRaisesRegex(ValueError, "changed case applicability"):
            refs.check_plan([self.row], self.cases)

    def test_no_transfer_from_parent_or_line_overlap(self):
        section = refs.sections(self.review, {"7252-20-1": self.note})["7252/4.2"]
        self.assertEqual(list(section["verified"]), ["1"])
        self.assertEqual(section["points"][0]["overlap"], ["1"])
        self.assertIsNone(section["points"][0]["correction"])
        self.review["positions"] = {}
        section = refs.sections(self.review, {})["7252/4.2"]
        self.assertEqual(section["points"], [])

    def test_missing_and_extra_notes_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "missing review note"):
            refs.sections(self.review, {})
        with self.assertRaisesRegex(ValueError, "unmatched review notes"):
            refs.sections(self.review, {"7252-20-1": self.note, "7252-20-2": self.note})

    def test_heading_only_and_suite_policy_do_not_claim_passages(self):
        self.review["positions"] = {}
        source = dict(sections=refs.sections(self.review, {}), originals={"RFC7252": "b"*64})
        table = list(refs.passages(source))
        self.assertEqual(len(table[0]), len(table[1]))
        self.assertEqual(table[1][12], "Section context")
        self.assertEqual(refs.columns(self.case, source)[3:], [["7252/4.2"], ["1"]])
        policy = dict(catalog=[], supplemental=[], related=[], refs=[])
        self.assertEqual(refs.columns(policy, source), [[], [], [], [], []])

    def test_source_review_and_roster_identities_stay_separate(self):
        self.review["positions"] = {}
        self.review.update(cases=self.cases, schedule=[["TD_COAP_CORE_15", "a", "b"]], originals={},
                           cases_sha256="a"*64, descriptions_sha256="b"*64, feed_sha256="c"*64,
                           map_sha256="d"*64, review_sha256="e"*64, directions_sha256="f"*64)
        with patch.object(refs.sources, "review", return_value=self.review), patch.object(refs, "check_plan"), \
             patch.object(refs, "reviewed_notes", return_value={}), patch.object(refs, "CONTEXT", {"7252/4.2": "Intro"}):
            data = refs.verify(self.record["register"], Path("."), Path(__file__))
        self.assertEqual(data["errata_review_sha256"], "e"*64)
        self.assertEqual(data["directions_sha256"], "f"*64)
        self.assertNotEqual(data["errata_review_sha256"], self.record["review_sha256"])
        self.assertEqual(data["sections"]["7252/4.2"]["context"], "Intro")

    def test_reference_exports_keep_grades_and_stay_offline(self):
        before = deepcopy(self.record)
        self.note["interpretation"] = "</script><script>fake()</script>"
        self.note["limit"] = "=formula"
        self.record["standards"] = dict(sections=refs.sections(self.review, {"7252-20-1": self.note}),
                                        cases=self.cases, originals={"RFC7252": "b"*64}, scope=refs.SCOPE)
        files = nc.render(self.record)
        self.assertEqual(nc.render(json.loads(files["record.json"])), files)
        self.assertIn(b"related_plugtests", files["cells.csv"])
        self.assertIn(b"TD_COAP_CORE_15", files["summary.md"])
        self.assertIn(b"'=formula", files["references.csv"])
        self.assertNotIn(b"<script>fake()", files["index.html"])
        self.assertEqual(self.record["register"], before["register"])
        self.assertEqual(self.record["coverage"], before["coverage"])
        self.assertNotIn("references.csv", nc.render(before))


class ReverseRepeat(unittest.TestCase):
    def fixture(self):
        peers = {k: dict(command=[k], executable_sha256=sha256(k.encode()).hexdigest())
                 for k in ("north", "south")}
        client = dict(actor="north", bind="0.0.0.0", port=1111, pid=11, created=1,
                      executable=peers["north"]["executable_sha256"],
                      argv=["north", "benchmark-get", "127.0.0.1:3333", "test"])
        server = dict(actor="south", bind="127.0.0.1", port=2222, pid=22, created=2,
                      executable=peers["south"]["executable_sha256"], argv=["south", "benchmark-serve"])
        events = [dict(direction="client-to-relay", peer_port=1111, local_port=3333, hex="01"),
                  dict(direction="relay-to-server", peer_port=2222, local_port=4444, hex="01")]
        row = dict(role="pair", case="I-GET", client="north", server="south", observed=dict(datagrams=events))
        return dict(client=client, server=server, end=deepcopy(server)), row, peers, dict(path="test")

    def test_owner_requires_distinct_live_processes(self):
        receipts, row, peers, case = self.fixture()
        seen = set()
        repeat.owners(receipts, row, peers, case, seen)
        self.assertEqual(seen, {(11, 1), (22, 2)})
        with self.assertRaisesRegex(ValueError, "reused process"):
            repeat.owners(receipts, row, peers, case, seen)
        receipts["client"]["pid"] = receipts["server"]["pid"]
        with self.assertRaisesRegex(ValueError, "share a PID"):
            repeat.owners(receipts, row, peers, case, set())

    def test_reject_changed_end_socket_or_command(self):
        receipts, row, peers, case = self.fixture()
        for side, field, value in (("end", "pid", 5), ("client", "port", 1111.0),
                                   ("client", "port", 2222), ("client", "actor", "south"),
                                   ("client", "executable", "a"*64), ("end", "created", 2.0),
                                   ("client", "argv", ["north", "benchmark-get", "127.0.0.1:4444", "test"])):
            bad = deepcopy(receipts)
            bad[side][field] = value
            with self.subTest(side=side, field=field), self.assertRaises(ValueError):
                repeat.owners(bad, row, peers, case, set())
        del receipts["end"]
        with self.assertRaises(ValueError):
            repeat.owners(receipts, row, peers, case, set())

    def test_intervals_are_enclosed_allowing_round_to_nearest_ms(self):
        obs = dict(elapsed_ms=2000, request_retry_ms=1999)
        repeat.duration(obs, 1_999_500_000)
        for span in (1, 1_999_499_999):
            with self.assertRaises(ValueError):
                repeat.duration(obs, span)
        for retry in (True, 2001, -1):
            with self.assertRaises(ValueError):
                repeat.duration(dict(obs, request_retry_ms=retry), 3_000_000_000)

    def test_trace_ignores_incidental_metadata_and_keeps_sockets(self):
        _, row, _, _ = self.fixture()
        before = repeat.trace(row)
        event = row["observed"]["datagrams"][0]
        event["note"] = "changed"
        self.assertEqual(repeat.trace(row), before)
        event["peer_port"] += 1
        self.assertNotEqual(repeat.trace(row), before)
        with self.assertRaisesRegex(ValueError, "different scheduled"):
            repeat.result(row, dict(row, client="south", server="north"), {})

    def test_wheel_requires_installed_and_source_bytes(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            wheel = root / "wheel/aiocoap-0.4.16-py3-none-any.whl"
            wheel.parent.mkdir()
            with ZipFile(wheel, "w") as archive:
                archive.writestr("aiocoap/__init__.py", b"example")
            for base in ("site", "aiocoap"):
                file = root / base / "aiocoap/__init__.py"
                file.parent.mkdir(parents=True)
                file.write_bytes(b"example")
            pin = sha256(wheel.read_bytes()).hexdigest()
            self.assertEqual(repeat.package(root, pin), 1)
            with self.assertRaises(ValueError):
                repeat.package(root, "0"*64)
            file.write_bytes(b"different")
            with self.assertRaises(ValueError):
                repeat.package(root, pin)
            file.write_bytes(b"example")
            (root / "site/aiocoap/extra.py").touch()
            with self.assertRaises(ValueError):
                repeat.package(root, pin)

    def test_repeat_evidence_is_separate_in_exports(self):
        data = compare(*sample())
        baseline = deepcopy(data)
        trial = dict(status="FAIL", loss="Not reached", reason="Early failure", prior="PASS",
                     prior_reason="Verified", prior_loss="Injected")
        data["repeat"] = dict(scope="Loopback", manifest="a"*64, controls={}, processes=2, checks={"0": trial})
        rendered = nc.render(data)
        for field in ("Early failure", "Clean reason · Verified", "Clean drop · Injected", "Repeat drop · Not reached"):
            self.assertIn(field.encode(), rendered["summary.md"])
        self.assertIn(b"repeat_evidence", rendered["cells.csv"])
        self.assertNotIn(b"repeat_evidence", nc.render(baseline)["cells.csv"])
        self.assertEqual(data["register"], baseline["register"])


class SourceReplay(unittest.TestCase):
    def test_five_peers_cover_both_roles_and_all_directed_pairs(self):
        cases = json.loads(Path(__file__).with_name("cases.json").read_bytes())["cases"]
        roster = replay.schedule({case["id"]: case for case in cases})
        self.assertEqual(len(roster), 370)
        for name in ("I-GET", "I-BLOCK2-LOSS"):
            self.assertEqual({(actor, peer) for td, role, actor, peer in roster if td == name},
                             {(a, b) for a in replay.STACKS for b in replay.STACKS if a != b})
        self.assertEqual({role for td, role, actor, _ in roster if td == "P-GET"}, {"client", "server"})

    def test_changed_history_or_copied_attempt(self):
        reg, _ = sample()
        entry = reg["rows"][0]
        cell = entry["cell"]
        cell["historical"] = "#/historical/rows/0"
        reg["revisions"] = dict(core="c", suite="s")
        old = dict(scheduled=True, requirement=cell["expected"], status="PASS",
                   role="pair", actor="north", server="south", case="I-GET",
                   obligation=entry["obligation"], trials=deepcopy(entry["trials"]))
        reg["images"] = {k: reg["images"][nc.CLEAN] for k in replay.ATTEMPTS}
        entry["attempts"] = {k: dict(entry["attempts"][nc.CLEAN], loss=None) for k in replay.ATTEMPTS}
        attempt = dict(entry["attempts"][nc.CLEAN])
        del attempt["pointer"], attempt["evidence_type"]
        matrix = dict(schema="private-coap-view/58",
                      historical=dict(rows=[old], versions=reg["versions"], archive_core="c", archive_suite="s"),
                      common={k: dict(rows=[dict(attempt)], images=reg["images"][k]) for k in replay.ATTEMPTS})
        replay.check_history(reg, matrix)
        for key, value in (("scheduled", 1), ("status", "FAIL"), ("trials", []), ("actor", "south")):
            bad = deepcopy(matrix)
            bad["historical"]["rows"][0][key] = value
            with self.assertRaises(ValueError):
                replay.check_history(reg, bad)
        for name in replay.ATTEMPTS:
            bad = deepcopy(matrix)
            bad["common"][name]["rows"][0]["index"] = False
            with self.assertRaisesRegex(ValueError, "matrix attempt"):
                replay.check_history(reg, bad)

    @staticmethod
    def events(*messages):
        return [dict(direction="reference-to-client" if i == 1 else "client-to-reference",
                     local_port=4001, peer_port=4002, hex=msg.hex()) for i, msg in enumerate(messages)]

    def test_packet_pass_requires_independent_wire_and_application_match(self):
        case = dict(id="P-GET", kind="get", path="test", body="answer", code=69)
        request = wire.request("test")
        response = wire.response(wire.ACK, 69, wire.REQUEST_MID, wire.REQUEST_TOKEN, b"answer")
        raw = self.events(request, response)
        row = dict(case=case["id"], implementation="north", role="client", status="PASS", reason="Observed the declared acceptance criteria.",
                   observed=dict(datagrams=raw, elapsed_ms=1, client_stdout="RESULT 69 616e73776572", client_exit=0))
        attempt = dict(case=case["id"], actor="north", server="", role="client", status="PASS",
                       reason="Observed the declared acceptance criteria.", datagrams=2, loss=None)
        seen = set()
        self.assertEqual(replay.check_result(case, row, attempt, seen), "UDP replay")
        with self.assertRaisesRegex(ValueError, "reused"):
            replay.check_result(case, deepcopy(row), attempt, seen)
        for key, value in (("client_stdout", "RESULT 69"), ("datagrams", raw[:1]),
                           ("datagrams", raw[::-1]), ("client_exit", False)):
            bad = deepcopy(row)
            bad["observed"][key] = value
            with self.assertRaises(ValueError):
                replay.check_result(case, bad, attempt, set())
        with self.assertRaisesRegex(ValueError, "clean result"):
            replay.check_result(case, dict(row, client="north"), attempt, set())

    def test_real_failure_before_loss_cannot_claim_drop(self):
        case = dict(id="R-BLOCK2-LOSS", kind="block2-loss", path="large")
        request = wire.request("large", extra_options=bytes.fromhex("c102"))
        response = wire.response(wire.ACK, 69, wire.REQUEST_MID, wire.REQUEST_TOKEN,
                                 wire.LARGE_BODY[:64], options=bytes.fromhex("d10a0a"))
        follow = wire.request("large", mid=b"ab", extra_options=bytes.fromhex("c11a"))
        raw = self.events(request, response, follow)
        row = dict(case=case["id"], implementation="north", role="client", status="FAIL",
                   reason="Block2 request must clear M", observed=dict(datagrams=raw, blocks=1, elapsed_ms=1))
        attempt = dict(case=case["id"], actor="north", server="", role="client", status="FAIL",
                       reason=row["reason"], datagrams=3, loss="not reached")
        self.assertEqual(replay.check_result(case, row, attempt, set()), "Block2 failure replay")
        with self.assertRaises(ValueError):
            replay.check_result(case, row, dict(attempt, loss="injected"), set())
        for key in ("request_retry_ms", "dropped_request", "fault"):
            bad = deepcopy(row)
            bad["observed"][key] = 1
            with self.assertRaises(ValueError):
                replay.check_result(case, bad, attempt, set())

    def test_separate_client_send_order_and_pass_summary(self):
        ok = "Observed the declared acceptance criteria."
        case = dict(id="P-SEPARATE", kind="separate", path="test", body="A", code=69)
        other = (int.from_bytes(wire.REQUEST_MID, "big") ^ 0x8000).to_bytes(2, "big")
        ask = wire.request("test")
        empty = wire.header(wire.ACK, 0, wire.REQUEST_MID)
        reply = wire.response(wire.CON, 69, other, wire.REQUEST_TOKEN, b"A")
        ack = wire.header(wire.ACK, 0, other)
        packets = self.events(ask, empty, reply, ack)
        packets[2]["direction"] = "reference-to-client"
        row = dict(case=case["id"], implementation="north", role="client", status="PASS", reason=ok,
                   observed=dict(datagrams=packets, elapsed_ms=1, client_stdout="RESULT 69 41", client_exit=0))
        att = dict(case=case["id"], actor="north", server="", role="client", status="PASS",
                   reason=ok, datagrams=4, loss=None)
        self.assertEqual(replay.check_result(case, row, att, set()), "UDP replay")
        with self.assertRaisesRegex(ValueError, "reason"):
            replay.check_result(case, dict(row, reason="Failed"), dict(att, reason="Failed"), set())
        packets.append(packets.pop(1))
        with self.assertRaisesRegex(ValueError, "Empty ACK"):
            replay.check_result(case, row, att, set())

    def test_command_and_script_cannot_substitute_for_another_peer(self):
        paths = {"coaptic": "coaptic-udp.exe", "coap-rs": "coap-rs-peer.exe",
                 "go-coap": "common-coap.exe", "libcoap": "common-libcoap.exe", "aiocoap": "python.exe"}
        scripts = {"coaptic": "coaptic-udp/src/main.rs", "coap-rs": "coap-rs-peer/src/main.rs",
                   "aiocoap": "aiocoap_peer.py"}
        peers = {name: dict(command=[cmd], bundled_adapter=name in scripts) for name, cmd in paths.items()}
        peers["aiocoap"]["command"].append("aiocoap_peer.py")
        for name, script in scripts.items():
            path = Path(__file__).resolve().parent.parent / "peers" / script
            peers[name]["bundled_adapter_source_sha256"] = sha256(path.read_bytes()).hexdigest()
        replay.check_commands(peers)
        for name in peers:
            bad = deepcopy(peers)
            other = next(k for k in peers if k != name)
            bad[name]["command"] = peers[other]["command"]
            with self.assertRaisesRegex(ValueError, "command"):
                replay.check_commands(bad)
        for name in scripts:
            bad = deepcopy(peers)
            del bad[name]["bundled_adapter_source_sha256"]
            with self.assertRaisesRegex(ValueError, "source"):
                replay.check_commands(bad)

    def test_source_check_round_trip_and_no_new_grade(self):
        record = compare(*sample())
        before = deepcopy(record["coverage"])
        record["source_replay"] = dict(scope=replay.SCOPE, suite="1"*40, core="2"*40, results="a"*64,
                                       counts={"Record only": 1},
                                       checks=[dict(index=0, outcome="Record only", row_sha256="d"*64)])
        exports = nc.render(record)
        self.assertEqual(exports, nc.render(json.loads(exports["record.json"])))
        self.assertEqual(record["coverage"], before)
        for name in ("summary.md", "index.html", "cells.csv"):
            self.assertIn(b"Record only", exports[name])
        self.assertIn(b"clean_row_sha256", exports["cells.csv"])
        record["source_replay"]["checks"][0]["index"] = 1
        with self.assertRaisesRegex(ValueError, "order"):
            nc.render(record)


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

    def test_execution_coverage_is_disjoint_and_bound_to_evidence(self):
        reg, review = sample()
        row = reg["rows"][0]
        cell, clean = row["cell"], row["attempts"][nc.CLEAN]
        self.assertEqual(compare(reg, review)["coverage"][0]["group"], "Separate support")
        review["rows"][0].update(server_version="3")
        with self.assertRaises(ValueError):
            compare(reg, review)
        review["rows"].clear()
        clean.update(status="PASS", evidence_type="Datagrams", datagrams=2)
        cell.update(clean="PASS")
        self.assertEqual(compare(reg, review)["coverage"][0]["group"], "Packet pass")
        for trial in [cell, *row["attempts"].values()]:
            trial.update(case="S-OSCORE-KAT", role="client", server="")
        cell["server_version"] = ""
        with self.assertRaisesRegex(ValueError, "derivation"):
            compare(reg, review)
        for trial in row["attempts"].values():
            trial.update(evidence_type="Local derivation", datagrams=0)
        result = compare(reg, review)
        self.assertEqual(result["coverage"][0]["group"], "Local pass")
        files = nc.render(result)
        for name in ("record.json", "index.html", "summary.md", "cells.csv"):
            self.assertIn(b"Local pass", files[name])
        clean.update(datagrams=1)
        with self.assertRaisesRegex(ValueError, "evidence type"):
            compare(reg, review)

    def test_loss_pass_requires_injection_and_preserves_early_failure(self):
        reg, review = sample()
        row = reg["rows"][0]
        cell, clean = row["cell"], row["attempts"][nc.CLEAN]
        review["rows"].clear()
        for trial in [cell, *row["attempts"].values()]:
            trial["case"] = "I-BLOCK2-LOSS"
        cell.update(clean="PASS")
        row["attempts"]["First"].update(loss="injected", datagrams=9)
        clean.update(status="PASS", evidence_type="Datagrams", datagrams=9)
        for marker in (None, "not reached", "unverified", True):
            clean["loss"] = marker
            with self.subTest(marker=marker), self.assertRaisesRegex(ValueError, "loss"):
                compare(reg, review)
        clean.update(loss="injected", datagrams=8)
        with self.assertRaisesRegex(ValueError, "loss"):
            compare(reg, review)
        clean["datagrams"] = 9
        self.assertEqual(compare(reg, review)["coverage"][0]["group"], "Packet pass")
        cell.update(clean="FAIL", grade="FAIL", original="FAIL")
        clean.update(status="FAIL", loss="not reached", reason="Rejected request before drop.")
        row["trials"][0].update(status="FAIL", reason=clean["reason"])
        result = compare(reg, review)
        self.assertEqual(result["coverage"][0]["group"], "Failed before loss")
        self.assertIn(b"Failed before loss", nc.render(result)["summary.md"])
        self.assertIn(b"not reached", nc.render(result)["cells.csv"])
        clean["loss"] = "injected"
        self.assertEqual(compare(reg, review)["coverage"][0]["group"], "Clean failure")

    def test_omissions_are_pinned_ordered_and_observational(self):
        reg, review = sample()
        row = reg["rows"][0]
        row["cell"].update(grade="FAIL", original="FAIL")
        row["trials"][0]["status"] = "FAIL"
        review["rows"].clear()
        review["evidence"]["Limits plan"] = "1"*64
        reg["sources"] = {"matrix": "2"*64}
        item = dict(source="Repeat", container="a"*64, locator="rows/3", note="Different configuration",
                    subset_digest="3"*64)
        entry = dict(id=0, actor="north", role="pair", version="1", peer="south", case="I-GET",
                     expected="Verify the reply.", original="FAIL", common="NOT TESTED", register="FAIL",
                     basis=row["basis"], historical_trials=[], references=[], observations=[item["note"]],
                     next="Repeat with identical limits.", detail=[item])
        audit = dict(register="c"*64, role_review="d"*64, scope="Archive", archive=reg["sources"],
                     limits_plan="1"*64, positions=[entry])

        def join(a, pin="4"*64):
            return nc.reconcile(reg, review, "c"*64, "d"*64, omissions=a, omissions_pin=pin)

        with self.assertRaises(ValueError):
            join(audit, None)
        with self.assertRaises(ValueError):
            join(None)
        self.assertEqual(compare(reg, review)["coverage"][0]["group"], "Nonpass omitted")
        record = join(audit)
        self.assertEqual(record["coverage"], [dict(id=0, group="Nonpass omitted", action=entry["next"])])
        self.assertEqual(record["register"]["rows"][0]["cell"]["clean"], "NOT TESTED")
        files = nc.render(record)
        self.assertIn(entry["next"].encode(), files["cells.csv"])
        self.assertIn(b"Nonpass omitted", files["summary.md"])
        self.assertEqual(nc.render(json.loads(files["record.json"])), files)
        for mutate in (lambda a: a.update(register="f"*64), lambda a: a.update(role_review="f"*64),
                       lambda a: a.update(archive={}), lambda a: a.update(limits_plan="f"*64),
                       lambda a: a["positions"].clear(), lambda a: a["positions"].append(entry),
                       lambda a: a["positions"][0].update(peer="north"),
                       lambda a: a["positions"][0].update(id=False),
                       lambda a: a["positions"][0].update(register="PASS"),
                       lambda a: a["positions"][0].update(common="PASS"),
                       lambda a: a["positions"][0].update(historical_trials=[{}]),
                       lambda a: a["positions"][0].update(observations=["PASS"]),
                       lambda a: a["positions"][0]["detail"].clear(),
                       lambda a: a["positions"][0]["detail"].append(dict(item, locator="other")),
                       lambda a: a["positions"][0]["detail"].append(dict(item, subset_digest="5"*64)),
                       lambda a: a["positions"][0]["detail"][0].update(source="Alias"),
                       lambda a: a["positions"][0]["detail"][0].update(container="5"*64)):
            copy = deepcopy(audit)
            mutate(copy)
            with self.subTest(mutate=mutate), self.assertRaises(ValueError):
                join(copy)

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
        for label in ("south 3 feature", "other 2 feature", "north 1 ", "south 2 A\nunknown 3 B"):
            cell["missing_native"] = [label]
            with self.subTest(label=label), self.assertRaises(ValueError):
                compare(reg, review)
        cell["missing_native"] = ["south 2 feature"]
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
