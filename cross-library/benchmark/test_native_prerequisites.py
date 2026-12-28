"""Native capability review cannot manufacture endpoint outcomes."""
from hashlib import sha256
import unittest

import native_decisions as decisions

from native_prerequisites import check_pending, pending


class Prerequisites(unittest.TestCase):
    pair = dict(actor="client-lib", version="1.0", server="server-lib", server_version="2.0",
                role="pair", grade="NOT TESTED", exclusion=False, disposition="Open")
    gap = ("server-lib", "2.0", "OSCORE")

    def test_missing_feature_keeps_the_result_open(self):
        row = self.pair.copy()
        status = pending(row, missing=[self.gap])
        self.assertEqual(status, dict(execution="BLOCKED", capability="UNIMPLEMENTED",
                                      testability="UNTESTABLE", missing_native=["server-lib 2.0 OSCORE"]))
        self.assertEqual(row, self.pair)
        self.assertTrue(row.keys().isdisjoint(status))

    def test_imported_labels_round_trip_for_both_roles(self):
        status = pending(self.pair, missing=[self.gap, ("client-lib", "1.0", "key exchange")])
        row = self.pair | status
        check_pending(row)
        check_pending(self.pair | pending(self.pair, physical=True))
        for labels in ([], ["other 2.0 OSCORE"], ["server-lib 2.01 OSCORE"], ["server-lib 2.0"],
                       ["server-lib 2.0  OSCORE"], ["server-lib 2.0 OSCORE\nother 1.0 EDHOC"],
                       ["server-lib 2.0 OSCORE"] * 2, [None], "server-lib 2.0 OSCORE"):
            with self.subTest(labels=labels), self.assertRaises(ValueError):
                check_pending(row | dict(missing_native=labels))
        for change in (dict(testability=""), dict(capability=""), dict(execution="AWAITING HARDWARE"),
                       dict(grade="PASS"), dict(exclusion=True), dict(disposition="Recorded")):
            with self.subTest(change=change), self.assertRaises(ValueError):
                check_pending(row | change)

    def test_ambiguous_build_identity_cannot_be_serialized(self):
        row = self.pair | dict(actor="lib", version="1", server="lib 1", server_version="build")
        with self.assertRaises(ValueError):
            pending(row, missing=[("lib 1", "build", "EDHOC")])
        for feature in ("", "A\nB", "A\x00B", " A"):
            with self.subTest(feature=feature), self.assertRaises(ValueError):
                pending(self.pair, missing=[("client-lib", "1.0", feature)])

    def test_both_peers_share_one_position(self):
        result = pending(self.pair, missing=[("client-lib", "1.0", "EDHOC"), self.gap])
        self.assertEqual(result["missing_native"], ["client-lib 1.0 EDHOC", "server-lib 2.0 OSCORE"])
        with self.assertRaises(ValueError):
            pending(self.pair, missing=[self.gap, self.gap])

    def test_no_cross_version_or_cross_peer_transfer(self):
        for patch in (dict(server_version="2.1"), dict(server="other"), dict(version=""),
                      dict(role="client"), dict(role=""), dict(server_version="")):
            with self.subTest(patch=patch), self.assertRaises(ValueError):
                pending(self.pair | patch, missing=[self.gap])

    def test_no_failed_excluded_or_unreviewed_cases(self):
        for patch in (dict(grade="FAIL"), dict(grade="PASS"), dict(exclusion=True),
                      dict(grade="NOT IMPLEMENTED"), dict(disposition="Approved exclusion")):
            with self.subTest(patch=patch), self.assertRaises(ValueError):
                pending(self.pair | patch, missing=[self.gap])
        with self.assertRaises(ValueError):
            pending(self.pair)
        with self.assertRaises(ValueError):
            pending(self.pair, missing=["abc"])

    def test_equipment_requires_a_native_path(self):
        for role in ("client", "server"):
            one = self.pair | dict(role=role, server="", server_version="")
            self.assertEqual(pending(one, physical=True),
                             dict(execution="AWAITING HARDWARE", capability="",
                                  testability="PHYSICAL TEST REQUIRED", missing_native=[]))
            with self.assertRaises(ValueError):
                pending(one, missing=[("client-lib", "1.0", "OSCORE")], physical=True)


class Decisions(unittest.TestCase):
    def fixture(self):
        row = dict(Prerequisites.pair, case="S-OSCORE-INTEROP", id=1, group="Blocked", expected="Read",
                   references="8613", boundary="Native", finding="No path")
        gaps = [Prerequisites.gap, ("server-lib", "2.0", "EDHOC")]
        row.update(pending(row, missing=gaps))
        entry = dict(row, direction="client-lib 1.0 → server-lib 2.0", coaptic=False, blockers=row["missing_native"],
                     applicability="Native", reason="No path", linked=[], next_step="Retest")
        return row, entry

    def test_distinguish_missing_endpoint_from_participant(self):
        row, entry = self.fixture()
        decision = decisions.check_open(row, entry)
        self.assertEqual(decision["kind"], "One peer")
        self.assertEqual([x["role"] for x in decision["missing"]], ["server", "server"])
        self.assertEqual([x["feature"] for x in decision["missing"]], ["OSCORE", "EDHOC"])
        row.update(pending(row, missing=[Prerequisites.gap, ("client-lib", "1.0", "OSCORE")]))
        result = decisions.check_open(row, dict(entry, blockers=row["missing_native"]))
        self.assertEqual(result["kind"], "Both peers")
        self.assertEqual([x["role"] for x in result["missing"]], ["server", "client"])

    def test_no_cross_role_or_reassigned_blockers(self):
        row, entry = self.fixture()
        for bad in (dict(id=True), dict(coaptic=True), dict(direction="server-lib 2.0 → client-lib 1.0"),
                    dict(blockers=["client-lib 1.0 OSCORE"]), dict(grade="PASS"), dict(linked=["a", "a"])):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                decisions.check_open(row, dict(entry, **bad))

    def test_adjacent_controls_keep_order_and_scope(self):
        row, _ = self.fixture()
        control = dict(kind="Different stock version", participant="", client=row["actor"], server=row["server"])
        sources = dict(correct=control, reverse=dict(control, client=row["server"], server=row["actor"]),
                       host=dict(kind="Host control only", participant=row["actor"], client="", server=""),
                       package=dict(kind="Package only", participant=row["actor"], client="", server=""))
        self.assertEqual(decisions.control_links(row, sources), {"correct"})
        sources["correct"]["profile"] = "3.0"
        sources["again"] = dict(sources["correct"])
        entry = dict(linked=["correct", "again"])
        self.assertEqual(decisions.describe_controls(row, entry, sources), [
            dict(kind=control["kind"], actor="client-lib → server-lib", profile="3.0", links=2)])
        with self.assertRaises(ValueError):
            decisions.describe_controls(row, dict(linked=["reverse", "again"]), sources)
        sources["host"]["profile"] = "Process only"
        controls = decisions.describe_controls(dict(row, case="S-PERSISTENCE"), dict(linked=["host"]), sources)
        self.assertEqual(controls[0]["actor"], row["actor"])
        for case, expected in (("S-PERSISTENCE", {"host"}), ("S-OSCORE-KAT", {"package"}), ("S-EDHOC", set())):
            self.assertEqual(decisions.control_links(dict(row, case=case), sources), expected)

    def test_approval_tied_to_position_and_reopening_rule(self):
        cell = dict(id=1, exclusion=True, grade="NOT TESTED", disposition="Approved exclusion",
                    reason="No path", boundary="Keep other evidence", finding="Absent", next_step="Recheck")
        item = dict(id=1, approved=True, basis=cell["reason"], preserve=cell["boundary"],
                    rationale=cell["finding"], reopen=cell["next_step"])
        decisions.check_exclusion(cell, item)
        for change in (dict(approved=1), dict(id=True), dict(id=3), dict(rationale="Absent?"), dict(reopen="Never")):
            with self.assertRaises(ValueError):
                decisions.check_exclusion(cell, dict(item, **change))
        with self.assertRaises(ValueError):
            decisions.by_id([item, item.copy()])

    def test_resolve_only_permitted_in_memory_collections(self):
        evidence = dict(keys=dict(records=[{"one/two": {"~": 1}}]), unrelated={"0": 1})
        self.assertEqual(decisions.resolve(evidence, "#/keys/records/0/one~1two/~0"), sha256(b"1").hexdigest())
        for ref in ("#/keys/records/-1", "#/keys/records/00", "#/keys/records/1",
                    "#/keys/records/0/one~2two", "#/unrelated/0"):
            with self.assertRaises(ValueError):
                decisions.resolve(evidence, ref)
