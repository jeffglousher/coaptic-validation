"""Native capability review cannot manufacture endpoint outcomes."""
import unittest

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
