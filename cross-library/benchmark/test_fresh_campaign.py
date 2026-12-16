"""Negative controls for source, launch, outcome and comparison identity."""
from copy import deepcopy
from hashlib import sha256
from pathlib import Path
from unittest import TestCase, mock

import fresh_build as build
import fresh_campaign as campaign
import fresh_provenance as proof
import fresh_view as view
import scope_gate
import receiver_view as receivers
import current_ledger
import current_report
import observe_non_receipt


class Fresh(TestCase):
    def test_only_checkout_newline_changes(self):
        lf = b"abc\ndef\n"
        win = lf.replace(b"\n", b"\r\n")
        self.assertEqual(build.source_hashes(win), build.source_hashes(lf))
        self.assertEqual(build.source_hashes(lf), {sha256(data).hexdigest() for data in (lf, win)})
        self.assertTrue(build.source_hashes(lf).isdisjoint(build.source_hashes(lf+b"x")))

    def test_go_wrong_source_version_or_build(self):
        root = Path("stage")
        command = ["build", "-mod=readonly", "-trimpath", "-o", str(root/"bin/common-coap.exe"), "./cmd/common-coap"]
        lines = ["image: go1.26.9", "path coaptic-benchmark-peer/cmd/common-coap",
                 "build vcs=git", "build vcs.modified=false", "build vcs.revision=right",
                 "build -trimpath=true", "build CGO_ENABLED=0", "build GOARCH=amd64", "build GOOS=windows"]
        go = dict(command=command, verified="all modules verified", version="go version go1.26.9 windows/amd64",
                  modules="\n".join(lines))
        proof.go_settings(root, go, "right")
        for old, new in (("false", "true"), ("right", "wrong"), ("go1.26.9", "go1.26.8"),
                         ("vcs=git", "vcs=git\nbuild vcs.modified=true"), ("-trimpath=true", "-trimpath=false")):
            with self.assertRaises(ValueError):
                proof.go_settings(root, dict(go, modules=go["modules"].replace(old, new)), "right")
        for change in (dict(command=[]), dict(verified="failed")):
            with self.assertRaises(ValueError):
                proof.go_settings(root, dict(go, **change), "right")

    def test_go_replaced_dependency(self):
        expected = "github.com/plgd-dev/go-coap/v3 v3.6.0 h1:GczDqDxS2ZKBfaXD4LkCOuJ8WH+1HLJd3igqgtPNeQI="
        dep = "dep "+expected
        build.verify_go(dep, expected)
        for broken in (dep+"\n=> ./other", dep+"\n"+dep, dep[:-1], "", dep.replace("3.6.0", "3.9.2")):
            with self.assertRaises(ValueError):
                build.verify_go(broken, expected)

    def test_rust_sources_cannot_be_replaced_by_image_hashes(self):
        root = Path(__file__).resolve().parents[3]
        rust = dict(cargo="cargo 1.99.1 (5f94df478 2026-08-27)", command=proof.RUST_CMD,
                    rustc="host: "+build.src.TARGET+"\nrelease: 1.99.1\n"
                          "commit-hash: 58cf8f9c35b355199727627d07ae34a4e2846d67",
                    records={k: dict(sha256="a"*64) for k in proof.FEATURES})
        final = dict(reason="build-finished", success=True)
        with self.assertRaisesRegex(ValueError, "incomplete Cargo log"):
            proof.rust_settings(root, dict(rust, records={}), [final])
        row = dict(reason="compiler-artifact", target=dict(name="coap"), profile=dict(proof.PROFILE, opt_level="0"))
        with mock.patch.object(Path, "read_text", return_value=""):
            for transcript in ([final], [row, row, final], [row, final]):
                with self.assertRaises(ValueError):
                    proof.rust_settings(root, rust, transcript)

    def test_launcher_and_command(self):
        root, exe = Path("stage"), Path("python")
        before = dict(suite=proof.SOURCE)
        record = dict(command=campaign.command(root, exe), launcher=proof.ORIGINAL, before=before)
        with mock.patch.object(campaign, "read", return_value=record):
            campaign.checked_start(root, exe, before, proof.RECEIPT)
            for key, value in (("launcher", "f"*64), ("command", record["command"][:-2]), ("before", {})):
                with mock.patch.object(campaign, "read", return_value=dict(record, **{key: value})):
                    with self.assertRaises(ValueError):
                        campaign.checked_start(root, exe, before, proof.RECEIPT)
        with mock.patch.object(campaign, "read", return_value={}):
            with self.assertRaisesRegex(ValueError, "build driver"):
                campaign.check_builders(root)

    def test_compare_preserves_every_changed_direction(self):
        rows = [dict(case=c, role=role, actor=a, server=b, status="NOT TESTED", loss=None)
                for c, role, a, b, scheduled in scope_gate.population() if scheduled]
        old = dict(rows=rows, rules={})
        new = deepcopy(old)
        new["rows"].reverse()
        self.assertEqual(view.compare(new, old), dict(matched=370, changed=[]))
        new["rows"][0]["loss"] = "not reached"
        new["rows"][1]["status"] = "FAIL"
        self.assertEqual(len(view.compare(new, old)["changed"]), 2)
        for bad in (dict(new, rules={"new": 1}), dict(new, rows=rows[:-1]+[rows[0]])):
            with self.assertRaises(ValueError):
                view.compare(bad, old)

    def test_pair_grid_and_omissions(self):
        trial = dict(images=dict(a={}, b={}), rules=dict(C=dict(role="pair", rfc="r", expect="ok", level="MUST")),
                     comparison=dict(matched=370, changed=[]), limits="limits", plan=dict(manifests={}, package="p"),
                     wheel="w", finish=dict(start="s", results="r"), receipt="end", launch="l",
                     rows=[dict(actor=a, server=b, case="C", role="pair", status="FAIL", reason="<reason>",
                                loss="not reached", index=i) for i, (a, b) in enumerate([("a", "b"), ("b", "a")])])
        def render():
            return view.directions(trial, current_report.table, current_report.verdict)
        html = render()
        self.assertEqual(html.count("1 FAIL"), 2)
        self.assertIn('<span class="sr">a client to b server · </span>', html)
        self.assertIn('<span class="sr">b client to a server · C · </span>', html)
        self.assertEqual(html.count("Server ungraded"), 2)
        self.assertNotIn("<reason>", html)
        trial["rows"][0] = trial["rows"][1]
        with self.assertRaisesRegex(ValueError, "direction"):
            render()

    def test_reject_copied_receiver_timings_even_after_small_edits(self):
        first = tuple(range(1, 17))
        seen = set()
        receivers.live.record_intervals(seen, first)
        for copied in (first, (7,)+first[1:], (17, 18, 19, 20)+first[4:], first[:8]):
            with self.assertRaisesRegex(ValueError, "copied"):
                receivers.live.record_intervals(seen, copied)
        receivers.live.record_intervals(seen, (17, 18, 19, 20, 21)+first[5:])

    def test_receiver_pair_must_change_only_second_request(self):
        events = [dict(tx="42"+format(n*16+2, "02x"), rx="61") for n in range(16)]
        row = dict(arms=[dict(events=events), dict(events=deepcopy(events))])
        row["arms"][1]["events"][1]["tx"] = "421a"
        receivers.paired(row)
        for i, change in ((1, dict(tx="4212")), (1, dict(rx="62")), (2, dict(tx="422a"))):
            bad = deepcopy(row)
            bad["arms"][1]["events"][i].update(change)
            with self.assertRaises(ValueError):
                receivers.paired(bad)

    def test_seed_is_visible_in_every_non_trial(self):
        record = observe_non_receipt.reviewed()
        rows = list(current_ledger.non_rows(record))
        self.assertEqual(len(rows), 6)
        self.assertTrue(all(record["policy"]["seed"] in r["applicability"] for r in rows))

    def test_roster_requires_both_clean_receipts(self):
        plan = dict(suite=next(iter(current_report.common.REVIEWED))[0], core=build.src.CANDIDATE)
        files = {k: dict(sha256=v) for k, v in current_report.REVIEWED_FILES.items()}
        current_report.check_roster(plan, files)
        for key in (view.LABEL, "Clean receipt", receivers.LABEL):
            with self.assertRaises(ValueError):
                current_report.check_roster(plan, {k: v for k, v in files.items() if k != key})
