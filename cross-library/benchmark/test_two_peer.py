"""Guard against false overlap, contradictory releases and incorrectly timed work."""
import unittest
import json
import gzip
from pathlib import Path
from copy import deepcopy

import two_peer_view as view

import two_peer as pair


class DualWindows(unittest.TestCase):
    def test_disjoint_despite_simultaneous_signals(self):
        row = dict(sent=dict(left=0,right=1),received=dict(left=100,right=202),
                   report={k:dict(elapsed_ns=100) for k in pair.CLIENTS})
        self.assertEqual(pair.overlap(row),0)
        row["received"]["right"]=101
        self.assertEqual(pair.overlap(row),99)
        row["received"]["right"]=100
        with self.assertRaisesRegex(ValueError,"duration"):
            pair.overlap(row)

    def test_gates_account_for_launch_uncertainty(self):
        row = dict(sent=dict(left=40,right=41),received=dict(left=160,right=157),
                   report=dict(left=dict(elapsed_ns=110),right=dict(elapsed_ns=100)))
        self.assertEqual(pair.overlap(row),84)

    def test_rotation_includes_both_orders_per_server_size(self):
        plan = pair.plan()
        self.assertEqual(len(plan),36)
        for size in (64,4096):
            for server in (pair.base.RUST,pair.base.C):
                rows = [r for r in plan if r["size"]==size and r["server"]==server]
                self.assertEqual(len(rows),9)
                for turn in range(4):
                    self.assertEqual(len([r for r in rows if r.get("turn")==turn]),2)
                self.assertEqual(sum(r["slot"]%2 for r in rows if "turn" in r),4)


class PairedReceipts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = Path(__file__).parent/"evidence/windows-20261211/extended"
        cls.data = view.load(cls.root)

    def proof(self, index=1):
        ref = self.data["controls"][index]
        return json.loads(gzip.decompress((self.root/ref["evidence"]).read_bytes()))

    def timed(self, index=0):
        ref = self.data["windows"][index]
        return json.loads(gzip.decompress((self.root/ref["evidence"]).read_bytes()))

    def reject(self, row, via=False):
        with self.assertRaises((ValueError,pair.wire.Mismatch)):
            pair.check(row,row["spec"],via,set(),set())

    def test_control_rejects_corruption_even_with_updated_local_digest(self):
        for slot in (0,1,2,3):
            original = self.proof(slot)
            for index in (2,-1):
                row = deepcopy(original)
                e = row["events"][index]
                raw = pair.b64decode(e["wire"])
                raw = raw[:-1]+bytes([raw[-1]^1])
                e.update(wire=pair.b64encode(raw).decode(),forwarded_sha256=pair.sha256(raw).hexdigest())
                self.reject(row,True)

    def test_wire_requires_both_ports_and_hold_before_forward(self):
        row = self.proof()
        row["events"][0]["via"] = row["destinations"]["right"]
        self.reject(row,True)
        row = self.proof()
        row["events"][0]["sent"] = row["events"][1]["received"]-1
        self.reject(row,True)
        row = self.proof()
        row["events"][-2:] = row["events"][-2:][::-1]
        self.reject(row,True)

    def test_edited_request_and_response_token_do_not_authorize_block_change(self):
        row = self.proof()
        for i in (4,6):
            e = row["events"][i]
            raw = bytearray(pair.b64decode(e["wire"]))
            raw[4] ^= 1
            e.update(wire=pair.b64encode(raw).decode(),forwarded_sha256=pair.sha256(raw).hexdigest())
        self.reject(row,True)

    def test_timed_receipts_cannot_reuse_socket_report_or_worker(self):
        for field in ("bindings","report"):
            row = self.timed()
            row[field]["right"] = row[field]["left"]
            self.reject(row)
        row = self.timed()
        row["bindings"]["left"]["port"]=row["port"]
        self.reject(row)
        row = self.timed()
        row["destinations"]["right"]+=1
        self.reject(row)

    def test_time_and_resource_bounds_cover_each_client_and_server(self):
        for name in pair.ROLES:
            for kind in ("idle","peak","zero"):
                row = self.timed()
                if kind=="idle":
                    for phase in ("before","after"):
                        row[phase][name]["cpu_user_seconds"] += 3
                elif kind=="peak":
                    row["before"][name]["memory"]["peak_wset"] = row["after"][name]["memory"]["peak_wset"]+1
                else:
                    row["after"][name]["memory"]["private"]=0
                with self.subTest(name=name,kind=kind):
                    self.reject(row)

    def test_profile_substitutions_are_rejected_before_ranking(self):
        for edit in (dict(security="oscore"),dict(pending_call_metadata_bytes=1),dict(warmup=0),
                     dict(operation_deadline_ms=999),dict(long_window=True),dict(readability_waits=2),
                     dict(bootstrap_echo_retries=1),dict(extra=0),dict(completed=pair.OPS-1)):
            row = self.timed()
            row["report"]["right"].update(edit)
            self.reject(row)

    def test_each_submission_and_cpu_denominator_is_independent(self):
        for i,w in enumerate(self.data["windows"]):
            raw = self.timed(i)
            for actor in pair.ROLES:
                delta = pair.grade.ticks(raw["after"][actor])-pair.grade.ticks(raw["before"][actor])
                count = 2*pair.OPS if actor=="server" else pair.OPS
                self.assertEqual(w["costs"][actor]["cpu_ns_per_completion"],delta*pair.grade.TICK/count)
            self.assertEqual(w["useful_hz"],2*pair.OPS*10**9/(raw["measured"]-raw["run"]))
            self.assertEqual(w["late"],sum(v["late"] for v in w["clients"].values()))

    def test_balanced_order_and_interruption_are_mandatory(self):
        rows = deepcopy(self.data["windows"])
        rows[0]["interrupted"] = {"error":"setup incomplete"}
        self.assertEqual(view.compare(rows,64)["direction"],"Inconclusive")
        rows[1] = rows[0]
        with self.assertRaisesRegex(ValueError,"order"):
            view.compare(rows,64)

    def test_interruption_preserves_completed_peer_and_failures(self):
        data = deepcopy(self.data)
        rows = data["windows"]
        kind, other = view.SERVERS
        own = [w for w in rows if w["server"] == kind and w["size"] == 64]
        own[0]["interrupted"] = {"error": "fixture"}
        comparison = view.compare(rows, 64)
        self.assertEqual(comparison["blocked"][kind]["status"], "BLOCKED")
        self.assertEqual(comparison["totals"], {other: self.data["comparisons"][0]["totals"][other]})
        self.assertEqual(comparison["rounds"], [])
        own[1]["timing"] = False
        result = view.compare(rows, 64)
        b = result["blocked"][kind]
        self.assertEqual((b["status"], b["passed"], b["complete"], b["completed"]), ("FAIL", 6, 7, 44_800))
        data["comparisons"][0] = result
        report = view.markdown(data)
        self.assertIn(f"| 64 | {kind} | 44,800 | {b['late']:,} | FAIL", report)
        self.assertEqual(report.count(f"| {kind} · incomplete (7/8 observed) |"), 3)

    def test_no_survivors_is_blocked_without_costs(self):
        rows = deepcopy(self.data["windows"])
        for w in rows:
            w["interrupted"] = {"error": "fixture"}
        comparison = view.compare(rows, 64)
        self.assertEqual(comparison["totals"], {})
        self.assertEqual(set(comparison["blocked"]), set(view.SERVERS))
        report = view.markdown(dict(self.data, windows=rows, comparisons=[comparison]))
        self.assertEqual(report.count("BLOCKED · no observed windows"), 2)
        self.assertNotIn("0/0", report)
        for b in comparison["blocked"].values():
            self.assertEqual((b["status"], b["complete"], b["costs"]), ("BLOCKED", 0, {}))

    def test_report_uses_the_idle_floor_per_role(self):
        data = deepcopy(self.data)
        def rows():
            report = view.markdown(data)
            self.assertIn("Both client processes run Coaptic", report)
            section = report.split("### Process accounting")[1].split("### Same-binary")[0]
            return [line.split("|")[6].strip() for line in section.splitlines()
                    if line.startswith(("| 64 |", "| 4096 |"))]
        self.assertEqual(rows(), ["Unresolved"]*12)
        boundary = data["policy"]["min_cpu_ticks"] * data["policy"]["tick_ns"]
        server = data["comparisons"][0]["totals"]["coaptic-async"]["costs"]["server"]
        server["idle_cpu_ns"] = [boundary]*3
        self.assertEqual(rows(), ["312.500 [312.500, 312.500]"]+["Unresolved"]*11)
        server["idle_cpu_ns"][1] -= 1
        self.assertEqual(rows(), ["Unresolved"]*12)

    def test_repeat_guard_cycle_direction_and_each_lane_veto_ranking(self):
        rows = [dict(timing=True,cpu_floor=True) for _ in range(16)]
        rounds = [dict(delta=-50000,cycles=-2000,rust_repeat=2000,c_repeat=-3000) for _ in range(4)]
        self.assertEqual(view.decide(rounds,rows)["direction"],"Lower")
        for field in ("timing","cpu_floor"):
            zero = dict(rows[-1])
            zero[field] = False
            self.assertEqual(view.decide(rounds,rows[:-1]+[zero])["direction"],"Inconclusive")
        for bad in (dict(rust_repeat=50000),dict(c_repeat=-52000),dict(cycles=2),dict(delta=50000)):
            test = rounds[:-1]+[dict(rounds[-1],**bad)]
            self.assertEqual(view.decide(test,rows)["direction"],"Inconclusive")
