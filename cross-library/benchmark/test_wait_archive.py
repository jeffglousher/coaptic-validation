"""No new execution or active CPU evidence from a replayed adapter trial."""
from copy import deepcopy
from collections import Counter
from hashlib import sha256
import driver_sources as ds
from itertools import chain
import unittest

import audit_release
from current_ledger import entry
import wait_archive as ev
import wait_view as view


class WaitWindows(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw=audit_release.load_archive()[ev.NAME]
        cls.data=ev.collect({ev.NAME:cls.raw})

    def test_receipts(self):
        windows=list(view.windows(self.data))
        self.assertEqual(len(windows),8)
        self.assertEqual(len({r["canonical_window_sha256"] for r in windows}),8)
        self.assertEqual("".join(r["arm"] for r in windows),"ABBABAAB")
        self.assertEqual([r["idle_ticks"] for r in windows],[1]+[0]*7)
        self.assertEqual([r["reported_idle_cpu_fraction"] for r in windows],
                         [15_625_000/windows[0]["idle_ns"]]+[0]*7)
        self.assertTrue(all(r["cargo_fresh"] for r in windows))
        self.assertEqual({r["image"] for r in windows},{ev.IMAGE})
        self.assertEqual([r["p95_ns"] for r in windows],
                         [41522300,2000800,1934100,41402300,2036600,41379900,41453600,1965200])
        events=list(view.trials(self.data,entry))
        self.assertEqual([t["pointer"] for t in events],[w["pointer"] for w in windows])
        self.assertEqual({(t["verdict"],t["server"],t["client"]) for t in events},{("UNRANKED","coaptic","")})
        self.assertTrue(all("wire.py" in t["limits"] for t in events))
        self.assertIn("1 server CPU unit.",events[0]["actual"])
        self.assertIn("0 server CPU units.",events[-1]["actual"])
        self.assertTrue(all(r["canonical_window_sha256"] in e["evidence"]
                            for r,e in zip(windows,events,strict=True)))
        self.assertEqual(len(list(ev.adjacent(self.data))),12)
        self.assertEqual([round(c["change_percent"],3) for c in ev.adjacent(self.data) if c["metric"]=="p95_ns"],
                         [-95.181,-95.329,-95.078,-95.259])

    def test_deterministic_reads(self):
        frame_rows=list(view.frames(self.data))
        self.assertEqual(len(frame_rows),224)
        self.assertEqual(sum(r["occurrences"]*2 for r in frame_rows),3584)
        self.assertEqual(len({r["tx"] for r in frame_rows}),224)
        self.assertEqual(len({r["rx"] for r in frame_rows}),224)
        reads=list(view.reads(self.data))
        self.assertEqual(len(reads),112)
        self.assertEqual(len({r["pointer"] for r in reads}),112)
        self.assertEqual(sum(r["first_after_idle"] for r in reads),8)
        self.assertEqual(sum(r["phase"]=="measured" for r in reads),96)
        for row in reads:
            window=self.raw["windows"][row["window"]]
            stored=window["reads"][row["position"]]["datagrams"]
            projection=self.data["templates"][row["position"]]
            self.assertEqual(list(chain.from_iterable((f["tx"],f["rx"]) for f in projection)),
                             [p["hex"] for p in stored])

    def test_reject_missing_or_corrupted_pairs(self):
        window=self.raw["windows"][1]
        for idx in (0,1,30,31):
            for attr,value in (("hex","00"),("direction","client"),("peer_port",0)):
                copy=deepcopy(window)
                copy["reads"][-1]["datagrams"][idx][attr]=value
                with self.assertRaises(ValueError):
                    ev.verify_frames(copy)
        for key in ("before_idle","after_idle"):
            copy=deepcopy(window)
            copy[key]["peak_wset"]=1
            with self.assertRaises(ValueError):
                ev.counters(copy)
        copy=deepcopy(self.raw)
        copy["windows"][1]=copy["windows"][2]
        with self.assertRaisesRegex(ValueError,"changed wait capture"):
            ev.collect({ev.NAME:copy})

    def test_source_links(self):
        rows=ds.collect(audit_release.load_archive())
        self.assertEqual(len(rows),66)
        self.assertEqual(len({r["receipt"] for r in rows}),66)
        self.assertEqual(len({r["git_sha256"] for r in rows}),23)
        self.assertEqual(len({r["capture_sha256"] for r in rows}),23)
        self.assertEqual(Counter(r["layout"] for r in rows),{"LF":7,"CRLF":48,"mixed":11})
        self.assertEqual(Counter(len(r["lf_lines"]) for r in rows),{0:55,61:4,8:7})
        self.assertEqual({r["file"]:r["capture_sha256"] for r in rows if r["campaign"]=="Adapter wait"},
                         self.data["inputs"])
        for key in ("wire.py","CMakeLists.txt"):
            archive=audit_release.load_archive()
            archive["input_sha256"][key]=archive["input_sha256"]["report.py"]
            with self.assertRaisesRegex(ValueError,"different common input attribution"):
                ds.collect(archive)
        with self.assertRaisesRegex(ValueError,"incomplete source roster"):
            ds.verify(rows[:-1])

    def test_mixed_lines(self):
        raw=b"x\n"*43
        encoded=b"x\r\n"*34+b"x\n"*8+b"x\r\n"
        row=dict(file="CMakeLists.txt",layout="mixed",lf_lines=list(range(35,43)),
                 git_sha256=sha256(raw).hexdigest(),capture_sha256=sha256(encoded).hexdigest())
        ds.check(row,raw)
        for change in (dict(lf_lines=list(range(36,44))),dict(layout="LF",lf_lines=[]),
                       dict(capture_sha256=sha256(raw).hexdigest())):
            with self.assertRaises(ValueError):
                ds.check({**row,**change},raw)
        with self.assertRaisesRegex(ValueError,"different Git input"):
            ds.check(row,encoded)
