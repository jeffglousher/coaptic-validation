"""Acquisition and reporting controls independent of the archive digest."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import comparisons
import five
import check_udp_replay
import udp_replay


class MethodTests(unittest.TestCase):
    def test_build_binding(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            peer = root/"cross-library/peers/coaptic-udp"
            core = root/"coaptic-benchmark-source"
            for target in (core, peer):
                target.mkdir(parents=True)
                (target/"src").mkdir()
                (target/"src"/("lib.rs" if target == core else "main.rs")).touch()
                (target/"Cargo.toml").write_bytes(b"fixture")
            log = root/"cargo.json"
            exe = root/"coaptic-udp.exe"
            staged = root/"copy"
            exe.write_bytes(b"tested")
            staged.write_bytes(b"tested")

            def artifact(target, binary):
                return dict(reason="compiler-artifact", package_id="path+"+target.as_uri()+
                            ("#0.1.0" if binary else "#coaptic@0.0.10"),
                            manifest_path=str(target/"Cargo.toml"),
                            target=dict(name="coaptic-udp" if binary else "coaptic",
                                        src_path=str(target/"src"/("main.rs" if binary else "lib.rs")),
                                        kind=["bin" if binary else "lib"]),
                            profile=dict(opt_level="3", test=False, debug_assertions=False),
                            fresh=False, features=[] if binary else ["oscore", "std"], executable=str(exe) if binary else None,
                            filenames=[str(exe)] if binary else ["libcoaptic.rlib"])

            def read(binary, success=True, **overrides):
                items = [dict(artifact(core, False), **overrides), binary]
                if success is not None:
                    items.append(dict(reason="build-finished", success=success))
                log.write_text("\n".join(map(json.dumps, items)), encoding="utf8")
                return five.artifact_receipt(log, ("coaptic-udp", "coaptic"), staged)

            with patch.object(five.b, "SUITE", peer.parents[1]), patch.object(five.b, "PEERS", peer.parent):
                good = artifact(peer, True)
                self.assertEqual(read(good)["coaptic-udp"]["sha256"], five.b.digest(exe))
                for change in (dict(fresh=None), dict(executable=None), dict(package_id="path+other"),
                               dict(profile=dict(good["profile"], test=True)), dict(filenames=[]),
                               dict(manifest_path=str(core/"Cargo.toml"))):
                    with self.subTest(change=change), self.assertRaises(ValueError):
                        read(dict(good, **change))
                for change in (dict(success=False), dict(success=None), dict(features=["std"]),
                               dict(filenames=[]), dict(package_id="path+"+core.as_uri()+"#bad@9.9")):
                    with self.subTest(change=change), self.assertRaises(ValueError):
                        read(good, **change)
                staged.write_bytes(b"untested")
                with self.assertRaises(ValueError):
                    read(good)

    def test_graph_comparison(self):
        unit = dict(reason="compiler-artifact", target=dict(name="dep", kind=["lib"]),
                    package_id="registry#dep@1", features=["std"], profile=dict(opt_level="3"))
        other = dict(unit, package_id="registry#other@1", features=[])
        original = udp_replay.graph([unit, other])
        self.assertEqual(original, udp_replay.graph([other, unit]))
        for changes in (dict(features=["std", "visit"]), dict(profile=dict(opt_level="0")),
                        dict(package_id="registry#dep@2")):
            self.assertNotEqual(original, udp_replay.graph([dict(unit, **changes), other]))
        with self.assertRaisesRegex(ValueError, "wrong build graph"):
            check_udp_replay.verify({}, {}, combined=True)

    def test_partial_error(self):
        sent = five.packet("P-MISSING", 0, 0, 0)
        ack = b"\x62\x84"+sent[2:6]
        five.check("P-MISSING", sent, ack, 0, None)
        with self.assertRaises(ValueError):
            five.check("P-MISSING", sent, ack+b"\xd1\x0a\x08\xff"+b"a"*16, 0, None)

    def test_cpu_and_tail(self):
        windows = [dict.fromkeys([*comparisons.METRICS, *comparisons.CPU_KEYS.values()], 0)
                   for _ in range(5)]
        for x in windows:
            x.update(server_ticks=20, server_cpu=1562.5, n=200)
        windows[-1].update(server_ticks=0, server_cpu=0)
        result = comparisons.aggregate(windows)
        self.assertEqual(result["ticks"]["server_cpu"], [20, 20, 20, 20, 0])
        self.assertEqual(result["zeros"], [1])
        self.assertEqual(result["n"], [1000])
        self.assertEqual(comparisons.audit_five.pct(range(40), 99), 39)
        self.assertEqual(comparisons.audit_five.pct(range(200), 99), 197)
