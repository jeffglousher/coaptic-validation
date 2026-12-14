"""Frozen comparison schedule and adapter boundaries."""
import unittest
from collections import Counter
from pathlib import Path

import five_native as f
import two_peer as pair


class NativeFive(unittest.TestCase):
    def test_ten_controls_precede_balanced_identical_image_pairs(self):
        rows = f.plan()
        self.assertEqual(len(rows),90)
        self.assertEqual(rows[:10], [dict(slot=i*2+j,server=server,size=size)
                                    for i,server in enumerate(f.SERVERS) for j,size in enumerate((64,4096))])
        for size in (64,4096):
            for server in f.SERVERS:
                sample = [r for r in rows[10:] if r["size"]==size and r["server"]==server]
                self.assertEqual(len(sample),8)
                self.assertEqual(Counter(r["slot"]%2 for r in sample), {0:4,1:4})
                self.assertEqual(sum(r["slot"]%5 for r in sample),16)
                self.assertEqual([(r["turn"],r["repeat"]) for r in sample],
                                 [(i,j) for i in range(4) for j in range(2)])

    def test_shared_rust_binary_requires_explicit_mode(self):
        images=f.image_map("a"*64)
        self.assertEqual(images[f.RUST],images[f.RS])
        self.assertNotEqual(pair.arguments(f.RUST,6543,4096,{}),pair.arguments(f.RS,6543,4096,{}))
        spec = dict(server=f.RS)
        row=dict(spec=spec,bindings={"server":{"mode":f.RUST}})
        with self.assertRaisesRegex(ValueError,"executable mode"):
            pair.check(row,spec,True,set(),set(),images=images)
        with self.assertRaisesRegex(ValueError,"unexpected original"):
            pair.check(row,spec,True,set(),set())

    def test_processor_limit_does_not_scale_cost(self):
        import gzip
        import json
        path = Path(__file__).parent/"evidence/windows-20261211/extended/two-native/04.json.gz"
        row = json.loads(gzip.decompress(path.read_bytes()))
        row.update(resource_window_ns=16_000_000_000,phase_durations_seconds=dict(total=18))
        row["after"]["server"]["cpu_user_seconds"] += 20
        with self.assertRaisesRegex(ValueError,"lifetime"):
            pair.grade.endpoint(row,"server",6400)
        value = pair.grade.endpoint(row,"server",6400,processors=3)
        self.assertGreater(value["cpu_ns_per_completion"],20e9/6400)
        with self.assertRaisesRegex(ValueError,"processor limit"):
            pair.grade.endpoint(row,"server",6400,processors=True)

    def test_profiles_only_listen_on_loopback(self):
        paths={f.GO:Path("workspace/bin/bench-go.exe")}
        for server in f.SERVERS:
            cmd=pair.arguments(server,60120,4096,paths)
            self.assertIn("60120",cmd)
            self.assertIn("4096",cmd)
            if server==f.PY:
                self.assertEqual(cmd[:3],["-I","-S","-B"])
            else:
                self.assertIn("127.0.0.1",cmd)
        with self.assertRaisesRegex(ValueError,"unknown server"):
            pair.arguments("unexpected",6543,4096,{})
