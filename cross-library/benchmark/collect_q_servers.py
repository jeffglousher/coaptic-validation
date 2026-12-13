"""Collect one bounded server cohort offline using retained local loopback fixtures."""
import argparse
from hashlib import sha256
import json
from pathlib import Path

import q1_server
import q1_small
import q2_server
from replay import require


def collect(server, stage, output):
    require(not output.exists() and output.parent.is_dir(), "choose a fresh evidence path")
    suite = server.b.git(server.b.SUITE.parent, "rev-parse", "HEAD")
    doc = server.acquire(stage, suite)
    raw = (json.dumps(doc, sort_keys=True, allow_nan=False, separators=(",", ":")) + "\n").encode()
    require(len(raw) <= 512*1024, "unexpected record size")
    server.verify(json.loads(raw), suite)
    with output.open("xb") as f:
        f.write(raw)
    require(output.read_bytes() == raw, "write failed")
    print(server.POLICY["case"], suite, len(raw), sha256(raw).hexdigest())


if __name__ == "__main__":
    servers = {"q1": q1_server, "q1-small": q1_small, "q2": q2_server}
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("server", choices=servers)
    parser.add_argument("stage", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    collect(servers[args.server], args.stage, args.output)
