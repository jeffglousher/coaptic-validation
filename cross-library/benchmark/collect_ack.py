"""Collect the original and candidate ACK controls with independently supplied image pins."""
import argparse
from pathlib import Path
import sys

import ack_recheck as ack
from rs_handshake import encode

CANDIDATE = dict(core="25207ace119e793bd552b4d88f49561c1dea8190",
                 executable="9cb9487caf6072f7cde924c0d62047b3dc8f4bbd4745aad83a987dcf0f8cdc78",
                 build="e29f0bc982e0a882def22014ea21523d108121d10004c10358ee281569c72e0a")


def collect(before,after,go,output,*,diagnostic=False):
    output=Path(output)
    ack.require(not output.exists(),"existing capture")
    suite=ack.b.git(ack.b.SUITE.parent,"rev-parse","HEAD")
    doc=ack.acquire(before,after,go,suite,candidate=CANDIDATE,diagnostic=diagnostic)
    raw=encode(doc)
    digest=ack.provider.digest(raw)
    grade=ack.replay(raw,suite,digest,candidate=CANDIDATE,diagnostic=diagnostic)
    with output.open("xb") as stream:
        stream.write(raw)
    return suite,digest,grade


if __name__=="__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    for name in ("before","after","go","output"):
        cli.add_argument(name,type=Path)
    cli.add_argument("--diagnostic",action="store_true")
    args=cli.parse_args()
    suite,digest,grade=collect(**vars(args))
    print(suite,digest,grade)
    sys.exit(0 if grade["repair_demonstrated"] else 3)
