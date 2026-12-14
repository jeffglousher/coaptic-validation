"""Repeat the CoAP#4 roster and flags from the prior Q-Block regression."""
from hashlib import sha256
from pathlib import Path
import sys
from unittest.mock import patch

import plug_q_check as previous

CORE = "18909fa73a92b9ee328a08359ddd6bb5708e8f4f"


def identity():
    prior = previous.identity()
    return dict(prior,window=sha256(Path(__file__).read_bytes().replace(b"\r\n",b"\n")).hexdigest())


if __name__=="__main__":
    with (patch.object(previous.base,"CORE",CORE),
          patch.object(previous.base,"FLAGS",previous.FLAGS),
          patch.object(previous.base,"identity",identity),
          patch.object(previous.runner,"validate_job",previous.validate)):
        sys.exit(previous.base.capture(*(Path(arg).resolve() for arg in sys.argv[1:])))
