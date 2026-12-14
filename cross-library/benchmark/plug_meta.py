"""Rebuild the same two CoAP#4 test jobs at the shared metadata revision."""
from hashlib import sha256
from pathlib import Path
import sys
from unittest.mock import patch

from plug_window import previous

CORE = "1efed8b86be1bf9380de3fc3862292826501db95"


def identity():
    return dict(previous.identity(),metadata=sha256(Path(__file__).read_bytes().replace(b"\r\n",b"\n")).hexdigest())


if __name__=="__main__":
    with (patch.object(previous.base,"CORE",CORE),
          patch.object(previous.base,"FLAGS",previous.FLAGS),
          patch.object(previous.base,"identity",identity),
          patch.object(previous.runner,"validate_job",previous.validate)):
        sys.exit(previous.base.capture(*(Path(arg).resolve() for arg in sys.argv[1:])))
