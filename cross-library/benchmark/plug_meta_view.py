"""Compare the same CoAP#4 definitions with the candidate metadata implementation."""
from hashlib import sha256
import json

import plug_meta as study
import plug_window_view as prior
from plug_window_view import check, read, require, runner, source

SUITE = "4b144a7cf49fe677c9966a0da16df7b0ef15b166"
FILE = "plug-meta.json.gz"
PACKED = "5fbb27fc19ba25296032b72102c44d6fccb84fdb0bb6d233526b6e0abaa700cd"
SHA = "7b1e58327a82d360f6998de7c53297d8c4424eb098031d4004425e3503820ac4"
INPUTS = dict(prior.INPUTS,core="be0bc291ab9f00b878a22a8a172d4dc1358632b49e223c5db9e35b47fd42cc38",report="70c274a8717a3ea0dde0472c130b7e225725f810ac94e0471d07eb27011179ee")


def verify(doc,baseline):
    require(doc["plan"]==dict(source=SUITE,helper=check.base.HELPER,driver=source(check.base),
            core=study.CORE,suite=runner.rust.BASE,flags=check.FLAGS,
            extension=source(check),extra_engine_case=check.GUARD,
            metadata=source(study),checkout_bytes=745203119),"different CoAP#4 inputs")
    require(sha256(json.dumps(baseline,sort_keys=True,separators=(",",":"),allow_nan=False).encode())
            .hexdigest()==prior.SHA and baseline["run"]["core"]==prior.study.CORE,
            "different comparison receipt")
    return prior.evaluate(doc,baseline["run"],INPUTS,FILE,SHA)


def load(root):
    prior.load(root)
    return verify(read(root/FILE,PACKED),read(root/prior.FILE,prior.PACKED))


def markdown(group):
    lines = prior.markdown(group)
    lines[0] = "## CoAP#4 on the shared metadata candidate"
    return lines
