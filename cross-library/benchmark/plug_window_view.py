"""Regrade the full candidate roster and retain previous CoAP#4 direction results."""
from hashlib import sha256
import json

from block1_phase import read
import plug_q_view as prior
import plug_window as study
from plug_q_view import check, existing, require, runner, source

SUITE = "da77dbe129e6f6bd7f47d725c6ad4ab157dfd6dd"
FILE = "plug-window.json.gz"
PACKED = "de85a30e24d774456409cfcc8cdd81ec069cac0a74a9f9a14ff1c8c93abb6401"
SHA = "510cc9234f2b4f4df5973524a825ebf2d2f9ef78fa025130252258a91dfee84b"
INPUTS = dict(prior.INPUTS,core="4a5a8b3a202433c1b12cfb5a890055a79e5d6603a7961c45211a06ee62846037",report="0b99f54d976ab07e728f4ed1496e199b4714828721d5ecb4cbba7effd22386f6")


def verify(doc,control):
    plan = doc["plan"]
    require(plan==dict(source=SUITE,helper=check.base.HELPER,driver=source(check.base),
                       core=study.CORE,suite=runner.rust.BASE,flags=check.FLAGS,
                       extension=source(check),extra_engine_case=check.GUARD,
                       window=source(study),checkout_bytes=745194040),"wrong Plugtest plan")
    require(sha256(control).hexdigest()==prior.SHA,"changed reference record")
    return evaluate(doc,json.loads(control)["run"],INPUTS,FILE,SHA)


def evaluate(doc,baseline,inputs,file,sha):
    plan,run = doc["plan"],doc["run"]
    previous = dict(core=baseline["core"],pairs=existing.PAIRS,rows=existing.td_matrix(baseline))
    result = prior.prior.evaluate(run,previous,plan,inputs,file,check.validate)
    rows = existing.td_matrix(run)
    roles = []
    for i,name in enumerate(("Engine",*existing.PAIRS)):
        states = [r["cells"][i][0] for r in rows if r["group"]!="6LoWPAN"]
        counts = {k:states.count(k) for k in ("PASS","FAIL","NOT TESTED","NOT APPLICABLE","PARTIAL")}
        require(sum(counts.values())==len(states)==59,"wrong TD result")
        roles.append(dict(name=name,counts=counts))
    require(sha256(json.dumps(doc,sort_keys=True,separators=(",",":")).encode()).hexdigest()==sha,
            "wrong candidate receipt")
    return dict(result,breakdown=roles,
                limits=prior.prior.LIMITS+" DTLS_03 uses the /secure stimulus over the inconsistent /test step. "
                       "DTLS_02 stays skipped.",
                guard="PASS" if check.GUARD in run["jobs"]["engine"]["passed"] else "FAIL")


def load(root):
    doc = read(root/FILE,PACKED)
    return verify(doc,(root/prior.FILE).read_bytes().replace(b"\r\n",b"\n"))


def markdown(group):
    lines = prior.markdown(group)
    lines[0] = "## CoAP#4 on the window-relative candidate"
    return lines
