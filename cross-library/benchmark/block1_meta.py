"""Paired replay of both release configurations after sharing transfer metadata."""
from pathlib import Path
import sys
from unittest.mock import patch

import block1_four as four
import block1_four_view as prior
import block1_window as window
from block1_four import OLD, ROOT, b, baseline, earlier, f, hold, original, require, x

DEPTH = "depth"
FOUR = "four"
ARMS = {DEPTH: OLD, FOUR: four}
REFERENCE = {DEPTH: earlier, FOUR: prior}
ORDER = {DEPTH: original.order(), FOUR: four.ORDER}
CHANGED = ["PLAN.md", "src/storage/block.rs"]
POLICY = dict(original.POLICY, id="WIN-BLOCK1-METADATA",
    question="Does sharing the receive hint and outgoing snapshot reduce every fixed App?",
    setup="Windows IPv4 UDP loopback. Repeat WIN-BLOCK1-RECLAIM then WIN-BLOCK1-FOUR "
          "with one freshly compiled library and the same four independent images. "
          "One worker per trial. Four sender ports. Index 3 also probes the counter. "
          "One outstanding CON. Reverse both opening and server order.",
    acceptance="Both rotations of both series must preserve every request, response, "
        "admission, effect and service grade against 18909fa. Each fixed App must save "
        "at least eight bytes per configured receive and transmit slot at the same capacities. "
        "Keep losses in each arm. The repeated three-slot control is not an extra profile.",
    oracle="block1_meta_view.verify and block1_reclaim_view.replay")


def identity(stage, group):
    fixture = ARMS[group]
    _, meta = window.identity(stage)
    receipt = stage/("q-window-1/build" if group==DEPTH else "four-build-1")/"build.json"
    expected = baseline.current.BUILD if group==DEPTH else prior.BUILD
    previous = b.load(receipt)
    require(b.digest(receipt)==expected and previous["core"]==four.CORE and
            b.digest(receipt.with_name(fixture.NAME+".exe"))==previous["binary"] and
            b.digest(receipt.with_name("build.log"))==previous["log"] and
            fixture.ARGS==previous["args"] and fixture.MODES==previous["modes"] and
            x.c.observe.digest(fixture.SOURCE)==previous["source"] and
            all(meta[k]==previous[k] for k in ("rust","cargo","lock","jobs","incremental")) and
            b.git(ROOT,"diff","--name-only",four.CORE,meta["core"]).splitlines()==CHANGED,
            "different release inputs")
    info = {k:meta[k] for k in ("core","suite","changed","lock","rust","cargo","jobs","incremental")}
    info.update(group=group, original=expected, source=previous["source"], modes=fixture.MODES,
                args=fixture.ARGS, builder=x.c.observe.digest(Path(__file__)))
    return previous, info


def inspect(stage, root, group):
    previous, info = identity(stage,group)
    folder = root/("build" if group==DEPTH else "four-build")
    receipt = b.load(folder/"build.json")
    path = folder/(ARMS[group].NAME+".exe")
    require(receipt==dict(info,**{k:receipt[k] for k in ("sizes","binary","units","log")})
            and b.digest(path)==receipt["binary"]!=previous["binary"]
            and b.digest(folder/"build.log")==receipt["log"]
            and receipt["sizes"]=={m:int(b.capture([path,m,"size"])) for m in ARMS[group].MODES},
            "mismatched release receipt")
    return path, receipt


def build(stage,root):
    require(root.parent==stage and not root.exists() and not root.is_relative_to(b.SUITE.parent),
            "fresh private directory")
    root.mkdir()
    with patch.object(window.q,"identity",lambda s:identity(s,DEPTH)):
        window.q.compile_release(stage,root)

    def second(_):
        # Check the second link against this campaign's source-verified library.
        return inspect(stage,root,DEPTH)[1],identity(stage,FOUR)[1]

    with patch.object(four,"identity",second):
        four.build(root,root/"four-build")
    for group in ARMS:
        inspect(stage,root,group)


def inputs(stage,root,group):
    path, receipt = inspect(stage,root,group)
    commands,active,control = f.inputs(stage)
    x.equal(control,dict(baseline.metadata(x.BASE),suite=receipt["suite"]),"different peers")
    for mode in ARMS[group].MODES:
        commands[mode] = [path,mode]
    active = dict(active,server=dict(active["server"],coaptic=receipt["binary"]))
    return commands,active,dict(policy=dict(POLICY,modes=ARMS[group].MODES),order=ORDER[group],
        baseline=REFERENCE[group].PACKED,build=receipt,images=active["server"],
        source=x.c.observe.digest(Path(original.__file__)),harness=hold.source(),
        versions=control["versions"],python=active["python_image"])


def collect(stage,root):
    for group in ARMS:
        with (patch.object(original,"inputs",lambda s:inputs(stage,root,group)),
              patch.object(original,"MODES",ARMS[group].MODES),patch.object(original,"POLICY",POLICY)):
            original.run(root,root/group)


if __name__=="__main__":
    _,action,stage,out = sys.argv
    {"build":build,"collect":collect}[action](Path(stage).resolve(),Path(out).resolve())
