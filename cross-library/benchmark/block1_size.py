"""Repeat the four-slot campaign with one RFC 7959 Size1 estimate per body."""
from pathlib import Path
import sys
from unittest.mock import patch

import block1_meta as meta
from block1_meta import b, baseline, f, four, hold, original, require, x

BUILD = "962ccf20cbfed1b431b12a1cd19464533753cdc7ee608092f7b7733beda448d3"
CONTROL = "5f88d7790ee9560e71ee3f3ee3f95e8736ae629e02cd0970b113f5432e564692"
POLICY = dict(meta.POLICY,id="WIN-BLOCK1-SIZE1",modes=four.MODES,
    rfc=original.POLICY["rfc"]+["7959#section-4"],
    question="What changes when the first block carries an accurate Size1 estimate?",
    setup="Repeat the four-slot series of WIN-BLOCK1-METADATA on Windows IPv4 UDP loopback. "
          "Identical images, senders, memory samples, block size, capacities and two rotations.",
    procedure="Include Size1 1024 in each initial request only. "+original.POLICY["procedure"],
    acceptance="Compare each service verdict, counter, admission, refusal and response with "
        "the no-estimate trial in the same order. Require the same outcome for this fixture. "
        "Differences require inspection. Size1 is elective. M determines completion. "
        "Acceptance of the transfer cannot demonstrate that a peer consumed the estimate.",
    oracle="block1_size_view.verify and block1_reclaim_view.replay")
PLAIN = hold.pair.put
SCHEDULE = original.offer


def put(group,lane,n):
    if n:
        return PLAIN(group,lane,n)
    seq = group*2+lane
    return hold.u.coap_message(3,0x6000+16*seq,(0xc000+16*seq).to_bytes(2,"big"),
        [(11,b"sink"),(12,b"*"),(27,b"\x0a"),(60,b"\x04\x00"),(292,bytes([1+seq]))],
        hold.u.BODY[:64])


def inputs(stage):
    commands,active,control = f.inputs(stage)
    x.equal(control,dict(baseline.metadata(x.BASE),suite=control["suite"]),"different peer inputs")
    folder = stage/"meta-1/four-build"
    path = folder/(four.NAME+".exe")
    build = b.load(folder/"build.json")
    require(b.digest(folder/"build.json")==BUILD and b.digest(folder/"build.log")==build["log"]
            and b.digest(path)==build["binary"] and build["modes"]==four.MODES
            and build["sizes"]=={m:int(b.capture([path,m,"size"])) for m in four.MODES},
            "changed release control")
    for mode in four.MODES:
        commands[mode] = [path,mode]
    active = dict(active,server=dict(active["server"],coaptic=build["binary"]))
    return commands,active,dict(suite=control["suite"],policy=POLICY,order=four.ORDER,
        baseline=CONTROL,build=BUILD,images=active["server"],versions=control["versions"],
        source=x.c.observe.digest(Path(__file__)),driver=x.c.observe.digest(Path(original.__file__)),
        harness=hold.source(),python=active["python_image"])


def offer(lanes,exchange,sample):
    # Only acquisition changes. The archived no-estimate controls must replay
    # with their own encoder before and after all trials.
    with patch.object(hold.pair,"put",put):
        SCHEDULE(lanes,exchange,sample)


def run(stage,out):
    with (patch.object(original,"inputs",inputs),patch.object(original,"MODES",four.MODES),
          patch.object(original,"POLICY",POLICY),patch.object(original,"offer",offer)):
        original.run(stage,out)


if __name__=="__main__":
    run(*(Path(arg).resolve() for arg in sys.argv[1:]))
