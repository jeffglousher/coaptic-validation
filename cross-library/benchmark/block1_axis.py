"""Separate UDP sender port and Request-Tag in the marked upload comparison."""
from pathlib import Path
import sys
from unittest.mock import patch

import block1_marked as base
import block1_marked_view as reference
from block1_marked import require

INPUTS = base.inputs
OFFER = base.hold.offer
MAKE = base.marked
AXES = {
    "shared-port": "Send every PUT from socket 0 with distinct tags. The probe socket is unchanged.",
    "shared-tag": "Use tag 01 for the first three PUTs from distinct sockets. Reuse has a new tag.",
}


def policy(axis):
    return dict(base.POLICY, id="WIN-BLOCK1-"+axis.upper(),
                question="Does the same selected service hold if one distinguishing input is shared?",
                rfc=[*base.POLICY["rfc"],"9175#section-3.5.2","7959#section-2.4"],
                setup="Fresh window and same pinned unprotected server per trial. Windows UDP IPv4 "
                      "loopback. Three logical transfers and one probe. One CON at a time. All "
                      "four driver ports remain bound. "+AXES[axis],
                procedure=base.POLICY["procedure"].replace(
                    "independent ports, Request-Tags, tokens and MIDs", "fresh tokens and MIDs per request"
                )+" "+AXES[axis],
                obligation="Profile offers three overlapping transfers. 4.00 is a fixture choice. "
                           "Record capacity refusal and incomplete assembly as service losses. "
                           "They do not alone establish a protocol violation or incorrect effect.",
                oracle="block1_axis_view.inspect_window and block1_hold_view.trials",
                seed=base.POLICY["seed"]+" "+AXES[axis],
                limits=base.POLICY["limits"]+" A single identity change does not reveal internal lookup "
                       "keys. A refusal stops that prefix. Keep each observed failure. No schedule upgrade.")


def maker(axis, selected):
    generate = MAKE(selected)
    def packet(group,lane,index):
        req = generate(group,lane,index)
        if axis == "shared-tag" and not group:
            require(req[16:20] == bytes([209,252,1+lane,255]),"different Request-Tag encoding")
            return req[:18]+b"\x01"+req[19:]
        return req
    return packet


def offer(axis,lanes,exchange,sample):
    def send(lane,req,step):
        port = 0 if axis=="shared-port" and lane!=3 else lane
        return exchange(port,req,step)
    OFFER(lanes,send,sample)


def inputs(stage,axis):
    commands,active,plan = INPUTS(stage)
    prior = base.old.phase.read(base.x.BASE/reference.FILE,reference.PACKED)["plan"]
    expected = dict(prior, suite=plan["suite"], reference=dict(prior["reference"],suite=plan["suite"]))
    base.x.equal(plan,{k:v for k,v in expected.items() if k!="started"},"different original images or driver")
    return commands,active,dict(plan,policy=policy(axis),axis=axis,control=reference.PACKED,
                               extension=base.x.c.observe.digest(Path(__file__)))


def run(stage,axis,out):
    require(axis in AXES,"unknown axis")
    # Configure a standalone run of the frozen producer. It records the actual
    # sender socket, including the shared port, on each request.
    with (patch.object(base,"inputs",lambda root:inputs(root,axis)),
          patch.object(base,"marked",lambda selected:maker(axis,selected)),
          patch.object(base.hold,"offer",lambda *args:offer(axis,*args))):
        base.capture(stage,out)


if __name__=="__main__":
    run(Path(sys.argv[1]).resolve(),sys.argv[2],Path(sys.argv[3]).resolve())
