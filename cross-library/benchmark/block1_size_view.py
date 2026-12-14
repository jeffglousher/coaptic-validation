"""Strip only the verified first-block Size1 option and replay every service grade."""
from datetime import datetime, timezone
from pathlib import Path

import block1_meta_view as control
import block1_size as study
from block1_size import four, hold, original, require, x
from block1_reclaim_view import POINTS, checks, digest, phase, replay

SUITE = "0a456bf88edc3dd871cdf71f583ef3919a089e62"
FILE = "block1-size.json.gz"
PACKED = "315bcba40f301bee9a567effb0fb8f218b5b68fd1b6732f01fad767a6d8a312e"
END = "6506b1c71a67e373dc8e62b452ff42111ad0dac0d28d94fead3d96be7d3c30ad"


def normalize(row):
    # Validate the exact option delta and uint on the wire before replaying
    # the rest of each request with the no-estimate oracle.
    events = []
    n = 0
    for lane,sent,tx,received,rx in row["events"]:
        if tx[2:4]=="03" and tx[30:32]=="0a":
            require(tx[32:44]=="d2140400d1db","wrong Size1 or Request-Tag delta")
            tx = tx[:32]+"d1fc"+tx[44:]
            n += 1
        events.append([lane,sent,tx,received,rx])
    require(n==5,"missing first-block estimate")
    return dict(row,events=events)


def verify(record,root):
    ref = control.FOUR
    require(study.CONTROL==control.PACKED[ref] and study.BUILD==control.BUILDS[ref],
            "different control")
    prior = phase.read(root/control.FILES[ref],study.CONTROL)
    plan,end,raw = (record[k] for k in ("plan","finish","windows"))
    old = prior["plan"]
    build = old["build"]
    require(digest(build)==study.BUILD,"different measured build")
    wanted = dict(suite=SUITE,policy=study.POLICY,order=old["order"],baseline=study.CONTROL,
        build=study.BUILD,images=old["images"],versions=old["versions"],
        source=x.c.observe.digest(Path(study.__file__)),driver=x.c.observe.digest(Path(original.__file__)),
        harness=hold.source(),python=old["python"],started=plan["started"])
    x.equal(plan,wanted,"different request schedule, control or images")
    start,finish = map(datetime.fromisoformat,(plan["started"],end["finished"]))
    require(start.tzinfo==finish.tzinfo==timezone.utc and
            datetime.fromisoformat(prior["finish"]["finished"])<start<finish,"run order")
    require(len(raw)==14 and set(record)=={"plan","finish","windows"} and
            digest(plan)==end["plan"] and [digest(r,True) for r in raw]==end["hashes"],
            "incomplete or missing record")
    active = dict(server=old["images"],python_image=old["python"])
    normalized = [normalize(r) for r in raw]
    rows,span = checks.trials(dict(record,windows=normalized),active,four.MODES,replay)
    previous,_ = checks.trials(prior,active,four.MODES,replay)
    for row,before,trial,base in zip(rows,previous,normalized,prior["windows"],strict=True):
        row["matched"] = (control.prior.wire(trial)==control.prior.wire(base)
                          and row["targets"]==before["targets"] and row["counts"]==before["counts"])
        row["evidence"] = FILE+f"#/windows/{row['index']}"
    same = sum(r["matched"] for r in rows)
    require(digest(end)==END,"unsealed result")
    return dict(core=build["core"],suite=SUITE,versions=plan["versions"],policy=plan["policy"],
                rows=rows,points=POINTS,sizes=build["sizes"],span_s=span,sha256=PACKED,
                evidence=FILE,same=same,status="PASS" if same==14 else "FAIL",
                exchanges=sum(r["requests"] for r in rows),estimates=5*len(rows))


def load(root):
    return verify(phase.read(root/FILE,PACKED),root)


def markdown(doc):
    # Retain the original plan, but state precisely which inputs repeat.
    policy = dict(doc["policy"],setup="Windows IPv4 UDP loopback. Repeat the four-slot series of "
                  "WIN-BLOCK1-METADATA. Match images, sender roles, sampling points, block size, "
                  "capacities and rotations. Processes, ports and readings vary by trial.")
    text = control.earlier.markdown(dict(doc,policy=policy)).replace("## Reuse after a single release",
                                                "## Initial Size1 estimates",1)
    return text+"\n"+doc["policy"]["acceptance"]+"\n\n"+(
        f"**{doc['status']}** for parity with the no-estimate control. "
        f"{doc['same']}/14 matching trials across {doc['exchanges']} exchanges. "
        f"Verified {doc['estimates']} Size1 options, four additional bytes each. "
        "See RFC 7959 section 4. The service failures above remain failures.\n")
