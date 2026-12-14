"""Gate full calibration on verified pilot work. No tolerance for changed endpoints or bytes."""
from datetime import datetime
from pathlib import Path

import block1_pace as c
import block1_slot_view as slots
from block1_hold import require, x, NS

PILOT = "62e1c99a4fadf37d19cbd79773ddfd3a5495fb68"
ORIGINAL = "732245d2275a614e9ecaeec6308c07f05282b3bfc0ae50a016c1628ef46e7974"
PIN = "605d7a0fc80a5f4e2742128a7d4501cacb3afabf8b069ad6a5fd2ed299678bca"
# Separately constructed by the reviewer. Hash framed raw request / reply
# pairs in lane order, including the initial and all 3072 subsequent reads.
TRANSCRIPT = {"coaptic":"26cd037c6355c5ffd4f56ba42872ffbbdbda85e6b2db3a54a5d67278ca8fb85c",
              "libcoap":"a787b05eacca83cb88416e4ca3bbd11ad7c36fba0569f09126604c611c2ccf21"}


def verify_windows(data, meta, pilot):
    plan, rows, end = (data[k] for k in ("plan","windows","finish"))
    schedule = c.order(pilot)
    x.equal(plan,dict(**meta,started=plan["started"],pilot=pilot,order=schedule),"different plan")
    require(slots.digest(plan)==end["plan"] and [slots.digest(r,True) for r in rows]==end["hashes"]
            and len(rows)==len(schedule),"wrong window seal")
    births,seen = [],set()
    previous = 0
    for i,(r,(turn,arm)) in enumerate(zip(rows,schedule,strict=True)):
        name = "coaptic" if arm.startswith("three") else "libcoap"
        require((r["index"],r["round"],r["arm"],r["actor"])==(i,turn,arm,name)
                and r["complete"] is True and "failure" not in r and "error" not in r
                and r["exchanges"]==52225 and r["transcript"]==TRANSCRIPT[name]
                and len(r["groups"])==c.N==1536,"incomplete or different work")
        worker = r["binding"]["worker"]
        identity = worker,r["born_us"]
        ports = r["ports"]+[r["port"]]
        require(identity not in seen and r["binding"]==dict(launcher=worker,worker=worker,image=meta["images"][name])
                and worker!=r["driver"]==rows[0]["driver"]
                and r["args"]==(["three","serve"] if name=="coaptic" else ["serve"])
                and len(ports)==len(set(ports))==4 and all(type(k) is int and 0<k<65536 for k in ports)
                and r["owned"]==r["owned_after"]==dict(server=ports[3:],driver=sorted(ports[:3])),
                "different process or socket owner")
        seen.add(identity)
        births.append((r,dict(birth_us=r["born_us"])))
        require(previous<r["start"]<r["ready"] and r["idle_ns"]>=NS
                and r["elapsed_ns"]>=c.N*NS//c.RATE
                and r["end"]-r["ready"]>=r["idle_ns"]+r["elapsed_ns"]+120_000_000,"window clock")
        previous=r["end"]
        checked=0
        for g,(a,b,t) in enumerate(r["groups"]):
            require(all(type(k) is int for k in (a,b,t)) and max(checked,g*NS//c.RATE)<=a<=b<t<=r["elapsed_ns"]
                    and b-a<c.LIMIT and t-a<18*c.LIMIT,"group timing")
            checked=t
        for role in ("server","driver"):
            require(slots.counters(r,role)["cycles"]>0,"no process cycles")
    slots.check_births(births)
    span = datetime.fromisoformat(end["finished"])-datetime.fromisoformat(plan["started"])
    require(0<=span.total_seconds()-(previous-rows[0]["start"])/NS<30,"wall time")
    return span.total_seconds()


def pilot_meta(meta):
    source = dict(meta["source"])
    source.pop(Path(__file__).name)
    source["block1_pace.py"]=ORIGINAL
    return dict(meta, suite=PILOT, source=source)


def allow(data, meta):
    seal=slots.digest(data["finish"])
    # The initial pilot predated this gate. All re-collections must use
    # the identical checkout and guard for pilot and full calibration.
    expected = pilot_meta(meta) if seal==PIN else meta
    verify_windows(data,expected,True)
    return seal
