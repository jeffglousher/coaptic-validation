"""Grade marked Block1 requests independently of the producer's request builders."""
from hashlib import sha256
from statistics import median

import block1_marked as study
import block1_hold_view as common
from block1_hold_view import require, h, x

FILE = "block1-marked.json.gz"
PACKED = "310479d5087c896563a05535f39ca1030ba85e0c5dc0eeb8ef27a81448861696"
SUITE = "0d9b2f41994a2c7da231d734d1930b7ff0037476"
END = "3414e63c193c5a4e23ad7ad344d5a48d22fa5c2125faa9f5914cbb7123e3509a"
BODY = bytes((i+53*(i//256))%256 for i in range(1024))


def request(lane, selected, n, reuse, *, shared_tag=False):
    # Reconstruct the fixture directly. A shared last block makes a positive
    # receipt depend on the stored prefix, not on the final payload alone.
    tag = lane + (5 if reuse else 1)
    low = (tag-1)*16+n
    if shared_tag and not reuse:
        tag = 1
    value = n*16+(10 if n<15 else 2)
    data = BODY[n*64:n*64+64]
    if not reuse and n<15:
        shift = ((0,1,2),(2,0,1),(1,2,0))[selected][lane]
        data = bytes(b^shift for b in data)
    return (bytes([66,3,96,low,192,low])+bytes.fromhex("b473696e6b112ad102")
            +bytes([value,209,252,tag,255])+data)


def inspect_window(row, axis=None, positions=(2,1,0)):
    require(axis in (None,"shared-port","shared-tag"),"wrong sender treatment")
    events = row["events"]
    require(type(row["index"]) is int and 0<=row["index"]<30, "window index")
    arm, lanes, selected = study.order()[row["index"]]
    x.equal([row["arm"],row["lanes"],row["selected"]],[arm,lanes,selected],"wrong recognized lane")
    require(len(events)==73 and len(row["memory"])==6, "incomplete observation")
    pos = sample = clear = 0
    last = row["ready"]
    previous_peak = 0
    counts, replies = [], []

    def read(lane, expected):
        nonlocal pos,last
        if axis=="shared-port" and lane!=3:
            lane=0
        who,start,tx,end,rx = events[pos]
        pos += 1
        require(type(who) is int and who==lane and type(start) is type(end) is int
                and last<=start<end<=row["end"] and end-start<=study.POLICY["deadline_ns"],
                "sender, deadline or order")
        last = end
        raw = bytes.fromhex(rx)
        require(tx==expected.hex() and raw.hex()==rx and len(raw)<=1472, "wrong request or encoding")
        return raw,end-start

    def measure():
        nonlocal sample,last,previous_peak
        count,at,private,peak = row["memory"][sample]
        require(all(type(v) is int and v>0 for v in (count,at,private,peak))
                and pos==count and last<=at<=row["end"] and peak>=previous_peak,"sample boundary")
        sample += 1
        last,previous_peak = at,peak

    def probe():
        n = len(counts)
        req = bytes([65,1,81,n,176+n])+bytes.fromhex("b473696e6b")
        raw,elapsed = read(3,req)
        counts.append(h.pair.receipt(req,raw,None,elapsed))

    def prefix(lane, reuse=False):
        nonlocal clear
        for n in range(15):
            req = request(lane,selected,n,reuse,shared_tag=axis=="shared-tag")
            raw,elapsed = read(lane,req)
            answer = h.pair.receipt(req,raw,n,elapsed)
            require(answer in ("continue","clear"),"unobserved complete prefix")
            clear += answer=="clear"

    def finish(lane, reuse=False):
        req = request(lane,selected,15,reuse,shared_tag=axis=="shared-tag")
        raw,elapsed = read(lane,req)
        answer = h.pair.receipt(req,raw,15,elapsed)
        if answer == "4.00":
            msg = h.wire.decode(raw,block1_response=True)
            require(not msg.body and dict(msg.options).get(27) in (None,b"\xf2"), "different 4.00")
        replies.append(answer)
        probe()

    probe()
    measure()
    for lane in lanes:
        prefix(lane)
        probe()
        measure()
    require(len(positions)==3 and all(type(i) is int for i in positions)
            and sorted(positions)==[0,1,2], "invalid final order")
    closing = [lanes[i] for i in positions]
    for lane in closing:
        finish(lane)
    measure()
    prefix(lanes[-1],True)
    probe()
    finish(lanes[-1],True)
    measure()
    require(pos==len(events) and sample==len(row["memory"]) and row["end"]-last>=120_000_000,
            "unexpected traffic or missing quiet interval")

    wanted = ["stored" if lane==selected else "4.00" for lane in closing]
    expected = [0,0,0,0]+[int(i>=wanted.index("stored")) for i in range(3)]+[1,2]
    attributed = replies[:3] == wanted and counts[:7] == expected[:7]
    # Reuse is a fresh effect even if an earlier final never advanced the count.
    reused = replies[3]=="stored" and counts[6]==counts[7] and counts[8]==counts[7]+1
    return dict(actor=row["actor"],index=row["index"],lanes=lanes,selected=selected,
                counts=counts,replies=replies,m_clear=clear,attributed=attributed,reused=reused,
                status="PASS" if attributed and reused and not clear else "FAIL",
                private=[sample[2] for sample in row["memory"]],
                peak=[sample[3] for sample in row["memory"]],
                duration_ns=row["end"]-row["start"],requests=pos)


def verify(doc, baseline):
    plan,end,rows = doc["plan"],doc["finish"],doc["windows"]
    require(len(rows)==30 and common.digest(end)==END and common.digest(plan)==end["plan"]
            and [common.digest(row,True) for row in rows]==end["hashes"],"incomplete marked campaign")
    require(sha256(BODY).hexdigest()==study.POLICY["body_sha256"],"application fixture")
    ref = dict(baseline["reference"],suite=SUITE)
    images = dict(ref["images"], coaptic=baseline["build"]["binary"])
    expect = dict(policy=study.POLICY, baseline=study.old.PACKED, build=study.old.BUILD,
                  core=study.old.CORE, suite=SUITE, driver=study.source(), order=study.order(),
                  images=images,reference=ref,started=plan["started"])
    x.equal(plan,expect,"wrong stack or rotation")
    # Reuse the worker, socket ownership and clock checks without changing
    # the sealed three-column plan. The callback checks the selected lane.
    layout = dict(doc,plan=dict(plan,order=[item[:2] for item in plan["order"]]))
    active = dict(server=images, python_image=ref["python_worker"])
    results,span = common.trials(layout,active,("three",),inspect_window)
    elapsed = [row["duration_ns"] for row in results]
    return dict(suite=SUITE,core=plan["core"],evidence=FILE,policy=display_policy(study.POLICY),rows=results,
                boundary="The port and Request-Tag both differ. This cannot isolate either one. "
                         "The all-lane checks are additional server controls outside the 370 scheduled cells.",
                span_s=span,duration_ns=[median(elapsed),min(elapsed),max(elapsed)],
                versions=ref["versions"])


def load(root):
    baseline = h.phase.read(root/study.old.FILE,study.old.PACKED)["plan"]
    return verify(h.phase.read(root/FILE,PACKED),baseline)


def display_policy(policy):
    # Preserve the original acquisition contract in the sealed archive.
    procedure = policy["procedure"].replace(
        "All final blocks are identical.", "All final 64-byte payloads are identical.")
    if "socket 0" in policy["setup"]:
        procedure = procedure.replace("among ports", "among logical uploads")
        procedure = procedure.replace("last opened sender", "last opened lane")
        procedure = procedure.replace("server and port order", "server and lane opening order")
        procedure += " A separate socket carries all counter probes."
    return dict(policy,procedure=procedure)


def markdown(data):
    p = data["policy"]
    label = data.get("axis", "distinct ports and tags")
    lines = [f"## Which concurrent PUT advanced the application counter? · {label}", "",
             f"Coaptic {data['core']} · validation {data['suite']} · [receipts]({data['evidence']}).", ""]
    for key in ("setup","procedure","obligation","expected","limits"):
        lines += [p[key],""]
    lines += [data["boundary"],""]
    med,low,high = data["duration_ns"]
    lines += [f"Observed cost {data['span_s']:.3f} s total including startup and quiet intervals. "
              f"Median window {med/1e6:.3f} ms [{low/1e6:.3f}, {high/1e6:.3f}]. "
              "Replies follow reverse opening order, then reuse.", "",
              "| Window | Server | Open order | Recognized lane | Replies | Counts | Correct lane | Reuse | M clear | Atomic |",
              "|---:|---|---|---:|---|---|---|---|---:|---|"]
    for r in data["rows"]:
        lines.append(f"| {r['index']} | {r['actor']} | {r['lanes']} | {r['selected']} | "
                     f"{r['replies']} | {r['counts']} | {r['attributed']} | {r['reused']} | "
                     f"{r['m_clear']} | {r['status']} |")
    return "\n".join(lines)+"\n"
