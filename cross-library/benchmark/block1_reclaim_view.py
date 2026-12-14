"""Independently reconstruct the blocked prefix, free slot, fresh work and survivors."""
from datetime import datetime, timezone
from pathlib import Path

import block1_reclaim as study
from block1_reclaim import hold as h, baseline, require, x
import block1_hold_view as checks
from block1_hold_view import digest, phase, u

FILE = "block1-reclaim.json.gz"
SUITE = "3dbb676c14425e7da63cceedbee2deba6e70c04f"
PACKED = "4054ce55af40e6a4c082c15002fefbb7ab2962b379f43fe4bd4ceffebd645ba2"
END = "02930f5a4af47511bdceb058a69d78b4e5e25957a03cffd7046246392abd5207"
POINTS = ["Start","Offer 1","Offer 2","Offer 3","Offer 4","One release","New prefix","New final","Drain"]


def replay(row):
    events = row["events"]
    measures = row["memory"]
    actor = row["actor"]
    pos = sample = clear = peak = 0
    last = row["ready"]
    revoked,counts = [],[]

    def read(lane):
        nonlocal pos,last
        require(pos<len(events),"missing transaction")
        sender,start,tx,finish,rx = events[pos]
        pos += 1
        require(type(sender) is int and sender==lane and type(start) is type(finish) is int
                and last<=start<finish<=row["end"] and finish-start<=h.LIMIT,"route or interval")
        last = finish
        req,reply = bytes.fromhex(tx),bytes.fromhex(rx)
        require(req.hex()==tx and reply.hex()==rx and len(reply)<=1472,"changed encoding")
        return req,reply

    def count():
        req,reply = read(3)
        i = len(counts)
        require(req==bytes.fromhex("410151")+bytes((i,0xb0+i))+b"\xb4sink","counter GET")
        header = b"\x61\x45"+req[2:5]+(b"\xc0" if actor=="go-coap" else b"")+b"\xff"
        require(reply[:-1]==header and 48<=reply[-1]<=57,"counter response")
        counts.append(reply[-1]-48)
        return counts[-1]

    def check(lane,n,fresh=False):
        nonlocal clear
        req,reply = read(lane)
        seq = lane+(4 if fresh else 0)
        mid = (0x6000+seq*16+n).to_bytes(2,"big")
        token = (0xc000+seq*16+n).to_bytes(2,"big")
        block = 16*n+(10 if n<15 else 2)
        expected = (b"\x42\x03"+mid+token+b"\xb4sink\x11*\xd1\x02"+
                    bytes((block,209,252,1+seq,255))+u.BODY[64*n:64*(n+1)])
        require(req==expected,"upload tag, body or block")
        require(reply[:1]==b"\x62" and reply[2:6]==mid+token,"wrong response")
        if reply[1] in (141,163):
            msg = h.wire.decode(reply,block1_response=True)
            opts = dict(msg.options)
            require(set(opts)<={12,14,27,60} and (60 not in opts or msg.code==141)
                    and opts.get(12,b"") in (b"",b"\x01\x01"),
                    "unknown refusal options")
            revoked.append(dict(lane=lane,n=n,fresh=fresh,block=27 in opts,
                                size1=60 in opts,code="4.13" if msg.code==141 else "5.03"))
            return False
        if n==15:
            suffix = {"libcoap":b"","go-coap":b"\xc0\xd1\x02\xf2"}.get(actor,b"\xd1\x0e\xf2")
            require(reply[1]==68 and reply[6:]==suffix+b"\xffstored","invalid final")
        else:
            require(reply[1]==95 and reply[6:-1]==b"\xd1\x0e" and reply[-1] in (block,block-8),
                    "invalid Continue")
            clear += reply[-1]==block-8
        return True

    def measure():
        nonlocal last,sample,peak
        require(sample<len(measures),"missing observation")
        index,at,private,working = measures[sample]
        require(all(type(v) is int and v>0 for v in measures[sample]) and index==pos
                and last<=at<=row["end"] and working>=peak,"misplaced measurement")
        sample += 1
        last,peak = at,working

    count()
    measure()
    admitted = []
    for lane in row["lanes"]:
        if all(check(lane,n) for n in range(15)):
            admitted.append(lane)
        count()
        measure()
    depth = len(admitted)
    early = any(counts)
    cleared = False
    if depth:
        receipt = check(admitted[-1],15)
        cleared = count()==1 and receipt
    measure()
    fresh = row["lanes"][-1]
    prefix = all(check(fresh,i,True) for i in range(15))
    unchanged = count()==1
    measure()
    recovered = False
    if prefix:
        receipt = check(fresh,15,True)
        after = count()
        recovered = cleared and unchanged and after==2 and receipt
    measure()
    survivors = 0
    for i,lane in enumerate(reversed(admitted[:-1]),3):
        receipt = check(lane,15)
        after = count()
        survivors += int(receipt and counts[-2]==i-1 and after==i)
    measure()
    require(pos==len(events) and len(measures)==sample==len(POINTS)
            and row["end"]-last>=120_000_000,"extra evidence or missing final silence")
    bounded = (admitted==row["lanes"][:depth] and
               [r["lane"] for r in revoked]==row["lanes"][depth:] and
               all(not r["n"] and not r["fresh"] and not r["block"] for r in revoked))
    effects = not early and recovered and survivors==depth-1 and bounded
    return dict(arm=row["arm"],index=row["index"],lanes=row["lanes"],actor=actor,
                requests=pos,held=depth,refused=revoked,early=early,release=cleared,
                fresh=recovered,survivors=survivors,m_clear=clear,counts=counts,
                targets=["PASS" if effects and not clear and depth>=n else "FAIL" for n in (2,3,4)],
                private=[m[2] for m in measures],peak=[m[3] for m in measures],
                evidence=FILE+f"#/windows/{row['index']}")

def verify(record,root):
    plan,end,rows = (record[k] for k in ("plan","finish","windows"))
    meta = baseline.metadata(root)
    build = baseline.current
    sizes = phase.read(root/build.FILE,build.PACKED)["plan"]["build"]["sizes"]
    expected = dict(suite=SUITE,control=baseline.SHA,core=meta["core"],policy=study.POLICY,
                    order=study.order(),images=meta["images"],python=meta["python"],sizes=sizes,
                    versions=meta["versions"],source=x.c.observe.digest(Path(study.__file__)),
                    harness=h.source(),started=plan["started"])
    x.equal(plan,expected,"different build, role or offer")
    require(len(rows)==14 and len(end["hashes"])==14 and set(record)=={"plan","finish","windows"}
            and digest(plan)==end["plan"] and [digest(r,True) for r in rows]==end["hashes"],
            "incomplete or missing measurement")
    require(all(datetime.fromisoformat(t).tzinfo==timezone.utc for t in
                (plan["started"],end["finished"])),"wrong wall clock")
    active = dict(server=meta["images"],python_image=meta["python"])
    results,span = checks.trials(record,active,study.MODES,replay)
    require(digest(end)==END,"unsealed run")
    return dict(rows=results,core=meta["core"],suite=SUITE,policy=study.POLICY,sizes=sizes,
                versions=meta["versions"],span_s=span,points=POINTS,sha256=PACKED,evidence=FILE)


def load(root):
    return verify(phase.read(root/FILE,PACKED),root)

def markdown(doc):
    p = doc["policy"]
    lines = ["## Reuse after a single release","",
             f"{p['id']} at validation {doc['suite']}. Coaptic {doc['core']}.",
             "",p["question"],""]
    for key in ("obligation","setup","procedure","expected","memory","limits"):
        lines.extend([p[key],""])
    lines += ["Two, three and four grade the requested number of unfinished bodies. "
              "Survivors count previous admissions confirmed after fresh work. "
              "Read each pressure point in the original window under memory.","",
              "| Server | Ports | Held | Refused | New effect | Survivors | M clear | Two | Three | Four | App B | Private KiB at fourth | Peak KiB at drain |",
              "|---|---|---:|---|---|---:|---:|---|---|---|---:|---:|---:|"]
    for r in doc["rows"]:
        arm = r["arm"]
        name = "Coaptic "+arm if arm in doc["sizes"] else arm
        refused = ", ".join(n["code"] for n in r["refused"]) or "—"
        levels = " | ".join(r["targets"])
        lines.append(f"| [{name}]({r['evidence']}) | {''.join(map(str,r['lanes']))} | "
                     f"{r['held']} | {refused} | {'yes' if r['fresh'] else 'no'} | "
                     f"{r['survivors']} | {r['m_clear']} | {levels} | {doc['sizes'].get(arm,'—')} | "
                     f"{r['private'][4]/1024:g} | {r['peak'][-1]/1024:g} |")
    return "\n".join(lines)+"\n"
