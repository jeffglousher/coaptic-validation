"""Reconstruct each held prefix and its individual counter transitions from wire bytes."""
from datetime import datetime

import block1_hold as h
from block1_hold import phase, x, require, wire, pair, u
from block1_slot_view import digest, check_births


SUITE = "d4c85fa1e853cf954808c24a17136451388a7e0f"
FILE = "block1-hold.json.gz"
PACKED = "25ff88525a60cba6087fbe642666c5c8f22ce04a83434723d29fce7be2702d40"
END = "a1bad7e06f2933acc59841a40cb02991592bbc8eeac67bba11fa751c77816b12"


def replay(row):
    events = row["events"]
    pos = sample = m_clear = 0
    last = row["ready"]
    previous_peak = 0
    refusals = []
    counts = []

    def read(lane, seq=None, n=None):
        nonlocal pos, last, m_clear
        require(pos < len(events), "missing exchange")
        sender, sent, tx, received, rx = events[pos]
        pos += 1
        require(type(sender) is int and sender == lane and type(sent) is type(received) is int
                and last <= sent < received <= row["end"] and received-sent <= h.LIMIT, "sender or clock")
        last = received
        req, raw = bytes.fromhex(tx), bytes.fromhex(rx)
        require(req.hex() == tx and raw.hex() == rx and len(raw)<=1472, "wrong hex or size")
        if lane == 3:
            require(req == u.probe(len(counts)), "wrong counter")
            counts.append(pair.receipt(req, raw, None, received-sent))
            return counts[-1]
        mid, token, tags, _, number, more, size, body = u.request(req)
        # Compute tags, block identity, body and token independently of offer() and put().
        require((int.from_bytes(mid,"big"), int.from_bytes(token,"big"), tags, number, more, size, body)
                == (0x6000+seq*16+n, 0xc000+seq*16+n, [bytes([1+seq])], n, n<15, 2,
                    u.BODY[64*n:64*n+64]), "different upload or tag")
        require(req == pair.put(0 if seq < 3 else 2,lane,n), "different wire request")
        answer = h.receipt(req, raw, n, received-sent)
        if answer in ("continue","clear","stored"):
            m_clear += answer == "clear"
            return True
        msg = wire.decode(raw, block1_response=True)
        refusals.append(dict(lane=lane, step=n, code=answer, block=27 in dict(msg.options),
                             size1=60 in dict(msg.options), fresh=seq>=4))
        return False

    def measure():
        nonlocal last, sample, previous_peak
        count, at, private, peak = row["memory"][sample]
        require(all(type(v) is int and v>0 for v in (count,at,private,peak)) and count == pos
                and last <= at <= row["end"] and peak >= previous_peak, "misplaced memory sample")
        sample += 1
        last, previous_peak = at, peak

    initial = read(3)
    measure()
    pending = []
    for lane in row["lanes"]:
        if all(read(lane, lane, n) for n in range(15)):
            pending.append(lane)
        read(3)
        measure()
    held = len(pending)
    early = all(n == 0 for n in counts)
    complete = 0
    for i, lane in enumerate(reversed(pending),1):
        ok = read(lane,lane,15)
        after = read(3)
        complete += int(ok and counts[-2] == i-1 and after == i)
    measure()
    fresh = row["lanes"][-1]
    ready = all(read(fresh,4+fresh,n) for n in range(15))
    before = read(3)
    stored = ready and read(fresh,4+fresh,15)
    final = read(3)
    measure()
    require(pos == len(events) and sample == len(row["memory"])
            and row["end"]-last >= 120_000_000, "missing silence or unconsumed evidence")
    reused = stored and before == counts[-3] and final == before+1
    bounded = (len(refusals)==1 and refusals[0]["lane"] == fresh and refusals[0]["step"]==0
               and refusals[0]["code"] in ("4.13","5.03") and not refusals[0]["block"]
               and not refusals[0]["fresh"])
    ok = (initial == 0 and early and held == complete and reused and not m_clear and
          (held == 3 and not refusals or held == 2 and bounded))
    return dict(actor=row["actor"], index=row["index"], lanes=row["lanes"], requests=pos,
                counts=counts, held=held, complete=complete, refusal=refusals, early=not early,
                status="PASS" if ok else "FAIL", m_clear=m_clear, reused=reused,
                private=[m[2] for m in row["memory"]], peak=[m[3] for m in row["memory"]])


def verify(record, control):
    plan, end, rows = (record[k] for k in ("plan","finish","windows"))
    active = control["active"]
    expected = dict(policy=h.POLICY, control=phase.REUSE_SHA, order=h.order(), suite=SUITE,
                    core=control["build"]["core"], source=h.source(), images=active["server"],
                    versions=u.VERSIONS, python_worker=active["python_image"], started=plan["started"])
    x.equal(plan, expected, "wrong build, policy or environment")
    require(len(rows) == len(plan["order"]) == 10 and digest(end) == END and digest(plan) == end["plan"]
            and [digest(row,True) for row in rows] == end["hashes"], "incomplete retention receipt")
    results, elapsed = trials(record, active, ())
    return dict(core=plan["core"], suite=SUITE, evidence=FILE, policy=plan["policy"], rows=results,
                versions=plan["versions"], span_s=elapsed)


def trials(record, active, modes, inspect_window=replay):
    plan, end, rows = (record[k] for k in ("plan","finish","windows"))
    prior = 0
    seen = set()
    births = []
    results = []
    for i, (row, (arm, lanes)) in enumerate(zip(rows,plan["order"],strict=True)):
        name = "coaptic" if arm in modes else arm
        if modes:
            require(row["arm"] == arm, "wrong capacity treatment")
        require(row["index"] == i and row["actor"] == name and row["lanes"] == lanes
                and row["complete"] is True and "error" not in row
                and prior < row["start"] < row["ready"] < row["end"], "different trial")
        binding = row["binding"]
        ident = (binding["worker"],row["born_us"])
        image = active["python_image"] if name=="aiocoap" else active["server"][name]
        args = dict(coaptic=[arm if modes else "ready"], aiocoap=["-I","-B","upload_aiocoap.py"]).get(name,[])+["serve"]
        require(binding["image"] == image and row["args"] == args and ident not in seen
                and row["driver"] == rows[0]["driver"] and row["driver"] not in
                (binding["launcher"],binding["worker"]) and all(type(pid) is int and 0<pid<2**32
                for pid in (row["driver"],binding["launcher"],binding["worker"]))
                and (binding["launcher"] == binding["worker"]) == (image == active["server"][name]),
                "different process or helper")
        ports = row["ports"]+[row["port"]]
        require(len(ports)==len(set(ports))==5 and all(type(p) is int and 0<p<65536 for p in ports)
                and row["owned"] == row["owned_after"] == dict(driver=sorted(ports[:4]),server=ports[4:]),
                "different socket owner")
        seen.add(ident)
        births.append((row,dict(birth_us=row["born_us"])))
        prior = row["end"]
        results.append(inspect_window(row))
    check_births(births)
    span = datetime.fromisoformat(end["finished"])-datetime.fromisoformat(plan["started"])
    require(0 <= span.total_seconds()-(prior-rows[0]["start"])/h.NS < 30, "run duration")
    return results, span.total_seconds()


def load(root):
    return verify(phase.read(root/FILE,PACKED), phase.read(root/phase.REUSE_ARCHIVE,phase.REUSE_SHA)["plan"])


def markdown(data):
    p = data["policy"]
    lines = ["## Three overlapping Block1 uploads", "",
             f"Validation {data['suite']}. Coaptic {data['core']}. "
             f"[Full trace and memory samples]({FILE}). Duration {data['span_s']:.3f} seconds.", ""]
    for key in ("obligation","setup","procedure","expected","memory","limits"):
        lines.extend([p[key], ""])
    lines.extend(["Prefixes acknowledged counts full 15-block prefixes. A cleared M bit fails the selected "
                  "atomic policy. No inference about retained bytes follows.", "", "Server private KiB is shown at the initial counter, with two offers, with all "
                  "three offers and after reuse. Peak working set is the final high-water mark.", "",
                  "| Server | Port order | Prefixes acknowledged | Confirmed | Refusals | M clear | Fresh write | Service | Private KiB | Peak KiB |",
                  "|---|---|---:|---:|---|---:|---|---|---|---:|"])
    for r in data["rows"]:
        label = data["core"][:7] if r["actor"]=="coaptic" else data["versions"][r["actor"]]
        name = r["actor"]+" "+label if not label.startswith(r["actor"]) else label
        declined = ", ".join(f"{v['code']} NUM {v['step']}" for v in r["refusal"]) or "none"
        samples = " / ".join(f"{r['private'][j]/1024:g}" for j in (0,2,3,5))
        lines.append(f"| [{name}]({FILE}#/windows/{r['index']}) | {r['lanes']} | {r['held']} | "
                     f"{r['complete']} | {declined} | {r['m_clear']} | {'yes' if r['reused'] else 'no'} | "
                     f"{r['status']} | {samples} | {r['peak'][-1]/1024:g} |")
    return "\n".join(lines)+"\n"
