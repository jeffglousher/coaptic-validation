"""Regrade the changed Q receipt profile and the independent post-exit timing control."""
from datetime import datetime, timedelta
from hashlib import sha256
import json
from pathlib import Path
from statistics import median

import plgd_ack as ack
from plgd_ack import native as w, require, p
import plgd_report as old

SUITE = "2796a90d4d1d6c899d7002680a3f9c8c35ad9d8b"
DRAIN = "b9627e831258453bc189431e8263f870402b64ba"
WIRE = "plgd-q-receipt.json"
ACK = "plgd-ack.json"
SEAL = "24875597bad8baec06c46f2c0d6b885a1d5f55fd97e268b189a5205630b5d437"


def read(path, digest):
    raw = path.read_bytes().replace(b"\r\n",b"\n")
    require(len(raw) <= 512*1024 and sha256(raw).hexdigest() == digest, "different wire file")
    doc = json.loads(raw)
    require(p.encoded(doc) == raw, "noncanonical record")
    return doc


def same(left, right, why):
    require(p.encoded(left) == p.encoded(right), why)


def source(module):
    return sha256(Path(module.__file__).read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def build(info, previous):
    proof = info["rust"]
    same(info, dict(rust=proof, suite=SUITE, images=w.BINS, collector=source(w),
                    control=old.RUNS[-1][-1]), "wrong control")
    prior = previous["inputs"]["rust"]
    require(sha256(json.dumps(proof,sort_keys=True).encode()).hexdigest() == w.RECEIPT
            and proof["core"] == w.CORE and proof["binary"] == w.IMAGE
            and all(u["fresh"] is False for u in proof["units"].values()), "unbound build")
    require(proof["sources"]["core"] != prior["sources"]["core"], "stale source")
    same(proof, dict(prior,core=w.CORE,binary=w.IMAGE,log=proof["log"],
                     sources=dict(prior["sources"],core=proof["sources"]["core"])), "changed Rust fixture")


def result(step, index, code, body):
    same(step["result"], dict(exit_code=0, diagnostic=None, line=f"RESULT {index} {code} {body.hex()}"),
         "client completion")


def check_server(server):
    same(server, dict(peer=p.C, stack="libcoap 4.3.5b", port=server["port"], transport="oscore",
                      schema=p.run.SCHEMA, event="ready", libcoap_patch_sha256="none"), "different server")
    require(type(server["port"]) is int and 0 < server["port"] < 65536, "invalid server port")


def check_step(step, observer=False):
    fields = {"start", "finish", "operation", "trace", "front", "back", "result"}
    if observer:
        fields.update(("returned", "drained", "alive", "server", "clean"))
    require(set(step) == fields and type(step["trace"]) is list and step["trace"], "step schema")
    for event in step["trace"]:
        require(set(event) == {"time_ns", "hex", "forwarded_hex", "action", "direction",
                               "source", "destination", "relay"}, "event schema")


def span(doc, first, last):
    start, end = (datetime.fromisoformat(doc[k]) for k in ("started","finished"))
    elapsed = (last-first)/1e9
    # The sealed campaigns include setup and teardown outside the sampled steps.
    require(start.utcoffset() == end.utcoffset() == timedelta(0) and 0 < elapsed
            and -0.05 <= (end-start).total_seconds()-elapsed < 1, "capture span")


def check_row_fields(row):
    require(set(row) == {"server", "alive", "server_exit", "server_events", "steps"}, "row schema")


def failed_control(row, previous=0):
    # Keep the real five-packet failure. Authenticate the final response
    # separately, without synthesizing a sixth event for the wire verifier.
    check_server(row["server"])
    check_row_fields(row)
    require(row["alive"] is True and row["server_exit"] is None and row["server_events"] == []
            and len(row["steps"]) == 3, "server outcome")
    for i, step in enumerate(row["steps"]):
        check_step(step)
        trace = step["trace"]
        exchange = p.q.Exchange(step,row["server"]["port"],previous)
        require(step["operation"] == p.STEPS["oscore"][i] and "relay_error" not in step and
                previous < step["start"] <= trace[0]["time_ns"] <= exchange.last <= step["finish"]
                and step["finish"]-step["start"] <= 16*10**9, "unbound control")
        p.check_profile(step,p.GO,p.C,True)
        previous = step["finish"]
        if i == 0:
            require([e["direction"] for e in trace] ==
                    ["request", "response", "request", "response", "response"], "different loss")
            try:
                p.protected.exchange(trace,p.GO,p.C,0)
            except ValueError as exc:
                require(str(exc) == "packet sequence", "unexpected protocol failure")
            else:
                raise ValueError("missing ACK accepted")
            request, response = (bytes.fromhex(trace[k]["hex"]) for k in (2,4))
            payload = p.protected.oracle.response_plain(response,request)
            require(int(payload.code) == 69 and payload.payload == b"core-test-payload"
                    and payload.opt.encode() == bytes.fromhex("c12a213c"), "first representation")
            result(step,i,69,payload.payload)
        else:
            _, code, body = p.protected.exchange(trace,p.GO,p.C,(0,1,3)[i])
            result(step,i,code,body)
    old.fixture(row,p.GO)


def wire(doc, previous):
    require(set(doc) == {"inputs", "runs", "finished", "summary", "started", "policy"}, "wire schema")
    build(doc["inputs"], previous)
    same(doc["policy"], w.POLICY, "different criteria")
    same(doc["summary"], w.regrade(doc["runs"]), "wrong summaries")
    rows = []
    last = 0
    for entry in doc["summary"]:
        key = entry["id"]
        row = doc["runs"][key]
        before = [e for e in previous["summary"]["results"] if e["id"] == key]
        require(len(before) == 1 and before[0]["status"] == "PASS", "unmatched baseline")
        if key == ack.CASE:
            require(entry["status"] == "FAIL", "lost control failure")
            failed_control(row,last)
            actual = ("Initial GET lacks the final client ACK for the separate CON in the relay trace. "
                      "The first application response, PUT and readback all verified. Cause unresolved.")
        else:
            check_row_fields(row)
            require(entry["status"] == "PASS", "unreviewed failure")
            actual = dict(upload="2,000 bytes. Counter advanced once.", large="Exact 2,000 bytes and stable ETag.",
                          oscore="Initial GET, PUT and authenticated alpha readback.")[entry["flow"]]
        last = row["steps"][-1]["finish"]
        for step in row["steps"]:
            check_step(step)
        steps = [dict(operation=s["operation"], packets=len(s["trace"]), client_exit=s["result"]["exit_code"])
                 for s in row["steps"]]
        rows.append(dict(id=key, status=entry["status"], actual=actual, steps=steps,
                         datagrams=entry["datagrams"], evidence=WIRE+"#/runs/"+key.replace("/","~1")))
    span(doc,doc["runs"][rows[0]["id"]]["steps"][0]["start"],last)
    return rows


def check(step, previous):
    check_step(step,observer=True)
    require(step["alive"] is step["clean"] is True and step["operation"] == "initial",
            "incomplete observation")
    server = step["server"]
    check_server(server)
    start, ret, drained, end = (step[k] for k in ("start","returned","drained","finish"))
    trace = step["trace"]
    exchange = p.q.Exchange(step,server["port"],previous)
    require(all(type(n) is int for n in (start,ret,drained,end)) and len(trace) == 6
            and previous < start <= trace[0]["time_ns"] < trace[4]["time_ns"] < ret < drained <= end
            and ret-start <= ack.POLICY["budget_ns"] and exchange.last <= drained
            and drained-ret >= ack.POLICY["interval_ns"], "unbound post-exit interval")
    old.fixture(dict(steps=[step]),p.GO)
    p.check_profile(step,p.GO,p.C,True)
    _,code,body = p.protected.exchange(trace,p.GO,p.C,0)
    result(step,0,code,body)
    return dict(ack_before_return_ns=ret-exchange.last, drain_ns=drained-ret, overhead_ns=end-ret,
                status="PASS", late=exchange.last > ret)


def replay_ack(data):
    require(set(data) == {"inputs", "finished", "steps", "started", "policy"}, "observer schema")
    same(data["policy"], ack.POLICY, "different observer policy")
    same(data["inputs"], dict(suite=DRAIN,original=ack.WIRE,client=w.BINS["protected"],server=w.BINS[p.C],
                              sources=p.sources(),collector=source(ack)), "different observers")
    require(len(data["steps"]) == ack.POLICY["order"], "missing observer attempts")
    previous, results = 0, []
    for i, step in enumerate(data["steps"]):
        results.append(dict(**check(step,previous),evidence=ACK+f"#/steps/{i}"))
        previous = step["finish"]
    span(data, data["steps"][0]["start"], previous)
    def values(k):
        v = [r[k] for r in results]
        return [median(v), min(v), max(v)]
    return dict(policy=ack.POLICY, rows=results, late=sum(v["late"] for v in results),
                margin=values("ack_before_return_ns"), drain=values("drain_ns"), overhead=values("overhead_ns"),
                suite=DRAIN, evidence=ACK, sha256=SEAL)


def load(root):
    doc = read(root/WIRE, ack.WIRE)
    rows = wire(doc,old.documents(root)[-1])
    return dict(core=w.CORE, suite=SUITE, evidence=WIRE, sha256=ack.WIRE, finished=doc["finished"],
                rows=rows, observer=replay_ack(read(root/ACK,SEAL)), limits=w.POLICY["coverage"])


def markdown(data):
    a = data["observer"]
    lines = ["## Native wire recheck after the Q-Block memory change", "",
             f"Coaptic {w.CORE} at validation {SUITE}. {data['limits']}", "",
             "| Client → server / operation | Verdict | Datagrams | Observed |",
             "|---|---|---:|---|"]
    for r in data["rows"]:
        lines.append(f"| [{r['id']}]({r['evidence']}) | {r['status']} | {r['datagrams']} | {r['actual']} |")
    lines += ["", f"[Observer control]({ACK}) at {DRAIN}. {a['policy']['procedure']}", "",
              f"{a['late']} of {len(a['rows'])} acknowledgements appeared after process return. "
              f"{a['policy']['limits']}", ""]
    for k,label in (("margin","ACK before process return"), ("drain","Held open"), ("overhead","Return to close")):
        m,lo,hi = [v/1e6 for v in a[k]]
        lines.append(f"* {label}, median {m:.3f} ms [range {lo:.3f}–{hi:.3f}].")
    return lines + [""]
