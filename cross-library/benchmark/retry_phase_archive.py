"""Project the three committed timing controls with no automatic transfer between attempts."""
from collections import Counter
from hashlib import sha256
import json

import check_clients as audit
import release_progress as release
import retry_phase as rules
import retry_phase_collect as capture
import retry_phase_replay as replay
from replay import require
from scope_gate import seal


LABEL="Dispatch offset control"
KEYS=("pilot","pilot-2","full")
NAMES=("Original pilot","Revised pilot","Full rotation")
PINS={
    "pilot": [
        "a8984d0ecdf1096ab8fb91872d222fe19d81ee22510e3a0c05b1e63f76cc0b22",
        "527eddfd2aac2de2ca49dc88ff1654e6edabc6b9a98b8c626005899e1be50acc"
    ],
    "pilot-2": [
        "da9f117b58bb3edf65e4ec84d1b0bc7d382bef8288b6393a286fa86b9072b8a7",
        "d5bfa51eccd9793beaefce00effa8f48895d64a4d8734deff451e57a21928492"
    ],
    "full": [
        "6607383001b1cbc4ee17aa136d07b3b987776a5944dbeb986cf9d4eaa8124357",
        "b301bd950ccea8a6b87fd2c5154a16f85d9330daa1f93d4576b73d95e2b0b269"
    ]
}
SOURCE_SUITES={
    "pilot": "25d0760460e443bff017297a040709322725cf60eb886cde8a7424259e6e69a3",
    "pilot-2": "dad669029d7e634b82bc910b08b3e170483382c6389e37c3de15f2756521ac17",
    "full": "1527129e8876acccf1e6f4a1cf10971b365f5ac344aa5642d622406def40b940"
}


def gather(folder):
    out={}
    for name,(plan,finish) in PINS.items():
        base=folder/name
        raw=(base/"finish.json").read_bytes()
        require(sha256(raw).hexdigest()==finish,"unknown terminal receipt")
        last=json.loads(raw)
        files=last["sha256"]
        require(files["plan.json"]==plan and {p.name for p in base.iterdir()}==set(files)|{"finish.json"},
                "different retry inputs")
        rows={}
        for file,digest in files.items():
            data=(base/file).read_bytes()
            require(sha256(data).hexdigest()==digest,"different retry evidence "+file)
            rows[file]=json.loads(data)
        out[name]=dict(plan=rows.pop("plan.json"),finish=last,rounds=[rows[k] for k in sorted(rows)])
    return out


def inputs(key,source,old):
    require(seal(source)==SOURCE_SUITES[key] and source["info"]["dirty"] is False,"changed phase source")
    if key!="pilot":
        require(capture.files()==source["scripts"],"different timing method")
    require(source["original_sha256"]==release.PINS["clients-2"][0] and
            source["original_suite"]==old["suite"] and source["original_core"]==old["core"]
            and source["worker"]==audit.PYTHON and source["versions"]==old["versions"],
            "different archived comparison")
    for k in ("binaries","logs","package_sha256","sources","psutil","version","target","executable_sha256"):
        require(source["info"][k]==old[k],"different phase inputs "+k)


def first(doc):
    # The original pilot lost its reader timestamp. Audit its packets but do
    # not infer a handoff interval, band, eligibility or dispatch contrast.
    plan,finish=PINS["pilot"]
    terminal=doc["finish"]
    trial,=doc["rounds"]
    require(replay.receipt(doc["plan"])==plan and replay.receipt(terminal)==finish
            and terminal["sha256"]=={"plan.json":plan,"round-00.json":replay.receipt(trial)}
            and trial["plan_sha256"]==plan and doc["plan"]["pilot"] is True,"different initial pilot")
    root=bytes.fromhex(terminal["root"])
    seed=rules.challenge(root,0)
    require(sha256(root).hexdigest()==doc["plan"]["commitment"] and seed.hex()==trial["seed"],
            "different original challenge")
    used=set()
    for j,(name,row) in enumerate(zip(rules.ACTORS,trial["clients"],strict=True)):
        endpoint,checks=replay.attribution(row,name,terminal["inputs"],used,False)
        require(row["actor"]==name and row["exit"]==0 and not row["trailing"] and row["output_end"],
                "different pilot exit")
        mids={}
        for i,(op,stage) in enumerate(zip(row["ops"],("warm","drop","recovery"),strict=True),1):
            audit.exchange(op,stage,i,name,seed,endpoint,mids,row["loss"])
        timings=replay.timing(row,row["ready"]+500*rules.MS)
        require(not timings["misses"],"changed first pilot")
        yield dict(index=0,block=0,offset_ms=500,actor=name,client_index=j,status="PARTIAL",eligible=False,
                   service_ns=timings["service_ns"],misses=[],reason="No reader-thread time")


def results(data):
    old=capture.original()["trial"]["plan"]["source"]
    all_rows=[]
    completed=set()
    for key in KEYS:
        d=data[key]
        src=d["plan"]["inputs"]
        inputs(key,src,old)
        plan,end=PINS[key]
        rows=(list(first(d)) if key=="pilot" else replay.inspect(d,end,src,key=="pilot-2",plan))
        for r in rows:
            j,i=r["index"],r["client_index"]
            ops=d["rounds"][j]["clients"][i]["ops"]
            for op in ops:
                if "result" in op:
                    body=op["result"].split()[-1]
                    require(body not in completed,"duplicate challenge across acquisitions")
                    completed.add(body)
            all_rows.append(dict(r,run=key,pointer=f"#/phase/{key}/rounds/{j}/clients/{i}"))
    require(len(all_rows)==100,"wrong timing control population")
    return all_rows


LINKS={LABEL+" · "+key:terminal for key,(_,terminal) in PINS.items()}


def sources(root):
    return {LABEL+" · "+key:root/key/"finish.json" for key in KEYS}


def index(data,rows):
    for r in rows:
        d=data[r["run"]]
        round_=d["rounds"][r["index"]]
        yield r,d,round_,round_["clients"][r["client_index"]]


def cell_rows(data,rows):
    for r,d,round_,c in index(data,rows):
        src=d["plan"]["inputs"]
        a,b=c["before"],c["after"]
        client=r["actor"]
        key=r["run"]
        op=c["ops"][1]
        original=key=="pilot"
        yield dict(attempt=key,round=r["index"],block=r["block"],client=client,offset_ms=r["offset_ms"],
                   submission=r["client_index"]+1,submitted_ns=c.get("submitted"),driver_start_ns=c["launched"],
                   reader_ready_ns=None if original else c["ready"],handoff_from_origin_ns=c.get("handoff"),
                   after_start_return_ns=c["ready"] if original else None,
                   terminal_check_ns=c["closed"],in_full_rotation=key=="full",
                   scheduled_contrast=key=="full" and r["offset_ms"]!=1750,
                   status=r["status"],offset_valid=r["eligible"],misses=", ".join(r["misses"]),reason=r.get("reason"),
                   submission_to_driver_ns=r.get("launch_wait_ns"),
                   **{k:r.get(k) for k in ("setup_ns","handoff_ns","warm_wait_ns","warm_ns",
                      "dispatch_slip_ns","receipt_slip_ns","service_ns","gap_ns","ready_retry_ns","band_s",
                      "recovery_wait_ns","recovery_ns")},
                   retry_behind_budget_ns=max(0,op["rx"][1]["at"]-op["start"]-rules.PROFILE["budget_ns"]),
                   worker_cpu_delta_s=b["cpu_seconds"]-a["cpu_seconds"],counter_span_ns=b["at"]-a["at"],
                   start_private_bytes=a["private"],loss_private_bytes=c["loss"]["private"],end_private_bytes=b["private"],
                   start_rss_bytes=a["rss"],loss_rss_bytes=c["loss"]["rss"],end_rss_bytes=b["rss"],peak_working_set_bytes=b["peak_wset"],
                   reader_timestamp=not original,worker_sha256=c["identity"]["image"],
                   package_sha256=src["info"]["package_sha256"] if client=="aiocoap" else None,
                   launch_sha256=src["info"]["binaries"][client],version=src["versions"][client],
                   collector=src["info"]["suite"],original_suite=src["original_suite"],
                   original_build_core=src["original_core"] if client=="coaptic" else None,plan_sha256=PINS[key][0],terminal_sha256=PINS[key][1],
                   round_sha256=d["finish"]["sha256"][f'round-{r["index"]:02}.json'],pointer=r["pointer"])


def ops(data,rows):
    for r,d,round_,c in index(data,rows):
        for i,o in enumerate(c["ops"]):
            retry=o["phase"]=="drop"
            yield dict(attempt=r["run"],round=r["index"],client=r["actor"],offset_ms=r["offset_ms"],
                       phase=o["phase"],start_ns=o["start"],received_ns=o["rx"][0]["at"],
                       retry_received_ns=o["rx"][1]["at"] if retry else None,
                       send_ns=o["send"],end_ns=o["end"],service_ns=o["end"]-o["start"],
                       over_budget=o["phase"] in r["misses"],request=o["rx"][0]["hex"],
                       retry=o["rx"][1]["hex"] if retry else None,ack=o["reply"],result=o["result"],
                       challenge_seed=round_["seed"],pointer=r["pointer"]+f"/ops/{i}")


def rounds(data):
    for key in KEYS:
        for i,r in enumerate(data[key]["rounds"]):
            a,b=r["before"],r["after"]
            clients=r["clients"]
            ready=[c["ready"] for c in clients] if key!="pilot" else []
            yield dict(attempt=key,round=i,block=r["spec"]["block"],offset_ms=r["spec"]["offset_ms"],
                       submission_order=", ".join(r["spec"]["actors"]),
                       driver_start_order=", ".join(c["actor"] for c in sorted(r["clients"],key=lambda c:c["launched"])),
                       ready_spread_ns=max(ready)-min(ready) if ready else None,
                       drops_before_all_ready=sum(c["ops"][1]["start"]<max(ready) for c in clients) if ready else None,
                       last_ready_to_first_terminal_check_ns=min(c["closed"] for c in clients)-max(ready) if ready else None,
                       begin_ns=a["at"],end_ns=b["at"],harness_cpu_delta_s=b["cpu_seconds"]-a["cpu_seconds"],
                       start_private_bytes=a["private"],end_private_bytes=b["private"],
                       start_rss_bytes=a["rss"],end_rss_bytes=b["rss"],peak_working_set_bytes=b["peak_wset"],
                       pointer=f"#/phase/{key}/rounds/{i}")


def differences(rows):
    full=[r for r in rows if r["run"]=="full"]
    for name in rules.ACTORS:
        outcome=replay.summarize(full,name)
        for block,delta in enumerate(outcome["delta_ns"]):
            a,b=[next(r for r in full if r["actor"]==name and r["block"]==block and r["offset_ms"]==ms)
                 for ms in (500,2500)]
            yield dict(client=name,block=block,earlier_ns=a["service_ns"],later_ns=b["service_ns"],
                       delta_ns=delta,threshold_ns=rules.PROFILE["contrast_ns"],all_six=outcome["contrast"],
                       earlier_pointer=a["pointer"],later_pointer=b["pointer"])


def checked(data):
    require(set(data)==set(KEYS),"different dispatch attempts")
    rows=results(data)
    full=[r for r in rows if r["run"]=="full"]
    require(Counter((r["run"],r["status"]) for r in rows)=={
        ("full","FAIL"):6, ("full","DIAGNOSTIC"):84, ("pilot","PARTIAL"):5, ("pilot-2","DIAGNOSTIC"):5},
        "unexpected timing control population")
    require(len(full)==90 and all(r["eligible"] for r in full)
            and all(r["misses"]==(["drop"] if r["actor"]=="go-coap" and r["offset_ms"]==1750 else [])
                    for r in full),"changed reviewed outcomes")
    require(all(op["retry_behind_budget_ns"]>0 for op in cell_rows(data,rows) if op["status"]=="FAIL"),
            "changed failure stage")
    return rows
