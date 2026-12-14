"""Recompute 64 B single-client adapter costs separately from the five-server release."""
from hashlib import sha256
from pathlib import Path
from statistics import median

import two_peer as pair
import two_peer_view as dual
from replay import require
from secure_view import pinned

RUST, MIO, C = pair.base.RUST, "coaptic-mio", pair.base.C
ARMS = dict(A=RUST,B=MIO,C=C)
MODES = tuple(ARMS.values())
ORDERS = ["ABCCBA","BCAACB","CABBAC"]
SUITE = "1dfb109c4f8e800351fa9ed9ee5b6f0df0e07da2"
CORE = "2c7dcf3c80d439e7c14ccc2806ab522c924c61c1"
FAILED = "42db24776f11dff321e451b300b860dadb7b187fcfb19b420a5ff523b0878575"
SEAL = "73c159d230bbc41054302d44c38f786bad74f27584b8804d71bcaade6fb04beb"
ROOT = "native-path"
FAST_CORE = "913ca42280fe03791b3d2fc1268217f0ca38351f"
FAST_SUITE = "3663eb53baa8303c7b15bb0e232ee2ac7ed86455"
FAST_SEAL = "31df95bcc0e5b17fc117a5f0f6f33b7da6d0229804d1969bc5ca9796c37f4a18"
OPS = 3200
grade = pair.grade


def validate_imports(proof):
    root = Path(__file__).resolve().parents[2]
    files = (["cross-library/benchmark/" + name + ".py" for name in
              ("check_performance", "two_peer", "secure_campaign", "secure_grade", "replay", "secure_view")]
             + ["tools/benchmark/native_diagnostic.py", "tools/benchmark/development_suite.py"])
    expected = {name: sha256((root/name).read_bytes().replace(b"\r\n",b"\n")).hexdigest()
                for name in files}
    require(grade.same(proof, dict(relative_to="validation", safe_path=True,
                                   no_bytecode_writes=True, no_user_site=True, loaded=expected)),
            "different module origin or flags")


def profile(rate):
    # Keep the frozen two-client verifier immutable. An isolated module supplies
    # the faster clock without changing RATE or PERIOD for any concurrent replay.
    if rate == 200:
        return pair
    require(rate == 400, "unsupported control rate")
    from importlib.util import module_from_spec, spec_from_file_location
    spec = spec_from_file_location("_rate400", pair.__file__)
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    module.RATE, module.PERIOD = 400, 2_500_000
    return module


def check(row, index, plan, owners, samples, verifier=pair):
    rate = verifier.RATE
    ops = rate*16
    grade.fields(plan["policy"], rate=rate, ops=ops)
    if rate == 400:
        grade.fields(row, quiet_start=True, quiet_end=True)
    mode = ARMS["".join(ORDERS)[index]]
    grade.fields(row,index=index,server=mode)
    require("error" not in row and row["start"]<row["end"],"incomplete window")
    raw = row["raw"]
    grade.fields(raw,schema="coaptic-native-cost/1",phase_timeout_seconds=40,server_kind=mode,observed_sources=plan["checkouts"],concurrency=1,
                 message_type="con",expected_exchange="piggyback",requested_operations_per_second=rate,
                 admission_diagnostics=False,independent_endpoints=False,
                 cpu_boundary="post-warmup ready/run to measured/report; excludes JSON formatting")
    grade.fields(raw["idle"],scope=grade.IDLE_SCOPE)
    grade.fields(raw["windows_process_cycles"],counter="QueryProcessCycleTime",scope=grade.CYCLE_SCOPE)
    host = plan["build"]["host"]
    grade.fields(raw, platform=host["platform"], python=host["python"], psutil_version=host["psutil"])
    ledger = raw["server_resources"]
    if mode==C:
        pair.native.validate_c_handler(ledger,C,64,"unprotected","piggyback")
    else:
        grade.controls.validate_server_storage(ledger,mode)
        if mode == MIO:
            pair.native.validate_profile_resources(ledger, MIO, "host-control", 64, "unprotected", 1472)
        else:
            grade.fields(ledger, response_exchange="piggyback")
    grade.controls.validate_gates(raw,{"logical_cpus":1})
    report=raw["report"]
    digest=sha256(pair.base.encoded([report["latencies_ns"],report["start_delays_ns"]])).digest()
    require(digest not in samples,"duplicate client samples")
    samples.add(digest)
    work=verifier.endpoint_work(report,dict(size=64,server=mode),ops,32)
    require(report["bytes"] == 64 and work["bytes"] == report["bytes"]*ops,
            "inconsistent reply and window byte counts")
    summary=dict(work=work,status=work["timing"] and raw["resource_window_ns"]<=16_160_000_000)
    require(raw["phase_durations_seconds"]["total"] <= (row["end"]-row["start"])/1e9,
            "phases outside window")
    require(row["bindings"]["client"]["port"]!=row["bindings"]["server"]["port"],"shared port")
    for role in ("client","server"):
        image=plan["build"]["binaries"]["client" if role=="client" else C if mode==C else RUST]
        bound=row["bindings"][role]
        require(0<bound["port"]<65536 and bound["image"]==image==raw[role+"_sha256"]
                and bound["owner"] not in owners, "wrong or reused process")
        owners.add(bound["owner"])
        cost=grade.endpoint(raw,role,ops)
        require(cost["cpu_ns_per_completion"]==raw["cpu_cost"][role]["ns_per_verified_operation"]
                and cost["cycles_per_completion"]==raw["windows_process_cycles"]["cost"][role]["cycles_per_verified_operation"],
                "counter denominator")
        summary[role]=cost
    require(grade.same(summary,row["summary"]),"path summary mismatch")
    summary["server_cost"]=summary.pop("server")
    return dict(index=index,server=mode,**summary,elapsed_ns=raw["resource_window_ns"],ledger=ledger)


def contrast(windows, left, right, ops=OPS):
    require(ops in (3200,6400) and all(w["work"]["completed"] == ops for w in windows),
            "different operations per window")
    require(left in MODES and right in MODES and left!=right and [r["server"] for r in windows]==[ARMS[k] for k in "".join(ORDERS)]
            and [r["index"] for r in windows]==list(range(18)), "path order or count")
    require(all(type(r["status"]) is bool for r in windows), "invalid timing outcome")
    family = [r for r in windows if r["server"] in (left,right)]
    timing = all(r["status"] for r in family)
    floors = all(r[role]["ticks"]>=20 for r in family for role in ("client","server_cost"))
    def difference(key,lower):
        delta,repeats=[],[]
        for turn in range(3):
            a,b=[[w["server_cost"][key] for w in family if w["server"]==name and w["index"]//6==turn]
                 for name in (left,right)]
            delta.append((sum(a)-sum(b))/2)
            repeats.extend([abs(a[0]-a[1]),abs(b[0]-b[1])])
        guard=max([lower]+repeats)
        sign=next((s for s in (-1,1) if all(v*s>guard for v in delta)),0)
        return dict(delta=delta,median=median(delta),guard=guard,sign=sign)
    cycles=difference("cycles_per_completion",0)
    cpu=difference("cpu_ns_per_completion",2*grade.TICK/ops)
    signal=cycles["sign"] if timing else 0
    return dict(left=left,right=right,cycles=cycles,cpu=cpu,timing=timing,floors=floors,
                cycle_signal=signal,cpu_signal=signal if floors and signal==cpu["sign"] else 0)


def load(root, rate=200):
    verifier = profile(rate)
    ops = rate*16
    directory,core,suite,case = ROOT,CORE,SUITE,"HOST-PATH-C1-64"
    attempts = (("attempt",FAILED,1),("complete",SEAL,18))
    failed = None
    if rate == 400:
        directory,core,suite,case = "native-rate",FAST_CORE,FAST_SUITE,"HOST-PATH-C1-64-400"
        attempts = (("complete",FAST_SEAL,18),)
    out=Path(root)/directory
    controller=sha256((out/"controller.py.txt").read_bytes().replace(b"\r\n",b"\n")).hexdigest()
    proof=pinned(Path(root)/dual.FOLDER/"campaign.json",dual.SEAL)["receipts"][0]["sha256"]
    witness=pinned(Path(root)/dual.FOLDER/"00.json.gz",proof)
    require(pair.witness(witness)==28,"control trace")
    replies=[item["wire"] for i,item in enumerate(witness["events"]) if i%4>=2]
    owners,samples,windows=set(),set(),[]
    for tag,seal,n in attempts:
        folder=out/tag
        manifest=pinned(folder/"campaign.json",seal)
        plan=pinned(folder/"plan.json",manifest["plan"])
        require(set(p.name for p in folder.iterdir())=={"plan.json","campaign.json","proof.json"} |
                {f"{i:02}.json.gz" for i in range(n)} and len(manifest["entries"])==n and
                sum(p.stat().st_size for p in folder.iterdir())<=6*1024**2 and
                0<manifest["end"]-manifest["start"]<600*10**9,"path contents or budget")
        require(plan["checkouts"]["core"]["revision"]==core and plan["checkouts"]["suite"]["revision"]==suite and
                all(not v["status"] for v in plan["checkouts"].values()) and
                sha256(pair.base.encoded(plan["build"])).hexdigest()==pair.base.METADATA.public_digest and
                plan["sources"]["controller"]==controller, "mismatched path inputs")
        grade.fields(plan["policy"],orders=ORDERS,arms=ARMS,id=case,rate=rate,ops=ops,size=64)
        if rate == 400:
            validate_imports(plan["imports"])
        controls=pinned(folder/"proof.json",manifest["proof"])
        require([c["kind"] for c in controls]==list(MODES) and
                all(c["replies"]==replies and c["requests"]==proof and
                    c["server"]["image"]==plan["build"]["binaries"][C if c["kind"]==C else RUST]
                    for c in controls),"different wire preflight")
        if tag=="complete":
            for c in controls:
                require(c["server"]["owner"] not in owners,"reused wire owner")
                owners.add(c["server"]["owner"])
        if tag=="attempt":
            first=pinned(folder/"00.json.gz",manifest["entries"][0])
            require(first["error"][0]=="AttributeError" and "validate_server_storage" in first["error"][1]
                    and "summary" not in first,"different initial failure")
            failed=first["error"]
            grade.fields(first,index=0,server=RUST)
            require(manifest["start"]<=first["start"]<first["end"]<=manifest["end"],"failed attempt chronology")
    sources=dict(pair.base.source(),controller=controller,
                 pair=sha256(Path(pair.__file__).read_bytes().replace(b"\r\n",b"\n")).hexdigest())
    require(grade.same(sources,plan["sources"]),"controller dependency changed")
    previous=manifest["start"]
    for index,digest in enumerate(manifest["entries"]):
        file=f"{index:02}.json.gz"
        row=pinned(folder/file,digest)
        require(previous<=row["start"]<row["end"]<=manifest["end"],"path chronology")
        previous=row["end"]
        windows.append(dict(check(row,index,plan,owners,samples,verifier),evidence=directory+"/complete/"+file))
    return dict(policy=plan["policy"],suite=suite,core=core,build=pair.base.METADATA.core,
                error=failed,seal=seal,windows=windows,
                comparisons=[contrast(windows,a,b,ops) for a,b in ((RUST,C),(MIO,C),(RUST,MIO))])


def markdown(doc):
    policy, windows = doc["policy"], doc["windows"]
    rate,ops = policy["rate"],policy["ops"]
    directory = ROOT if rate == 200 else "native-rate"
    lines = [
        "# Single-client GET costs by server path",
        "",
        f"**{policy['id']}** · diagnostic only · [Offline matrix](index.html) · "
        "[Two-client results](FIVE-NATIVE.md)",
        "",
        policy["hypothesis"], "",
        "The two Coaptic modes use one executable. They include different scheduling, "
        "ingress and dispatch work. The C reference is stock libcoap 4.3.5b. "
        "All three handle a successful unprotected 64 B CON GET on /bench over "
        "Windows IPv4 loopback. The same native client checks the complete body. "
        "Preflight verifies 14 replies per server against the same two-port wire trace. "
        "Preflight, bootstrap, warmup and idle time are outside the direct sample.",
        "",
        f"Each 16 s window offers {ops:,} GETs at {rate}/s with one request outstanding. "
        f"The {1000/rate:g} ms budget runs from the scheduled start. Both missed starts and late "
        f"completions must stay below {ops//100}, the client span within 1%, the maximum "
        "scheduled latency below 1 s and the resource span at most 16.16 s. "
        "The p99 column is the median of the six scheduled p99 values.",
        "",
        "Server | GETs | Timing windows passed | Late starts | Late GETs | p99 ms | Both processes ≥20 ticks",
        "---|---:|---:|---:|---:|---:|---:",
    ]
    for mode in MODES:
        rows = [w for w in windows if w["server"] == mode]
        work = [w["work"] for w in rows]
        floors = sum(min(w["client"]["ticks"],w["server_cost"]["ticks"]) >= 20 for w in rows)
        lines.append(f"{mode} | {sum(r['completed'] for r in work):,} | "
                     f"{sum(w['status'] for w in rows)}/{len(rows)} | "
                     f"{sum(r['missed_starts'] for r in work)} | {sum(r['late'] for r in work)} | "
                     f"{median(r['scheduled_p99_ns'] for r in work)/1e6:.5f} | {floors}/{len(rows)}")
    lines += [
        "", "## Server cost per verified GET", "",
        "Each difference is the left server minus the right server. Positive values "
        "mean the left server used more. Average each pair of repeats in a round "
        "before subtracting. Every round must clear the largest within-round "
        "repeat gap in the same direction, and both servers must meet timing. "
        "CPU time also requires at least 20 ticks per process in every window, a "
        f"minimum gap of two ticks per {ops:,} GETs and agreement with the cycle result. "
        "Process cycle counts cannot establish elapsed CPU time.",
        "",
        "Pair | Metric | Round 1 | Round 2 | Round 3 | Median | Threshold | Result for left server",
        "---|---|---:|---:|---:|---:|---:|---",
    ]
    for diff in doc["comparisons"]:
        for key, signal, scale, units in (("cycles","cycle_signal",1,"cycles"),("cpu","cpu_signal",1000,"CPU µs")):
            stats = diff[key]
            result = {1:"Higher",0:"Inconclusive",-1:"Lower"}[diff[signal]]
            numbers = " | ".join(f"{x/scale:+,.2f}" for x in [*stats["delta"],stats["median"]])
            lines.append(f"{diff['left']} − {diff['right']} | {units} | {numbers} | "
                         f"{stats['guard']/scale:,.2f} | {result}")
    lines += ["", "## Direct windows", "",
              "Select a receipt for the individual delays, service times, idle costs, "
              "process counters and memory observations. Each link opens compressed JSON. "
              "An asterisk marks fewer than 20 ticks. Zero recorded ticks cannot establish zero cost.",
              "",
              "Receipt | Server | Timing | Late starts | Late GETs | Service p99 ms | Scheduled p99 ms | "
              "Raw CPU µs client / server | Cycles client / server | Ticks client / server",
              "---|---|---|---:|---:|---:|---:|---:|---:|---:"]
    for w in windows:
        r = w["work"]
        def costs(key, scale=1):
            values = []
            for role in ("client","server_cost"):
                cost = w[role]
                unresolved = key == "cpu_ns_per_completion" and cost["ticks"] < grade.FLOOR
                values.append(f"{cost[key]/scale:,.2f}" + ("\\*" if unresolved else ""))
            return " / ".join(values)
        lines.append(f"[{w['index']:02}]({w['evidence']}) | {w['server']} | "
                     f"{'PASS' if w['status'] else 'FAIL'} | {r['missed_starts']} | {r['late']} | "
                     f"{r['service_p99_ns']/1e6:.4f} | {r['scheduled_p99_ns']/1e6:.4f} | "
                     f"{costs('cpu_ns_per_completion',1000)} | {costs('cycles_per_completion')} | "
                     f"{w['client']['ticks']} / {w['server_cost']['ticks']}")
    lines += [
        "", "## Sources and limits", "",
        f"Validation `{doc['suite']}`, Coaptic checkout `{doc['core']}`, "
        f"Coaptic build `{doc['build']}`. Only PLAN.md changed between build and checkout. "
        "The trial covers the successful route only. Whole-path differences cannot "
        "identify one function or qualify a library, concurrent load, memory or OSCORE.",
        "",
        f"[Frozen plan and binaries]({directory}/complete/plan.json) · "
        f"[Preflight]({directory}/complete/proof.json) · "
        f"[Receipts]({directory}/complete/campaign.json) · "
        f"[Controller]({directory}/controller.py.txt) · "
        "[Reproduction](../../../NATIVE-PATH.md)",
        "",
    ]
    if not doc["error"]:
        lines.extend(["The 400/s run recorded eight module locations and source digests. "
                      "Compiler checks sampled the start and end of each window. Other work "
                      "between checks is possible. Keep this rate and the 200/s run separate.", ""])
        return "\n".join(lines)
    lines += [
        f"**BLOCKED** on the [first attempt](native-path/attempt/00.json.gz). "
        f"`{doc['error'][0]}` prevented validation of server storage. The first 3,200 "
        "operations are excluded. The operator observed an older staging module and "
        "relaunched with Python safe path mode. Neither plan recorded the import path "
        "or safe path flag. Replay checks the accepted data against the pinned sources.",
        "",
    ]
    return "\n".join(lines)
