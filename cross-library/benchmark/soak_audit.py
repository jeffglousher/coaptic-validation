"""Replay the predeclared Windows server soak without launching peers."""
import base64
import gzip
from hashlib import sha256
import io
import json
import math
from pathlib import Path

from replay import Trace, require
from server_soak import COUNT, PEERS, PERIOD, POLICY, slots
from stability_audit import p95, verify_read
import wire

RUNNER = "c9ebb5b17ac40b8c0dc2908cff002387a64f4a85"


def unpack(data):
    require(isinstance(data, str) and len(data) <= 262144, "oversize epoch")
    compressed = base64.b64decode(data, validate=True)
    with gzip.GzipFile(fileobj=io.BytesIO(compressed)) as f:
        raw = f.read(1024 * 1024 + 1)
    require(len(raw) <= 1024 * 1024, "oversize decoded epoch")
    return json.loads(raw)


def metadata(msg, large):
    # These are the recorded application representations. A different
    # representation invalidates comparison, independent of RFC optionality.
    options = [(n, v) for n, v in msg.options if n != 23]
    if large:
        require([n for n, _ in options] in ([4, 12], [4, 12, 28])
                and 1 <= len(options[0][1]) <= 8 and options[1][1] == b"*"
                and (len(options) == 2 or options[2][1] == len(wire.LARGE_BODY).to_bytes(2, "big")),
                "wrong block metadata")
    else:
        require(options in ([], [(12, b"")], [(12, b"*")]), "wrong control representation")


def abandon(row, mid):
    trace = Trace("server", row["datagrams"])
    tag = mid.to_bytes(2, "big")
    req = wire.request("large", mid=tag, token=tag,
                       extra_options=wire.block2_option(0, False, 2, previous=11))
    require(trace.transfer("client") == req, "wrong first block request")
    msg, _ = trace.response(wire.decode(req))
    metadata(msg, True)
    require(msg.code == 69 and wire.block2(msg) == (0, True, 2)
            and msg.body == wire.LARGE_BODY[:64], "wrong first block")
    require(not list(trace.events), "continued abandoned exchange")
    return trace.ports["server"]


def sample(row, previous):
    for name in ("private", "rss", "peak_wset"):
        require(type(row[name]) is int and row[name] > 0, "invalid process memory")
    cpu = row["cpu_seconds"]
    require(type(cpu) in (float, int) and math.isfinite(cpu) and cpu >= 0, "invalid CPU")
    require(row["peak_wset"] >= row["rss"], "working set exceeds peak")
    if previous:
        require(row["peak_wset"] >= previous["peak_wset"] and cpu >= previous["cpu_seconds"],
                "process counter regression")


def grade(epochs, duration, *, interrupted_epochs=None):
    counters = {k: dict(verified=0, blocks=0, abandoned=0, recovered=0, failures=0, late=0,
                        slow=0, short_gaps=0, elapsed=[], first=[], last=[], large=[], samples=[])
                for k in PEERS}
    servers = {}
    previous = 0
    for i, epoch in enumerate(epochs):
        require(set(epoch) == set(PEERS), "server coverage")
        clients, ended = {}, {}
        for key, group in epoch.items():
            require(len(group["reads"]) == 27, "missing slot")
            history = counters[key]["samples"]
            for phase in ("before", "after"):
                current = group[phase]
                sample(current, history[-1] if history else None)
                history.append(current)
        for j, (second, phase, large) in enumerate(slots()):
            offset = (i + j) % len(PEERS)
            for key in PEERS[offset:] + PEERS[:offset]:
                op = epoch[key]["reads"][j]
                stats = counters[key]
                require(op["stage"] == phase and op["blockwise"] is large, "unexpected workload")
                t, elapsed = op["start_ns"], op["elapsed_ns"]
                deadline = i * PERIOD + second * 1_000_000_000
                require(type(t) is type(elapsed) is int and t >= max(previous, deadline)
                        and elapsed > 0 and t + elapsed <= duration, "invalid dispatch order")
                previous = t + elapsed
                stats["late"] += t - deadline > POLICY["slip_ns"]
                stats["slow"] += elapsed > POLICY["service_ns"]
                if second == 28:
                    stats["short_gaps"] += t - ended[key] < POLICY["gap_ns"]
                ended[key] = previous
                if "error" in op:
                    stats["failures"] += 1
                    continue
                mid = 1 + 512 * i + 16 * j
                if phase == "abandon":
                    client, server = abandon(op, mid)
                    stats["abandoned"] += 1
                else:
                    client, server = verify_read(op, large, mid, metadata)
                    stats["verified"] += 1
                    stats["elapsed"].append(elapsed)
                    if large:
                        stats["blocks"] += 1
                        stats["large"].append(elapsed)
                    if phase == "steady":
                        if i < 10:
                            stats["first"].append(elapsed)
                        elif i >= COUNT - 10:
                            stats["last"].append(elapsed)
                    elif phase == "recovery":
                        stats["recovered"] += 1
                require(servers.setdefault(key, server) == server, "server socket changed")
                socket = key, phase == "recovery"
                require(clients.setdefault(socket, client) == client, "client socket changed")
        for recovery in (False, True):
            ports = [*servers.values(), *(v for (_, stage), v in clients.items() if stage == recovery)]
            require(len(set(ports)) == len(ports), "concurrent socket alias")
    if interrupted_epochs is not None:
        require(len(epochs) == interrupted_epochs < COUNT, "unexpected partial run")
        return
    require(len(epochs) == COUNT and duration >= COUNT * PERIOD, "incomplete run")
    for stats in counters.values():
        samples = stats.pop("samples")
        first, last = stats.pop("first"), stats.pop("last")
        growth = max(s["private"] for s in samples) - samples[1]["private"]
        drift = p95(last) - p95(first) if first and last else None
        large, elapsed = stats.pop("large"), stats.pop("elapsed")
        faults = sum(stats[k] for k in ("late", "slow", "short_gaps", "failures"))
        ok = (not faults and drift is not None and abs(drift) <= POLICY["drift_ns"]
              and growth <= POLICY["growth_bytes"] and stats["verified"] == 26 * COUNT
              and stats["abandoned"] == COUNT and stats["recovered"] == 2 * COUNT)
        stats.update(status="PASS" if ok else "FAIL", peak_private_growth=growth,
                     private_at_first_end=samples[1]["private"], peak_rss=samples[-1]["peak_wset"],
                     cpu_seconds=samples[-1]["cpu_seconds"]-samples[0]["cpu_seconds"],
                     block_p95_ns=p95(large) if large else None, max_ns=max(elapsed, default=None),
                     first_p95_ns=p95(first) if first else None, last_p95_ns=p95(last) if last else None,
                     drift_ns=drift)
    return counters


def source_hashes():
    here = Path(__file__).resolve().parent
    names = ["server_soak.py", "stability.py", "benchmark.py", "wire.py", "../peers/aiocoap_peer.py"]
    return {name: sha256((here/name).read_bytes().replace(b"\r\n", b"\n")).hexdigest()
            for name in names}


def preflight(record, common):
    from replay import replay_udp
    from release_inventory import replay_m_failure

    receipt = record["preflight"]
    plan = record["plan"]
    require(receipt["suite_checkout"] == dict(commit=RUNNER, dirty=False)
            and receipt["coaptic_checkout"] == common["coaptic_checkout"]
            and receipt["coaptic_checkout"]["dirty"] is False, "wrong build source")
    require(receipt["implementations"]["coaptic"]["built_checkout_commit"]
            == common["coaptic_checkout"]["candidate_commit"], "wrong Coaptic revision")
    build = receipt["bundled_build"]
    require(build["verified_clean_checkout"] is True and build["exit"] == 0
            and "--locked" in build["command"], "unverified Rust build")
    for k, name in (("coaptic", "coaptic-udp"), ("coap-rs", "coap-rs-peer")):
        require(build["artifacts"][name]["sha256"] == plan["hashes"][k], "wrong Rust peer")
    for k in PEERS:
        peer, original = receipt["implementations"][k], common["implementations"][k]
        require(peer["adapter"] == "READY" and peer["observed_version"] == original["observed_version"]
                and peer["executable_sha256"] == plan["hashes"][k], "changed server identity")
        if k not in ("coaptic", "coap-rs"):
            require(peer["executable_sha256"] == original["executable_sha256"], "changed control")
    cases = {x["id"]: x for x in receipt["cases"]}
    require(receipt["implementations"]["aiocoap"]["bundled_adapter_source_sha256"]
            == plan["adapter"], "wrong preflight adapter")
    require(receipt["cases"] == [c for c in common["cases"] if c["id"] in cases],
            "different preflight expectations")
    require(set(cases) == {"P-GET", "P-BLOCK2"}, "wrong preflight workload")
    for k in PEERS:
        for case in cases.values():
            matches = [row for row in receipt["results"] if row["implementation"] == k
                       and row["case"] == case["id"] and row["role"] == "server"]
            require(len(matches) == 1 and matches[0]["status"] == "PASS", "missing server check")
            replay_udp("server", case, matches[0]["observed"])
    failures = [r for r in receipt["results"] if r["status"] == "FAIL"]
    require(len(failures) == 1 and failures[0]["implementation"] == "go-coap"
            and failures[0]["role"] == "client", "historical client failure changed")
    replay_m_failure(cases["P-BLOCK2"], failures[0])


def partial(record, common):
    prior = record["interrupted"]
    plan = prior["plan"]
    require(prior["status"] == "PARTIAL" and "finish" not in prior
            and plan["source"] == "83c85fa668c16338c711ad6606b62c86976b8df2"
            and plan["script"] == "4fee73ccc6ae76224c8e5ca5f473632d59da9237f84cdfcbaf729acf6282dc83"
            and plan["suite"] == common["suite_checkout"] and plan["policy"] == POLICY
            and plan["core"] == common["coaptic_checkout"] and len(prior["epochs"]) == 12,
            "wrong interrupted attempt")
    require(plan["hashes"] == {k: common["implementations"][k]["executable_sha256"] for k in PEERS},
            "wrong interrupted peers")
    grade([unpack(data) for data in prior["epochs"]], PERIOD*13, interrupted_epochs=12)


def verify(record, common):
    plan, finish = record["plan"], record["finish"]
    require(plan["source"] == RUNNER and plan["policy"] == POLICY, "changed policy")
    source = Path(__file__).with_name("server_soak.py").read_bytes().replace(b"\r\n", b"\n")
    # The original Windows writer appended a single CRLF after an LF body.
    encodings = (source, source.replace(b"\n", b"\r\n"), source[:-1] + b"\r\n")
    require(plan["script"] in {sha256(s).hexdigest() for s in encodings}, "changed runner")
    adapter = (Path(__file__).resolve().parents[1] / "peers/aiocoap_peer.py").read_bytes()
    lf = adapter.replace(b"\r\n", b"\n")
    require(common["implementations"]["aiocoap"]["bundled_adapter_source_sha256"]
            in {sha256(x).hexdigest() for x in (lf, lf.replace(b"\n", b"\r\n"))},
            "changed Python adapter")
    require(record["sources"] == source_hashes(), "changed adapter or driver")
    preflight(record, common)
    for peer, name in (("coaptic", "coaptic-udp"), ("coap-rs", "coap-rs-peer")):
        require(record["rebuild"]["artifacts"][name] == dict(sha256=plan["hashes"][peer], fresh=False)
                and record["preflight"]["bundled_build"]["artifacts"][name]["fresh"] is True,
                "missing Rust rebuild or changed artifact")
    partial(record, common)
    require(plan["adapter"] == finish["adapter"] ==
            common["implementations"]["aiocoap"]["bundled_adapter_source_sha256"], "changed Python peer")
    hashes = {k: record["preflight"]["implementations"][k]["executable_sha256"] for k in PEERS}
    require(hashes == plan["hashes"] == finish["hashes"] and len(set(hashes.values())) == 5,
            "peer mismatch")
    require(plan["suite"] == record["preflight"]["suite_checkout"] and plan["core"] == common["coaptic_checkout"]
            and common["bundled_build"]["verified_clean_checkout"] is True, "preflight mismatch")
    require(set(finish["alive"]) == set(PEERS) and all(v is True for v in finish["alive"].values()),
            "server exit")
    require(type(finish["duration_ns"]) is int and len(record["epochs"]) == COUNT, "duration or epoch count")
    require(finish["duration_ns"] >= COUNT * PERIOD, "incomplete duration")
    return grade([unpack(data) for data in record["epochs"]], finish["duration_ns"])


def collect(root, preflight_path):
    receipt = json.loads(preflight_path.read_bytes())
    command = receipt["bundled_build"]["command"]
    command[command.index("--target-dir") + 1] = "<target>"
    for peer in receipt["implementations"].values():
        peer.pop("command", None)
    require(":\\" not in json.dumps(receipt) and "Users/" not in json.dumps(receipt),
            "unredacted local path")
    first = root.parent / "soak-1"
    initial = json.loads((root.parent / "soak-preflight/results.json").read_bytes())
    rebuild = dict(suite=initial["suite_checkout"], artifacts=initial["bundled_build"]["artifacts"])
    interrupted = dict(status="PARTIAL", plan=json.loads((first/"plan.json").read_bytes()),
                       epochs=[base64.b64encode(p.read_bytes()).decode() for p in sorted(first.glob("*.json.gz"))],
                       reason="psutil.NoSuchProcess at about 360 seconds. No final sample, separate Python adapter hash or exit attribution. "
                              "Both Rust adapters had a 360 s lifetime. Extended to 1860 s for the repeat.")
    return dict(preflight=receipt, interrupted=interrupted, rebuild=rebuild, plan=json.loads((root/"plan.json").read_bytes()),
                finish=json.loads((root/"finish.json").read_bytes()), sources=source_hashes(),
                epochs=[base64.b64encode((root/f"{i:02}.json.gz").read_bytes()).decode()
                        for i in range(COUNT)])
