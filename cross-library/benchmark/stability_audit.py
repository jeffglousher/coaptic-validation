"""Recompute R-REUSE-300 from each request, response, clock and process sample."""
import math
from hashlib import sha256
from pathlib import Path

from replay import Trace, check_block, require
from stability import EPOCHS, PEERS, PERIOD, POLICY, plan
import wire


def p95(series):
    return sorted(series)[math.ceil(len(series) * .95) - 1]


def verify_read(row, large, mid, inspect_response=None):
    trace = Trace("server", row["datagrams"])
    body = bytearray()
    metadata = {}
    for n in range(16 if large else 1):
        tag = (mid + n).to_bytes(2, "big")
        option = wire.block2_option(n, False, 2, previous=11) if large else b""
        raw = trace.transfer("client")
        require(raw == wire.request("large" if large else "test", mid=tag, token=tag,
                                    extra_options=option), "wrong reference request")
        request = wire.decode(raw)
        message, _ = trace.response(request)
        require(message.type != wire.RST and message.code == 69, "unexpected response")
        if inspect_response:
            inspect_response(message, large)
        if large:
            require(wire.block2(message) == (n, n < 15, 2), "unexpected Block2 descriptor")
            check_block(request, message, n, 2, body, metadata)
        else:
            block = wire.block2(message, required=False)
            require(not block or block[:2] == (0, False), "fragmented control response")
            require(message.body == b"qualification", "wrong control body")
    require(not large or body == wire.LARGE_BODY, "wrong assembled representation")
    sentinel = object()
    require(next(trace.events, sentinel) is sentinel, "trailing packet")
    return trace.ports["server"]


def grade_peer(epochs, duration):
    require(len(epochs) == EPOCHS, "missing epoch")
    samples, starts, steady, blocked = [], [], [], []
    faults, late, slow, idle_short, useful = 0, 0, 0, 0, 0
    clients = []
    previous_end = server = None
    for i, epoch in enumerate(epochs):
        samples.extend((epoch["before"], epoch["after"]))
        require(len(epoch["reads"]) == len(list(plan())), "incomplete scheduled reads")
        client = None
        for slot, (row, spec) in enumerate(zip(epoch["reads"], plan())):
            second, stage, large = spec
            require(row["stage"] == stage and row["blockwise"] is large, "different workload")
            t, elapsed = row["start_ns"], row["elapsed_ns"]
            require(type(t) is int and type(elapsed) is int and elapsed > 0
                    and (previous_end is None or t >= previous_end)
                    and t + elapsed <= duration, "invalid monotonic clock")
            starts.append((t, t + elapsed))
            slip = t - i * PERIOD - second * 1_000_000_000
            require(slip >= 0, "early dispatch")
            late += slip > 1_000_000_000
            if stage == "recovery" and large:
                idle_short += t - previous_end < 6_000_000_000
            previous_end = t + elapsed
            if "error" in row:
                faults += 1
                continue
            local, remote = verify_read(row, large, 1 + 512*i + 16*slot)
            require(client in (None, local) and server in (None, remote), "socket changed")
            client, server = local, remote
            useful += 1
            slow += elapsed > POLICY["service_limit_ns"]
            if stage == "steady":
                steady.append((i, elapsed))
            if large:
                blocked.append(elapsed)
        clients.append(client)
    for sample in samples:
        for name in ("private", "rss", "peak_wset"):
            require(type(sample[name]) is int and sample[name] > 0, "invalid memory")
        require(sample["peak_wset"] >= sample["rss"], "invalid high water")
        cpu = sample["cpu_seconds"]
        require(type(cpu) in (int, float) and math.isfinite(cpu) and cpu >= 0, "invalid CPU")
    for a, b in zip(samples, samples[1:]):
        require(a["cpu_seconds"] <= b["cpu_seconds"] and a["peak_wset"] <= b["peak_wset"],
                "process counter regression")
    first = [v for i, v in steady if i < 2]
    last = [v for i, v in steady if i >= EPOCHS - 2]
    drift = p95(last) - p95(first) if first and last else None
    growth = max(s["private"] for s in samples[1:]) - samples[1]["private"]
    passed = (not (faults or late or slow or idle_short) and drift is not None
              and drift <= POLICY["p95_drift_limit_ns"] and growth <= POLICY["private_growth_limit"])
    return dict(status="PASS" if passed else "FAIL", verified=useful, errors=faults,
                late=late, slow=slow, short_gaps=idle_short, steady_p95_drift_ns=drift,
                block_p95_ns=p95(blocked) if blocked else None, block_verified=len(blocked),
                private_start=samples[1]["private"], peak_private_growth=growth,
                peak_working_set=samples[-1]["peak_wset"],
                sampled_cpu_seconds=samples[-1]["cpu_seconds"] - samples[0]["cpu_seconds"]), starts, server, clients


def regrade(record, common):
    require(record["policy"] == POLICY and set(record["observations"]) == set(PEERS),
            "wrong reuse plan")
    duration = record["duration_ns"]
    require(type(duration) is int and duration >= EPOCHS * PERIOD, "short screen")
    receipt = record["preflight"]
    build = record["build"]
    script = Path(__file__).with_name("stability.py").read_bytes().replace(b"\r\n", b"\n")
    require(record["script_sha256"] in {sha256(s).hexdigest() for s in
            (script, script.replace(b"\n", b"\r\n"))}, "runner source mismatch")
    require(receipt["bundled_build"]["verified_clean_checkout"] is True
            and receipt["bundled_build"]["exit"] == 0
            and receipt["bundled_build"]["artifacts"] == build["rust"]
            and receipt["coaptic_checkout"] == build["core"]
            and receipt["suite_checkout"] == build["suite"]
            and receipt["implementations"]["coaptic"]["built_checkout_commit"]
            == build["core"]["candidate_commit"], "unmatched preflight source")
    for key in PEERS:
        adapter = receipt["implementations"][key]
        require(adapter["adapter"] == "READY" and adapter["executable_sha256"] == record["hashes"][key]
                and adapter["observed_version"] == record["versions"][key],
                "preflight adapter mismatch")
    require(build["python_adapter"] == receipt["implementations"]["aiocoap"]["bundled_adapter_source_sha256"],
            "preflight Python adapter mismatch")
    require(build["suite"] == {"commit": record["source"], "dirty": False}
            and build["core"]["dirty"] is False and build["core"]["candidate_commit"],
            "unverified reuse checkout")
    for key, binary in (("coaptic", "coaptic-udp"), ("coap-rs", "coap-rs-peer")):
        require(record["hashes"][key] == build["rust"][binary]["sha256"], "different Rust binary")
    for key in PEERS:
        impl = common["implementations"][key]
        require(record["versions"][key] == impl["observed_version"], "changed peer version")
        if key in ("go-coap", "libcoap", "aiocoap"):
            require(record["hashes"][key] == impl["executable_sha256"], "changed peer binary")
    require(build["python_adapter"] == common["implementations"]["aiocoap"]["bundled_adapter_source_sha256"],
            "changed aiocoap adapter")
    graded = {key: grade_peer(record["observations"][key], duration) for key in PEERS}
    ports = [port for _, _, port, _ in graded.values() if port is not None]
    require(len(ports) == len(set(ports)), "same server socket")
    for epoch in range(EPOCHS):
        clients = [group[3][epoch] for group in graded.values() if group[3][epoch] is not None]
        require(len(set(clients + ports)) == len(clients + ports), "concurrent socket alias")
    previous = 0
    slots = len(list(plan()))
    for i in range(EPOCHS * slots):
        offset = (i // slots + i % slots) % len(PEERS)
        for key in PEERS[offset:] + PEERS[:offset]:
            start, end = graded[key][1][i]
            require(start >= previous, "dispatch rotation mismatch")
            previous = end
    return {key: row for key, (row, _, _, _) in graded.items()}
