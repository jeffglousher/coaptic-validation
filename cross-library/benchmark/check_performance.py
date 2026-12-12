"""Verify the current Windows candidate's development, timing and ACK receipts."""
import base64
from copy import deepcopy
import gzip
from hashlib import sha256
import io
import json
from pathlib import Path
import statistics
import sys

from check_dispatch import check_ack, verify as dispatch_verify
from check_paired_host import verify as paired_verify, margins
from replay import require
import development_suite as dev
from native_diagnostic import validate_profile_resources


def validate_ledger(raw, build, kind, exchange):
    host = build["host"]
    expected = {k: dict(revision=s["commit"], tree=s["tree"], status="")
                for k, s in build["sources"].items()}
    require(raw["observed_sources"] == expected and raw["platform"] == host["platform"]
            and raw["python"] == host["python"] and raw["psutil_version"] == host["psutil"]
            and raw["server_kind"] == kind and raw["expected_exchange"] == exchange,
            "timing environment or mode mismatch")
    require(raw["windows_process_cycles"]["counter"] == "QueryProcessCycleTime",
            "changed cycle source")
    for endpoint in ("client", "server"):
        start, end = (raw[when][endpoint]["process_cycles"] for when in ("before", "after"))
        require(type(start) is type(end) is int and 0 < start < end, "no cycle measurement")
    ledger = raw["server_resources"]
    require(isinstance(ledger, dict), "missing ledger")
    if kind.startswith("coaptic-"):
        asynchronous = kind == "coaptic-async"
        schema = "coaptic-native-server-resources/2" if asynchronous else "coaptic-native-mio-resources/1"
        require(ledger["schema"] == schema and ledger["server_kind"] == kind
                and ledger.get("response_exchange", None if asynchronous else "piggyback") == exchange,
                "server mode mismatch")
        validate_size(ledger)


def validate_size(ledger):
    size = ledger["app_including_adapter_bytes"]
    require(type(size) is int and size > 0, "invalid App size")


CORE = "09e83572a908938a4053e76baca90761962c8c9f"
RUNNER = "f601feb24ad80bc8f131ea407909b6f3ab40e376"


def unpack(value):
    require(type(value) is str and len(value) < 8*1024*1024, "oversized section")
    data = base64.b64decode(value, validate=True)
    with gzip.GzipFile(fileobj=io.BytesIO(data)) as stream:
        raw = stream.read(8*1024*1024+1)
    require(len(raw) <= 8*1024*1024, "oversized raw record")
    return json.loads(raw)


def verify_development(run, core_commit=CORE, runner_commit=RUNNER):
    build = run["preparation"]
    require(run["schema"] == dev.SCHEMA and run["kind"] == "run" and run["passed"] is True
            and run["not_run"] == [] and run["configuration"] == dev.configuration()
            and run["configuration_sha256"] == dev.fingerprint(dev.configuration())
            and run["client_preparation"] == build and run["host"] == build["host"]
            and build["sources"]["core"]["commit"] == core_commit
            and build["sources"]["suite"]["commit"] == runner_commit, "development inputs")
    for file in dev.SOURCES:
        lf = (dev.HERE/file).read_bytes().replace(b"\r\n", b"\n")
        require(build["harness"][file] in {sha256(x).hexdigest() for x in
                (lf, lf.replace(b"\n", b"\r\n"))}, "changed validation script")
    checks = run["reliability"]
    require(len(checks) == 9 and all(r["passed"] is True and r["server_kind"] == "coaptic-mio"
            for r in checks) and checks[0]["kind"] == "independent-body-corruption-and-security-recovery"
            and checks[0]["output"].strip() == "native client: independent exact body, corrupt "
            "refusal/recovery, unprotected/wrong-key refusal and fresh protected Block2 PASS",
            "missing refusal or recovery")
    for (profile, _), proof in zip(dev.PROFILES, checks[1:], strict=True):
        require(proof["profile"] == profile, "wrong reliability profile")
        dev.validate_profile_reliability(proof["cells"], profile)
    for security, item in zip(dev.SECURITY, run["observe"], strict=True):
        require(item["security"] == security and item["execution_mode"] == "sync"
                and item["passed"] is True, "wrong Observe lifecycle")
        dev.validate_observe(item["report"], security)
    order = [(p, s, k) for p, _ in dev.PROFILES for s in dev.SECURITY for k in dev.SERVER_KINDS]
    rows = []
    for (profile, security, kind), cell in zip(order, run["cells"], strict=True):
        require(cell["status"] == "passed" and (cell["profile"], cell["security"], cell["server_kind"])
                == (profile, security, kind), "wrong development schedule")
        raw = cell["socket"]
        for role in ("client", "server"):
            require(raw[role+"_sha256"] == build["binaries"][role]["sha256"], "changed peer")
        for key, source in build["sources"].items():
            actual = raw["observed_sources"][key]
            require(actual["revision"] == source["commit"] and actual["tree"] == source["tree"]
                    and actual["status"] == "", "changed development source")
        host = build["host"]
        require(raw["platform"] == host["platform"] and raw["python"] == host["python"]
                and raw["psutil_version"] == host["psutil"] and raw["message_type"] == "con"
                and raw["server_kind"] == kind, "wrong development runtime")
        dev.validate_socket(raw, profile, security, kind)
        ledger = raw["server_resources"]
        validate_size(ledger)
        validate_profile_resources(ledger, kind, profile, dict(dev.PROFILES)[profile], security,
                                   ledger["rx_datagram_bytes"])
        core = cell["core"]
        if profile in dev.CORE_PROFILES and kind == "coaptic-mio":
            require(core["status"] == "passed" and core["concurrency"] == 1
                    and core["server_kind"] == kind
                    and core["summary"] == dev.validate_core(core["report"], profile, security),
                    "wrong core result")
        else:
            require(core["status"] == "unsupported", "unmeasured core probe")
        server, report = raw["server_resources"], raw["report"]
        times = sorted(report["latencies_ns"])
        require(len(times) == report["completed"] == dev.OPERATIONS and
                all(type(t) is int and t > 0 for t in times), "invalid elapsed times")
        rows.append([profile, security, kind, report["concurrency"], report["peak_pending"],
                     report["completed"], round(statistics.median(times)/1000, 2),
                     round(times[-2]/1000, 2), server["app_including_adapter_bytes"],
                     server["app_requested_heap_bytes"], server.get("loop_future_borrowing_app_bytes", "-")])
    return rows


def verify(trial, control):
    host, dispatch = trial["paired_host"], trial["dispatch_control"]
    build = host["build"]
    require(build == trial["development"]["preparation"] and dispatch["runner"] == RUNNER,
            "different executable preparation or source")
    require(host["server_hashes"]["libcoap"] == control["server"]
            and control["source"] == host["c_build"]["commit"], "C provenance mismatch")
    development = verify_development(trial["development"])
    check_ack(trial)
    paired_verify(host, dict(build=trial["development"]["preparation"]))
    dispatch_verify(dispatch, host)
    require(host["platform"] == build["host"]["platform"], "changed platform")
    signatures = set()
    for window in host["rows"] + dispatch["rows"]:
        if window["status"] == "PASS":
            validate_ledger(window["raw"], build, window.get("spec", window)["server"],
                            window.get("exchange", "piggyback"))
            signature = tuple(window["raw"]["report"]["latencies_ns"])
            require(signature not in signatures, "same sample in two windows")
            signatures.add(signature)
    return development


def contrasts(dispatch):
    for size in (64, 4096):
        for runtime in ("coaptic-mio", "coaptic-async"):
            for peer in ("libcoap", "libcoap-handler"):
                arms = [[r["summary"] for r in dispatch["rows"] if r["status"] == "PASS"
                         and r["spec"]["bytes"] == size and r["spec"]["server"] == server]
                        for server in (runtime, peer)]
                values = [margins(*[[row[k] for row in arm] for arm in arms])
                          if all(len(a) == 4 for a in arms) else "open"
                          for k in ("server_cpu_ns", "server_cycles", "scheduled_p99_ns")]
                yield [size, runtime, peer, *values]


def tests(data):
    control = data["c_mode_control"]
    record = unpack(data["current_performance"]["payload"])
    verify(record, control)
    mutations = (
        lambda d: d["development"]["cells"][0]["socket"].update(platform="other"),
        lambda d: d["development"]["cells"][0]["socket"].update(message_type="non"),
        lambda d: d["paired_host"].update(platform="unverified"),
        lambda d: d["paired_host"]["rows"][0]["raw"].update(server_resources=None),
        lambda d: d["paired_host"]["rows"][0]["raw"]["server_resources"].update(response_exchange="invalid"),
        lambda d: d["dispatch_control"]["rows"][0]["raw"]["observed_sources"]["core"].update(tree="0"*40),
        lambda d: d["development"]["cells"][0]["socket"]["server_resources"].update(app_including_adapter_bytes=-1),
        lambda d: d["development"]["cells"][-1]["socket"]["server_resources"].update(security="unprotected"),
        lambda d: d["development"]["cells"][-1]["socket"]["server_resources"].update(app_requested_heap_bytes=0),
        lambda d: d["development"]["cells"].pop(),
        lambda d: d["development"]["reliability"][0].update(output="PASS"),
        lambda d: d["development"]["observe"][1]["report"].update(fresh_gets=0),
        lambda d: d["development"]["cells"][-1]["socket"]["server_resources"].update(tx_body_slots=0),
        lambda d: d["development"]["cells"][0]["core"]["report"].update(verified=0),
        lambda d: d["development"]["cells"][0]["socket"]["report"].update(completed=31),
        lambda d: d["ack_control"]["runs"].pop(),
        lambda d: d["paired_host"]["rows"][0]["summary"].update(scheduled_misses=-1),
        lambda d: d["paired_host"]["rows"][0]["raw"]["report"]["start_delays_ns"].pop(),
        lambda d: d["paired_host"]["server_hashes"].update(libcoap="0"*64),
        lambda d: d["dispatch_control"]["rows"].reverse(),
        lambda d: d["dispatch_control"]["wire"].pop(),
    )
    for i, change in enumerate(mutations):
        altered = deepcopy(record)
        change(altered)
        try:
            verify(altered, control)
        except (AssertionError, ValueError):
            continue
        raise AssertionError(f"accepted changed performance input {i}")
    print("Checked development, ACK, paired and dispatch receipts. Rejected 21 changes.")


if __name__ == "__main__":
    tests(json.loads(Path(sys.argv[1]).read_bytes()))
