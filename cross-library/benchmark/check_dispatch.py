"""Independent exchange counters and four-arm runtime diagnostic checks."""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools/benchmark"))
from dispatch_control import ARMS, verify, require
from check_paired_host import band


def check_ack(record):
    proof = record["ack_control"]
    host = record["paired_host"]
    require(proof["schema"] == "coaptic-libcoap-ack/1"
            and proof["binaries"] == dict(coaptic=host["server_hashes"]["coaptic-async"],
                                           libcoap=host["server_hashes"]["libcoap"]), "artifact identity")
    expected = []
    for size in (64, 4096):
        for stack, protected, separate in (
                ("coaptic", False, False), ("libcoap", False, False), ("coaptic", False, True),
                ("libcoap-handler", False, False), ("libcoap-handler", False, True),
                ("coaptic", True, True), ("libcoap", True, True), ("coaptic", True, False)):
            security = "OSCORE-AES-CCM-16-64-128" if protected else "unprotected"
            kind = "separate-con" if separate else "piggyback"
            n = 32 * (4 if size == 4096 else 1)
            acks = n if separate else 0
            expected.append(dict(case=f"{stack}-{security}-{size}-{kind}", verified_reads=32,
                                 verified_bytes=32*size, exchange=kind,
                                 wire=dict(data_requests=n, received_datagrams=n+acks,
                                           matching_empty_acks=acks, sent_response_acks=acks,
                                           separate_con_responses=acks, separate_non_responses=0,
                                           piggybacked_responses=n-acks),
                                 readiness_echo_challenges=int(protected and stack == "libcoap"),
                                 driver_echo_challenges=0))
    require(json.dumps(proof["runs"], sort_keys=True) == json.dumps(expected, sort_keys=True),
            "exchange coverage or counter mismatch")
    require(proof["libcoap_handler_recovery"] == dict(
        retransmitted_block=3, identical_response_bytes=1049, refused_block=4,
        verified_blocks_after_refusal=4), "recovery mismatch")


def rows(run):
    for size in (64, 4096):
        for arm in ARMS:
            trials = [r["summary"] for r in run["rows"] if r["spec"]["bytes"] == size
                      and r["spec"]["server"] == arm and r["status"] == "PASS"]
            if len(trials) != 4:
                yield [size, arm, len(trials)] + ["open"]*8
                continue
            yield [size, arm, len(trials), sum(t["missed_starts"] for t in trials),
                   sum(t["scheduled_misses"] for t in trials),
                   *(band([t[k] for t in trials], 1000) for k in
                     ("p99_ns", "scheduled_p99_ns", "client_cpu_ns", "server_cpu_ns")),
                   *(band([t[k] for t in trials]) for k in ("client_cycles", "server_cycles"))]


def check(record):
    check_ack(record)
    run = record["dispatch_control"]
    verify(run, record["paired_host"])
    data = json.dumps([record["ack_control"], run], sort_keys=True, allow_nan=False)
    require(sha256(data.encode()).hexdigest() == "1c495e35889b9d826d4518c58088a827d50a2d7307d9c81a65a9736896478d41", "changed recorded controls")


if __name__ == "__main__":
    r = json.loads(Path(sys.argv[1]).read_bytes())
    check(r)
    for change in (
        lambda p: p["runs"].pop(),
        lambda p: p["runs"][0]["wire"].update(sent_response_acks=32),
        lambda p: p["runs"][6].update(readiness_echo_challenges=0),
        lambda p: p["binaries"].update(libcoap=p["binaries"]["coaptic"]),
        lambda p: p["libcoap_handler_recovery"].update(verified_blocks_after_refusal=3),
    ):
        proof = deepcopy(r["ack_control"])
        change(proof)
        try:
            check_ack(dict(r, ack_control=proof))
        except ValueError:
            continue
        raise AssertionError("accepted altered ACK control")
    for change in (
        lambda d: d["rows"].reverse(),
        lambda d: d["wire"][1]["wire"].update(data_requests=0),
        lambda d: d["rows"][1]["raw"]["server_resources"].update(tx_body_slots=1),
        lambda d: d["rows"][0]["raw"].update(server_kind="coaptic-mio"),
        lambda d: d["rows"][0]["raw"]["after"]["server"].update(process_cycles=0),
        lambda d: d["rows"][2]["summary"].update(scheduled_misses=10000),
        lambda d: d["rows"][2]["raw"]["report"].update(sent_datagrams=1),
        lambda d: d["rows"][0].update(raw=d["rows"][10]["raw"], summary=d["rows"][10]["summary"]),
    ):
        altered = deepcopy(r["dispatch_control"])
        change(altered)
        try:
            verify(altered, r["paired_host"])
        except ValueError:
            continue
        raise AssertionError("accepted altered dispatch evidence")
    print("Rejected five ACK and eight dispatch alterations")

