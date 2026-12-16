"""Frozen service and measurement rules for the paced GET resolution experiment."""
import struct

import fresh_campaign
import fresh_provenance as pins
from replay import require

PEERS = ("coaptic", "libcoap", "go-coap", "coap-rs", "aiocoap")
SEED = 0xA71C0000
RATE = 2048
COUNT = 16384
WARM = 64
SECOND = 1_000_000_000
SECONDS = COUNT // RATE
GUARD = 200_000_000
IDLE = 500_000_000
MIN_TICKS = 20
TICK_NS = 15_625_000
# Offsets from phase start. Echo bytes include the unique token, MID and representation.
HEADER = struct.Struct("<QQQHHB")
POLICY = dict(id="WIN-PACED-GET-1", case="P-GET", seed=SEED, rate=RATE, count=COUNT,
    widths=[1, 4], warm=WARM, idle_ns=IDLE, rounds=5, arms=["A", "B"], guard_ns=GUARD,
    tick_ns=TICK_NS, minimum_ticks=MIN_TICKS, window_limit_ns=12*SECOND, max_private=256*1024**2,
    expected="Unprotected UDP loopback CON GET /test. Require a matching piggybacked Content response, "
             "the exact 13-byte body, and no options except optional Content-Format 0 or 42. Record each "
             "variant separately. No packet loss injected. Count a useful completion only after external verification.",
    procedure="Each rotation covers both widths. Alternate width order by rotation. Cyclic server order "
              "with mirrored second pass and alternating A/B order. New server process for every window, including "
              "the identical-image control. Wait for readiness, sample idle, then 64 warm requests. "
              "Release synchronous groups at fixed target times. No omitted late groups, no overlapping "
              "groups. One outstanding per socket. This is a paced barrier workload, not open-loop capacity.",
    metrics="Separate readiness wait including launcher polling, idle, warm-up and eight measured seconds. "
            "Count completions, response bytes, deadline misses and group overruns. Record dispatch, "
            "receipt and verified completion from a common monotonic clock. Dispatch delay runs from release "
            "target to send. Service runs from send to verification. Include send to receive, receive to "
            "verification and scheduled target to verification separately. Compare each verification and "
            "the latest verification in each group to the next target. Deadline is the next group "
            "boundary, equality counts as late. Nearest-rank p50/p95/p99 and maximum per window. Jitter is "
            "p99 minus p50. No extrapolation, pooled request inference or cross-width latency ranking.",
    accounting="Record server and reference driver process user plus kernel time, cycle counts, private "
               "bytes, working set and process lifetime peak working set. The driver persists between windows. Include scheduling, tracing, verification and "
               "snapshots at each 2,048-request boundary in driver cost. Endpoint deltas bracket the timed workload. Idle "
               "and setup are separate. Gate each server and driver clock independently for active and idle time. Cycles are never converted into time. Report harness overhead "
               "and the difference between receive and verification clocks explicitly.",
    acceptance="One attempt per slot. Preserve every invalid or unfinished window and its last event. "
               "No repair, rerun selection or outlier removal. No time estimate for a cell if any of its "
               "ten measured deltas is off the 15.625 ms grid or below 20 ticks. Require complete matched "
               "windows for paired inference. Report all misses even when deliveries complete. A failed "
               "or missed deadline cannot be offset by a faster median.",
    analysis="Use rotation as the unit. Show the ten observations, median and extrema per service. "
             "Show the five signed B minus A differences relative to A, and max absolute relative difference "
             "as an observed repeatability bound. A zero baseline has no ratio. A practical change must "
             "exceed both 5 percent and observed control variation. For active CPU also require separation "
             "of the two estimates widened by one tick per elapsed CPU delta on each side. Five rotations cannot support a two-sided "
             "95 percent distribution-free median interval from extrema. Report observed ranges only.",
    budget="100 fresh processes, 1,638,400 measured requests, 6,400 warmups. Guard each group at 200 ms. "
           "Stop an overrun at the next group after 12 seconds or private memory above 256 MiB on a "
           "boundary probe. The memory guard is sampled and cannot constrain intervening peaks. Retain at most 1 MiB of packed data per window. No background server.",
    eligibility="Diagnostic only. Versions and images from the clean host receipt. Same 13-byte application "
                "body and link. Metadata, retained state, pools and runtimes differ. No eligible strongest "
                "peer or crossover, transfer, security, saturation, routed or physical inference.")


def schedule():
    result = []
    for turn in range(5):
        for width in ((1, 4) if turn % 2 == 0 else (4, 1)):
            start = (turn+(2 if width == 4 else 0)) % 5
            order = PEERS[start:]+PEERS[:start]
            for half in range(2):
                arm = "AB"[(turn+half+(width == 4)) % 2]
                for actor in (order if half == 0 else reversed(order)):
                    result.append(dict(index=len(result), rotation=turn, arm=arm, width=width, actor=actor))
    return result


def target(i):
    return i*SECOND//RATE


def packet(slot, index):
    require(0 <= index < WARM+COUNT and 0 <= slot < 100, "outside request roster")
    mid = (index+1).to_bytes(2, "big")
    token = (SEED ^ ((slot << 16) | index)).to_bytes(4, "big")
    return b"\x44\x01"+mid+token+b"\xb4test"


def identity(stage):
    # The sealed fresh-build verifier checks compiler logs, all native
    # images, code in the Python package and the initial campaign itself.
    fresh_campaign.verify(stage, pins.RECEIPT)
    root, exe, env, proof = fresh_campaign.context(stage)
    commands = {actor: [str(stage/"bin"/(name+".exe"))] for actor, name in fresh_campaign.NAMES.items()}
    commands["aiocoap"] = [str(exe), "-B", str(root.parent/"peers/aiocoap_peer.py")]
    require(proof["suite"] == pins.SOURCE and proof["images"].keys() == set(PEERS), "unreviewed benchmark inputs")
    return commands, env, proof
