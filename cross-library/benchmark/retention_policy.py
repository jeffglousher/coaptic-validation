"""Short-window retention and resumption follow-up for the five clean UDP servers."""
import pace_protocol as p
from replay import require

IDLE_SECONDS = [1,5,30,60,120,240,250,260]
WIDTH = 4
BYTES = 1024**2
POLICY = dict(
    id="paced-retention-1",parent=p.POLICY["id"],transport="Unprotected Windows IPv4 UDP loopback",
    question="After identical short workloads, how much private commit remains after 260 idle seconds? "
             "Can the same live process and client sockets complete a second window?",
    scope="Descriptive only. No peer ranking, shared capacity, causal, leak, plateau, expiry or device claim.",
    actors=list(p.PEERS),windows=2,clients=WIDTH,rate=p.RATE,count=p.COUNT,warm=p.WARM,
    traffic="Both windows use the same four sockets, representation and group barrier. Each has 64 warm GETs "
            "then 16384 timed GETs at 2048/s. No retry. Time includes sending through external validation.",
    identity="MID is one plus sequence over both windows. Token high half is the recorded nonzero run seed "
             "XOR trial index. Low half is the sequence. No request identity is reused during the job.",
    success="Require 2.05 piggybacked ACK from the original port with matching MID and token, exact bytes "
            "qualification and absent, 0 or 42 Content-Format. Require no queued traffic at checkpoints. "
            "Report late replies and groups independently even if both windows complete.",
    design="Two fresh process starts per server. Reverse order on the second pass. Alternate the interior "
           "sampling arm on the first pass and swap it on the second. The same arm runs in both windows "
           "of a process. Always read both process counters at window boundaries and during idle.",
    sample="Allocate two fixed trace buffers before starting each server. Sample after each warm-up, at "
           "the end of each timed window and on the idle schedule since the first final snapshot. In the "
           "sampled arm also read counters before each next group at 2048-reply boundaries.",
    metrics="End minus warm baseline for each window. Each idle reading minus first warm baseline. "
            "Second warm baseline and final minus their first-window counterparts. Report raw signed "
            "changes and the time series separately for private commit and working set. Do not add them.",
    interpretation="Flag an absolute change greater than 1 MiB as material for this diagnostic only. "
                   "This is one of 256 MiB in the existing process guard, not a device or adoption budget. "
                   "Report active CPU per completion only above the existing 20-tick floor. Preserve cycle "
                   "deltas. Show each arm and window, scheduled and service p50/p95/p99/max, p99 minus p50, "
                   "misses and probes. A single comparison per arm cannot separate order or host noise.",
    limits="Stop a trial on a guard, missing or unexpected reply or process loss. Preserve the prefix. "
           "No unobserved or incomplete window enters complete comparisons. A failure is not an exclusion. "
           "Stop the job on ambiguous process custody. Preserve independent trials when safe.",
    idle_seconds=IDLE_SECONDS,max_idle_lag_ns=2*p.SECOND,max_trial_ns=320*p.SECOND,
    setup_idle_ns=p.IDLE,window_guard_ns=p.POLICY["window_limit_ns"],group_guard_ns=p.GUARD,
    minimum_ticks=p.MIN_TICKS,max_private=p.POLICY["max_private"],material_bytes=BYTES,
    trace_buffer_bytes=BYTES,max_output_bytes=24*BYTES,
    source="RFC 7252 §§4.4, 4.8.2 and 5.8.1. The 247 s reference uses default transmission parameters. "
           "It does not prescribe a process memory reclamation deadline.")


def schedule():
    roster=[]
    for turn,order in enumerate((p.PEERS,p.PEERS[::-1])):
        for place,actor in enumerate(order):
            roster.append(dict(index=len(roster),actor=actor,turn=turn+1,sampled=(place+turn)%2==0))
    return roster


def request(seed,slot,window,index):
    require(1<=seed<=65535 and 0<=slot<10 and window in (0,1) and 0<=index<p.COUNT+p.WARM,
            "outside retention schedule")
    seq=window*(p.COUNT+p.WARM)+index
    return (b"\x44\x01"+(seq+1).to_bytes(2,"big")+(seed^slot).to_bytes(2,"big")+
            seq.to_bytes(2,"big")+b"\xb4test")
