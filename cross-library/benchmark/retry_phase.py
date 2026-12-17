"""Predeclared drop timing control for the original native client images."""
from hashlib import sha256
from itertools import permutations


OFFSETS=(500,1750,2500)
ACTORS=("coaptic","coap-rs","go-coap","libcoap","aiocoap")
MS=1_000_000
PROFILE=dict(
    id="R-RETRY-PHASE",version=2,
    scope="Mechanism diagnostic. Windows IPv4 loopback, unprotected. No rank, RFC timing grade, "
          "transfer of qualification or replacement of the two archived R-CLIENT-1800 runs.",
    sources="Use the archived second client cohort binaries, version output, build log hashes, "
            "Python worker and package, source bindings and GET adapters unchanged.",
    population="All five clients at every offset. One fresh process and context per cell, "
               "one socket and one outstanding CON GET per actor against its own Python reference. "
               "Five actors run concurrently. Rotate submission order once per permutation and "
               "keep the same order across its three offsets. Record submission, actual launch, "
               "reader-thread READY time and handoff. No simulated route or device.",
    schedule="All six permutations of 500, 1750 and 2500 ms in lexicographic order. "
             "One trial per actor and offset per permutation. Pilot covers one 500 ms round only. "
             "Setup ends at reader-thread READY. Verify a small GET before "
             "dispatching the second GET at the chosen offset relative to that actor's READY. "
             "Drop its first request. ACK the byte-identical retry, then verify a "
             "recovery GET on that socket. Report waits before warm and recovery separately. "
             "Require a clean exit and no extra packet or output.",
    policy="Both ordinary GETs must complete within 100 ms. The drop must retry no earlier than "
           "1.9 s after first observation and complete within 6 s of dispatch. "
           "Count all service misses even when dispatch also slips. An offset control requires "
           "the drop dispatch and first receipt from 0 to 50 ms after target, verified wire and "
           "delivery receipts, worker ownership and a clean exit. Keep all missing and ineligible "
           "positions open. Do not replace or pool interrupted runs. Preserve completed prefix "
           "misses on interruption. Unclean termination is ineligible and incomplete unless an "
           "observed deadline failure already establishes FAIL.",
    test="Report each actor's drop service delta for 2500 minus 500 ms within each permutation. "
         "The prespecified practical contrast is at least +1 s in all six comparisons. "
         "Compare retry arrival against READY + 4 or + 8 seconds with a ±150 ms band. "
         "Show the 1750 ms middle case separately, including all six-second misses. "
         "These are fixed diagnostic bands, not confidence intervals. No imputation or outlier removal.",
    basis="An earlier Go client used a periodic check that sleeps four seconds. Relative to READY, "
          "a drop at +0.5 s should be eligible for the first check, +2.5 s for the next, and +1.75 s "
          "depends on the delay draw. The stimulus changes only dispatch offset, not timer code. "
          "READY is a proxy. No scheduler phase, random draw or causal mechanism is observed.",
    limits="Fresh contexts differ from long-lived clients. Setup, maintenance and idle work are distinct "
           "from observed service. Process counters are sampled diagnostics only. Reference totals include "
           "all five drivers and setup and are never allocated to individual peers.",
    challenge="Commit a fresh 32-byte seed before launch. Derive a round seed with SHA256(root plus "
              "32-bit big-endian round index). Use the R-CLIENT-1800 response binding for each actor.",
    normal_ns=100*MS,minimum_ns=1900*MS,budget_ns=6000*MS,slip_ns=50*MS,
    band_ns=150*MS,contrast_ns=1000*MS,timeout_ns=9000*MS,
    sizes=dict(get_body=16),rounds=18,pilot_rounds=1)


def schedule(pilot=False):
    groups=((OFFSETS[0],),) if pilot else permutations(OFFSETS)
    index=0
    for block,group in enumerate(groups):
        for delay in group:
            order=block%len(ACTORS)
            yield dict(index=index,block=block,offset_ms=delay,actors=list(ACTORS[order:]+ACTORS[:order]))
            index+=1


def challenge(root,index):
    return sha256(root+index.to_bytes(4,"big")).digest()
