# Retry timing under controlled dispatch offsets

The historical [client lifetime trials](EXISTING.md#inspect-the-historical-lifetime-profiles)
recorded failures in 29 of 120 Go loss cases. All 29 were already late at
the second receipt. Times between consecutive retry arrivals clustered
near 28 and 32 seconds under a 30-second schedule. All five actors take
part in the same new control. It is a timing diagnostic on the original
binaries. It never changes the historical record.

## Before collection

The frozen [plan](retry_phase.py) defines the population, rotation,
challenge, budgets and analysis. Each round starts five separate client
processes and runs a serial three-GET sequence on each. The reference
records a warm-up, one deliberate first-request loss and a recovery
read. The waits from READY to first dispatch and from successful retry
to recovery dispatch are separate diagnostics. Only dispatch offset varies across the three arms. Process
startup, native randomness and contention can differ. READY is the
reader thread’s timestamp of the line emitted after initial client setup.
It is an approximation to the start of any internal timer.

The first pilot discarded the reader timestamp and measured after
handoff. Its original plan also assigned unequal submission positions
across offsets. Keep its five observations separate. Revision 2 records
both times, rotates submission order once per permutation, and holds it
constant within that block. Actual launch order can differ. Neither
pilot enters the full-run analysis. All timing thresholds stay the same.

A new 500 ms pilot on all five actors is separate. For the full run the six
permutations of 500, 1,750 and 2,500 ms are each used once. Each actor
contributes six blocks. Midpoint failures remain in the record. For
each block subtract the 500 ms drop service time from the 2,500 ms
time. The proposed directional contrast requires six eligible paired
differences of at least one second. The same criterion is reported for
every library. A missed service limit never removes a sample from that
contrast. Missing or ineligible endpoints prevent a decision. No
significance claim is attached to these six differences.

We also count retry arrivals within 150 ms of 4 or 8 seconds after
READY. The 2–3 second initial delay and the default four-second
expiration checker in Go 3.6.0 motivate those fixed bands. No adapter
timer is replaced. Such clustering could support further investigation
of that mechanism. It cannot identify the internal timer draw or prove
a wakeup time. See [source checks](lifetime_sources.py).

## Collection

Use a clean validation worktree and the saved Windows client build
directory used for the second archived run. It must contain the original
native images and logs. Use the same isolated Python environment and
aiocoap package. The [collector](retry_phase_collect.py) verifies the
source, package and image hashes before launching clients. No build,
external endpoint or device is required for these observations.

```powershell
New-Item -ItemType Directory -Path $output -ErrorAction Stop
& $py -B retry_phase_collect.py $clients "$output/pilot-2" --pilot
& $py -B retry_phase_collect.py $clients "$output/full"
```

Use new directories. Inspect the pilot before the full run. Preserve the
printed plan and terminal digests separately. Interrupted attempts stay
in their original directories. Never resume a partial round by copying
from a different attempt. The [independent replay](retry_phase_replay.py)
checks the worker, port, request and retry, generated challenge,
application result, process exit and order. Read costs include harness
IPC. The Python reference serves multiple clients concurrently and its
counters cover the whole group. No per-client server cost or ranking.
