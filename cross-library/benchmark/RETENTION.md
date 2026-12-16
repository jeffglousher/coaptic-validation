# Memory after a quiet interval

## Question and eligibility

The [paced controls](PACED.md) ended after eight seconds of timed work.
They measured private commit changes as large as 41,756 KiB on a fresh
server. This follow-up examines whether process memory changes during a
quiet interval and whether another window of work completes in the same
process. It cannot assign a cause to the changes. Capacities, runtimes
and retention guarantees differ across the services. No peer ranking
or adoption decision follows.

Use the [clean host images](FRESH-HOST.md) without any rebuild, the
same four-socket group workload, and the original 20-tick CPU resolution
floor. The four-socket windows completed for every server in the earlier
controls. The three one-socket interruptions stay in that report.
Keep two orders and both sampling arms separate. There is no hardware,
routed, cloud or production traffic.

## Frozen protocol

[Policy and schedule](retention_policy.py) · [collector](retention_capture.py)

1. Start one new server on IPv4 loopback for each trial. Use five servers
   twice in reverse orders. Alternate interior sampling and swap arms on
   the return pass. Keep the same four client sockets in each process.
   Use a fixed pair of preallocated one-MiB trace buffers. Record a
   seed, unique tokens and increasing message IDs across both windows.
2. Record both process counters before and after at least 500 ms idle.
   Prime 64 GETs. Sample the warm baseline and send 16,384 GETs in groups
   of four at 2,048 requests/s. Wait for every reply before advancing.
   Record dispatch, arrival and verification for each request. Require
   a matching piggybacked 2.05 and the exact selected representation.
   Count every late completion against its next planned group boundary.
3. The sampled arm also reads counters at multiples of 2,048 timed
   replies, excluding the end. The other arm uses boundary probes only
   during active work. Both arms include tracing and validation. Compare
   service and scheduled latency, group and individual misses, throughput,
   CPU and cycles per completion, memory and probe spans. Neither arm
   measures the uninstrumented library. With one trial per arm and peer,
   timing, tokens and order confound arm differences.
4. Sample both processes at 1, 5, 30, 60, 120, 240, 250 and 260 seconds
   from the end of the final snapshot of the first window. Keep actual
   times. The last two offsets exceed the 247-second reference interval
   under [RFC 7252 §4.8.2 defaults](https://www.rfc-editor.org/rfc/rfc7252.html#section-4.8.2).
   This interval imposes no process memory release deadline. The operating
   system, allocator and application can keep pages after protocol state
   expires. Do not infer state expiry from memory movement.
5. Verify server identity and port, prime another 64 requests, then
   perform the same workload with new message IDs and tokens. Check
   identity again after the final sample. Retain failures, interruptions,
   planned positions and missing observations. No retry or substitution.

The existing guard is 256 MiB sampled private commit per process. Use an
absolute 1 MiB descriptive margin (one part in 256 of this guard) for
change from the first warm baseline after idle, change within each window,
and corresponding warm and final samples across windows. Report the exact
signed changes even inside that margin. Compute changes for private commit
and working set separately. The peak working set is lifetime-scoped.
The driver persists through all trials. No causal attribution or leak
or plateau finding follows from two windows.

Stop the trial at the first observed guard violation, unexpected traffic,
counter failure or identity mismatch. Allow five seconds for readiness,
200 ms per group, twelve seconds per timed window, two seconds idle probe
lag and 320 seconds for one process. Keep partial observations but never
give a complete result for that trial. Terminate the supervised child on
all exit paths. Stop collection if server custody is uncertain. Reserve
24 MiB total for 20 bounded traces and metadata.

## Reproduction

Use the Python and clean build inputs from [the existing procedure](EXISTING.md).
Choose a new private sibling directory for the output. Collection writes the
plan before the first launch and prints a separate receipt at completion.
The final suite revision is recorded separately from the starting observer.
The source hashes, program identities, host and measurement policy must match
at both boundaries.

```powershell
& $py -B retention_capture.py $clean $out --preflight
if ($LASTEXITCODE) { throw "preflight" }
& $py -B retention_capture.py $clean $out
```
