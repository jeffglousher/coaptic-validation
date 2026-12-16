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

## Replay and interpretation

Run the independent reader on a finished recording. Supply the
separately retained SHA-256 of finish.json.

```powershell
& $py -B retention_replay.py $out $receipt
```

[The reader](retention_replay.py) verifies the complete file roster,
receipt chain, clean build proof, policy, source identities and trial
order. It compares the raw datagrams and clocks with the declared plan,
without calling the live decoder. A source or receipt mismatch stops
admission. A recorded interruption keeps the surviving prefix, with no
window timing or CPU grade. Prefix replies and unreached positions have
separate counts. The 320 s check includes teardown through the final
monotonic stop timestamp. UTC timestamps are supplementary. The exported
difference is the wall-clock span minus the monotonic span from origin
to stop, including the small difference between the two measurement
boundaries. Duration and latency use monotonic time only.

The collector checked the supervised server's image, command, parent,
socket and continued ownership at start, resumption and finish. The
archive binds port and image to a digest of PID and creation time.
Creation time is not stored separately, so the numeric PID alone cannot
be independently reconstructed or verified from that digest. Client
ports are a launch roster. The traces record the source port and the
lane index. They cannot independently identify the receiving socket.

Each complete active-window CPU estimate requires at least 20 whole
15.625 ms ticks for that process, consistent with the paced policy.
Zero ticks do not establish zero work. Check cycle deltas separately.
Idle probe timing includes both processes. Summed probe spans exclude
other instrumentation and are not estimates of total measurement overhead.
The [post-collection deadline analysis](PACED.md#exploratory-audit-of-late-completions)
uses the same classification for every peer. An in-progress process
snapshot, a wire reply and a new process trial are different units.

Use `--retention DIRECTORY` in the private comparison alongside
`--pace DIRECTORY`. The raw receipt and full analysis are pinned
independently of the matrix. The report includes ten trial entries
in the server role. Use retention.csv for timed windows, including
latency in ns, throughput, cycles and CPU resolution. The probe file
retention-probes.csv keeps the scheduled label, actual timestamp, both
process counters and signed byte differences from warm 1 and end 1.
Its at_ns and end_ns fields are relative to the trial origin. The
idle_elapsed_ns field is relative to the end of window 1's final probe.
Every reader should preserve the sign, including below the 1 MiB margin.

## Source review

The expandable source notes list five code paths or profile declarations.
Verify their LF-normalized file hashes after completing the clean host build.
Pass the pinned Go module cache directory and coap 0.29.0 crate archive.
The reader checks the crate digest, reads the Rust source directly from
that archive, and compares the Go source with the matching module zip.

~~~powershell
& $py -B retention_sources.py $clean $modules $crate
~~~

The Go default cache and aiocoap timer code are relevant to the timing
of stored responses. Process memory can change independently of protocol
state. No cache census, release timestamp or memory attribution was
observed. Neither a four-entry declaration nor use of a particular
block handler implies matched retention semantics across implementations.

## Recorded Windows observations

The reviewed job used collector 303364f and clean server fixtures
afbfb11 with Coaptic 80d08de. The final input check at c19c491 matched
the same collector sources, host, program images and policy. Other
suite work and unrelated host activity continued during this run.
The separate finish digest is
`43b5957c2168c2f9d930107626cbb2ba39c655caea09979a746e74df8809d2a5`.
The [view](retention_view.py) pins the derived analysis and the separate
[source notes](retention_sources.py). Verify the 32 acquisition files
before using the combined report.

Each of the ten processes completed both windows. The table gives server
private commit at the final idle probe minus warm 1 in KiB. The two reply
counts in each column are late replies in window 1 and window 2. A count
of zero applies only to that particular window. Each denominator is 16,384.

| Server | Interior probes, change | Boundary only, change | Interior probes, late | Boundary only, late |
|---|---:|---:|---:|---:|
| Coaptic | −88 | −84 | 0 / 0 | 3,418 / 283 |
| libcoap | −88 | −84 | 0 / 0 | 4 / 1,027 |
| go-coap | +2,676 | +2,936 | 12,383 / 1,489 | 167 / 0 |
| coap-rs | +208 | +208 | 0 / 0 | 8 / 0 |
| aiocoap | +39,700 | +40,276 | 222 / 354 | 192 / 387 |

Both Go and aiocoap observations exceeded the 1 MiB descriptive margin
at the last idle probe. Go's first-window growth was 9,868 and 9,616 KiB.
Its second-window growth was 6,152 and 5,964 KiB. For aiocoap, the second
window changed by −44 and −92 KiB from its own warm baseline. These two
points cannot establish a plateau or the cause of a change.

Across 327,680 timed replies, 19,934 were late in 5,081 groups out of
81,920. The first late timestamp was dispatch for 18,105 replies, receive
for 1,801 and verification for 28. The 70 interior probes occupied
11,204,400 ns in total. Raw server CPU ticks were zero in seven windows.
Five server windows and six driver windows reached the resolution floor.
Each arm has only one observation per server. No ranking or causal
comparison follows.
