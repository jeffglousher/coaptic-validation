# Native host timing and repeatability

## Replay these measurements

The three controls use the same archived Coaptic client. Open **Native
timing** in the [combined report](EXISTING.md#inspect-the-combined-record)
or filter the trial index by **Host rotations**, **Dispatch modes** or
**Deadline experiment**. Each record identifies one measured window. The
separate **Deadline decision** row records the original change rejection.
With no implementation or endpoint role selected, a revision can match
the campaign checkout. With an implementation, client or server selected,
the revision must identify a matching endpoint or its build suite.

From a validation checkout with the replay environment activated, run
these checks in this directory. The Git check needs local source history.

```powershell
python -B rotation_sources.py
python -B -m unittest test_host_rotations
```

The [reader](host_rotations.py) binds three archive sections to their own
digests, replays the original schedules, checks both process gates and
recomputes each window from its 1,600 samples. It rejects duplicate
timing streams across controls, out-of-order or overlapping serial
operations and completions beyond the elapsed window. The [source
check](rotation_sources.py) verifies both original seven-file harnesses,
the timing boundary in the Rust client and the later archived control
driver. A new measurement needs new evidence. This procedure does not
produce another independent trial.

## Interpret timing

All windows used one outstanding CON at 400 reads/s on Windows IPv4
loopback after 32 warmups. The client verified each complete body before
recording completion. The 4,096 B body used 1,024 B blocks. The timing
gate excludes setup and warmup. Unprotected requests used piggybacked
responses. Established OSCORE used separate CON replies.

A scheduled duration includes delay before dispatch plus service. Each
operation has a one-second service deadline. A read starting or finishing
at the next scheduled instant already misses the 2.5 ms period. The
client catches up without dropping scheduled work. Service p99 alone
would hide the late completions.

| Control | Windows | Verified | Starts ≥1 period late | Finishes ≥1 period late |
|---|---:|---:|---:|---:|
| Host rotations | 32 | 51,200 | 3 | 8 |
| Dispatch modes | 32 | 51,200 | 7 | 10 |
| Deadline experiment | 64 | 102,400 | 5 | 8 |

The 26 late finishes include all 15 late starts. No service reached
2.5 ms. The separate wire checks give aggregate counts for 1,152
reads. The same counts can recur across cases. Missing per-read wire
captures prevent assigning exchange shape to each timed read.

## Follow the images

Arms are local to each campaign. The first used ABBA and BAAB for the
original asynchronous server and libcoap. The second compared asynchronous
Coaptic, Mio, libcoap and its handler mode on the same two server
executables. The third used ABDC, BCAD, CDBA and DACB with these arms.

| Arm | Server | Source | Wire checks |
|---|---|---|---:|
| A | Original asynchronous | 09e8357 | 4 |
| B | Experimental asynchronous | 6fa4521 | 4 |
| C | libcoap with mbedTLS 3.6.7 | 851533c, fixture 3bede4c | 4 |
| D | Identical repeat of A | 09e8357 | No separate check |

All 128 clients used 09e8357. Only the 16 B windows used the
experimental server. The recorded checkout for the last campaign was
6fa4521 with suite 2fcbe30. The driver first appears at 8a99c0e and its
hash matches the original receipt. This does not establish a clean
pre-run driver checkout. The record mentions a concurrent five-server
soak. Window-level wall times are unavailable to verify overlap.

## Interpret the repeat control

At 64 B OSCORE, D used 4.97% to 12.78% more server cycles per read
than A within the four orders. The ratio of their medians minus one
was +10.14%. B was +7.26% against A and −2.62% against D. The original
64 B unprotected improvement rule required the experimental range to
lie strictly below both original ranges. It failed. Keep the rejected
change and each observation. Separated ranges alone cannot establish
a cause, general advantage or equivalence.

In BCAD, records 86 and 87 used identical binaries at 64 B OSCORE.
Their service p99 values were 115.5 and 344.2 µs. In record 87, 15 of
the 17 values at or above p99 occurred at positions 1,412 through
1,431. The scan was exploratory. It used all contiguous spans of 20
positions in every window, taking the earliest tied maximum. In
record 58 on libcoap all 17 occurred at the beginning. These observations
carry no independent significance estimate. All samples remain present.

## Use the exports

- `rotation-windows.csv` has one row per record. Read CPU and process
  cycles per verified operation separately from total ticks. One tick is
  15.625 ms. The extra time in the process gate relative to client elapsed
  time measures a boundary difference. It cannot isolate instrumentation
  overhead. Private bytes and working set are snapshots. Peaks span the
  process lifetime.
- `rotation-samples.csv` joins by record. Each row identifies the
  zero-based position, dispatch delay, service, scheduled duration and
  missed-period flags. Distributions use a median and nearest-rank
  p95 and p99. Bins include the lower boundary and exclude the upper.
- `rotation-controls.csv` links the four original records per setting,
  order and metric. Percentages use 100 × (first / second − 1). The
  20-tick screen is a retrospective resolution check. CPU comparisons
  below the floor on either side stay blank. Zero readings remain in
  the window data.
- `rotation-storage.csv` records client and server components
  separately. Unknown is distinct from zero. Keep nested inline and
  heap owners separate. The asynchronous receipts lack a complete
  capacity profile.
- `rotation-preflights.csv` contains 16 checks including additional
  response modes, eight dispatch checks and 12 deadline checks. Use
  the global preflight identifier. Retain repeated counters with their
  own campaign, case, binary and local index.

The [original comparison](COMPARISON.md) includes other controls with
similar names. Earlier top-level paired and dispatch records have
different client images. No results transfer between these cohorts.
