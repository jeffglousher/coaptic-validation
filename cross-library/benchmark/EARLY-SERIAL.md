# Earlier serial host captures

Choose **Earlier serial** in the [private comparison](EXISTING.md#inspect-the-combined-record).
In **Find a trial**, choose **SERIAL-CON-GET** and one of the three
campaigns below. Record numbers are zero-based across the 96 windows.
Each expansion shows the contributing window numbers, order, position,
service p99 and late finishes. These are historical loopback diagnostics.

## What completed

The Coaptic client verified every payload. Each window has 32 warmup
reads, an idle interval of at least one second, then 1,600 reads scheduled at 400
per second, with one request in flight. The 64 B reads used one data
request and the 4,096 B transfers used four. Unprotected GETs requested piggybacked responses.
The OSCORE fixture requested separate confirmable responses. Service
starts at admission before send and runs through client verification.
The fixture's packet counters cannot verify every exchange on the wire.

| Campaign | Records | Verified | Starts ≥2.5 ms late | Finishes ≥2.5 ms from due |
| --- | ---: | ---: | ---: | ---: |
| Earlier serial service | 0–31 | 51,200 | 2 | 2–1,118 possible |
| Earlier serial completions | 32–63 | 51,200 | 7 | 11 |
| Earlier dispatch | 64–95 | 51,200 | 3 | 7 |

No measured service took a full period. The one-second operation
deadline is a separate check. All measured starts had some delay.
For the first capture only totals and maxima accompany the service
observations. A full-period start delay guarantees a late finish.
For an upper bound, reserve the delay needed for the observed peak and
other full-period starts, then pair the remaining budget with the
longest services first. The greedy calculation in
[`completion_bounds`](../../tools/benchmark/group_control.py) is
conservative. It cannot tell which individual operations were late.

In the second capture, six of eleven late finishes occurred in record 36,
64 B OSCORE with the Coaptic async server. All six fell between indices
608 and 678. Three starts were already a period late. The other three
crossed the boundary during service. Even the longest service in the
window took only 687.3 µs. The records cannot isolate a runtime, server,
client or host scheduling cause.

## Provenance and limits

The first two captures used ABBA then BAAB, with A for Coaptic async
and B for libcoap. The final unprotected capture rotated four requested
modes in orders ABDC, BCAD, CDBA and DACB. A and B used the same
Coaptic binary for async and mio. C and D used the same libcoap
binary for the default and handler-response modes. The C executable
reported no resources or selection at startup. Keep the requested modes
distinct and leave the actual handler unverified.

| Capture | Runner | Coaptic core | Client image match | Coaptic server image match |
| --- | --- | --- | --- | --- |
| Service | e8392ef | 41df7b7 | e8392ef | e8392ef |
| Completions | 330e5f2 | 5da2509 | ff4ca7b | f151f40 |
| Dispatch | 3c668e7 | 5da2509 | ff4ca7b | f151f40 |

The paired images match the [grouped controls](GROUPS.md). In these
two captures the reported build checkout is 330e5f2. A matching digest
does not establish a fresh compilation. The supplied C build receipt
names libcoap 851533c, suite bfa243b and Mbed TLS 3.6.7. The timing
allocation increased from 12,800 to 38,400 B.
Other changes prevent an isolated estimate of instrumentation cost.

## Read the data

- `early-windows.csv` contains the 96 source and timing records, process
  costs and memory samples. Durations include the time from the scheduled
  start where available. Jitter is service p99 minus service median.
  The two process intervals include the gates around measurement.
  Cycles are per-process counters. CPU time per read stays blank below
  20 observed units. This affects 70 client and 77 server windows.
- `early-samples.csv` links each measured service to its position.
  Individual dispatch, delay, finish and late fields are blank for the
  first 51,200. Never substitute zeros.
- `early-storage.csv` keeps overlapping resource fields separate. In
  particular, missing C storage is unknown. Neither resident bytes nor
  individual App components are additive to their containing totals.
- `early-preflights.csv` lists 16 ACK summaries and eight dispatch
  preflights on separate reads. Use the global `preflight` field in
  `rotation-preflights.csv` to join the later matches. It points to
  `#/rotations/preflights` in the canonical record. Each early summary
  matches its index on a different server image in the [later checks](ROTATIONS.md).
  Four occur twice within the 24, leaving 20 distinct exact summaries.
  Across all 60 the exact count is 22. Counting the two names for
  Coaptic async as one leaves 18 in either set. In the early set, 0
  and 16 differ only by name, as do 8 and 20. Indices are zero-based
  within their own set. Equal counters cannot establish whether these
  were independent observations.
- `early-comparisons.csv` links each of the eight original PARTIAL CPU
  comparisons to its evidence and eight windows. The full summary
  retains the calculations made before the 20-unit reporting threshold
  was applied. The dispatch capture has no equivalent CPU verdict.

Run `python -B -m unittest test_early_serial` with the
[release dependencies](EXISTING.md). The replay also checks for repeated
timing sequences across these 96 windows, the 128 grouped windows and
128 later serial windows. All 352 service series and 256 delay series
are distinct. Repeated dispatch indices are expected. With Git history,
run `python -B serial_sources.py` to check four driver sources, both
seven-file harness lists and the libcoap fixture. No deployment,
CPU ranking or product qualification follows.
