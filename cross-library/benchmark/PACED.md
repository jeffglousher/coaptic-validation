# Paced GET resolution experiment

This predeclared experiment tests whether longer elapsed windows resolve
two process clocks under equal offered application traffic. It cannot rank
stacks. The five servers have different admission limits, runtime and state
retention. Even the Content-Format varies. The workload has no transfer,
loss or protection component. A complete window still reports late replies.

## Frozen design

Run [the policy and schedule](pace_protocol.py) against the [clean host
images](FRESH-HOST.md). Each process handles the same GET and exact
13-byte representation. The reference driver uses either one socket or
four, with 2,048 requests per second total for eight seconds. Four sockets
form a synchronized burst every four request periods. There is a barrier
between groups. A delayed group remains in the record. A different group
deadline makes the two miss rates specific to their respective profiles.

A and B launch the same binary twice. Each of five rotations contains both
widths and two mirrored passes through all five servers. Each server occupies
each of the ten positions once per width. Alternating the first arm limits
order bias. Within each width the second pass ends with the server that started the first pass. The
middle server runs twice in succession, rotating that effect across the
five servers. Each observation starts a new server process. The external
driver persists, so its peak working set spans earlier windows. The server
peak includes launcher setup and warm-up. Sample both processes after
each 2,048 timed requests, with offsets on the actual clock. Backlog can
move samples past nominal one-second boundaries. A memory guard applies
at the sample, with no claim about intervening usage. A control pair measures host and process variation, with
distinct request identities, within one build. It cannot estimate rebuild
variance. This uses [NIST's block design guidance](https://www.itl.nist.gov/div898/handbook/pri/section3/pri332.htm).

Measure dispatch from the intended group boundary. Measure service from
the send call through validation, and record the receive time separately.
The driver stores each response, sequence, server port and three offsets.
Reconstruct the request from the frozen seed and sequence. A full group
must complete strictly before its next boundary to be on time. Stop on
an invalid reply or a 200 ms group timeout and keep its prefix. Report
all planned, attempted, received, verified and missed work separately.
No partial window enters complete-window statistics.

Read both processes' [user and kernel CPU times](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-getprocesstimes).
A [cycle counter](https://learn.microsoft.com/en-us/windows/win32/api/realtimeapiset/nf-realtimeapiset-queryprocesscycletime)
is a separate diagnostic. Do not infer elapsed time from cycles. Enforce
the earlier 20-tick minimum separately for each process and window,
and independently for idle and active time. Check service, scheduled and
send-to-receive distributions separately. Mark both late replies and
groups with any late reply. Widen each CPU delta by one tick on each
side and require disjoint intervals in addition to the practical margin
before discussing a resolved difference. This is a quantization guard,
not a confidence estimate.
Show all repeat differences and the range. Neither an observed range nor
ten windows imply a confidence interval across independent builds.
The [reporting policy](METHODOLOGY.md) also applies. Use a 5% practical
margin and the measured repeat envelope. A smaller change is inconclusive.
A speed improvement cannot compensate for a failure or a missed deadline.

## Capture and custody

Use the same local Python environment as the five-image build. Confirm
no other measurement job is active. Reserve 160 MiB privately for
traces, receipts and reports. From this directory run the following
commands with absolute paths and a new output directory.

```powershell
& $py -B pace_windows.py $stage $output --preflight
& $py -B pace_windows.py $stage $output
```

Retain the printed digest separately. A sealed record confirms acquisition
ended and identities matched. It does not certify performance. The
per-window compressed trace and metadata files, plan and manifest are
required inputs for independent replay.

## Follow-up on clock sensitivity

The first fixed-cadence controls contained windows with no recorded
CPU ticks despite nonzero process cycle deltas. The same image and
socket count sometimes gave a different tick count in another window.
This observation motivated a second, separately frozen experiment.
Keep every result from the first, including both unfinished Go windows.

The [second schedule](pace_phase.py) keeps the five images, 100 process
starts, rotation, useful request target, deadlines relative to the next
group, warm-up and eight-second duration. For each 1,024 groups the
release time moves gradually one group period later, then back to the
original phase. Successive intervals differ from nominal by about
0.195%, plus nanosecond rounding. Both widths end on an exact cycle.
Request tokens use a different prefix so a copied response cannot stand
in for a second observation. No service capacity or output was changed.
Compare zero-tick counts, the number reaching 20 ticks and repeat
differences across all actors and both roles. The runs occur in sequence.
Host activity, slight spacing differences and the changed token values
remain possible explanations. This is a sensitivity check only.

After verifying the original receipt, run the same capture command
with a new output directory and `--shifted`. Preserve both separately
printed hashes. For each directory verify raw events with
`python -B pace_replay.py DIRECTORY FINISH_SHA256`. Replay checks the
manifest, unique responses, release and receipt clocks, legal group
barriers, active and idle observations, and the last verified entry of
an interrupted window. The preflight and manifest use the same clean
five-image proof. An unfamiliar exit path requires review.

### Raw trace

Each window has metadata JSON and a zlib stream. Decode a stream as
a sequence of little-endian records. The fixed 29-byte header is three
64-bit unsigned clock offsets (before send, after receive, after
verification), a 16-bit request index, a 16-bit responding port and
an 8-bit byte count. The original reply follows immediately. The
clock origin resets after warm-up. The index includes the 64 warm-ups,
and its remainder modulo socket count selects the socket. Warm-up has
no release targets. All offsets and process time deltas are nanoseconds.
Private bytes, working set and peak working set overlap. Do not add
them. A sample above the memory guard is preserved even when it aborts
the window.

## Recorded host controls

Both runs used the sealed clean images. The second followed the first.
The receiver checked every reported completion against the scheduled
transaction. Late replies are included in useful replies. Unsent requests
were still on the schedule when a guard stopped a window. There were no pending
requests at the three stops.

| Cadence | Complete windows | Planned | Useful | Late | Groups late | Unsent |
|---|---:|---:|---:|---:|---:|---:|
| Fixed | 98/100 | 1,638,400 | 1,635,293 | 406,621 | 391,198 | 3,107 |
| Shifted | 99/100 | 1,638,400 | 1,633,873 | 403,806 | 377,590 | 4,527 |

The one-socket Go observations at fixed slots 38 and 86 and shifted slot
49 reached the time guard. Keep each unfinished observation and leave its
pair open. Each four-socket profile has ten server observations per image.

| Four sockets | Fixed server windows with ≥20 ticks | Shifted server windows with ≥20 ticks | Fixed zero ticks | Shifted zero ticks |
|---|---:|---:|---:|---:|
| libcoap | 1 | 10 | 4 | 0 |
| plgd/go-coap | 8 | 10 | 0 | 0 |
| coap-rs | 2 | 9 | 7 | 0 |
| aiocoap | 8 | 10 | 0 | 0 |
| Coaptic | 2 | 8 | 7 | 0 |

Zero recorded ticks accompanied nonzero process cycles. Do not infer
cost from zero or infer that shifting the phase caused this difference.
Inspect both process clocks, individual repeats and complete windows in
`paced.csv` and `repeats.csv`. These observations give no comparative
grade. Requests are nested in windows, and both arms use identical images.

The first receipt is `5eeeccd8802a01dbc2a7fdd7c9f4f26c5cb9aabc03a1fbf5f6b15244a0d2a5c3`.
The second is `cfccbc27f09bced9ddc339be5913e391777173a3b4fd731aa7af52bb8299d0ca`.
Use the fixed directory for `--pace` with the second under `shifted/`.
The reader replays the retained streams and checks the independent
record and derived-data pins in [pace_view.py](pace_view.py).

## Interpreting same-binary variation

The [control analysis](pace_diagnostics.py) is a retrospective view of
the frozen schedule. It keeps rotations separate following the
[NIST guidance on blocking](https://www.itl.nist.gov/div898/handbook/pri/section3/pri332.htm).
The fixed orders were mirrored and rotated. There is no random assignment
to support a causal interpretation of timing changes. A marks the reference
arm even when B ran first. Read the observation order from the window IDs.

The charts show individual observations and the actual denominator. The
[ONS chart guidance](https://service-manual.ons.gov.uk/data-visualisation/guidance/showing-uncertainty-in-charts)
distinguishes uncertainty about estimates from descriptive variation.
Keep the five observed changes visible. The observed envelope is neither
a confidence bound nor evidence that a difference beyond it will persist.
Headers, expansion controls, numeric counts and signs expose the same
information without relying on color, following the
[WAI guidance on table structure](https://www.w3.org/WAI/tutorials/tables/).

Across the two campaigns, 97 of 100 same-image pairs had two complete
windows. Service p99 moved by more than 5% in 59 of those 97. The server
CPU clock supported 45 paired estimates. Of these 33 differed by over 5%
with disjoint tick intervals and three more exceeded 5% with touching or
overlapping intervals. The driver had 55 changes outside the margin
with disjoint tick intervals in 65 resolved pairs. At least one verified
reply was late in 84 of the 100 pairs, including incomplete observations.
Every missing pair stays unresolved. These counts
describe control variability across several workloads. They establish
no performance order. Inspect the individual cells and all misses.

### How much depends on tick resolution?

The retrospective check in contrasts.csv uses the same one-tick
bounds on both active process deltas. For positive tick counts A and B
the lowest ratio is (B − 1) / (A + 1) and the highest is
(B + 1) / (A − 1). For defined ratios, both windows have 16,384 verified replies. Use
integer products to check for a ratio strictly outside 0.95 to 1.05.
This tests sensitivity to the clock adjustment alone. It leaves the
original acceptance rule and the missing observations intact.

| Process | Scheduled pairs | Incomplete | Unresolved clock | Defined | Original screen | Entire range beyond 5% |
|---|---:|---:|---:|---:|---:|---:|
| Server | 100 | 3 | 52 | 45 | 33 | 28 |
| Reference driver | 100 | 3 | 32 | 65 | 55 | 52 |

For example, in shifted cadence, one socket, rotation three on
libcoap, the server change was −9.30%. Adjusting both clocks gave
−13.64% to −4.76%. Five server and three driver differences that
cleared the original screen could reach the margin. The report keeps
both numbers, every rotation and the original execution order.
These are controls on the same executable. There is no competitive
or causal inference from these ranges.

All 200 idle intervals on each side recorded zero CPU ticks. The reference
driver accumulated cycles in all 200. Sampling itself contributes to
driver activity. In the four-socket fixed schedule,
18 of 50 active server windows and 18 of 50 active driver windows had zero
CPU ticks with positive cycle deltas. Neither side had a zero-tick active
window at that width in the shifted campaign. The campaigns ran in sequence.
Release spacing and token values changed. Host activity was uncontrolled.
The counters alone cannot explain the difference.

Use clocks.csv for each process, phase, window and original evidence
pointer. The state column describes a single measurement. The
`series_cpu_resolved` flag requires all ten windows to reach the floor
for that schedule, socket count, server, process role and phase.
In contrasts.csv one metric occupies one row per pair. It reuses
existing observations. A plus or minus in the chart marks a higher or lower
B value outside the practical margin, with disjoint intervals also required
for CPU. An unresolved cell cannot establish equality. No time estimate
can be derived from process cycles. Process memory includes allocator,
runtime and instrumentation effects. The driver process survives server
restarts and its memory is not an independent sample for each stack.

## Process snapshots

This exploratory projection uses the original [measurement code](pace_windows.py)
and the same [independent trace replay](pace_replay.py). The sampling design
predates the captures. Inspection of the trajectories and time inside probes
came later. No threshold, exclusion or verdict changes as a result.

Each of 200 windows has 11 planned positions. The two idle samples precede
64 warm requests. The baseline comes after warm-up. Seven interior samples
precede sending the next group at multiples of 2,048 verified replies. The
last sample follows the timed workload. An interrupted attempt retains every
recorded sample and leaves each unobserved position blank. In memory.csv,
each position has two rows, one per process. The shared interval runs from
the start to the end of reading both processes on the driver. Times are
relative to the first scheduled release. The two reads are sequential.
Use probes.csv to count each interior interval once. The elapsed fraction
can include scheduling delays and excludes idle and boundary probes. A
separate instrumented versus uninstrumented control is still needed.

The plots use [ordered sequences](https://www.itl.nist.gov/div898/handbook/eda/section3/runseqpl.htm)
of change from the baseline. Equal horizontal steps denote equal numbers
of replies. Inspect the times for scheduling delays. All plots for a given
role share a scale across peers, widths and schedules. The
[text equivalent](https://www.w3.org/WAI/tutorials/images/complex/)
lists every reading, including smaller changes and missing positions.
Windows reports [private commit](https://learn.microsoft.com/en-us/windows/win32/api/psapi/ns-psapi-process_memory_counters_ex)
and [resident working set](https://learn.microsoft.com/en-us/windows/win32/memory/working-set).
They overlap. The lifetime peak covers earlier activity too. A change in the
driver can include storing the trace. Changes in process totals cannot isolate
protocol storage, runtime allocation or the cause of retained memory.

Across both schedules, 2,195 of 2,200 planned snapshots were recorded.
Five are missing from the three interrupted attempts. Among 197 complete
windows, summed interior spans consumed 0.0081% to 0.0173% of elapsed time.
The tables show the minimum and maximum changes for complete observations
within each profile. Inspect the censored trajectories separately.
Eight seconds cannot establish a leak, return to baseline or long-term drift.

## Exploratory audit of late completions

The earlier observations define the deadline as the next group's
planned release. The [timing audit](deadline_stages.py) answers a
follow-up question raised by delayed dispatch in the quiet-interval
study. At which recorded timestamp was the deadline first met or
exceeded? This partition was chosen after collection and changes no
deadline, eligibility or verdict.

| First timestamp at or past the deadline | Replies | What the timestamp covers |
|---|---:|---|
| Dispatch | 377,688 | Client timestamp just before sending. An earlier group can still have delayed this send. |
| Receive | 410,106 | Client timestamp after the receive call. Includes client scheduling, both UDP paths and server work. |
| Verification | 22,633 | The delay includes client processing up to external validation. |

All 810,427 late completions are among the 3,269,166 verified replies.
The 7,634 remaining positions are unobserved across three interrupted
one-socket windows. Use deadlines.csv to inspect each window, including
the number of runs of consecutive late groups and the longest such run.
A run ends at an on-time group or the end of that window. Groups of one
and four have different durations. Neither elapsed group counts nor these
three timestamp classes isolate the cause of the delay. Do not compare
totals to select a winner.

The same checks apply to both schedules and to the separate
[quiet intervals](RETENTION.md). The reader hashes ordered triples of
send, receipt and verification times as little-endian unsigned 64-bit
integers, in request order. The timing column includes warm-up. The
active column excludes warm-up. Tokens, bodies and ports do not affect
either fingerprint. Exact duplicates need review even if wire hashes
differ. Separate checks flag identical process histories, zero-duration
counter reads and stalled active cycle counts. All 2,195 earlier paired
snapshots were available for this review. These controls cannot prove
independent acquisition or distinguish all possible edits.
