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
Keep every result from the first, including the unfinished Go window.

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
