# Concurrent reads at a fixed offered rate

These two historical Windows IPv4 loopback captures change how a single
load process releases CoAP GETs. Each uses one asynchronous Coaptic
server and the same Coaptic core at `5da2509`. This is a client-verified
body and process diagnostic. There is no independent wire receipt for
each read, no saturation trial and no cross-library ranking.

## Read the comparison

Use **Concurrent reads** in the [private comparison](EXISTING.md#inspect-the-combined-record).
Expand a cell to see all four contributing windows and their record
numbers. Search **Find a trial** for that record number under **Grouped
service** (0–63) or **Grouped completions** (64–127). The trial gives
the driver, client build, server build, executable hashes, underlying
record and oracle. Both clients target the same server binary built
at `f151f40`. The later client was rebuilt at `ff4ca7b`. The earlier
driver revision `0ad0f1c` names neither binary.

- `group-windows.csv` distinguishes a completed capture from an
  unranked comparison. It gives both processes' idle and measured
  ticks, measured cycles, private bytes, working set and process
  lifetime peak. The idle interval starts after warmup and lasts
  at least one second. The cost interval goes from ready/run to
  measured/report and excludes formatting. Below 20 Windows CPU
  ticks (15.625 ms each) the time per read is blank. Cycles are
  process counters and do not imply wall time.
- `group-reads.csv` contains 102,400 verified reads in completion
  order. The dispatch index, lane, due offset, observed delay,
  duration from due and late verdict remain blank for the first
  client. Its clocks were aggregated. The later client retained
  individual delays. Reconstruct each due offset from the dispatch
  index, rounded down to the group start, times 2.5 ms. Record
  123 returned dispatches 26 and 25 in that order. Joining by
  completion position would swap their lanes.
- `group-order.csv` has 96 adjacent contrasts. Within each ABBA or
  BAAB quartet compare positions 0 and 1, then 2 and 3. A is serial.
  Subtract A from B for each p99 in ns. Keep differences between
  repeats of each arm. Each repeat difference appears on both rows
  of its quartet. The two contrasts share conditions. Four windows
  per arm cannot support a precise confidence interval. See
  [NIST on blocking](https://www.itl.nist.gov/div898/handbook/pri/section3/pri332.htm).
- `group-storage.csv` retains per-side components, fixed capacities
  and reported unknowns. Width changes the client body slots and
  memory limit. Scratch, adapter and App overlap. The timing arrays
  grew by 12,800 B and pending call metadata by 64 B in the later
  client. Do not infer a change in intrinsic library cost.

## Limits of the comparison

Each window has 32 warmup reads and 800 measured reads. Serial reads
are scheduled every 2.5 ms. Device groups of two are due every 5 ms
and service groups of four every 10 ms. The same average offer
changes the last due time by up to 7.5 ms. The elapsed interval ends
at the last completion. This makes 800 divided by elapsed time a
poor way to compare throughput at these widths.

The grouped client maps distinct UDP sockets to one App with logical
peer keys. Protected reads share a security association. Independent
sockets alone establish no congestion-control verdict under
[RFC 7252 §4.7](https://www.rfc-editor.org/rfc/rfc7252.html#section-4.7).
The 4,096 B and 16,384 B bodies use multiple responses under
[RFC 7959 §2.4](https://www.rfc-editor.org/rfc/rfc7959.html#section-2.4).
Changing from two to four also changes profile, so these observations
cannot locate a concurrency crossover.

The original service diagnostic counted durations strictly longer
than the group period. The replay also checks equality. No service
reached its period. A finish at least one period from due includes
the delay before dispatch. Bounds for the original client are
1–165 such finishes, all serial. For the later client the aggregate
bounds are 1–90. Individual pairs give three across two releases.
The 2.5 ms sensitivity count includes 28 later reads across widths.
This retrospective check cannot replace the original period or the
separate 1 s service deadline.

## Reproduce offline

From this directory with the prepared Python environment run

```text
python -B grouped_sources.py
python -B -m unittest test_grouped_replay test_portable_host test_audit_release
```

The first command needs the local historical Git objects. It checks
both driver byte sequences, the two sets of seven harness hashes and
the native client, server and UDP adapter sources. The normal release
replay uses the pinned archive and rebuilds the complete projection.
Keep the validated [combined record](EXISTING.md#inspect-the-combined-record)
and private receipts together. No live endpoint or device is needed
to recheck these counts.
