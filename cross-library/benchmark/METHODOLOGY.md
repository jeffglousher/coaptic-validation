# Reading the Windows measurements

The [comparison](COMPARISON.md) describes the actual workloads. These are
reporting and acquisition rules. Retrospective diagnostics do not change
the acceptance criteria or upgrade an older run.

| Question | Rule and source |
|---|---|
| Did Rust execute the intended code? | Record target, features, toolchain, profile, revision, rebuild and executable hash. [Cargo profiles](https://doc.rust-lang.org/cargo/reference/profiles.html) differ. Test, debug and release are separate populations. For subsequent five-way captures require the Cargo bin output and staged executable to hash identically, and check the package, manifest and rebuild. The original collector at 6527df9 recorded weaker receipts. |
| Could the optimizer remove work? | Apply [black_box](https://doc.rust-lang.org/std/hint/fn.black_box.html) to variable fixture inputs and observable results. It is a best-effort hint. Validate exact replies and independent effect counts. |
| What did the clock include? | Following [Criterion timing loop guidance](https://docs.rs/criterion/latest/criterion/struct.Bencher.html), define construction, verification, destruction, setup and teardown explicitly. A Rust loop isolates a mechanism. Process, UDP and hardware observations stay separate. |
| Did slower runs get less work? | Follow the [intended arrival time principle](https://github.com/giltene/wrk2). Preserve dispatch delay, service and scheduled latency separately. All groups must be present. Count finishes at or beyond the next boundary as late. Barriers and one outstanding request per socket still limit pressure. No open-loop saturation claim. |
| Can the clock resolve a difference? | [Windows process times](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-getprocesstimes) sum kernel and user time. The encoded unit need not be the observed resolution. The archived grid is 15.625 ms. A window below 20 ticks puts the whole cell below the reporting floor because one tick exceeds 5% of measured CPU. Zero is unresolved. [Process cycles](https://learn.microsoft.com/en-us/windows/win32/api/realtimeapiset/nf-realtimeapiset-queryprocesscycletime) do not convert to elapsed time. |
| What is independent? | Follow [Kalibera and Jones](https://kar.kent.ac.uk/33611/45/p63-kaliber.pdf) in separating repeated operations, processes and builds. The five-way matrix reports the median of five statistics and their extrema. Match the same workload and rotation before computing 100 × (time / reference time − 1). Never pool requests as independent builds. No multiple-comparison or significance claim. |
| How do readers see uncertainty? | Use [ONS uncertainty guidance](https://service-manual.ons.gov.uk/data-visualisation/guidance/showing-uncertainty-in-charts) and [WAI table structure](https://www.w3.org/WAI/tutorials/tables/). Show observed ranges with numeric labels, semantic headers, sample sizes, deadlines and nearest ranks. Do not interpret p99 from 20 or 40 samples as extrapolation beyond the maximum. |

A runner verdict plus a server-ready event does not independently replay a
client exchange. Candidate checks bind the event to the declared stack,
peer and transport. Retain reply traces in future campaigns. A hash can detect
a changed receipt but cannot establish that the reported event took place.
