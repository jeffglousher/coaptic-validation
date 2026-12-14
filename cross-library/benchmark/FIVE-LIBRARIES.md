# Comparing the five libraries

Open [the offline matrix](evidence/windows-20261211/extended/index.html).
The first view uses the same verified record as the individual tables.

* The eight benchmark rows each compare five servers at one offered load
  on Windows loopback. Each cell opens five raw observations. Switch the
  measure to inspect timing, completions, CPU, or process memory. The
  bars compare one workload at a time. They do not award a rank.
* CPU below the 20-tick floor in any window is shown as unresolved.
  Raw CPU values remain available. A client driver includes checks and
  cannot stand in for the native client in another library.
* Below the benchmarks, each assigned cell has a verdict. On a directed
  row, the named server receives requests from the library at the top of
  the column. Entries labelled Extra stay outside the 370-cell schedule.
  Select a verdict for the tests, evidence, limitations and catalog.
  Missing measurements remain visible. A dash is outside the assignment
  and a dot is hidden by a filter.
* The server measurements use 72ef786. Protocol checks span multiple
  revisions. Use Same builds to inspect the smaller Block2 comparison on
  matching binaries. Use Upload depth for fixed storage and confirmed
  effects, and Long CPU for the larger upload comparison. A row from
  another build does not qualify the current candidate.

## Repeating the CoAP#4 run

At validation 12a673ad56f4f3e3773c285935676125b93a3900 run
`python -B plug_q_check.py VALIDATION_REPO COAPTIC_REPO NEW_OUTPUT`
in this directory. Supply local repositories containing fixture 893cde4
and core 1e43e51. Choose a new private directory outside the repositories.
Use the same registered target, two Cargo jobs, offline dependencies,
Rust 1.99.1 stable and the verified Python 3.14.4 helper on PATH as in
the recovery run. The one-use preparation selects the macro locks and
cleans up its private source copies on exit. Retain the logs, build
receipts, captures and recovery.json for review.

The program uses the full Engine and App commands in plug_current.py.
It varies codegen units to force fresh builds, verifies the build
artifacts and adds the outgoing Q-Block regression to the Engine roster.
The 88 scenario definitions stay the same. Of those, 29 are 6LoWPAN
fixtures outside these host jobs. Each remaining definition has one
grouped Engine observation and three directed App cells. Only the two
mixed directions use coap-rs 0.28.1. The third uses Coaptic on both ends.
The shared DTLS adapter does not establish native endpoint DTLS support.
Use Plugtest to inspect all revisions, skips, failed attempts and the
separate transfer guard. This run does not measure speed or certify a device.

The headers identify library and workload on both axes using the
[W3C table pattern](https://www.w3.org/WAI/tutorials/tables/two-headers/).
The CPU floor is a local measurement rule. The 100 ns units documented by
[Windows](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-getprocesstimes)
do not establish the resolution of the samples. The repeated samples
and warmup have distinct purposes, as discussed in the
[Criterion.rs analysis guide](https://bheisler.github.io/criterion.rs/book/analysis.html).
These socket observations come from the suite's driver.
