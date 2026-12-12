# Cross-library comparison and fairness audit

[Interactive comparison](evidence/windows-20261211/comparison.html) ·
[Full report](evidence/windows-20261211/matrix.md) ·
[Evidence](evidence/windows-20261211/results.json)

See [measurement rules and research](METHODOLOGY.md) for the resolution screen, timing boundaries, and reading the ranges.

**Verdict.** The new five-way run supports descriptive comparisons of delivered
work at fixed offered loads. All 27,000 logical operations were verified. Two
aiocoap finishes crossed a dispatch boundary, one with a late start already
recorded. Neither can establish a library defect from timing alone. A CPU winner,
memory winner, saturation point or overall library score cannot be established.

## Comparison boundaries

| Evidence in results.json | Question it answers | Limits |
|---|---|---|
| candidate_common | Which of 1,026 declared client, server and pair cells passed the common oracle? | Includes the codec and three entries without adapters. No overall compliance percentage. |
| five_server | For eight common server workloads, what end-to-end latency, deadlines, cost and process size were observed? | Adapter plus library, unprotected Windows loopback. Only six distinct common IDs, with separate concurrency variants for GET and Block2. |
| candidate_process | Which of 181 selected native scenarios passed? | Live grades except for the separately replayed cases. Only ten pairs have a three-sample fresh-client GET timing. coap-rs 0.28.1 here, 0.29.0 in common. |
| current_performance | How did Coaptic async compare with C, and how did dispatch choice affect the measurement? | One Coaptic client. 64 B and 4096 B, 1024 B blocks. Established volatile OSCORE uses separate CON. Unprotected uses piggybacked ACK. No setup comparison. |
| deadline_experiment | Did skipping empty Observe slots help? | Rejected. Identical binaries also differed by 10.14% on a protected cycle control despite disjoint ranges. Min–max separation cannot establish superiority. |
| link_schedule, atomic_server | Did loss, stale replies, upload gaps and smaller blocks recover? | A fault that was never injected cannot establish server behavior. A fresh success does not erase a failure. |
| candidate_soak | Did five servers survive 30 minutes with verified work, abandonment and recovery? | Debug Rust, serial interleaving. CPU includes idle and abandoned work. The first 43 intervals remain PARTIAL and separate. |
| ethernet_trial, lan_client | How did a PC and a physical Ethernet ESP32 running libcoap behave? | One device served traffic. Three proxies monitored. Only six probes per device inside bursts. No routed, cloud or directional radio result. |
| edhoc, aiocoap_state, aiocoap_client_state, process_tokens | Which additional protected exchanges and vectors have evidence? | Historical builds. The newer reverse_tokens series is separate. No durable-state qualification. |

The capability catalog contains 20 standards. Missing documentation stays unknown.
Its Coaptic references include older revisions. A source claim never supplies a
measured grade. A successful codec exchange includes adapter networking. The
five-way view excludes it. Self-pairs are controls. Native feature tags overlap.
The comparison never adds them into a total or uses GET timing for another feature.

## Audit of the new acquisition

- Two independent reviewers examined peer equivalence and measurement boundaries.
  The original Rust debug inputs are retained for their own results. New native
  Rust builds used rustc 1.99.0 and Cargo 1.99.0, release opt-level 3, MSVC target
  x86_64-pc-windows-msvc. The coap-rs adapter now precomputes the same immutable
  pattern and still copies into its owned Vec. The common C and Go binaries
  match discovery_run.peer_builds by SHA-256, despite their directory name.
  Those receipts include MSVC 19.44 Release /O2, stock libcoap 851533c3 with
  security disabled, and Go 1.26.9 with -trimpath. aiocoap 0.4.16 uses
  CPython 3.14.4. The host, adapter hashes and release rebuilds are recorded.
- Each workload rotates all five servers through all five positions. Each window
  launches a fresh process and binds separate ephemeral sockets. A 250 ms idle
  sample precedes five warm-up groups. No unrelated timing arm runs concurrently.
  The one-second gate includes pacing and finishes the last group. The driver
  does not randomize order. These are five separate observations per cell,
  insufficient for strong tail or causal inference.
- One outstanding CON per socket, two-byte MID and token, no retries, one
  piggybacked reply required. Duplicate pairs repeat the same request and count
  once. The driver checks reply equality but cannot see handler side effects.
  Block2 uses 16 sequential 64-byte blocks, M clear on each GET and a stable
  validator. In multi-socket groups, all requests for a block are submitted
  before receiving replies. A barrier precedes the next block. This does not
  prove simultaneous admission or measure capacity refusal.
- The wire oracle checks loopback source during capture and stores the response
  bytes, socket lane and monotonic send and verification times. Replay reconstructs
  the expected request identity. No independent packet sniffer time is claimed.
  The frozen live missing-resource check accepted partial 4.04 fragments. The
  stricter offline gate rejects them before reporting. All real samples passed
  it. Error bodies may differ. The same 13-byte body costs 20–22 reply bytes.
  Representation bytes, optional Content-Format, ETag and Size2, and directory
  generation differ. Inspect reply bytes per useful completion before comparing.
- Service starts immediately before send and ends after external validation.
  Scheduled latency starts at nominal dispatch. Jitter uses p99 minus the same
  median shown for that window. Other percentiles use nearest rank. Late starts
  and finishes use the next group boundary. The hard timeout is 200 ms per
  group. The matrix sums counts and shows median and range across five window
  estimates. Throughput is offered-load attainment. Driver CPU includes tracing.
- QueryProcessCycleTime is diagnostic and does not substitute for CPU time.
  All 200 idle server readings and 77 active server readings were zero ticks.
  At 15.625 ms per tick a 40-download window resolves only 390.625 µs/download.
  The separate native benchmark uses longer windows but still shows overlapping
  CPU ranges. Neither comparison establishes the strongest eligible peer.
- Private memory is sampled at gate end. Peak working set covers process lifetime.
  They are distinct views and must never be added. No matched static, stack,
  allocator, retained-body or replay-window comparison follows from either.

## Reproduction

Run the commands from cross-library/benchmark in the replay environment in
[README](README.md) with tools/interop on PYTHONPATH. The offline audit needs
neither the test hardware nor an active network.

```text
python -B audit_release.py
python -B comparisons.py evidence/windows-20261211/results.json --check
python -B audit_five.py evidence/windows-20261211/results.json
python -B common_gate.py evidence/windows-20261211/results.json
```

The release check rebuilds both views in memory. Add --require-ready to the
release audit for the separate readiness gate. Exit 3 means replay succeeded
but the release is incomplete. The dashboard is self-contained. Each number
points to the compressed raw window by zero-based index. To inspect one locally, run the following.

```python
import json
from pathlib import Path
import audit_five
record = json.loads(Path("evidence/windows-20261211/results.json").read_bytes())
windows = audit_five.load(record["five_server"])
print(windows[0]["spec"], windows[0]["groups"][0])
```

For a fresh Windows campaign use a clean checkout, the prepared common C/Go
directory and matching Python interpreter and dependencies. Use the same
coaptic-benchmark-source path dependency at 72ef786. The archived Coaptic
build used suite 9b7d515, the aligned coap-rs adapter e6f7e4b and the runner
6527df9. Only the coap-rs adapter changed between those two builds. From
cross-library, use the registered Cargo lane on managed hosts. On other hosts
run Cargo directly. Retain the compiler output and executable from each build.

```text
cargo build --locked --release --message-format=json-render-diagnostics -p coaptic-udp
cargo build --locked --release --message-format=json-render-diagnostics -p coap-rs-peer
```

Save stdout as build.log and rs.log in a new RUST directory. Copy the first
coaptic-udp.exe there and copy the second coap-rs-peer.exe as fixed-rs.exe.
Use source-matched rebuilds. The collector requires fresh library and fixture
artifacts for each recorded build. Retain the original Cargo output paths
until collection ends. Use an unchanged clean source tree throughout and
retain build-time source identities separately. The collector rejects stale
or ambiguous Cargo events and different executable bytes. A matching log
alone cannot prove the checkout revision at build time. Fresh output does
not inherit the historical preparation revisions. Run from the benchmark
directory:

```text
python -B five.py evidence/windows-20261211/results.json RUST COMMON_BINARY_DIRECTORY NEW_OUTPUT
```

Retain every window, including errors. audit_five.collect reads the new output.
audit_five.verify deliberately pins this archive. Use audit_five.window for
new individual receipts with the corresponding predeclared spec and inputs.
Incomplete, corrupted or mismatched acquisitions cannot enter performance
distributions. Keep new source and artifact receipts separate and review
them before changing release pins. A digest checks consistency, not authenticity.
