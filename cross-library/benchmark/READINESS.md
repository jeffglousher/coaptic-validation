# Why the CoAP release suite is partial

See the [updated, replayed register](evidence/windows-20261211/extended/PROGRESS.md) and [new experiments](BATCH.md). The strict replay now evaluates [the expanded coverage gate](scope_gate.py) after regenerating all indexed views. The counts and open items below describe the original common run before these additions.

## Current replay

The [combined register](evidence/windows-20261211/extended/PROGRESS.md)
grades 370 obligations on the original version schedule across multiple
revisions. It contains 242 PASS, 27 FAIL, nine PARTIAL, 90 NOT TESTED
and two NOT IMPLEMENTED. A failure is evidence. Partial or absent
evidence needs resolution. No exclusion is approved.

| Missing scheduled tests | Cells |
|---|---:|
| Native Q-Block roles | 6 |
| OSCORE C.1 derivations | 4 |
| Protected directions | 14 |
| EDHOC agreement | 18 |
| Sequential EDHOC with CoAP | 18 |
| Combined EDHOC request | 20 |
| Device persistence roles | 10 |

Open the **Release** view of the [interactive comparison](evidence/windows-20261211/extended/index.html).
Its five-server filter links 35 server cells to 50 measurements across
the eight original workloads and two paired upload campaigns. The other
335 cells have no link in those three campaigns. **Compare libraries**
has a [coverage breakdown by library and role](FIVE-LIBRARIES.md).
Open **Coverage by library and role** with the filters cleared. It
counts complete, incomplete and untested benchmark cells directly from
the displayed cohorts. The 483 protocol assignments are separate.
An interruption preserves the other server's verified windows and
any observed timing failure. It prevents a paired CPU conclusion.
Use the row units. Upload deadlines count pairs,
throughput and active CPU count confirmed PUTs. The separate 472b188
series stays linked under **Release** and **Paired Block1**. This filter
does not count all performance work. The **Same builds** tab uses a
separate common run for a matched Block2 comparison. **Go versions**
distinguishes the original 3.6.0 roles from 3.9.2 and Aquilliam.
Consult **CPU calibration** for the experiment that missed the dispatch
tolerance in two windows. The performance, resource, long-run and
deployment requirements extend beyond the 370 cases.

## Historical starting point

The five endpoint stacks have **194 observed outcomes out of 370 scheduled
cells** in the last common run. The 184 passes and 10 failures both count as
observations. Another 176 cells have no result. Five of the failures stop
before their scheduled fault. Timing, resource and deployment checks extend
beyond that denominator. No completion percentage for the entire mission
can be inferred from it.

[Case and library table](evidence/windows-20261211/release-gaps.md) ·
[All cells and evidence pointers](evidence/windows-20261211/release-cells.csv) ·
[Interactive measurements](evidence/windows-20261211/comparison.html) ·
[Canonical archive](evidence/windows-20261211/results.json)

## The decision rule

- **Suite** needs a reproducible verdict or an approved, reasoned exclusion
  for every applicable requirement, role, profile and direction. It can be
  complete with a failing product. No five-stack exclusion was recorded.
  The 176 include 120 conditional cells, 20 optional combined EDHOC cells,
  30 resource or interruption scenarios and six vector slots. Resolve each
  optional feature against the exact build and service. A missing harness
  cannot establish lack of support.
- **Coaptic** needs current source-matched protocol, security and reliability
  results and must meet each workload's adoption targets. The archive says
  NOT TESTED for this combined decision. Individual results remain valid for
  their named builds. A peer failure confers no Coaptic win.
- **Replay** verifies a frozen archive. [bundle.py](bundle.py) and
  [existing.py](existing.py) assign conservative labels, and
  [release_inventory.py](release_inventory.py) rejects changes to those
  claims. [audit_release.py](audit_release.py) checks the digest and returns
  3 with `--require-ready` after successful replay of this incomplete archive.
  The ordinary runner's strict mode catches failures and blocks. Neither
  path evaluates a future release for promotion. The missing piece is a
  versioned release plan covering prerequisite decisions, adopted exclusions,
  measured objectives and performance contracts across **all** campaigns.
  This audit derives coverage from rows independently of the archived label.
- **Scope** is the requested unicast UDP endpoint comparison. The other
  656 catalog cells involve the codec or additional stacks. The coap-rs
  [adapter](../peers/coap-rs-peer/Cargo.toml) also depends on coap-lite.
  Its codec is not another independent endpoint. Californium lacks a
  configured adapter here. RIOT and Zephyr also lack version pins. Reassess
  additional peers for missing functions and the strongest comparison per
  workload. Do not turn every optional protocol or transport in the
  [20-standard inventory](capabilities.json) into a universal requirement.

## What the common runner misses

The [generated register](evidence/windows-20261211/release-gaps.md) lists
every case by actor, every failure, all pending reasons, every skipped
Plugtest direction, deferred IDs and the 11 process-manifest boundaries.
Its tables overlap. The following crosswalk explains where separate evidence
narrows the uncertainty and what remains. Counts are from `candidate_common`
at validation e074b50 / Coaptic 09e8357. Thirteen pending case definitions
account for 170 cells. The KDF adapter limitation accounts for six more.

| Open cells | Existing evidence | Unresolved objective |
|---|---|---|
| Observe 10 | Native counters, explicit and reset cancellation, eight selected GET/FETCH lifecycles, pacing correction and synthetic controls | Exercise both roles with a common clock and resource, real notification ordering, reordering, loss, re-registration, cancellation quiet time and slot reuse. Separate peer and application responsibilities under [RFC 7641 §§3–4](https://www.rfc-editor.org/rfc/rfc7641.html#section-3). [aiocoap 0.4.16](https://aiocoap.readthedocs.io/en/0.4.16/#features-standards) describes limitations. |
| Block1 10 | Engine block sweep and atomic server trials. Coaptic passed two, C and coap-rs failed two each under that fixture. | Match client uploads and server effects for gaps, size negotiation, interruption, refusal, restart and concurrent bodies. Distinguish atomic from incremental processing under [RFC 7959 §2.5](https://www.rfc-editor.org/rfc/rfc7959.html#section-2.5). |
| Extended token 10, Request-Tag 10, Q-Block 10 | Native token lengths 9, 12, 13, 32 plus short recovery. Selected protected state checks, transfer schedules and internal sweeps. | Check negotiated length limits, safe token reuse, Echo where applicable, simultaneous tagged uploads and response binding. Separate Q-Block1/2 negotiation, missing payload recovery and congestion behavior. See [RFC 8974 §2](https://www.rfc-editor.org/rfc/rfc8974.html#section-2), [RFC 9175 §§2–4](https://www.rfc-editor.org/rfc/rfc9175.html#section-2) and [RFC 9177 §§4–7](https://www.rfc-editor.org/rfc/rfc9177.html#section-4). |
| OSCORE derivation 6, protected exchange 20 | C.1 passes in both roles on Coaptic and aiocoap. Native C/Coaptic and Python state traces cover selected protected work, refusal and recovery. | The C, Go and coap-rs UDP adapters expose no KDF. The stock C common build disables security even though [libcoap 4.3.5](https://libcoap.net/doc/reference/4.3.5/man_coap_oscore.html) has OSCORE APIs. Match enabled providers, algorithms, credentials, context limits, replay policy and endpoint integration. Cover applicable C.2–C.8 vectors, request and response authentication, binding, reordering, duplication and recovery separately under [RFC 8613 §§7–8 and Appendix C](https://www.rfc-editor.org/rfc/rfc8613.html#appendix-C). |
| EDHOC 20, sequential 20, combined 20 | Historical `edhoc` has 24 profile, 17 UDP, 11 option, 12 wire and 16 recovery results. | Determine independent implementation and crypto dependencies, method, suite, credential and EAD overlap before selection. Check applicable transcript, exporter and subsequent OSCORE use in both directions. Distinguish [RFC 9528 §5](https://www.rfc-editor.org/rfc/rfc9528.html#section-5), [RFC 9529 §§2–3 traces](https://www.rfc-editor.org/rfc/rfc9529.html#section-2) and [RFC 9668 §§2–3](https://www.rfc-editor.org/rfc/rfc9668.html#section-2). Combined operation is optional. |
| Persistence 10 | Volatile state and host storage tests | Verify reboot and actual power interruption at the stated storage boundaries, nonce continuity or safe rekey, replay state, missing/corrupt history refusal and authenticated recovery under [RFC 8613 §7.5](https://www.rfc-editor.org/rfc/rfc8613.html#section-7.5). A PC trace or firmware link cannot establish these device properties. |
| Capacity 10, extended interruption 10, soak 10 | Admission tests, 5-minute reuse screen, 30-minute server series, separate outage, stale block, ACK-loss and restart tests | Match concrete limits and measure behavior below, at and beyond each limit. Exercise cancellation, delayed, duplicate and reordered traffic, reconnect, repeated pool reuse and recovery within explicit budgets on clients and servers. |

**Missing axes beyond the 30 IDs.** Only six unprotected pair IDs run in
the common matrix. Single-role coverage includes server NON and duplicate,
client separate reply and first loss, server discovery on ephemeral ports
(two static directories). Client discovery parsing, query handling, default
port, complementary roles and peer directions need separate evidence. So do
state-changing methods and independent effect counts, error and option
boundaries, secure token handling and applicable extensions. The wire fixture
accepts only its declared request vocabulary. Apply the exact obligations
from [RFC 7252 §§4–5](https://www.rfc-editor.org/rfc/rfc7252.html#section-4),
[§7.2](https://www.rfc-editor.org/rfc/rfc7252.html#section-7.2) and
[RFC 6690 §4](https://www.rfc-editor.org/rfc/rfc6690.html#section-4).
Attach role-specific sections to pending cases, including Observe server
§4. Distinguish application choices and resource budgets from RFC MUSTs.
Use the [standards and errata review](standards.md) before assigning grades.

## Findings from challenging the evidence

1. **Sender versus receiver.** Go 3.6.0 produced the ten Block2 failures.
   Four pairs each with and without planned loss, plus two reference cases,
   reduce to one wire symptom. The first response carries M=1. The next
   request ends in 0x1a instead of 0x12 for block 1 at 64 bytes.
   [RFC 7959 §2.4](https://www.rfc-editor.org/rfc/rfc7959.html#section-2.4)
   requires the sender to clear M and the receiver to ignore it.
   The [Go adapter](../../tools/benchmark/peers/go/cmd/common-coap/main.go)
   selects the initial size and delegates GET. The public v3.6.0 module
   matched [go.sum](../../tools/benchmark/peers/go/go.sum). The
   [continuation path](https://github.com/plgd-dev/go-coap/blob/v3.6.0/net/blockwise/blockwise.go#L1336-L1357)
   reuses the received flag in the option encoder. The relay stopped before
   forwarding the bad request. Retain all ten client findings and keep five
   recovery objectives open. No receiving server failed on those traces.
2. **Evidence removal.** In-memory changes to the unpinned candidate
   validator could hide a measured pass or failure as NOT TESTED. It also
   accepted whitespace, a fabricated unsupported claim, BLOCKED and NOT
   IMPLEMENTED on a pending EDHOC pair. The digest protected the archive.
   [check_current.py](check_current.py) now independently reconstructs the
   allowed pending reasons from the frozen case and adapter configuration
   and requires a measured verdict everywhere else. The replay oracle still
   decides PASS or FAIL.
3. **Fictitious loss.** Extra fields could claim a drop in a trace ending
   before the drop. The candidate checker now rejects such observations in
   either role. [Regression controls](test_readiness.py) also check all
   pointers, scope partition, distinct actors and benchmark overlap. The
   first edit of a pinned acquisition dependency correctly failed the
   link replay. The check now lives outside that dependency. Original
   evidence and the acquisition sources remain unchanged.
4. **One campaign can look complete.** The native runner's complete flag
   covers 181 enabled cases, including 59 self-controls. Two independent
   OSCORE state traces and one Observe counter trace have separate replay
   checks. The remaining grades rely on the live oracles. Ten timing entries
   cover three fresh-client GET samples each. Their associated operations
   inherit no performance grade. The manifest retains nine unqualified and
   two fixture-unsupported boundaries, including duplicate POST effects on
   two alternative server fixtures. The [process section](evidence/windows-20261211/release-gaps.md#process-manifest-boundaries)
   gives each reason. X.509, raw public key, literal DTLS and platform
   variants require explicit scope decisions.
5. **Plugtests are integrated.** The [existing suite](EXISTING.md) covers
   all 88 source IDs. Engine assertions group 52 scenarios and omit seven
   DTLS IDs. The App ran 59 scenarios in two mixed directions with coap-rs
   0.28.1 and one self-control. Of 177 directed cells, 138 passed and 39
   skipped (23 Observe, 16 DTLS). Both harnesses defer 29 6LoWPAN IDs.
   The App does not exercise the common 0.29.0 Rust build or the C, Go
   and Python adapters. Passing 20 Engine/block and 94 App test functions
   on da69b49 does not close those gaps. Historical YAML references need
   explicit mapping to final RFCs before a standards claim.
6. **Fault reach matters.** All 20 outage and 20 ACK-loss trials passed.
   Stale Block2 succeeded in 12 of 20. Four Go attempts stopped before
   injection and four coap-rs clients exited early after injection.
   All 60 fresh requests succeeded. Fresh work proves subsequent reachability
   only. The earlier incomplete receipts remain separate.

## Independent check of server behavior

[The receiver experiment](evidence/windows-20261211/release-gaps.md#separate-block2-receiver-experiment)
used the five retained server builds from `five_server` and the candidate
from `udp_features`. Collector 1712206 ran one control and one probe per
build. A fresh process and loopback socket served each arm. Only the M
bit on the second request changed. All 12 complete downloads matched the
fixture. All 96 corresponding response pairs were byte-identical. This
supports receiver tolerance on this resource, including both Coaptic
revisions. The control generated no missing or delayed packets intentionally.
The original Go sender verdicts and five loss objectives are unchanged.

[check_receiver.py](check_receiver.py) binds a [supplement](evidence/windows-20261211/receiver.json)
to the pinned archive in memory as `block2_receiver`. It checks collector
revision, policy, binary and input digests, send schedule, sender-oracle
rejection of the one changed request, immutable payloads, reply identities
and cross-arm byte equality. It rejects 12 altered copies, including a
copied timing series and a late last block. Byte equality across server
restarts describes this capture. Other implementations may legitimately
change ETags. Source port matching happens live. The record contains
synthetic payloads and monotonic durations, with no independent sniffer or
general performance claim. Hashes bind receipts to files and cannot
authenticate the collector.

For a fresh capture use a clean local validation checkout at 1712206,
Windows x64, the original CPython 3.14.4 executable and aiocoap 0.4.16.
Use the artifact directories from [the five-way procedure](COMPARISON.md)
and [matched candidate](SCALE.md). The collector checks the retained
hashes before and after. A rebuild with different bytes needs a new
source-bound configuration. Write outside the checkout. The command
runs loopback only. Later run the second command in the audit checkout.

```text
python -B block2_receiver.py NEW_JSON --capture RUST_DIR NATIVE_DIR CANDIDATE_DIR
python -B check_receiver.py
```

## Benchmark and deployment gaps against the mission

Apply [Coaptic #650](https://github.com/jeffglousher/coaptic/issues/650)
to native CoAP. The historical half-original CPU target is a control.
The [measurement audit](COMPARISON.md), [Rust methodology](METHODOLOGY.md)
and [scaling experiment](SCALE.md) preserve the measurements and limits.

| Criterion | Evidence and remaining decision |
|---|---|
| Fair eligibility | Five unprotected Windows loopback servers, eight scenarios, five rotations, 200 windows and 27,000 verified operations. Six common IDs overlap 30 server cells. No five-way client or directed-pair timing. Bind each workload to service guarantees, response mode, retention, transport, runtime, security, buffers, exchanges and toolchain before selecting the best eligible peer. Preserve differing option costs and preparation. A static directory and generated directory have different implementation costs. |
| Timing first | One request per socket with barriers can mask backlog. Two aiocoap completions crossed a dispatch boundary. The separate 64-window series had eight late finishes. Expand to intended arrivals, offered and achieved rates, below/at/over capacity, saturation, bursts, outage and recovery with deadlines, jitter, late starts, tails, refusals and failures. Keep clock, instrumentation and driver overhead visible. Require adequate sample counts and repeated rotations per workload. |
| CPU | 200 idle and 77 active server samples read zero ticks. The 15.625 ms grid cannot resolve low use. Lengthen windows using predeclared resolution floors. Compare both endpoints separately per verified completion and idle, with same-binary and independent build controls. The matched duplicate UDP experiment on da69b49 changed median server CPU by +0.41% versus 72ef786, range −9.84% to +13.46%. The coap-rs differential is diagnostic. The comparison to the strongest equivalent peer remains open. |
| Workloads and protection | Compare small reads and writes, blockwise uploads and downloads, single and concurrent endpoints with unprotected and established OSCORE. Match setup separately, including eligible EDHOC flows. Selected C/Coaptic timings have incomplete capacity receipts, different response modes across protection profiles and aggregate counters. Preserve losses and inconclusive runs pending a source-matched repeat. |
| Memory | Private bytes and peak working set are overlapping measurements. Match retained bodies, block sizes, concurrent transfers, retransmit, replay and credential state. Attribute static and pool storage, allocator overhead and peaks, futures, stacks, runtime, sockets and process or device overhead once. Verify parity within repeat variability. Eight bytes saved per x64 duplicate slot on da69b49 is a narrower result. |
| Stability | One 30-minute series across five interleaved servers on 09e8357 verified 7,800 reads and 300 intentional abandonments. The first interrupted attempt retained 43 periods. Debug Rust, serial traffic and sampled private growth constrain the result. Repeat the declared soak against current comparable peers under sustained concurrency, secure workloads, cancellation, reconnect, reuse and bursts. Report per-phase progress, drift, failure rate, memory and recovery. |
| Device and network | One physical libcoap ESP32 served the PC over Ethernet. The two trials verified 96 and 72 reads. Three Bluetooth proxies were monitored, with six in-burst probes per device in the second trial. Different sampling and client behavior preclude comparison of those trials. No BLE throughput, directional attribution, installed Coaptic resource profile, device initiation, protected device path or durable-state result follows. Keep the authorized PC as the first LAN leg. A routed path and representative off-site cloud leg remain open. No paid service or public exposure is assumed. |

## Reproduction and remaining review

Run `python -B audit_release.py --require-ready` using the [replay
environment](README.md#replay-the-archived-evidence). Run
`python -B readiness.py` to check only the two derived indexes, or add
`--write` to regenerate them. The CSV pointers resolve against
`results.json`. The display keeps counts, statuses, workload scope and
sources adjacent. No supplemental result silently fills an empty common row.

The strict common source, five-way source and latest Coaptic test builds
differ. The unprepared App lock selection failed before the prepared recheck.
Rehearse a clean build with explicit locks, matched libraries, dependencies,
features, identities, sanitized receipts and no retained-machine assumptions.
Re-run every adopted profile on the current source, including negative cases.
Independently review the changed checkers, eligibility choices, raw evidence
and publication subset. Prior review and local mutation checks cover only
their tested scopes. [Device evidence remains private](DEVICE_REVIEW.md).
Publication approval is separate from engineering readiness.
