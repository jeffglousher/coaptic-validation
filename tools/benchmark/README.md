# Network performance campaigns

Run both peers on native amd64 Linux using the [on-demand Home Assistant app](home_assistant/coaptic_benchmark/DOCS.md).

Independent server and load-generator processes use real sockets. The common
Rust CoAP driver has no library dependencies. It checks status, Token/MID,
Block2 ranges, representation identity and every response byte before counting
a completion. No SUT counters or in-memory exchanges determine performance.

The supplied matrix compares Coaptic, coap-rs, libcoap, plgd/go-coap and aiocoap
servers. A separately labelled coap-lite codec fixture shows a narrower codec
endpoint, not a complete competing server stack. HTTP/3 uses quic-go with a
verified fixture certificate and TLS 1.3. These are pinned candidates, not a
claim that each is its language's fastest library.

For an offline, mode-separated view of widened host/device receipts, use the
[comparison explorer](comparison_report.md). It recomputes complete planned
host cells, keeps failed/missing rounds visible, and separates latency/goodput
from memory, lifecycle and source volume. Busy spin is excluded by default.

Historical rankings and complete cell receipts:
[October 23 Windows comparison](evidence/current-windows-20261023/README.md).
The [October 22 sitrep](evidence/comprehensive-windows-20261022/README.md) retains
the earlier campaign and methodology.

eBPF is included as a separate measured component in the
[ingress cost comparison](evidence/ebpf-ingress-20261024/README.md): the retained
Rust/Aya XDP classifier costs 158/160/170/429 ns median batch averages for its
four fixed frames, versus 28 ns for minimal PASS. It observes and passes every
packet; these kernel test-run values are not authenticated socket CPU/op,
individual-packet latency, throughput or an application speedup. The report
keeps exact historical sources, raw arrays and current integration limits.

## Current SmallDevice quick check

For repeatable Coaptic revision comparisons, use the
[fixed development suite](development_suite.md): eight fixed configurations, authenticated
native loopback/reliability checks and existing core probes. Preparation/build
is separate from the measured warm run. Its short results are development
signals; Linux CPU acceptance and eBPF diagnosis remain separate.

For function attribution, see the [stack profiling tools](stack_profiling.md):
portable offline flame views and a separately scoped Windows capture recipe.
Stack samples remain diagnostic until source, symbols, scope and capture quality
are verified; they do not replace complete-operation performance evidence.

`coaptic-small` binds `resources::SmallDevice::new()` with fixed
`profiles::Constrained` storage: four route slots (one GET route), one Call,
zero deferred rows, one OSCORE association and four request bindings. Blockwise
is disabled; RX and TX each have two 1152-byte slots. The adapter owns 1153 bytes
of receive scratch and the response is one static 32-byte array. The startup
record reports the whole App including its adapter; the adapter and scratch are
nested components, not additional App allocations. The runner checks an
independent 14 KiB owner-size ceiling; this is not a measured process/stack peak.
The host executable still uses allocation for process setup and competitor
runtimes. Core pools in this fixture are fixed.

With the existing matched-OSCORE Python environment and compatible Cargo lane:

```sh
python tools/benchmark/development_suite.py prepare --build-lane coaptic-core-reusable --expected-core FULL_CORE_SHA --output NEW_PREPARED_DIRECTORY
python tools/benchmark/small_device_quick.py --prepared NEW_PREPARED_DIRECTORY --output quick-check.json
```

Use `.exe` on Windows. Commit source before running: the receipt records clean
core and companion revisions, binary/driver hashes and raw complete-operation
latencies. Each of six cells performs 20 warmups and 200 measured 32-byte GET/CON
operations at concurrency one. SmallDevice and aiocoap run unprotected and
volatile OSCORE; the same native binary supplies unprotected coap-rs and the
narrower coap-lite codec endpoint. The existing independent Python driver is used
for every cell. OSCORE keys are temporary process-only fixtures, never enrolled
credentials. No device, grant or persistent journal is used.

This is one short host sample, not a saturation, stability or best-tuned library
ranking. Coaptic spins one socket thread, coap-rs uses two Tokio workers and
aiocoap uses its installed asyncio loop. Latency includes Python/GIL, independent
authentication and byte verification. CPU counters are quantized; resource
windows include warmup and setup beyond the timed operations, and process RSS
includes runtimes/dependencies. Kernel buffers and stack initialization peaks are
not inferred from the inline App size. A failed cell is retained and stops the
sample rather than widening pools or silently dropping operations.

## Prepare explicitly

Setup and compilation are outside timing. Start from clean sources and run
one native build at a time under the registered lane where applicable.
The native lock helper selects the matching Syn/AES graph and restores the
canonical lock on exit. A historical lock alone cannot replace a missing
Tokio adapter in an older checkout. Keep that core paired with its driver. Use Python 3.10+, the repository's
Rust toolchain, Go 1.26.2+, and CMake 3.20+ with a C compiler. Go dependencies and
the isolated Rust benchmark workspace have committed lockfiles; none enter
the production Coaptic dependency graph. Go 1.26.0/1.26.1 have a known Windows
network-I/O runtime regression; use a patched toolchain, as required by go.mod
([upstream fix](https://github.com/golang/go/issues/78041)).

```sh
python -m venv target/benchmark-venv
target/benchmark-venv/bin/python -m pip install aiocoap==0.4.17 psutil==7.0.0
git init target/benchmark-libcoap-source
git -C target/benchmark-libcoap-source fetch --depth 1 https://github.com/obgm/libcoap.git 851533c3cf63d16984d370ce39d586ecb3694971
git -C target/benchmark-libcoap-source checkout --detach FETCH_HEAD
target/benchmark-venv/bin/python tools/benchmark/prepare.py --libcoap-source target/benchmark-libcoap-source --output target/benchmark-manifest.json
```

On Windows use `Scripts/python.exe`; pass `--go` and `--cmake` executable paths
if needed. `--peers coaptic,coap-rs` builds a smaller comparison. Preparation
fails for missing selected dependencies; it does not turn them into passes.
Unix supports an explicitly installed `uvloop==0.22.1` with `--uvloop`; Windows
results identify their asyncio event loop. Record and review the manifest's
runtime tuning before a campaign. A manifest is trusted local executable
configuration: command fields are argv arrays, never shell strings.

## Matched protected CoAP

Comparative qualification requires reviewed tuning for every selected peer,
matched security/protocol semantics and explicit CPU and memory budgets. The
supplied fixtures are preliminary configurations, not evidence that every
candidate uses its fastest configuration. Coaptic-only diagnostics and changes
to driver scheduling cannot establish a cross-library advantage. Record client
and server CPU, memory snapshots, complete-operation latency/tails and verified
goodput; retain setup and allocator/kernel accounting limitations. The sampler
tracks a bounded process tree, including Windows Python launchers and children.
Summed RSS can include shared pages; per-process lifetime peaks are retained
individually and are never summed into an invented simultaneous tree peak.

Install `tools/benchmark/protected/requirements.txt` in the benchmark environment.
Pass `--matched-oscore` to preparation to add Coaptic, aiocoap and a
security-enabled libcoap native OSCORE endpoint alongside unprotected controls. This matrix uses one external Python UDP
driver for both security profiles, with independent aiocoap cryptography:

The driver validates fixture bytes with a bounded immutable periodic window
(66,013 bytes) and native byte comparison. Every received payload byte remains
checked. Driver revisions change measured client overhead: compare runs with
the same driver revision and never attribute that change to the server library.

```sh
python -m pip install -r tools/benchmark/protected/requirements.txt
python tools/benchmark/prepare.py --matched-oscore --peers coaptic,coap-rs,coap-lite-codec,aiocoap --output target/matched-oscore-manifest.json
python tools/benchmark/campaign.py plan --manifest target/matched-oscore-manifest.json --output target/matched-oscore --windows 10 --seed 20261013
python tools/benchmark/campaign.py run --campaign target/matched-oscore --window 0
python tools/benchmark/campaign.py analyze --campaign target/matched-oscore --reference coaptic --output target/matched-unprotected-report.json
python tools/benchmark/campaign.py analyze --campaign target/matched-oscore --reference coaptic-oscore --output target/matched-oscore-report.json
```

Run every scheduled window with the declared session gap. Small and blockwise
smokes cover each security stratum. OSCORE uses RFC 8613 AES-CCM-16-64-128 and
HKDF-SHA-256, fresh secret/salt per cell, and disjoint readiness and measured
sender sequence ranges. Test credentials are confined to a temporary directory
and removed after the server exits; they are not retained in reports. This is
process-lifetime benchmarking, without enrollment, durable counters or crash
recovery. The fixtures and driver accept only IPv4 loopback.

### Native complete-operation diagnostic

The bench-native-client executable uses the Coaptic client against the loopback
fixture. It times sending through complete-response assembly and exact status,
format, ETag and body verification; OSCORE authentication is included. It
reserves bounded storage before timing and enforces an aggregate requested heap
quota. Results separate core heap quota, App inline state (including UDP scratch),
verification buffers and timing storage. Allocator overhead, stack peaks and
kernel socket memory require separate accounting.

~~~sh
python tools/benchmark/native_lock.py build --release -p bench-rust-server --target-dir target/benchmark-native
python tools/benchmark/native_diagnostic.py --server target/benchmark-native/release/bench-rust-server --client target/benchmark-native/release/bench-native-client --policy spin --security oscore --output native-cost.json
~~~

Substitute an existing compatible target in the build and binary paths; add .exe
on Windows. Reuse that target for subsequent runs.
The runner generates fresh pairwise credentials per process and retains CPU/RSS
samples outside operation clocks through the gated interface. CPU counters are
quantized; resource windows include control overhead and peak RSS covers process
lifetime. The spin policy consumes CPU while awaiting replies. The sleep1 policy
intentionally inserts a 1 ms per-poll delay to diagnose scheduling costs; it is
a diagnostic control. On Linux, `--policy readable` is available for paced runs
with one outstanding CON and one socket. The verifier waits for socket
readability until the earlier of the App's next poll opportunity and the
operation deadline. It keeps the same verifier, UDP adapter, and warmup policy.
Use `spin` to retain the original active polling behavior. The client reports
readability waits and timeouts separately from late pacing periods. This
diagnostic uses Coaptic at
both ends, has one outstanding operation, and does not replace the independent
matched driver, interoperability checks, durable-recovery qualification or
comparative campaigns.

The OSCORE servers use a 32-entry replay window. One shared driver identity
serializes sequence reservation through UDP dispatch, preventing local sender
thread scheduling from manufacturing wider reordering before packets enter
the network. This preserves independent outstanding exchanges per worker.
Preparation requires the pinned resource sampler and hashes its dependency tree.

Completions require authenticated responses bound to their request, successful
status, Content-Format, stable ETag, valid Block2 ranges and every expected byte.
Unprotected application responses fail the protected driver. Authentication,
byte validation, Python scheduling and GIL contention are included in latency
and wall time. These results describe the matched closed-loop configuration;
they do not establish server saturation or compare directly with timings from
the native Rust driver. Keep the native driver for a separate unprotected campaign
and for matched historical regression measurements.

The manifest records unsupported selected combinations. coap-rs, coap-lite and
go-coap have no OSCORE path in this harness. HTTP/3 TLS remains a separate
protocol. Preparation records library/suite revisions, cleanliness, lockfile,
crypto versions and dependency hashes.

### DTLS and native libcoap protection

For libcoap, supply `--libcoap-security --libcoap-dtls-backend mbedtls` and
`--libcoap-crypto-prefix PATH_TO_INSTALLED_BACKEND` (or another supported backend).
Preparation probes the built executable for both OSCORE and DTLS; a requested
capability that was not built is an error. The crypto provider is a separate
pinned build input and belongs in the measurement receipt.

`--dtls` adds a separate common Go wire-driver stratum: native go-coap and
libcoap DTLS endpoints, plus test-only Coaptic and coap-rs adapters around the
existing qualified webrtc-dtls backend. These adapters do not add DTLS to the
Coaptic core endpoint contract. Sessions negotiate DTLS 1.2 PSK with
TLS_PSK_WITH_AES_128_CCM_8; fresh test keys and setup handshakes precede timing.
The driver authenticates and checks complete representations. Coaptic uses one
App per session, bounded at 128 sessions, so its aggregate pool ownership differs
from the shared UDP App. The manifest states these runtime differences.

Keep native Rust UDP, Python UDP/OSCORE, Go DTLS and HTTP/3 drivers separate.
Across these strata, client overhead, context ownership and runtime behavior
differ; subtracting their timings does not isolate cryptographic cost. aiocoap
and the codec fixture have no DTLS endpoint in the selected Windows build.

[Socket traces and offline grading](packet-trace.md) run separately from timing.
They retain actual UDP payloads in PCAP DLT_USER0, with direction and integrity
metadata. OSCORE grading independently authenticates and reconstructs complete
representations; DTLS grading checks record framing only without session keys.
This is socket-boundary evidence, not kernel or NIC capture.

## Cheap check

With prepared executables, this checks four small requests per peer plus one
untimed warmup and external readiness, one CoAP blockwise representation and
one cold HTTP/3 request when those profiles are present. HTTP/3 is actually exercised. Build time
is not included and this data cannot establish a performance win.

```sh
python tools/benchmark/campaign.py plan --manifest target/benchmark-manifest.json --output target/benchmark-smoke --windows 1 --smoke
python tools/benchmark/campaign.py run --campaign target/benchmark-smoke --window 0
python tools/benchmark/campaign.py analyze --campaign target/benchmark-smoke --output target/benchmark-smoke-report.json
```

Use a new output directory after changing a binary, dependency or profile.
Retained invalid clock samples are failures, not rounded-up timings. Windows
HTTP/3 uses QueryPerformanceCounter because Go's default Windows monotonic
clock can produce zero-duration sub-millisecond requests.

## Repetitions over time

```sh
python tools/benchmark/campaign.py plan --manifest target/benchmark-manifest.json --output target/benchmark-candidate --windows 12 --seed 20261005
python tools/benchmark/campaign.py run --campaign target/benchmark-candidate --window 0
python tools/benchmark/campaign.py run --campaign target/benchmark-candidate --window 1
python tools/benchmark/campaign.py analyze --campaign target/benchmark-candidate --reference coaptic --output target/benchmark-candidate-report.json
```

Run the second command later, through the scheduler or manually. No scheduler is
installed implicitly. The manifest declares a minimum gap (60 seconds by
default); a not-yet-due session refuses immediately instead of sleeping. Use
longer intervals for independently sampled usage periods. Rotation balances
candidate positions; randomized initial order and rotated case order reduce
fixed-order bias. Each session executes its full comparison block.

Each cell is saved exclusively and synchronously. Resume reruns only missing
cells, retains failed cells and refuses to overwrite complete sessions. Plans
hash the runner, executables, scripts and Python dependency trees; aggregation checks the
plan and every retained cell. Binaries changing in place need a new campaign.
Record actual intervals, host configuration and pre/post OS resource metadata;
the suite retains noisy observations rather than selecting the fastest subset.
An OS lock refuses overlapping runs within a campaign. Resumed blocks retain
their earliest cell timestamp and are descriptive only: pairing measurements
from different invocations cannot qualify for inference. Runtime tuning variables
are recorded and enforced; changing them requires a new manifest and campaign.
Driver and server output is continuously capped. Custom commands are trusted
and must not spawn descendants; this runner is not a process sandbox.

## Interpret accurately

- Workloads are complete GET representations at 64, 1024 and 65,536 bytes,
  concurrency 1/4/16, CoAP CON/NON, and HTTP/3 reused/cold connections. Setup,
  readiness and warmup are excluded from steady-state wall time. Cold HTTP/3
  includes connection and TLS setup. Per-request latency includes byte checking.
  CoAP uses one outstanding request per endpoint without retransmission. This
  is a loss-free service workload; impairment requires a separate reliable driver.
  MID capacity rotates endpoints between complete representations and retains
  old sockets to prevent port reuse. Rotation is included in wall time, reported
  explicitly, and bounded to 1024 reserved endpoints; larger workloads refuse.
- Goodput counts completed payload bytes divided by whole measured wall time.
  Failures remain in attempt counts and consumed wall time. Per-session latency
  quantiles describe successful requests; failures and sparse tail samples are
  reported alongside them. Wire bytes are not payload bytes and are not inferred.
- Each independently scheduled session has equal statistical weight. Ratios use
  paired session rates and a seeded bootstrap, not pooled request samples. Fewer
  than five valid paired sessions produce no interval. Any invalid session or
  request/warmup failure prevents comparison eligibility. No automatic winner
  is declared. Excluded reference pairs are counted and also prevent eligibility.
  Adjacent sessions and systematic environmental bias can still
  invalidate inference; inspect timestamps and noise metadata.
- HTTP/3 TLS and unprotected CoAP remain separate strata. Their client drivers and
  security costs differ. Native client-library performance is not measured by a
  common-driver server comparison. Codec-only fixtures are explicitly narrower.
- Closed-loop concurrency measures delivered goodput and observed RTT, not
  offered-load capacity or coordinated-omission-corrected tail latency. Driver
  saturation, CPU/affinity, remote hosts and rate-controlled workloads require
  separate evidence before attributing a plateau to the server. Security,
  Observe, mutation durability, impairment and embedded cases are independent
  workload extensions, not implied by these GET results.

Focused runner checks:

```sh
python -m unittest discover -s tools/benchmark -p 'test_*.py'
python tools/benchmark/native_lock.py test -p bench-load
```

## Diagnostic stage timing

`bench-core` uses `std::hint::black_box` at the poll/input/output boundary and
checks every complete response outside the clock. Its 4096 raw empty-clock
samples are retained separately and never subtracted. This socket-free diagnostic
is independent of the network comparison; manual clock boundaries and optimizer
barriers serve the same anti-elision purpose needed here without adding Criterion.
A barrier is best-effort compiler guidance, not a security or constant-time promise.

The separate `bench-profile` package enables Coaptic's `diagnostics` feature.
Its in-process mode measures each `App::poll`; socket mode additionally separates
active, idle and failed polls/receives, complete sends and failed sends. A short
or overlong send counts as failed. Existing aggregate records are retained, with
an additional `coaptic-profile-timing/1` JSON record after the run.
An active poll succeeds and receives a new datagram; an idle poll succeeds without
a new datagram and can still process timers or retained protocol work. A failed
poll returns an error regardless of whether it received a datagram.

Each distribution has a sample count, total and maximum nanoseconds, 21 fixed
bins, and an overflow count above the final bound. Reported bin upper bounds are
inclusive: the first bin includes zero, and subsequent bins exclude the previous
bound. Overflow samples retain their full value in the maximum and total. A
`counter_saturated` flag means the counters cannot represent exact accounting.
These bins bound a tail's location; they do not supply exact latency quantiles.
Recording uses fixed storage without per-sample allocation or logging.

Socket receive timing starts at the transport call, excluding earlier kernel
queue residence. A complete send means the local transport accepted every byte;
it does not establish remote receipt or delivery. Nested transport timings are
included in poll timing, so distributions must not be added together. The
in-process probe excludes kernel I/O and response validation from its poll clock.
Instrumentation, allocator accounting and histogram updates perturb this
diagnostic workload; keep it separate from diagnostics-disabled comparison runs
and from MCU or physical end-to-end latency claims.

```sh
python tools/benchmark/native_lock.py test -p bench-profile
```

Architecture and further workload decisions are tracked in
[#340](https://github.com/jeffglousher/coaptic/issues/340); delivery is
[#341](https://github.com/jeffglousher/coaptic/issues/341). Existing interop,
plugtest and device qualification retain their own acceptance and reports.

## Matched offered-rate UDP peer measurements

The independent `protected/load.py` driver accepts an optional
`--rate OPERATIONS_PER_SECOND`. Append the flag and a fixed value to its
driver command in the benchmark manifest. The value is the aggregate
complete-operation start rate across workers. An absolute monotonic schedule
assigns slots across endpoints. Each worker keeps one outstanding datagram
and verifies every fragment and the complete body. The driver counts starts
at least one period late and reports maximum start lateness. It accounts for
every scheduled operation, including late starts. A paced comparison must
check these fields alongside completion rate and latency.

Bootstrap and warmup precede pacing. Latency starts after pacing and includes
the independent client's exchanges and verification. Use the same driver,
payloads, protection, worker count and offered rate across peers. Closed-loop
behavior and report fields retain their existing defaults when the option
is omitted.

Add `--group-starts` to a paced CON driver command to give all workers
the same absolute slot. The aggregate offered rate is unchanged, so four
workers at 50 operations/s share each 80 ms slot. Select an operation
count divisible by the worker count. The driver reports successful
operations per worker and counts groups in which every worker's verified
I/O interval has a common intersection. These intervals run from the
first send return through the last verified datagram's receive return.
A missed period in group mode means at least one full group period late.
The same option supports the campaign's one-operation C1 readiness check.

Group mode reports client process CPU time and measured wire counts by
worker, including empty ACKs, piggybacked replies and separate replies.
Counts exclude bootstrap and warmup. Use them to check matching response
shape before attributing complete-operation differences to the server.

## CPU cost and paced native operations

The manual Linux runner selects the committed native lock from each core
manifest. The original #650 source uses AES 0.9.3 with Syn 2. Current
sources use the canonical AES 0.9.4 lock or its Syn 3 variant. The runner
validates each alternate against the canonical bytes, builds with
--locked, restores the canonical file, and records the selected digests.
Clean CPU comparisons can run with perf disabled and without privileged
profiling checks.

`native_diagnostic.py` measures Coaptic at both ends, including established
OSCORE. It is separate from the independent comparator campaign. Select
`--server-kind coaptic-reusable|coaptic-mio|coaptic-ready|coaptic-async|coaptic-blocking|coaptic-staged-mio`,
`--rate OPS_PER_SEC`
and `--cpu-gated` for matched-load process CPU windows. The readiness fixtures
now accept the same ephemeral OSCORE credentials and wait for App protocol
opportunities rather than a fixed millisecond tick. They have static handlers;
generic application signals, pin release and checkpoint recovery need their
own event-loop wake/retry integration.

`coaptic-blocking` is an explicit synchronous host experiment. It waits for a
packet in reusable 2049-byte scratch before sampling a fresh App poll timestamp.
It retains at most one transport packet there, separate from the Engine RX pool;
RX refusal preserves that staged owner. It adds no second payload buffer.
Retained/local/due work takes precedence over a receive wait. A cached positive
read timeout avoids repeated timeout configuration at a steady allowance.
Requested read waits are at most 5 ms and writes use a 1 ms timeout; OS rounding
and scheduling make these soft bounds. A close-deadline sleep fallback can delay
ingress. Bounded write waiting changes the congestion policy from immediate
WouldBlock and provides no async cancellation or absolute send-deadline promise.
This static fixture has no external application wake source.

Its `coaptic-native-blocking-resources/1` startup ledger reports metadata
(at most 64 bytes), staging capacity one, scratch, adapter and App layouts.
Metadata and scratch are inside the adapter inside App; do not add nested owners. Pool/body heap, main and
polling stacks, allocator and kernel costs remain separate and unknown. The
runner validates the complete ledger before timing, including zero warmup.
Finite correctness checks establish no CPU gain. Select the mode explicitly;
default adapters and the `all` selection are unchanged.

The server unit tests opt into fixed, saturating transport call counters with
`python tools/benchmark/native_lock.py test --release -p bench-rust-server --bin bench-rust-server finite_ -- --nocapture`.
They reuse the four-operation proof per security mode for ready/staged drivers,
plus two idle turns. Counts exclude setup and compile out of ordinary binaries.
They count logical calls, including cancelled readiness waits; Tokio can return
WouldBlock from cached readiness without a receive syscall. The 64-turn and
checked one-second proof limits do not establish CPU cost, cause or gain.

The [source-matched Linux control](https://github.com/jeffglousher/coaptic-validation/actions/runs/39843237773)
compares ready/blocking at core `120a622`, companion `d4f585a`, C1 CON and
4,000 operations/s. All 32 clean windows qualify. Server CPU/op fell
17.61%/26.30% for unprotected 64/1024-byte responses and 23.75%/30.89% with
OSCORE. All pooled latency guards passed, though the unprotected 64-byte median
increased 1.8435 microseconds against a +2 allowance. This is a host scheduling
control with a different synchronous congestion policy, not isolated core work
or completion of either broader 50% target. The earlier 11,900/s pacing failures
remain retained. Its profiles are too sparse to rank functions.

`coaptic-async` is an explicit application scheduling experiment using native
`App::wait_async` then freshly timed `progress_async`, with a yield after at most
32 progress passes. It uses the same current-thread Tokio runtime, App capacities,
2049-byte receive scratch, oversize guard and one accepted-packet copy as the
readiness fixture. It adds no packet queue or spawned task. The diagnostic retains
its one startup ledger as `server_resources`, using schema
`coaptic-native-server-resources/2`: scratch is inside the adapter, which is inside
App. The separate `loop_future_borrowing_app_bytes` future borrows App; both belong
to the complete outer setup future. The record reports component layouts, not that
complete outer layout. Do not sum nested owners or treat the child future as owning
App. Core heap, response body, complete outer setup future, Tokio allocations,
thread and polling stacks, allocator and kernel costs are excluded and unknown.
The parser rejects the old owned-App schema and field. No Linux CPU gain or core
processing improvement is established by a finite correctness run. Same-core
adapter A/B selection belongs to the separate Linux runner; the default fixtures
and C1 CON behavior remain.
The initial [same-core C1 comparison](https://github.com/jeffglousher/coaptic-validation/actions/runs/39807483103)
used more server CPU and failed its median-latency guard in every stratum. Native
async remains an explicit diagnostic option; the default adapters are unchanged.

The CPU handshake pauses after warmup and before report formatting. User and
process-accounted kernel CPU are divided by verified complete operations;
client costs remain separate. Snapshot/IPC boundary costs and OS quantization
remain. Machine-wide interrupts and unrelated kernel work are not attributed.
On Windows, add `--windows-process-cycles` to a `--cpu-gated` run to retain
`QueryProcessCycleTime` snapshots for the server and client. Each snapshot reads
cycles before the existing time and memory samples. The report gives cycle
deltas per verified completion alongside OS CPU time. Cycles depend on the
processor and operating conditions. Keep the readings in cycles and use them
as a separate diagnostic signal. Compare like configurations and keep the time
and cycle results even when they differ.

Pacing uses absolute operation-start deadlines with one outstanding Call by default;
late starts catch up without dropping operations. Every latency is retained,
and lateness, failed/unattempted operations and achieved rate remain visible.

Defaults are **C1 CON**. Optional `--concurrency 2..4 --message-type non` selects
explicit concurrent NON cohorts; concurrent CON is refused at preflight for the
endpoint's NSTART=1. One App/context/sender sequence owns all Calls; a fixed
four-slot pending array and startup-sized RX body pool bound concurrency. Body
verification still reuses one output buffer. C1 NON and each concurrent NON
cohort stay separate from C1 CON in the [Linux runner](linux_cpu.md), which
retains the same baseline client for both core sources. Failures stop admission
and cancel pending Calls locally; unverified in-flight work counts as failed.
`peak_pending` reports observed overlap; a configured C4 limit with peak1
does not qualify concurrent execution.

```sh
python tools/benchmark/native_diagnostic.py --server SERVER --client CLIENT --output NEW.json --bytes 64 --operations 10000 --warmup 32 --timeout-ms 1000 --policy spin --security oscore --server-kind coaptic-mio --rate 2000 --cpu-gated
```

### Find late replies in a paced run

Use the original file digest retained at capture and the scheduled workload.
For the example above, replay the completed window offline with

```sh
python tools/benchmark/deadline_trace.py NEW.json --sha256 RECEIPT_DIGEST \
  --rate 2000 --operations 10000 --output trace.json
```

For synchronized groups, also pass the planned `--group-width` (2, 3 or 4).
Leave it at 1 for individually paced requests, including concurrent ones.
The trace uses the client's integer pacing periods. A group is due at its
first slot and reaches its deadline at the next group's scheduled start.
These pacing deadlines are separate from the operation timeout.

- `late_at_dispatch` counts calls whose start delay already reached the deadline.
- `late_after_dispatch` counts the other late replies. Their start delay plus
  service time reached the deadline. Each late reply counts once.
- `samples` uses zero-based dispatch order and retains the completion index.
  `runs` lists contiguous late dispatch indices with separate maxima for
  start delay, service and total latency. Maxima can come from different
  calls. `next_on_time` is the following dispatch index or null if the run
  reaches the end of the window. It says nothing about sustained recovery.

The reader requires paired samples and a successful native diagnostic.
Preserve failed and partial receipts separately. A trace describes when
deadlines were crossed. It cannot identify a cause, verify a binary or
replace the campaign's eligibility and comparison checks.

### Native measurement limits

The native client retains at most 60,000 latency samples (480,000 bytes), with
a conservative 60,000 outbound-datagram budget per
fresh socket including warmup. Preflight counts at least `ceil(bytes/1024)`
datagrams per operation; retries consume the runtime budget too. This avoids
scheduling into the core's existing safe Message ID lifetime refusal.
Paced schedules cannot exceed 120 seconds. Wrapper control phases have an
explicit `--phase-timeout-seconds` deadline (default 300, maximum 3600). An
external timeout invalidates the observation; activity without a returned
report is unknown. Partial native failure reports are retained and refused
as successful CPU evidence.

Readiness saves idle CPU but can add wakeup latency. Neither this driver nor
the small socket-free poll probe establishes a universal throughput gain,
minimum memory requirement or completion of the 50% target under core #650.

Use the [manual Linux runner](linux_cpu.md) for rotated source-matched CPU
windows and separate bounded `perf` captures. The [initial Windows results](evidence/cpu-cost-windows-20261022)
retain the measured scheduling tradeoff and the unfinished acceptance target.

Before releasing a profiled workload, the recorder starts disabled and must
acknowledge its enable command. The runner disables it after completion, before
report formatting. Bounded control refusal never falls back to an unsynchronized
capture. An ACK establishes command processing, not representative sampling.

`perf_sampling_probe.py --output NEW_DIRECTORY` checks sampling separately from
network performance. The manual `perf-sampling-probe.yml` workflow runs four
serial controls: cpu-clock/task-clock, each with continuous and short-burst work.
Each targets 0.5 seconds of process CPU with a five-second wall limit and 10,000
work-block ceiling. It sends no datagrams and builds no Rust. Scalar receipts,
raw captures, sample counts, unknowns and loss/throttle observations are retained
within 64 MiB. Compare sampling density; do not infer function or stage shares
from these controls. Details and limits are in the [Linux guide](linux_cpu.md).

## Stateful entropy footprint diagnostic

The [source-bound entropy report](evidence/stateful-entropy-20261010.json) compares
pre-entropy core `9a74f23` with `05fd33d` (merged unchanged as `beef47d`). Matching
fixed and allocated App types grow by eight inline bytes on the measured
64-bit Windows target; pool allocation requests and logical work are unchanged.
Independent `std`/`alloc` modes were measured with OSCORE disabled. Inline type
sizes exclude heap pool contents, external driver state and stack peaks. The
three-operation instrumented timings do not establish throughput changes.

To repeat this narrow recipe, prepare two clean checkouts of suite
`fa0db679aae244ecf96dfe3122cdddf94ffbb1ac`, each with its clean core checkout at
`coaptic/`: baseline `9a74f2362040fde40d3b869229b4abf9c319bd35` and candidate
`05fd33d6d24888443a4130e83a6c9b5ec7e90c32`. The report retains compiler and lock
hashes. Use that compiler for an identical layout comparison; another target
or compiler produces a separately qualified observation.

```sh
python tools/benchmark/entropy_footprint.py --baseline-suite BASELINE_SUITE --candidate-suite CANDIDATE_SUITE --output NEW_EVIDENCE_DIRECTORY --build-root BUILD_DIRECTORY
```

The runner refuses dirty/wrong revisions or ambiguous compiler artifacts,
separates Cargo targets by source revision, records every command and retains
failed logs. It compiles the retained exact size probe and the explicit entropy
layout probe, then runs the unchanged profiler for only 64-byte and 64-KiB
complete bodies. It does not run a benchmark campaign or the full test suite.


Explicit coaptic-staged-mio combines direct Mio readiness with one staged receive
in the sole 2049-byte scratch, beyond the unchanged four Engine RX slots. Actual
empty probes skip App maintenance; other receive errors stay App handled, and
sends retain immediate refusal/short-send handling. Fresh App eligibility and a
thread yield every 32 total turns bound the control checkpoint; production has
no finite horizon. Its schema-2 startup ledger reports nested Stage/adapter/App
and separate Driver inline sizes; runtime allocations and whole RAM remain
unknown. See [the control description](linux_cpu.md#explicit-staged-mio-control);
this mode is unmeasured and leaves existing defaults and all unchanged.

## Completed host and ESP32 speed investigation

The [portable November speed evidence](evidence/esp-libcoap-speed-20261109/README.md)
retains the seven-implementation host refresh, eight rejected complete-App CPU
cohorts and both closed ESP32-S3 Wi-Fi screens. Its offline verifier reproduces
aggregate ratios, all 28-cell CPU bounds and Wi-Fi promotion failures from exact
process sums/counts and complete whitelisted latency vectors. Source patches,
fixture hashes, frozen limits and explicit privacy/rebuild limitations are included;
no candidate is adopted and no new faster-than-libcoap goal completion is claimed.


## Exact-H comparison and ESP local wake handling

The [fresh host, startup and Wi-Fi evidence](evidence/esp-idle-observe-20261109/README.md)
retains all 403,200 host operations, 1,152 Wi-Fi performance reads and 96 separate
startup qualification reads. Both host gates pass and both H device profile gates
fail; all observations, memory tradeoffs and boot variation remain. The runtime
wake-handling code delivered alongside these records matches the measured 32f8
production source, with a separate future-deadline regression. Its source checks
do not claim an isolated complete-App CPU gain or adoption of the failed H profiles.

### Verify the same acknowledgement exchange against libcoap

Run `python compare_ack.py --coaptic PATH_TO_BENCH_RUST_SERVER --libcoap PATH_TO_BENCH_LIBCOAP`
from this directory with the protected driver requirements installed. The check verifies 64-byte
and four-block reads against both native binaries. Unprotected requests use a piggybacked
response. Established OSCORE requests use an empty request ACK, separate CON response and
empty response ACK on both servers. An additional Coaptic run uses its default piggybacked
response. Each measured block must exhibit the requested order on loopback. The driver
authenticates the response and checks its representation before acknowledging a separate CON.
The JSON reports both directions and excludes readiness, bootstrap and warmup traffic.
Use these as wire qualification before CPU timing; the independent Python driver has its
own runtime and verification costs.

Add `--unprotected-handler` to verify four-datagram unprotected reads on both
peers. This also checks libcoap's piggybacked response through the same block
handler. In this opt-in fixture, libcoap selects each requested byte range with
`coap_write_block_b_opt` and `coap_add_block_b_data`. Its async resource API
sends the empty ACK and tracks the separate CON. Stock libcoap's large-response
API serves later blocks from its own cache before the handler runs. The handler
control borrows the immutable application body on every GET and copies only
the selected range into the libcoap PDU. It chooses Classic Block2 above
1024 bytes. The stock rows retain their automatic large-transfer state.
Libcoap owns the async allocation and retransmission queue in the separate
control. Neither C mode models Coaptic's bounded body pool. The loss check withholds the final block's ACK,
compares the retransmitted PDU byte for byte, verifies an out-of-range refusal
and fetches every block again on the same endpoint.

For native timing use `--server-kind libcoap-handler --security unprotected`
and select `--expect-exchange separate-con` or `--expect-exchange piggyback`.
Use `--server-kind libcoap` for the stock handler. Both application-managed
rows send the same ETag, Content-Format and Size2 as the stock 4 KiB fixture.

For profiler-off CPU measurements, run `native_diagnostic.py` with the same
server binaries and `bench-native-client`. Select `--server-kind coaptic-async`
or `--server-kind libcoap`, `--expect-exchange separate-con` for matched OSCORE
or `--expect-exchange piggyback` for matched unprotected traffic, and
`--cpu-gated`. The native driver establishes its own context before warmup and
compares every byte and the fixture ETag. The timed rows also require the exact
datagram total in each direction. These checks cover the qualified sizes of 64
and 4096 bytes, one CON reader and 1024-byte negotiated blocks for the large
fixture. `--rate 800` selects paced reads. Omit the rate for closed-loop capacity.
