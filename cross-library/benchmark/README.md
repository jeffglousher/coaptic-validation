# CoAP cross-library benchmark

For the current private comparison, follow [the combined record procedure](EXISTING.md#inspect-the-combined-record).
It includes the [clean host rebuild](FRESH-HOST.md), [server inputs](ORIGIN.md),
[client response checks](LOCATION.md), [timing controls](PACED.md) and
[standards review](standards.md). See [status](STATUS.md) for unresolved
coverage. **Review links** lists unlinked source text by section.
**Published combined request** shows the reference framing check separately
from live EDHOC results. The **Attempts** section joins scheduled host cases to their
individual receipts and keeps interrupted, repeated and supplemental
trials separate. [Server and client lifetime profiles](EXISTING.md#inspect-the-historical-lifetime-profiles)
retain both interrupted and overlapping runs with individual timing and
process samples. The [retry timing control](RETRY-PHASE.md) compares
three dispatch offsets on all five archived client images. The
[native timing tables](ROTATIONS.md) show per-window latency distributions,
both process counters and the repeated-server control. [Concurrent reads](GROUPS.md)
keeps the original timing bounds separate from paired observations.
[Earlier serial](EARLY-SERIAL.md) separates 96 historical windows from the wire controls.
[Server wait](WAIT.md) examines the earlier debug adapter control.
[Driver inputs](WAIT.md#historical-driver-inputs) links each recorded input to Git.
[State and
extended tokens](BOUNDARIES.md) separates wire responses from client
outcomes and authenticated readbacks. The archived December 11 links below retain their
original populations.

[Read the five-library table and repeat CoAP#4](FIVE-LIBRARIES.md).

[Compare protocol and cost on the same five builds](evidence/windows-20261211/extended/SAME-BUILDS.md) · [Open the combined interactive matrix](evidence/windows-20261211/extended/index.html) · [protocol trials](evidence/windows-20261211/extended/PROGRESS.md) · [server workloads](evidence/windows-20261211/extended/SERVERS.md) and [Block2 timing](evidence/windows-20261211/extended/TIMING.md) · [procedure and audit](BATCH.md).

[Compare the five servers with the same two native clients](evidence/windows-20261211/extended/FIVE-NATIVE.md)
or read the [five-server procedure](FIVE-NATIVE.md). Open **Shared GETs**
in the offline matrix for each timing and CPU sample.
The [single-client 64 B diagnostic](evidence/windows-20261211/extended/NATIVE-PATH.md)
compares async, Mio and stock libcoap at 200/s. See the
[400/s repeat](evidence/windows-20261211/extended/NATIVE-RATE.md) and
[separate controls](NATIVE-PATH.md).

The earlier [two-client measurements](evidence/windows-20261211/extended/TWO-PEER.md)
show each process on Windows loopback and link to the
[frozen procedure](TWO-PEER.md). Open **Two clients** in the combined matrix
for per-window timing, CPU resolution and direct evidence.

The December common run below is the immutable starting population. The combined view retains it and adds separately pinned role and pair evidence, including the timed-out prefix and identical-binary controls.

[Read the readiness audit](READINESS.md) or [inspect all open cases and benchmark coverage](evidence/windows-20261211/release-gaps.md).

[Open the cross-library comparison](evidence/windows-20261211/comparison.html) or read the [fairness audit and reproduction steps](COMPARISON.md).

Use this suite to compare CoAP implementations against the same test cases,
including Coaptic in the client and server roles. The benchmark measures a
host-based unicast UDP profile. It records evidence by case, version, role and
adapter configuration.

## Run the original CoAP tests

[Existing tests and Plugtest instructions](EXISTING.md) cover the Engine,
App, block sweep, host features, peers, adapters, timing controls and regression
oracles. The normal release replay verifies their archived outcomes. Use
`audit_release.py --live-existing PREPARED_REPORT NEW_OUTPUT` to run them
again from prepared sources and write both comparison views to a new directory.
The quick `benchmark.py` command by itself runs only the common cases.

## Replay the archived evidence

From cross-library/benchmark in a clean checkout, activate a fresh virtual
environment. The rehearsal used CPython 3.14.4 on Windows x64.

```sh
python -m pip install -r requirements-replay.txt
python -m pip check
python -B audit_release.py
```

The audit verifies the normalized December record and [Block2 receiver
supplement](READINESS.md#independent-check-of-server-behavior) digests, replays wire,
resource and timing checks, challenges the oracles with altered observations,
checks the rejected encoder trial, reproduces the Markdown and runs the
selected regression suites. It does not start a live endpoint campaign,
access a device, or assign current qualification. A successful audit exits
zero even when the evidence contains a measured failure.

For the strict release check use the existing host dependencies. This
adds the portable host modules to the replay. The command exits 3 after
successful replay when release requirements remain open.

```sh
python -m pip install -r requirements-existing.txt
python -m pip check
python -B audit_release.py --require-ready
```

An unexpected digest or failed test is an audit error. Historical records
stay bound to the corresponding revision of this procedure.

## Run and read the report

From the validation repository root, with Rust, Git, Python 3.11+, Go 1.26.2+, CMake 3.20+ and a C compiler:

```sh
git clone https://github.com/jeffglousher/coaptic.git coaptic-benchmark-source
git -C coaptic-benchmark-source checkout --detach 5da2509db03142edbeb86e5794e8c32964163935
git clone https://github.com/obgm/libcoap.git cross-library/target/libcoap
git -C cross-library/target/libcoap checkout --detach 851533c3cf63d16984d370ce39d586ecb3694971
cd cross-library
python -m pip install -r benchmark/requirements-oscore.txt
python -m unittest discover -s benchmark
python benchmark/benchmark.py --build --build-go --libcoap-source target/libcoap --strict
```

On Windows, use `py -3` if that is your Python launcher. The Rust build uses the
locked dependencies and the sibling `../coaptic-benchmark-source` checkout.
The setup command selects the December 11 candidate. Point that checkout
at another compatible Coaptic revision to benchmark a candidate. A registered
Cargo build lane can supply `CARGO_TARGET_DIR`. To use prebuilt binaries, omit
`--build` and supply `--bin-dir` if necessary. Results for prebuilt binaries
identify the artifacts by hash. The source revision of that build needs separate evidence.

Open `target/benchmark/matrix.md` for a summary. Each client and server is graded
against the independent wire fixture. The directed pair matrices show the result
of every distinct client/server combination. Protocol observations include the
UDP datagrams that the reference or relay saw. The vector rows include the
published test outputs. `target/benchmark/results.json` contains the evidence,
configuration, observations and reason for every cell. Regenerate the Markdown
from a saved run with `python benchmark/report.py path/to/results.json`.

Use a separate output directory for a focused comparison:

```sh
python benchmark/benchmark.py --case I-BLOCK2 --implementation coaptic --implementation aiocoap --out target/block2
```

`--strict` exits with status 1 after writing results if a case records FAIL
or BLOCKED. A planned case or absent adapter is NOT TESTED. NOT APPLICABLE is
used when the configured adapter excludes the profile, such as a codec without
an exchange engine. The suite reports failures at their observed endpoints;
a pair failure alone cannot attribute the cause to one side.

## Reading a host run

The stock C peer shares the socket benchmark CMake pin and enables native
single-body Block2 with a maximum of 64 bytes. The [Go endpoint](../../tools/benchmark/peers/go/cmd/common-coap/README.md)
shares the socket driver module and uses the linked go-coap version.
The Rust coap-rs endpoint uses the coap crate with its UDP listener and
client on a current-thread Tokio runtime. It shares coap-lite with the codec
fixture. Exclude the codec from independent endpoint rankings. C and Go build
switches are independent of the locked Rust build. A missing binary is BLOCKED.
Keep the source trees, lockfiles, JSON and build diagnostics together.

The runner first challenges each client with 12 unpredictable ASCII bytes
on /test. The JSON retains the challenge, wire bytes and process output.
This control detects canned output on that path. It cannot prove every
subsequent adapter invocation consumed its response. The relay requires
the first retry one to six seconds after a drop, excluding immediate
duplicates. I-BLOCK2-LOSS applies that schedule to the second GET.
Use a standalone absolute executable as the only command and artifact, or an absolute script
in argv[1] when invoking the runner's Python interpreter.

A strict run may exit 1 with valid evidence. Check the first offending
datagram before attributing a pair failure. For instance, the Block2 M bit
must be clear in requests, although the server must ignore it. A rejected
request before the scheduled drop gives no recovery evidence. The oracle
also checks consistent advertised ETags and Content-Formats on the immutable
body. This host fixture includes process startup and relay work. Its elapsed
times do not qualify CPU, device memory, service latency or stability.

## What's covered

- [Common cases](cases.json) define the acceptance criteria, exact spec
  sections, roles, fixtures and pending cases. The same GET, missing resource
  and nested path fixtures run in each direction. Additional cases cover NON,
  separate responses, duplicate acknowledgements and recovery from a single
  dropped request. Block2 covers a 1 KiB binary representation and a dropped
  request during reassembly. Duplicate acknowledgement evidence does not measure handler dispatch.
- P-DISCOVERY uses RFC 6690 sections 2 and 4 on ephemeral loopback ports.
  The response must contain code 2.05, Content-Format 40 and exactly three
  bare links for /test, /nested/test and /large, in any order. A link to
  /.well-known/core with ct=40 is optional. The application supplies static
  entries for Go and the non-router coap-rs endpoint. The other three use
  native directories. This does not test default port support, dynamic
  registration, filtering, multicast or the general link-format grammar.
- [Documented capabilities](capabilities.json) and the [standards guide](standards.md)
  cover Coaptic, coap-lite, coap-rs, plgd/go-coap, aiocoap, libcoap, Californium, RIOT gcoap and Zephyr.
  Published claims and runtime results appear in separate matrices.
- The common security case compares both roles' OSCORE key derivation with the
  exact public RFC 8613 C.1 outputs. A core-only installation can use
  `requirements.txt` and select protocol cases with `--case`. If the OSCORE
  dependencies are absent, the aiocoap vector is BLOCKED.
- Known follow-up campaigns include protected pair interoperability, EDHOC,
  Observe, Block1 uploads, resource measurement and physical
  power-loss qualification. The case catalog keeps them visible.

The bundled coap-lite endpoint uses the library's codec with fixture-supplied
transport, routing and ACK/NON framing. Its wire outcomes apply to the combined
endpoint. The benchmark uses an unprotected UDP configuration for the common
protocol and reliability cases. It does not rank libraries by throughput or
assign a compliance percentage.

## Add an implementation

Add a version and sourced capability profile to `capabilities.json`, or use
one of the existing candidate IDs. Supply an adapter override with
`--adapters adapters.json`. For example:

```json
{
  "libcoap": {
    "argv": ["/absolute/path/to/libcoap-adapter"],
    "artifact": "/absolute/path/to/libcoap-adapter",
    "version": "4.3.5",
    "configuration": "IPv4 UDP, confirmable GET, named build options here"
  }
}
```

The runner invokes the following operations for every adapter:

| Operation | Contract |
| --- | --- |
| `version` | Print one line with the configured library version. |
| `benchmark-serve` | Bind IPv4 loopback on an ephemeral port and print `READY PORT` once bound. Serve `/test` as `2.05 qualification`, `/nested/test` as `2.05 nested`, and unknown routes as 4.04. For the Block2 profile, serve `/large` as 1,024 bytes, with byte at zero-based offset `i` equal to `(i + 53 * floor(i / 256)) mod 256`. |
| `benchmark-get HOST:PORT PATH` | Issue a confirmable GET. Print `RESULT CODE PAYLOAD_HEX` where CODE is the decimal CoAP code byte, then exit. For `large`, print the complete reassembled payload. An empty payload may omit the hex field. |
| `benchmark-oscore-kat client\|server` | Derive the public Appendix C.1 inputs. Print `OSCORE-C1 SENDER_HEX RECIPIENT_HEX IV_HEX`. Exit 77 with a diagnostic if prerequisites are missing. |

Keep application fixture logic small and use the target implementation for
protocol behavior. Record any application behavior that the adapter supplies.

## Recheck the host diagnostic

The [Windows matrix](evidence/windows-20261211/matrix.md) combines common
UDP and vector evidence at bfa243b with the [rotated server diagnostic](../../tools/benchmark/host_control.md)
at e8392ef. Both used Coaptic 41df7b7. These observations are partial.
All ten failures were Block2 requests from go-coap 3.6.0 with M set.
The second-request drop was never reached for that client. Coaptic used more
server cycles in each unprotected trial than the stock C server at both sizes.
The reverse held for established OSCORE. Windows CPU times were quantized.
See the per-window data and timing limits before drawing conclusions.

With psutil installed, combine a full common run and the paced diagnostic
using the commands below from this directory. Keep raw outputs private until
local paths and hostnames have been removed. The saved record identifies the
two suite commits separately. The checker validates record structure and
recomputes host summaries. It cannot authenticate an arbitrary submitted
capture or reconstruct the source of a supplied C binary.

```sh
python bundle.py COMMON/results.json CONTROL/results.json NEW_DIRECTORY
python check_bundle.py COMMON/results.json CONTROL/results.json
python report.py NEW_DIRECTORY/results.json
```

The [subsequent classic Block2 trial](evidence/windows-20261211/classic/README.md)
rejected the proposed encoder after 48 rotated windows.

## Recheck the independent process fixtures

Use Python 3.11 or newer. Install requirements-oscore.txt, lakers-python
0.6.2 and psutil 7.2.2 in an isolated environment. From this directory run

```sh
python check_bundle.py evidence/windows-20261211/results.json
python process_audit.py evidence/windows-20261211/results.json
python check_process.py evidence/windows-20261211/results.json
python report.py evidence/windows-20261211/results.json
```

The common wire replay uses the matching case and capability catalogs. It
reconstructs successful exchanges and controls from bytes and relay sockets.
Missing timestamps limit retry checks to consistency with recorded delays.
The process verifier uses the matching process catalog and checks all enabled
outcomes for completeness. It independently decrypts only the two directed
Coaptic and stock libcoap OSCORE state cases. No capture is signed. The digest
can detect accidental changes but cannot establish that an author ran a test.

The process cases use separate sockets and server fixtures. Their source and
version fields are separate from the common adapters. For the recorded run,
Coaptic 41ea693 has the same tree as squash merge 09b8147. Validation 03403bb
built the Rust peers and ran the campaign. The C fixture was built with the
same C sources and MSVC flags at a871a4f. The process peer uses coap-rs
0.28.1. Keep the common coap-rs 0.29.0 observations separate.

From a clean validation checkout with Coaptic under coaptic, follow the
[process build](../../tools/interop/README.md) for the pinned libcoap source.
The commands below show the historical acquisition. Use
[the current runner](../../tools/interop/qualify.py) for new trials.
[Native replay and the discovery reproducer](NATIVE-Q.md) document the
limits of historical Q-Block grades.

These are the Windows commands with CMake, Visual Studio 2022, mbedTLS 3.6.7
and a fresh target directory. Adjust executable paths for a shared build lane.

```sh
python -B tools/interop/prepare_current.py --core coaptic --output cross-library/target/current-peers
cargo build --manifest-path cross-library/target/current-peers/Cargo.toml --release --locked -p peer-coaptic -p peer-coap-rs
cmake -S tools/interop/libcoap -B cross-library/target/interop-stock -G "Visual Studio 17 2022" -A x64 -DLIBCOAP_SOURCE=ABSOLUTE_STOCK_PATH -DENABLE_DTLS=ON -DDTLS_BACKEND=mbedtls -DENABLE_OSCORE=ON -DCMAKE_PREFIX_PATH=MBEDTLS_INSTALL
cmake --build cross-library/target/interop-stock --config Release --target peer-libcoap
python -B tools/interop/run.py --coaptic cross-library/target/current-peers/target/release/peer-coaptic.exe --coap-rs cross-library/target/current-peers/target/release/peer-coap-rs.exe --libcoap cross-library/target/interop-stock/Release/peer-libcoap.exe --iterations 3 --output cross-library/target/process.json
```

Use a fresh build receipt with the fields in `process_campaign.build`.
Hash each built executable independently before the run. The root suite lock
in the runner records the checkout. The actual Rust build uses the isolated
`prepared.json` lock. The unmodified Syn 3 graph predates the candidate's
exact BLAKE3 and UUID pins. The preparation selects four reviewed package
changes without resolving a new graph or modifying the checkout.

From this directory, combine a new common and host record with the process
run using `python attach_process.py COMMON_WITH_HOST.json ../target/process.json ../target/current-peers/prepared.json BUILD.json NEW_DIRECTORY`.
The fixture is Windows-specific and requires stock security support.
Inspect outputs for sensitive data before sharing.

The state procedure uses RFC 8613 sections 8.1 through 8.4 and the public
Appendix C.1 material. A GET and authenticated PUT precede a wrong-key
attempt. Two authenticated reads bracket a refused unprotected PUT. Both
reads must return the original value. The unprotected refusal has only a
process result. This specific profile expects an authenticated Echo
challenge from libcoap, a single bound retry and separate responses. The
wrong-key libcoap diagnostic is unprotected. Coaptic sends no reply to that
attempt. Those are fixture observations, not universal requirements.
The audit uses a fresh decoding context per message. It makes no independent
replay-window, persistence or reboot claim.

## Five-minute server reuse screen

R-REUSE-300 is an unprotected Windows loopback diagnostic for the five full
endpoint fixtures. Source 12cc312 established the policy. That attempt
completed 26 reads per server, then the 30-second watchdog in the Rust
fixtures ended the run. The second epoch could not sample a live process.
No grade is assigned to that attempt. Source 34fc04e extended both benchmark
watchdogs to 360 seconds, leaving the Coaptic nonbenchmark server unchanged.
The runner kills and waits for every owned process on exit.

From a clean checkout build the full common matrix first. For a reuse run
against an existing same-version common record, rebuild the two Rust servers
with the current watchdogs and keep the other three executable hashes fixed.
Use the same Python environment, interpreter and BIN directory throughout.

```sh
python benchmark.py --build --bin-dir BIN --case P-BLOCK2 --out PRECHECK
python stability.py PRECHECK/results.json BIN SCREEN
python attach_stability.py COMMON.json PRECHECK/results.json SCREEN/results.json NEW_DIRECTORY
python check_stability.py NEW_DIRECTORY/results.json
```

Use a debug BIN directory ending in `debug`. The recorded common and process
input before adding reuse is at validation 20675fe. Use only trusted local
executables. The collector selects fixed filenames and checks hashes. The
precheck includes a client that sends Block2 with M set. Its failure remains
in the attached evidence. The reuse workload drives servers only. A client
failure cannot be canceled by a successful server grade.

Each epoch uses a new UDP socket per peer. Rotate first service by epoch
and slot. Issue one small read each second for 20 seconds, four back-to-back
large reads at second 20, a large read at second 28 and a small read at
second 29. A large read requires sixteen exact 64-byte responses with the
expected Block2 numbers and M bits. Count a useful completion only after
full verification. Use the server exchange oracle and replay the resulting
datagrams independently. All 260 reads per server must complete. Each read
must take at most 100 ms and start within one second of the planned time.
Require at least six seconds of quiescence before recovery. The final two
epochs' small-read p95 may exceed the first two by at most 5 ms. Sample
private memory before and after each epoch. The maximum from the end of
the first epoch may exceed that first end value by at most 8 MiB.
Process termination invalidates the screen. A progress file is incomplete.

These are gross regression limits for this diagnostic, separate from #650
qualification. The co-resident servers have different execution models.
The Coaptic adapter sleeps 2 ms between polls. Other runtime overhead and
scheduler delay also enter the observations. Neither timing nor private
memory ranks the libraries. No packet outage, security state, field
persistence, long-duration failure rate or physical link was measured.

## Socket readiness control

The reuse evidence at 34fc04e uses the historical 2 ms sleep. The common
Coaptic server now uses the example socket wait and App timer on Windows
and Unix. Keep the sleep path for a same-executable control. This is a
fixture improvement. No production library timing claim follows from it.

Use a clean checkout, the same build environment and the coap-rs, libcoap,
aiocoap and Coaptic adapters. Under Windows run

```sh
python benchmark.py --build --bin-dir BIN --case P-BLOCK2 --case P-GET --case R-DUPLICATE --case I-BLOCK2-LOSS --implementation coaptic --implementation coap-rs --implementation libcoap --implementation aiocoap --out PREFLIGHT --strict
python wait_control.py BIN/coaptic-udp.exe NEW_TRIAL PREFLIGHT/results.json
python check_wait.py NEW_TRIAL/results.json
```

The initial diagnostic at be5fafa measured 41.395 to 42.332 ms with fixed sleep
and 1.913 to 2.152 ms with readiness for the slowest read in each window. Its
checker lacked independent build checks and idle normalization. See
`wait_control` in the recorded results for the reviewed repetition, including
the preflight cases, exact windows and criterion. See the [source limits](WAIT.md#verify-the-archive). Regrade it with
`python check_wait.py evidence/windows-20261211/results.json`.
Each read includes the reference driver's construction, logging and checks.
The wait strategy is recorded by the trusted launcher. Neither ciphertext nor
a UDP packet alone identifies a process's scheduling strategy.

The second strict run at ec173dd is in `common_recheck`. The separate
source and build receipts are intentional. Every common status matched
the first run. Use [STATUS.md](STATUS.md) for remaining qualification work.

## Interruption and selected EDHOC campaigns

From this directory run `python interruption.py COMMON/results.json BIN NEW_DIR`
using the same five endpoint builds, interpreter and adapter sources as the
common run. RFC 7959 section 2.4 and RFC 7252 section 4.2 supply the transfer
and retry semantics. The 16-second gap and five-second completion budget are
local policy. The first pilot mistakenly compared the first fragment with the
whole representation and produced no verdict. The corrected run verified all
five servers and four restarted clients. Go sent M in the second request.
A new client process proves fresh assembly only. The immutable server resource
does not establish partial-state retention.

For EDHOC use [the native build and profiles](../../tools/interop/EDHOC-PROFILES.md)
and a clean Coaptic build with
`cargo build --locked --features std,edhoc --example edhoc_peer --example edhoc_udp_peer --example edhoc_recovery_peer`.
The following variables denote absolute paths for the core and companion roots,
debug examples directory, native executable and an empty private output directory.
Use Python with aiocoap, cryptography, cbor2 and blake3 as pinned in the record.

```sh
cd "$SUITE/tools/interop"
python edhoc_profiles.py --coaptic "$EX/edhoc_peer" --libedhoc "$NATIVE" --core "$CORE" --companion "$SUITE" --output "$PRIVATE/profiles.json"
python edhoc_udp.py --coaptic "$EX/edhoc_udp_peer" --libedhoc "$NATIVE" --core "$CORE" --coaptic-build-profile debug --output "$PRIVATE/udp.json"
python edhoc_options.py --coaptic "$EX/edhoc_udp_peer" --recovery "$EX/edhoc_recovery_peer" --libedhoc "$NATIVE" --core "$CORE" --companion "$SUITE" --output "$PRIVATE/options.json"
python edhoc_wire_errors.py --coaptic "$EX/edhoc_udp_peer" --libedhoc "$NATIVE" --core "$CORE" --companion "$SUITE" --output "$PRIVATE/wire.json"
python edhoc_recovery.py --coaptic "$EX/edhoc_recovery_peer" --libedhoc "$NATIVE" --core "$CORE" --output "$PRIVATE/recovery.json"
cd "$SUITE/cross-library/benchmark"
python edhoc_evidence.py "$PRIVATE" > "$PRIVATE/summary.json"
python check_recovery.py evidence/windows-20261211/results.json
```

Append .exe on Windows. Keep raw captures private. They contain session secrets.
The public projection binds packet and case hashes, selected counters, timing,
build IDs and checks. Review before sharing. Hashes detect edits relative to
the saved record. They do not authenticate the recorder. A new native binary
requires independent review of its manifest and an explicit change to the
recorded binary pin. The live oracle compares both exporters and credentials,
uses the native error parser, requires the expected wrong-pin denial and tests
protected handler counts. The offline reader checks the inventory, selected
wire encodings and summaries. It cannot repeat cryptography on redacted data.
No power-loss, long-term replay-store or device claim follows. Historical
attempts retain separate suite, candidate, artifact hashes and counts.

## Grouped CON diagnostic

Run on Windows using the prepared release workflow in tools/benchmark, with
psutil installed. Start from clean source and the intended core checkout at
the suite root under coaptic. Use the registered build lane and unused output
directories. Check the Cargo JSON in build.log for the library and fixtures
after a source change. The archived build records fresh=false for all three.

```sh
python development_suite.py prepare --build-lane LANE --expected-core CORE_SHA --output PREPARED
python group_control.py PREPARED RESULTS
python ../../cross-library/benchmark/check_group.py ../../cross-library/benchmark/evidence/windows-20261211/results.json
```

The fixed plan uses device and service profiles, one async server, one client
App and either individual starts or groups of two or four sockets. Each client
endpoint allows one outstanding CON. Multi-socket runs have five RX and TX
datagram slots and a receive body slot per endpoint. Protected runs share one
association. Grouping changes pacing, endpoint count and client storage
together. The client checks response bodies under the selected protection.
The monitor checks server dimensions, per-endpoint completion and overlap,
deadlines, packet budgets and separate process counters. A complete observation
can still contain a missed start. No cross-library or sustained timing verdict.
Inspect all 64 windows in group_control.rows, including process snapshots and
warmup durations. Windows CPU increments of 15.625 ms correspond to 19.53125
microseconds per read in these windows. Zero deltas are unresolved.

## Classic ESP32 build checks

Use the suite and core commits in `esp32_builds` in the saved JSON. These
are build prerequisites outside the protocol grades. For B-ETH-LIBCOAP use
the [component instructions](../../tools/esphome/components/libcoap_benchmark/README.md)
with dummy credentials. Never deploy that image. For B-XTENSA-COAPTIC start
at the companion root with a clean Coaptic checkout at `coaptic`, the recorded
Xtensa Rust toolchain and rust-src. Select a fresh output directory.

```sh
python -B tools/interop/prepare_current.py --esphome --core coaptic --output stage
CARGO_INCREMENTAL=0 cargo +coaptic-esp-1.97 rustc -Zbuild-std=core --locked --release \
  --target xtensa-esp32-none-elf --no-default-features --features network,standalone \
  --manifest-path stage/tools/esphome/rust/Cargo.toml --crate-type staticlib
```

Compare stage/prepared.json against the recorded inputs. Retain the archive
digest with the run. Paths and build metadata can change output bytes.
This checks compilation only. The Coaptic Ethernet entropy source and final
link remain open. A device run also needs verified rollback, service monitoring
and an independent completion trace.

## Atomic Block1 process trace

Use the independent process binaries matching the selected record's
`process_campaign.build.binary_hashes`. The local Windows example assumes
the three paths are supplied in environment variables. Run from this directory
with the same Python dependencies as process_audit. For a new binary set use
the corresponding freshly built process campaign record.

```sh
record=evidence/windows-20261211/results.json
python -B check_upload.py "$record"
python -B upload_trace.py "$record" new-upload.json --coaptic "$COAPTIC" --coap-rs "$COAP_RS" --libcoap "$LIBCOAP"
```

The live command saves a new file and exits nonzero on any atomic profile
failure. The saved record includes such a failure. Each server receives two
POSTs with distinct Request-Tags and six interleaved counter reads.
The second capture continues through M-clear responses to measure observed
application effects. The first capture stops at the first mismatch.
Repeated tokens within each transfer do not establish tag-based isolation.
The process server fixture is distinct from the full common endpoint matrix.

## Observe cancellation process trace

Use the same process record and environment variables as the upload trace.
Run the live procedure from a clean checkout. Keep its output outside the
source tree or in an ignored directory. Replay uses saved events only.

```sh
python -B check_observe.py "$record"
python -B check_observe.py "$record" --live "$COAPTIC" "$LIBCOAP" ../target/new-observe.json
```

The compact POST counter profile accepts only Observe as a response option.
It requires piggybacked replies within two seconds, notifications within
five seconds and five seconds of silence after each cancellation and write.
These are fixture limits. A silent watcher cannot independently establish
server-side deallocation. The common endpoint cases remain separate.

### Scheduled completions

For a grouped read, the screening boundary is the next nominal group start,
including the period following the last group. A finish exactly at the
boundary counts as late. This retrospective diagnostic does not change any
historical grade. Without paired delays, the lower bound counts at least
the missed starts or services reaching the period. The upper bound assigns
missed starts to short services and uses remaining delay on the longest
services first, limited by peak delay and late starts.

Fresh grouped runs require completion-order dispatch indices, start delays
and verified service times from one preallocated record per operation.
Count delay plus service at or beyond width / 400 seconds. Reconcile the
index permutation, pacing totals, dispatch and completion order, concurrency
and entire measured interval. Report counts and scheduled p99 separately
for each width, size, security mode and profile. Use identical group_control
rotation, operation budget and timeout. No ranking or qualification follows.

## Frozen release inventory audit

Run `python release_inventory.py evidence/windows-20261211/results.json`
for the retained December campaign and `python check_inventory.py` with
the same argument for counterexamples. Add `--require-ready` to the first
command to return nonzero while release evidence is incomplete. This is
a retrospective audit of the common UDP subset. It has no authority to
qualify a candidate. The wire replay first validates the initial 64-byte
fragment, then verifies the offending client request and direction, before
any relay drop. New failure modes require their own evidence checks.
The five endpoint stacks are required in both applicable roles and every
directed combination. Keep the separate codec controls and three additional
candidates visible. Unavailable prerequisites and unreviewed applicability
remain open. A product FAIL counts as measured evidence for suite coverage.

For the additional [paired C comparison](../../tools/benchmark/host_control.md),
use the source and stock C build receipts in paired_host. Run
`python check_paired_host.py evidence/windows-20261211/results.json`
to recompute the host summary and exercise the negative controls.

For independent shape checks, run `compare_ack.py` from tools/benchmark
with `--coaptic` and `--libcoap` pointing to the two host server binaries,
`--operations 32 --unprotected-handler`. The saved post-timing check used
45d0796. The runtime and handler experiment used 3c668e7 and the
[balanced plan](../../tools/benchmark/host_control.md). Its separate
wire preflight preceded the timed windows. The original C adapter did
not report the handler it registered. Use `check_dispatch.py` with the
canonical record to audit the recorded controls.

For `c_mode_control`, build the C fixture at the recorded commit. Use
`native_diagnostic.py` with `--cpu-gated --windows-process-cycles --policy spin
--rate 400 --operations 32 --warmup 4 --timeout-ms 1000` and each size and
mode from `check_c_mode.MODES` (64 and 4096 bytes). Use the paired client.
Pass --server-kind, --security and --expect-exchange from each tuple.
Audit the saved observations with `python check_c_mode.py` and the record.

## Reproduce the aiocoap process server case

Use the replay environment and the exact process binaries identified in
`process_campaign.build.binary_hashes`. Supply an unused output path.

```sh
python -B aiocoap_state.py evidence/windows-20261211/results.json fresh-state.json --coaptic /path/to/peer-coaptic --libcoap /path/to/peer-libcoap
python -B check_aiocoap_state.py evidence/windows-20261211/results.json
```

The first command tests live loopback endpoints and writes the raw rows before
verification. The second checks the archived rows and rejects 23 mutations.
Use only the public RFC 8613 C.1 fixture here. Reusing its sequence numbers
across isolated process runs is unsuitable for any deployment. The measured
server policy, limits and distinct client outcomes appear in the matrix.

Reverse the roles with the same arguments and `aiocoap_client_state.py`.
Run `python -B check_aiocoap_client_state.py evidence/windows-20261211/results.json`
to check both archived client cases and 18 alterations, including authenticated
replies with the correct body at the wrong Block2 offset. The client observes
a 1.5 second deadline without cancelling the native transport's pending future.
After timeout it requires the explicit library shutdown event within one second
of closing the context. Each subsequent request uses a new client.

## LAN-ESP32-GET-01

Use the [one-shot Ethernet server](../../tools/esphome/components/libcoap_benchmark/README.md)
only on an authorized proxy with an accepted reinstall path. The archived
case uses the pinned package and compiler in `ethernet_trial`, 1500 ms
start delay, explicit host IPv4, four slots, encrypted management and app-only
OTA. Keep the trigger idle until scanning resumes. From the repository root,
run this command at readiness and again at +8 and +16 seconds, keeping each
output. Supply the 32 lowercase hexadecimal run ID embedded in the image.

```sh
python -B tools/esphome/read_ack_wire.py DEVICE_IPV4 RUN_ID --rounds 8 --capture
```

The replay environment checks the anonymized capture with
`python -B check_ethernet.py evidence/windows-20261211/results.json` from this
directory. Each group stores trace separately from result. The first request
supplies the actual seed MID and token prefix. The normalized timing origin
is one nanosecond before the first socket call. Separate wall timestamps
use the host receipt of SERVER_READY as zero. Three permitted post-window
identity probes received no response in one second each.

Health traces contain encrypted device-info samples [relative ns, RTT ns]
and platform scanner snapshots at 20 s intervals. Reboot series contain
[start ns, RTT ns or TimeoutError]. They include reconnects and scheduler
catch-up. Keep the deployment and restoration gaps separate from service
timing. Local keys, firmware, names, addresses and raw platform diagnostics
remain private. A single proxy served these requests. No spatial orientation
or BLE payload rate can be inferred.

## LAN-COAPTIC-GET-02

Reuse the same ESP32 server image and the physical precautions above.
Build the host process from the suite and library commits in
`lan_client.stage` in the canonical record, with the recorded toolchain.
From the validation root, use a fresh stage and an authorized local device.

```sh
python -B tools/interop/prepare_current.py --esphome --core coaptic --output lan-stage
cargo build --locked --release --manifest-path lan-stage/tools/esphome/rust/Cargo.toml --features network,host,oscore --bin waveshare-peer
python -B cross-library/benchmark/lan_client.py EXE SHA256 DEVICE_IPV4 RUN_ID GROUP.json
```

Repeat the last command at readiness +8 s and +16 s using new output paths.
Supply the digest of the rebuilt executable, retaining its compilation receipt.
The archived comparison uses the original digest. Check the independent relay
before counting any client completion. The relay adds a loopback hop and runs
one child at a time. Do not rank these timings against a direct socket.

For the accompanying diagnostics, time encrypted native DeviceInfo calls on
one open connection per proxy. Wait for each response, then sleep for the
remaining part of 50 ms. Retain the wall-clock completion timestamp and the
monotonic RTT. Record 400 baseline and 1,000 service-period samples per device
with scanner snapshots every 10 seconds, plus the slower commissioning and
recovery checks. These are scheduled counts. Actual median spacing in the
service run was about 64 ms. Keep host clock and sampling effects visible.
No physical device is needed for offline replay.

## P-TOKEN-NATIVE

Use the two release process binaries built from the revisions and flags in
`process_campaign.prepared` and `process_campaign.build`. From this directory
with the replay dependencies installed, run

```sh
python -B token_capture.py evidence/windows-20261211/results.json fresh.json --coaptic COAPTIC_EXE --libcoap STOCK_C_EXE
python -B -c "import json, check_tokens as t; t.controls(json.load(open('fresh.json'))['rows'])"
python -B check_tokens.py evidence/windows-20261211/results.json
```

The first command requires matching executable digests before and after.
For a new build, use its own reviewed receipt and preserve the old record.
The last command also checks the archived driver, fixture and build references.
The native trial uses public test keys on loopback only. Preserve the unaltered
and forwarded bytes separately. The process deadline adds 4 seconds to the
6-second client timeout (600 ms for the damaged tag). Offline consistency
checks allow 100 ms of scheduling overhead. These clocks do not measure
throughput. The compact checks use new clients and the same running server.

## R-SELECT-CANCEL

Use a clean validation checkout at 24e0c97. Build peer-coaptic separately
for 293fbcd and 09e8357 with the archived process build instructions.
Save each prepared.json, its binary digest and the Cargo JSON artifacts.
Require fresh=false for the library and fixture, preserving both outputs.
From this directory run the same selection client against both arms.

```sh
python -B selected_capture.py RECEIPT.json NEW.json --libcoap STOCK_C_EXE --coaptic ARM_EXE
python -B check_selected.py evidence/windows-20261211/results.json
```

Supply a new local receipt with process_campaign.build.binary_hashes
for each verified build. Leave historical records untouched. Store the
prepared build and compiler artifacts beside the capture. Compare the
two NON receive gaps with the deterministic clock boundary in Coaptic
using `cargo test --locked --lib cancellation_preserves_shared_peer_non_deadline`.
The first and last NON can belong to the same selector. The intervening
NON belongs to the other selector. The quiet call requests 300 ms, with
observed OS timer variation. The fixed 21-packet replay covers the captured
piggybacked ACK and NON pattern only.

## R-SERVER-1800

Use c9ebb5b for acquisition, 5da2509 for the core, Windows, psutil 7.2.2
and the same five adapters as discovery. Rebuild the two Rust adapters in
the existing lane. The 1860 second fixture lifetime accommodates the run.
From this directory with the common peer binaries in BIN, run

```sh
python -B benchmark.py --build --bin-dir BIN --case P-GET --case P-BLOCK2 --implementation coaptic --implementation coap-rs --implementation go-coap --implementation libcoap --implementation aiocoap --out PREFLIGHT
python -B server_soak.py PREFLIGHT/results.json BIN NEW_RUN
python -B check_soak.py evidence/windows-20261211/results.json
```

Confirm all ten server checks and retain client failures separately before
launch. The final command is the archived release replay. For a new capture
use a fresh directory and compare its plan and process hashes with the
preflight before applying soak_audit.grade to the decoded epoch files and
the duration from finish.json. Missing termination evidence is incomplete.
The archive packager is specific to this pair of attempts and both build
receipts. The first run ended at a process sample and cannot earn a grade.

Each epoch is gzip JSON encoded as base64 in the record. Use soak_audit.unpack
to inspect it. Positions 0..19 are steady singles, 20..23 are complete bursts,
24 is the abandoned first block, 25..26 are recovery. All offsets are relative
to one monotonic clock. Private growth uses all 120 snapshots and the first
post-epoch sample as baseline. The working set peak is the OS high-water
counter. CPU delta covers first to last process samples, excluding launch and
the final idle tail. Never add these overlapping measures. Nearest-rank p95
uses 200 steady observations at each end when no request failed. All server
scores are independent. The machine is shared with ordinary host activity.

## Candidate process comparison

Follow the process commands above at fd13ceb with Coaptic 09e8357. The
stored Coaptic binary was prepared at 24e0c97 with identical tracked inputs.
Compare the SHA-256 of the raw NUL-delimited output from
`git ls-tree -rz REV -- Cargo.toml Cargo.syn3.lock crates vendor/webrtc-dtls tools/interop`
at both suite commits, excluding tar header metadata. Check against the
selected_observe.fixed prepared receipt and process_campaign.build controls.
Keep three iterations per timing pair. Store failures and full receipts,
removing only executable path fields before local archiving. Run
`python -B check_candidate.py evidence/windows-20261211/results.json` for
the saved run. Three process timings do not qualify a performance profile.

## Common candidate repeat

The later strict run at e074b50 / 09e8357 used the same common setup,
retaining the discovery-run Go and C binaries by SHA-256. With those
artifacts verified in BIN, run from this directory

```sh
python -B benchmark.py --build --bin-dir BIN --strict --out NEW_RUN
python -B check_current.py evidence/windows-20261211/results.json
```

The first command exits 1 if the observed Go Block2 issue remains.
The second replays the archived candidate. The retained C and Go binaries
were verified by digest, without claiming a fresh build for either.
The role and pair tables for discovery apply to the candidate only after
each individual cell matches. The first historical tables include older
cases, identified by their respective revisions.

### Candidate replay and directed faults

From this directory use the replay environment described above. The release
audit includes both link acquisitions, the Block1 server profile and host
controls. For a focused replay, run the following with tools/interop on
PYTHONPATH (and the pinned replay dependencies).

```text
python -B check_link.py evidence/windows-20261211/results.json
python -B check_performance.py evidence/windows-20261211/results.json
python -B -m unittest test_link_schedule test_block1_server
```

For new measurements use a clean checkout and fresh output filenames.
Match candidate_common binaries and Python environment for link_schedule
and candidate_process executable hashes for the upload fixture.

```text
python -B link_schedule.py capture RECORD COMMON_BINARY_DIRECTORY NEW_LINK_JSON
python -B link_schedule.py audit RECORD NEW_LINK_JSON
python -B block1_server.py RECORD NEW_UPLOAD_JSON --coaptic SERVER --coap-rs SERVER --libcoap SERVER
```

Acquisition exits nonzero on peer failures. Preserve the resulting JSON.
The archive checker binds the exact capture revisions and normalized sources.
In a new campaign, independently review the observations before pinning
updated digests. Never copy grades from the earlier run. Candidate host
measurements use development_suite, host_control and dispatch_control under
tools/benchmark plus the independent ACK counts. The payload is UTF-8 JSON
compressed with gzip and base64 encoded. Decode with check_performance.unpack.
Keep raw paths, local identities, diagnostic logs and device data private.

### Local protected, stability and timing replay

The same replay environment runs check_reverse.py, check_long.py and
check_deadline.py with the archived results.json path. The deadline checker
succeeds when it reproduces the recorded rejection. See the status column
and recorded limitations before interpreting a successful audit.

For live work, use the recorded builds and distinct unused output paths.
The protected fixture uses only the public RFC 8613 C.1 inputs. Run
reverse_tokens.py with RECORD, COAPTIC_CLIENT, LIBCOAP_SERVER and OUTPUT.
Run server_soak.py with the common preflight JSON, its binary directory
and a new output directory. Keep all 60 intervals and the terminal receipt
together. A restart starts a new campaign. Never combine intervals across
campaigns. The four-arm deadline_control.py in tools/benchmark takes the
original and experimental prepared directories, the C executable and an
unused output directory. Its active checkout must match the experimental
preparation. Binary hashes identify the original and duplicate controls.
