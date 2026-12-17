# Existing CoAP tests in the comparison

[Interactive matrix](evidence/windows-20261211/comparison.html) · [All results](evidence/windows-20261211/matrix.md) · [Record](evidence/windows-20261211/results.json)

## Current CoAP#4 run

Use a clean committed validation checkout, a clean committed Coaptic checkout,
the prepared Python environment with a working `python3` helper, cached Cargo
dependencies and a registered absolute `CARGO_TARGET_DIR`. From the validation
root, run the first command inside the registered build lane. Use a new private
directory outside the sources and lane. Reserve 1 GiB for temporary source copies
and retain the smaller output for review. Both jobs run serially with real waits.

```text
python -B cross-library/benchmark/current_plug.py capture --core ../coaptic --output ../private/current --toolchain stable
python -B cross-library/benchmark/current_plug.py verify ../private/current
```

Capture uses temporary clones, the checked Syn lock selection and offline Cargo.
The named tests, directed results, build settings and captures in `record.json`
drive `matrix.md`. Replay checks the raw logs against each binary's test names,
fresh compiler events, source tree, execution order, preparation and receipts.
Executable hashes are collected while the build exists. Replay cannot rehash
released binaries or authenticate an entire replaced evidence directory.
Retain failures and the original evidence. Exit 1 records a failed job or exchange,
including a failed repeat. Exit 2 or missing evidence requires inspection.

The mixed-observe-3 profile also runs OBS_10 with the Coaptic client and
stock coap-rs 0.28.1 server. A GET from the same socket must use a different
token, retrieve the latest value and preserve the earlier observation.
The client tap must show two notifications before the GET and two after it,
including ACKs. The independent control repeats the exchange. A malformed
registration still fails the full case even if all later updates arrive.

The mixed-observe-2 profile omits Uri-Host and Uri-Port for direct IPv4.
It adds stock coap-rs client restart (OBS_06), ACK loss (OBS_11) and stock
server registration (OBS_01) with independent repeats. Captures are recorded
at the Coaptic endpoint. The duplicate callback count comes from the receiving
SDK and is checked against the retry. Controls that substantiate a real peer
failure can themselves run successfully. Such a failure remains FAIL for the
exchange. The earlier mixed-observe-1 profile included a redundant IP and port
in Uri-Host and lacks these three trials. Its outcomes remain separate.

## Current host inventory and report

Run `current_features.py capture PRIVATE/features --core CORE` inside the
registered Cargo lane from the benchmark directory. Use a clean committed
checkout and an existing private parent directory outside both sources and
the target. The driver runs Cargo's list and execution for each profile
with the same build selection, then compares the names per executable.
It exercises the all-feature workspace, minimal, alloc, oscore, alloc
with oscore, std, fixed storage and four example selections. Keep the
raw Cargo logs and run `current_features.py verify PRIVATE/features`.
An empty executable is acceptable only under the specified feature gate.
Run the same command with `--adapters` and `PRIVATE/supplement` to cover
the separate async-host, Tokio, Embassy and receipts Cargo workspaces.
The flag also runs the two peer packages and the finite admission test
from a fresh, retained source export under `PRIVATE/supplement/source`.
The export includes the five YAML inputs needed by the admission crate.
The optional `PRIVATE/adapters` directory is reserved for the earlier
pinned attempt. Its failed test and missing catalog stay visible.
The adapter suite checks the admission output against its independent
JSON counters. Use the same flag for replay. The report checks that the core,
toolchain, settings and lockfiles match. The Embassy driver uses host time
and a synthetic network. It provides no physical device result.

To assemble the private comparison, use one clean suite and core for all
host builds. The token observer may run at a different revision only
when both manifests, the lockfile and the full adapter tree match. Use the documented release builds and the following
names under PRIVATE.

- Stage `peer` with `tools/interop/prepare_current.py`, save the peer-coaptic
  Cargo JSON in `peer.jsonl`, and run `current_cli_observe.py capture` with
  the pinned stock libcoap adapter in `cross-library/target/interop-stock/Release`.
  Save the three directed results in `cli.json`. Retain the executable,
  prepared export and log for verification.
- Build the two coaptic-udp servers from the cross-library workspace with
  the core in `coaptic-benchmark-source`. Retain Cargo JSON as `tokens.jsonl`
  and run `current_token_service.py PRIVATE/tokens.json --capture RELEASE_DIR PRIVATE/tokens.jsonl`.
- From the benchmark directory run the common five-stack command below.
  Use the release directory containing the same Coaptic server plus the
  coap-rs endpoint. Use absolute paths to the external common-libcoap
  and common-coap programs in the adapter file. Save its configuration.
  Keep all five programs available for local hash checks. The common
  record distinguishes prebuilt images from the Coaptic Cargo proof.
  On Windows use the base Python executable directly with the prepared
  environment's Lib/site-packages on PYTHONPATH and PYTHONNOUSERSITE=1.
  A virtual environment launcher can keep a child's readiness file open.
  An earlier attempt in PRIVATE/common will be checked separately, if present.

  ```text
  python -B benchmark.py --strict --bin-dir RELEASE_DIR --out PRIVATE/common-native --adapters PRIVATE/common-adapters.json --implementation coaptic --implementation aiocoap --implementation coap-rs --implementation go-coap --implementation libcoap
  ```

  A nonzero strict exit preserves failed and blocked rows. The replay
  checks all 370 obligations, including pending cells. It recognizes the
  observed Block2 follow-up failure, adapter exit 77 and Windows file lock.
  Other outcomes require review before this profile can render them.
  Keep the source records and digests separately. Local replay cannot
  authenticate an entirely replaced run. For a new run, save the raw
  results.json SHA-256 independently at capture time as a JSON object
  with key `common-native` and, if present, `common`. Pass its path to
  both report commands with `--common-receipts`. The two original
  reviewed attempts have their own pinned digests.
- Run `current_extra.py capture PRIVATE/existing-extra --core CORE` in
  the registered lane at the same commits as the supplement. It reuses
  the existing durable-host preparation and named transport checks plus
  two counter comparisons with two iterations each. The default job runs
  17 unprotected series. The OSCORE job repeats them and adds eight
  protected series. The verifier checks logged counters against both
  the JSON reports and the Rust baseline criteria. It also checks
  durable source files against the local Git archives.
  Save the whole directory. Verify it with `current_extra.py verify PRIVATE/existing-extra --core CORE`.
  These transport subsets are not full vendor test suites.
- For the five-stack atomic upload profile, run
  `current_upload.py PRIVATE/uploads --core CORE --capture NATIVE RUST PYTHON`
  in the registered lane. NATIVE contains the two programs from
  `upload_campaign.py` and RUST holds the pinned rs-upload.exe. PYTHON
  is the native CPython 3.14.4 executable, with aiocoap 0.4.16 available
  on its import path. The collector records all versions and checks
  hashes against the archived programs, with the native interpreter
  replacing the Windows virtual environment launcher. It rebuilds
  Coaptic and its example offline from clean source archives.
  Store the printed digest separately. Run
  `current_upload.py PRIVATE/uploads --core CORE --verify SHA256` and
  supply `--uploads PRIVATE/uploads SHA256` to both report commands below.
  Use a fresh directory if changing inputs. Read per-trial failures in
  the report even if replay succeeds. The records are unsigned.
- Use `current_report.py create --folder PRIVATE --plug PLUG_DIR --core CORE`
  with the independently recorded Plugtest campaign. Repeat with
  `verify` to check `comparison/matrix.json` and its HTML. Use `--output` with
  a fresh directory on both commands to preserve an earlier view. The host and
  Plugtest commits are shown separately. The historical schedule and
  five-stack measurements retain their own inputs and limits.

All paths above are local. Keep private output, absolute evidence links and
raw traces outside version control. Commands use Python 3.11+ with the
existing benchmark requirements. No report command starts a server.

## Reading fresh Rust results

The existing-suite importer and the candidate host use the same
[libtest reader](rust_results.py). For the pinned commands, each binary
must close with an outcome and counts matching its own named tests.
Filtered runs and empty binaries are allowed. Tests can share names
across binaries. A repeated name within one binary is ambiguous.

An App pair belongs to its group's Rust test output under the matching
success or failure heading. The verifier
requires all 177 assigned pairs and all three additional CORE_01
checks. The fixture performs those three exchanges twice. A failure in
either invocation fails that direction. A disagreement shows both
outcomes without adding a fourth direction. Each family must agree
with its own Rust test. Raw logs are needed to verify output ownership.
Earlier summary-only records keep their original scope.

## What counts

The Plugtests view covers all 88 IDs in the repository's CoAP#4 YAML. Open a
cell to see its objective, fixture reference, source line, role and outcome.
The YAML predates some final standards. References are preserved as supplied.
This harness is a selected scenario check. It does not establish third-party
certification or whole-RFC conformance.

| Layer | Procedure and oracle | What a pass can establish |
|---|---|---|
| Engine | Coaptic's `tests/plugtest.rs`, normal features. Verify YAML identity, run inventory and each grouped assertion. | Two in-memory Engines exercised the group. LINK includes fixture-side filtering. No packets crossed a socket. |
| Block sweep | `tests/block_sweep.rs` exercises seven sizes from 16 to 1024 bytes and one to 25 blocks, in both directions, with classic and Q-Block transfers. | The named storage and assembly assertions passed, including overflow, BERT and Request-Tag checks. The sweep profile allows larger bodies than the default. |
| App | `coaptic-plugtest` with dtls,oscore, on loopback. The runner grades captured exchanges in both mixed directions with coap-rs 0.28.1 and on the Coaptic self-pair. | One explicit outcome is required per eligible TD and role. CORE_01 repeats three exchanges. Either failure counts against the same direction. The separate common benchmark uses coap-rs 0.29.0. |
| Protocol and state | Library tests with no defaults, alloc, oscore, alloc+oscore, std, and all features. Fixed storage and examples are separate invocations. | Per-feature assertions cover seeded wire and state tests, capacity, replay, recovery, blockwise transfers, exchanges and memory limits. The same case can run more than once. |
| Security and adapters | Vendored DTLS final-flight and record policy checks, peer binaries' Rust tests, EDHOC admission, async-host, Tokio, Embassy, receipt and portable durable-host fixtures. | Each result covers its own harness. DTLS uses the webrtc-dtls 0.12.0 adapter. Admission uses synthetic time and transport. Host storage tests give no physical reboot evidence. |
| Harness regression | Python tests from interop, benchmark, ESPHome, qualification and security-profile, including the seven `*_tests.py` interop modules. | Tests the tooling, including altered evidence, Observe, Q-Block and relay oracles. Each skipped platform requirement stays visible. Current live runs include the preparation tests too. |
| Timing controls | Original two-iteration dogfood baselines with and without the OSCORE extension, plus the explicitly ignored idle test in release mode. | Counter floors and successful exit are required. Timing is descriptive. Only the Coaptic self-pair performs OSCORE. NullIo timing measures idle processing without the network. |

The App's 59 non-6LoWPAN scenarios give 177 directed checks. Missing controls
for mixed Observe tests, the DTLS_02 fixture conflict, unavailable raw public
keys and the unsupported DTLS_03 server direction stay open. The 29 original
6LoWPAN keys remain listed. The Engine skips DTLS. Passing a skip assertion
does not qualify the skipped protocol. No Engine grade or test-framework
count fills a C, Go, Rust or Python common-matrix gap. The existing five-way
benchmark remains independent of these diagnostic controls.

## Strict release regression set

With requirements-existing.txt, `audit_release.py --require-ready` loads
the Python module inventory from the live host plan. On this revision it
runs 24 interop modules (276 tests including all seven `*_tests.py`
modules), 21 benchmark modules (402), 12 qualification modules (46),
the seven ESPHome wire checks and the security profile repeat. Each
family has its own Python process. The archived list of test names is
a floor. Missing tests, duplicate results, empty modules and skipped
tests fail this check. New portable modules run automatically. The
shorter archive command without the flag still runs the selected subset.

The [benchmark method roster](audit_methods.txt) lists individual
unittest IDs in addition to the required module names. Run
`python -B audit_cases.py --list` to compare discovery with that list.
Review additions and any missing identifiers before changing either
inventory. The strict run compares every start, success and finish
against the discovered order. The exported rehearsal checks each
group's method digest, module count and exact result count. On success
the private receipt carries the verified method names by family.
This census covers Python release checks. A method may check multiple
cases, fixtures or earlier observations. Do not add these totals to
the endpoint trial counts.

The full host job remains necessary for Git lock fixtures, ESPHome
generation, live Rust and platform-specific tests. For the release rehearsal
run `python -B archive_rehearsal.py PRIVATE_STAGE` in this directory from
a trusted checkout with requirements-existing.txt. The directory must exist.
The rehearsal exports the committed files and two historical archives under
a 188 MiB content cap. It uses a temporary no-checkout local clone sharing
the original Git objects. The Windows pin test requires the real checkout
filters for three settings of core.autocrlf. All three subtests errored on
the plain 84c28d8 export without Git metadata. The recorded Git HEAD must
equal the exported commit. The checkout and object store must remain
available throughout the run. This checks the exported file selection with
local history available. It does not prove a standalone tarball works.

The prepared job owns platform and opt-in process
checks, including Linux counters, Windows process handling and POSIX
QEMU. [The exact module split](portable_host.py) keeps these checks in
the full job without marking them as executed by the strict replay.
Twelve modules stay in that host set. Three additional preparation
modules require a Git checkout and run with the preparation job.

At validation 6803fef4 the general Python environment ran all 42 ESPHome
tests with 69 subtest failures because ESPHome was absent. A separate
run using the same modules with Python 3.13.15, ESPHome 2026.9.1 and
isolated aiocoap 0.4.16 passed 42/42. This is a local configuration
recheck only. No physical or firmware qualification follows.

## Windows tests outside the strict set

The [Windows supplement](evidence/windows-20261211/extended/host-windows-84c28d8.json)
at validation 84c28d8 covers the other 15 modules. Open **Existing jobs**
and enter **Supplement** for four jobs, their exit codes and log digests.
Expand a row to see the exact skipped checks and reasons. The three
preparation modules passed 49 tests. The eight benchmark modules passed
376 and skipped 23. The three ESPHome configuration modules passed 35.
The host qualification module passed ten and skipped one. The 23 Linux
tests and one POSIX QEMU test remain unexecuted in this run.

To reproduce, use the clean commit on Windows with the general test
dependencies and the separate ESPHome interpreter from the plan. Clear
optional COAPTIC_ and CORE_COST_ settings and the inherited Python path.
Apply run_existing.SETTINGS. Make aiocoap 0.4.16 available to the ESPHome
interpreter. In each plan.jobs directory run the listed modules together
with Python -B -m unittest -v. Combine stdout and stderr, allowing one
attempt, 300 seconds and 4 MiB per job. The archived JSON preserves the
plan, process receipts and all four checked transcripts. The verifier
compares the recorded digests and named outcomes with prior
rosters. The host qualification unit tests include an intentional simulated
timeout. Its printed inner failure is part of the passing outer test.
No Rust build, device or endpoint performance grade follows from these jobs.

## Candidate host run

Select validation 893cde4e460d78a56877b32be5e095f3bea44602 and Coaptic
25207ace119e793bd552b4d88f49561c1dea8190 for this cohort. The earlier
commands below target their own revisions. Use the two Python environments
described below. Start with clean validation and core checkouts in the
same layout, run from the validation root and choose fresh paths outside it.

```sh
python -B tools/prepare.py --select-macro-locks --expected-revision 25207ace119e793bd552b4d88f49561c1dea8190 --output ../prepared.json
python -B cross-library/benchmark/run_existing.py --suite . ../prepared.json ../host --esphome-python /path/to/esphome/python
```

On managed machines hold the registered lease for that entire second
command. Provide the pinned local tools and crates before going offline.
The prepared report and source checks run before and after the jobs.
The eight prepared lockfiles are confined
to this checkout. Durable host uses its own staged sources and the
explicit blake3 1.8.9 adjustment in run_existing.py. Earlier Syn and
dependency failures remain visible. Do not use this prepared run to
claim an unmodified lock set compiled.

The [candidate receipt](evidence/windows-20261211/extended/candidate-host-1.json)
retains full job commands, test names, skips, counters, source, package,
compiler and log identities. It omits raw paths and live packet captures.
The [matrix](evidence/windows-20261211/extended/index.html) uses this input
for Plugtest, Existing jobs and Host samples. The previous 32 job entries
are retained separately. The current run contains 30 jobs, including
the preparation tests. The Engine and App counts and direction grades
are independent of the benchmark cells. Do not add together overlapping
test invocations or count a repeated smoke check as a new direction.

For an independent run use existing.collect with the new host directory
and report. The stricter candidate_host reader is specific to this dated
campaign. It checks the fresh compilation paths, UTC interval, lock and
toolchain identity, per-binary Rust counts, named test multisets and log
hashes, finite admission summary and dogfood statistics. Digests freeze
a reviewed capture. They do not authenticate an author or imply that
new runs have identical timings. Keep changed outcomes in a new record.

Only the eight series specifically labeled OSCORE in dogfood-oscore
use protection. The other 17 in that job repeat the ordinary cases.
The separate dogfood job ran those 17 without the feature. Two iterations
check exercise of the intended paths. They cannot establish a tail
percentile or throughput ranking. The independent one-shot idle probe
also has no ranking weight.

## Reproduce

Offline replay uses the [normal release procedure](README.md). It checks
the archived inputs by digest, verifies the scenario and job census,
recomputes both reports and challenges the importer with altered receipts.
The digest establishes consistency only. It neither authenticates the
producer nor replays every historical packet. Use live mode to run the
original tests. It does not flash hardware or require a cloud account.

For a live run use a dedicated, clean Git checkout of validation. Clone the
library as `coaptic/` and select the exact candidate below. Prepare the
checkout once. The preparation command changes only its selected lockfiles.
Put the environment and both output paths outside the checkout. Use an
interpreter that provides `python3` on PATH for the DTLS verifier. On Windows
a virtual environment can supply that executable name. The separate ESPHome
Python environment uses ESPHome 2026.9.1 and aiocoap 0.4.16.

```sh
python -m pip install -r cross-library/benchmark/requirements-existing.txt
python -m pip check
git -C coaptic checkout --detach 72ef786a9b5ef310c33806b33c8f20236cb66834
python -B tools/prepare.py --select-macro-locks --expected-revision 72ef786a9b5ef310c33806b33c8f20236cb66834 --output ../prepared.json
python -B cross-library/benchmark/audit_release.py --live-existing ../prepared.json ../new-host-run --esphome-python /path/to/esphome/python
```

Use the registered build wrapper on managed machines. Wrap the last command
with `agent-resources run --id coaptic-core-reusable --directory . --`.
Leave loopback UDP 5684 free and allow real Observe expiry and retry time.
The first live step rechecks the archived evidence. The next step runs the
named commands serially. A fresh directory receives a progress record,
private logs and captures, final receipt, new results.json, matrix.md and
comparison.html. Existing comparisons in the output retain their original
dates and revisions. Only the existing-test section is newly measured.
Keep the entire output private pending review. A failed live job returns
nonzero. Offline replay can succeed with documented failures. Add
`--require-ready` for the separate readiness gate.

The command set is in [run_existing.py](run_existing.py). The release gate
uses [existing.py](existing.py). For each row inspect `existing.jobs` for
the command, cwd, exit status, named assertions, skips and raw-log hash.
The Engine inventory only identifies membership. The App view requires
both the actual per-pair log line and its enclosing group verdict.
The historical rerun is preserved in `existing.app_recheck`. The first
campaign's sidecar timings are checked against the rounded log values.
The newer collector also binds the JSON file digest. Exact build and
preparation details are in `existing.source`, `existing.settings`,
`existing.rustc`, `existing.cargo` and `existing.packages`.

## Limits

Hardware, routed connections, physical persistence, independent DTLS
backends, Linux-specific instrumentation, sanitizer and continuous fuzz
campaigns need separate environments. This host run does not exercise
those deployments. ESPHome configuration tests do not deploy an image.
A transport failure in a diagnostic test remains a failure of that test
even if every directed TD passes. Neither the suite readiness gate nor
Coaptic qualification is advanced by these supplemental counts alone.

### Named local executions

The [local test index](host_inventory.py) follows the full list and run
checks in [current_features.py](current_features.py). It also replays
the earlier adapter jobs. Search by Cargo target, name, profile, revision,
attempt and outcome in **Named tests**. The profile, result and pointer filters
apply together to one position. A missing name in one profile cannot
borrow the outcome or trial pointer from another.

| Attempt | Named executions | Outcomes |
|---|---:|---|
| Features | 8,139 | All passed across 11 jobs and 1,823 distinct target and name combinations |
| Earlier host attempt | 62 | 61 passed and one Tokio test failed. Admission blocked before listing |
| Host adapters | 63 | All passed, including the changed Tokio test and the separate admission check |

The 23 jobs produced 349 target receipts, 52 with verified empty listings.
There is also one job-level blocker with no named outcome. Each receipt
identifies the two log digests and applicable source revisions. A hash of
the launch label is distinct from an executable digest. For peer and
admission fixtures, distinguish the prepared suite from the collector.
Keep the earlier ambiguous parser result for peers with the 37 recovered
outcomes. The original admission job lacked Plugtest YAML. A failed list
and a failed run did not establish the outcome of any test.

The 10,953 positions in local-tests.csv use the union of names per
target within one attempt. Only include a job if it selected that target.
A test missing from that job's list has no execution pointer. The 2,689
unlisted combinations include 134 where the entire target listed no
tests. The other 2,555 have a nonempty target. These are candidates for
applicability review. The list-to-run check found no unexecuted listed
test or skipped result. The 33 decorated execution names retain their
original listing spellings. Input logs and Cargo target ownership are
checked before the index is built.

Join local-tests.csv to local-units.csv by zero-based job and unit.
Inspect the profile's commands, exit codes, log hashes and original
reader errors in the job table. Empty targets remain in local-units.csv
even when no profile lists a name under that target. Of the 8,139
feature executions, the trial index already links 159 No-Response,
424 method and overload and 1,105 other contract executions. The 22
related common-case names are additional links with no grade transfer.
Searching for `problem` gives 31 test names across six profiles, or
186 executions. Two names across those profiles account for the 12
existing trial pointers. The plugtest target contains eight distinct
names across six profiles, or 48 local executions. These include
assertions about deferred scenarios. The assertions grant no wire credit.

### Replay integrity for the December 15 host capture

Replaying the reviewed host requires all ten source records, including
the initial attempt, failed adapters and the separately receipted uploads.
The exact reviewed acquisition keeps its original driver digest. New
captures use the current driver and require their own external receipts.
The common reader requires five distinct executable hashes for this profile
and canonical packet fields. Deterministic payloads may legitimately repeat.
The atomic reader stops for review if two equal-length sequences of at least
eight intervals match at 75% or more of their positions. This screen catches a particular
copying error. It cannot authenticate a collector or prove independence.
The original records remain unchanged.

### Inspect the combined record

Run the documented create and verify commands with the same inputs and
a new private output directory. Revision 46 requires the
[reviewed clean rebuild](FRESH-HOST.md) via `--rebuild STAGE` alongside
the paired receiver record, [Location response controls](LOCATION.md) via
`--location DIRECTORY` (including forms-1), [timing controls](PACED.md)
via `--pace DIRECTORY` (including shifted), [quiet intervals](RETENTION.md)
via `--retention DIRECTORY`, the original pilot, revised pilot and full
[retry timing control](RETRY-PHASE.md) under `--phase DIRECTORY`,
[origin-server control](ORIGIN.md)
evidence via `--origin DIRECTORY`, [the role fixtures](ROLES.md) via
`--roles DIRECTORY` (including lengths-1), [token evidence](TOKEN-ROLES.md)
via `--extensions DIRECTORY` (matched, pairs-1, reset-1, codec-1, adapter-2
and recheck-1), [Observe controls and directions](OBSERVE-ROLES.md)
via `--observe DIRECTORY`, [conditional captures](CONDITIONAL.md) via
`--conditional DIRECTORY`, [discovery controls](DISCOVERY.md) via
`--discovery DIRECTORY` (link-1 and link-2), [five-server controls](DISCOVERY.md#five-server-controls)
via `--directories DIRECTORY` (directory-1 and search-1), the
[native controls](NATIVE-Q.md) via `--native DIRECTORY`,
[Echo trials](ECHO.md) via `--echo DIRECTORY`, [No-Response](NO-RESPONSE.md)
via `--response MASKS_DIRECTORY`, and the earlier upload
and common attempts. The 92-file inventory includes the canonical
matrix.json and 91 derived files. The replay regenerates each derived file.
[Native timing](ROTATIONS.md) uses three original control groups and
needs no new acquisition directory. Earlier exported views retain their
original reader. Use the HTML trial index or trials.csv for individual directions
and their JSON pointers. The related_tests field names possible overlaps
without transferring verdicts. Use errata.csv for scoped RFC Editor records
and requirements.csv for the original-language review queue. The file
passages.csv covers additional statements outside the keyword index.
The [provider examples](PROVIDERS.md) have a separate provider filter
and a providers.csv export. The 13 event-level outcomes also appear in
the historical provider table. Count each once. Neither a responder
example nor an initiator example establishes endpoint interoperability.
The [historical method projection](METHODS.md) uses the same verified
feature record and the tracked process archive. Use methods.csv for
step-level expectations and observations. The summary-only patch
workflows are separate in trials.csv. The contracts.csv export indexes
each declared host test and feature profile once and links to its unique
execution or marks it unlisted. The Observe selector history uses the
earlier Python sender and recorded UDP datagrams.
The [process inventory](PROCESS.md) links the two earlier campaigns
in process.csv. Use process-gaps.csv for unqualified profiles, serial.csv
for paired diagnostic samples, relay.csv for impairment events and
separate.csv for all 100 events from the 22 separate-response traces.
Use cap.csv for the 58 relay events in 16 datagram cap schedules.
Use qloss.csv for the 382 Q-Block loss events, including 38 discovery
packets. The forwarded column is blank for dropped packets in both files.
Use dtls.csv for 956 ordered attempts. A source array, zero-based
first_index and packet count identify the trace slice behind each
digest. Offsets and spans refer to relay events. Only the 22 negative
controls carry host times. Successful application receipts are absent.
The 29 6LoWPAN entries in lowpan.csv each identify one open scenario.
The source digest uses LF line endings. The companion lowpan-steps.csv
covers 306 instruction groups and 390 source lines. Match group_line
to the original sequence entry. When a step uses an alias, alias_line
gives the definition. Feature steps keep their distinct label. Each row points to its description
and the corresponding case review in the matrix. No placeholder is a
device observation. No compression preference establishes delivery.
The two supplementary TLS sources have separate tls-passages.csv
and tls-errata.csv exports. The 34-document register stays separate.
Use protected.csv for 60 OSCORE observations. Host totals are ordered
as listed in host_call_order with client_budgets_ms in the same order.
The fourth duration for each fresh Q-Block1 recovery is the additional
GET under additional_readback_source. A missing request duration on a timed-out
transfer is unknown. A zero checked packet count in the counter controls
means only receipts and trace metadata were reviewed. See the
[OSCORE evidence limits](PROCESS.md#oscore-transfers-and-state).
The process-uploads.csv file gives two retained receipts for each partial
upload. Its two request counts describe the workflow and repeat on both
rows. They are not counts for the individual receipts.
Use counter.csv for message IDs and observer admission. Use observe.csv for counter cancellation, late traffic, callbacks, readbacks
and the superseded fixture attempts. Use roles.csv for counter readings, client receipts, closing windows and
tagged-client results. Empty fields identify measurements outside that
profile. Within-trial port aliases in the JSON preserve socket equality.
Use tokens.csv for token trials. The token-coverage.csv file distinguishes
explicit lengths from automatic controls and records whether a GET was
forwarded. A blank wire length means that no matching GET was decoded.
Use token-rechecks.csv for isolated Reset diagnostics and matched adapter
trials. In codec.csv emitter_role and intended_destination describe the
direction. The action column distinguishes relay writes, packets withheld
from native servers and controls answered or left unanswered by the fixture.
A recorded write alone does not establish delivery. The codec inputs reuse
captured bytes from the direction rows. Do not add them to service totals.
Use origin.csv for the server observations, including original and
corrected grades and the retrospective sender findings. See
matrix.md for the case census and gaps. The files paced.csv and repeats.csv
separate process observations and identical-image pairs from windows.csv
and its earlier acquisition.
The 29 link scenarios have one entry each, regardless of the four empty
transport columns. The historical register contains 483 assignments and
733 individual trials. Keep these separate from the three 370-row runs.
A client failure before an injected loss leaves recovery untested.

Open **Attempts** to compare each scheduled position with the original,
the historical summary and the three later attempts. In obligations.csv,
`role` matches the trial filter. For local derivations, `scheduled_role`
names the input side. Build columns identify the campaign source even
when Coaptic is absent from that position. Use related-slots.csv for
individual links to other profiles. Resolve `common_pointer` and
`pointer` in matrix.json. The 238 distinct links include diagnostics
and unresolved work. Their outcomes cannot fill the clean positions.

Use host-packets.csv to compare the 570 retained packet lists by source
and position. The trace digest includes socket ports. The wire digest
uses direction and bytes only. Equal payloads and millisecond durations
can recur in fixed fixtures. Inspect the original receipts before treating
any two runs as independent. The lock diagnostics preserve every original
BLOCKED grade and distinguish missing receipts from reconstructed bytes.

### Inspect the historical lifetime profiles

Use **Server reuse and soak** and **Long-running clients** in the private
comparison. For the independent source check, run
`python -B lifetime_sources.py GO_MOD_CACHE` in this directory with
local Git history and the original Go module download and extracted
tree. It verifies all five server collector digests in their captured
line endings, the 17 normalized client inputs for each run, the later
supervisor and the pinned Go timer sources. The archive replay itself
uses the original whole-file and section digests without Git history.

The server screens cover a shorter reuse schedule and two 30-minute
campaigns with one interruption and one complete run each. Candidate
full matches the five Historical R-SOAK server supplements. The other
20 rows are under Server lifetime history. Use lifetime.csv for
phase distributions, lifetime-periods.csv for process readings and
lifetime-slots.csv for all 33,700 planned operations. Periods and slots
start at zero. End and before readings are separate. Increases in
private commit and resident working set answer different questions.
The compressed server epoch digests cover the original gzip bytes.
For Reuse, the period digest covers a sorted-key JSON object of all
five original server rows. A missing slot has no invented sample.
The timing pairs in the canonical server rows hold start and elapsed
nanoseconds. A burst shares one planned start, so waiting for other
reads can increase dispatch slip.

The two client trials per library use the original Historical R-SOAK
rows. They overlap on the same host. Use client-periods.csv to locate
each packed epoch, client-slots.csv for all 16,200 service timings and
client-samples.csv for the 1,629 retained process samples. Epochs and
operation numbers start at one in the client exports. JSON array
indices start at zero. The first run has a single ownership probe,
repeated as context in the period file. The second has one check per
worker per period. Initial aiocoap process readings remain excluded.
Absolute timestamps in neither profile establish wall-clock duration.
Both profiles use nearest-rank p95 and p99. MAD is the median absolute
deviation from the median. The retrospective retry spacing, odd-period
split and first 12 server periods add no pass conditions.

### Read the five-server windows

The window export preserves all 200 historical observations in acquisition
order. An endpoint needs at least 20 ticks in each window for CPU resolution.
Unequal service guarantees prevent a ranking even if resolution is sufficient.
The repeated measurements are windows, not thousands of independent packet
trials. See [Kalibera and Jones](https://kar.kent.ac.uk/33611/45/p63-kaliber.pdf)
on repeated benchmark experiments, [NIST on blocking](https://www.itl.nist.gov/div898/handbook/pri/section3/pri332.htm)
and [W3C guidance for accessible tables](https://www.w3.org/WAI/tutorials/tables/).
Run `node check_current_filter.js PRIVATE_OUTPUT` against the reviewed host
export for the independent filter regression examples. It exercises the
predicate and emitted fields without GUI automation. The combined record
and its source links are private and include local build locations.

See [the independent NON profile](NON-OBSERVE.md) for the separate
libcoap and aiocoap controls. None of these changes the coap-rs roster.
After full verification, save the SHA-256 of matrix.json separately.
Run `python -B replay_private.py OUTPUT SHA256` to compare all rendered
files from that input. Add `--comparison OUTPUT SHA256` to archive_rehearsal.py
to repeat this check under the exported source and record the resulting
hashes. This convenience check verifies the derived views. Full verification
against the original local logs still uses current_report.py verify.
