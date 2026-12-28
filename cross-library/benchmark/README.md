# CoAP cross-library benchmark

Use this suite to compare CoAP implementations against the same test cases,
including Coaptic in the client and server roles. The benchmark measures a
host-based unicast UDP profile. It records evidence by case, version, role and
adapter configuration.

## Verify separate Observe cancellation controls

From this directory, run
`python observe_cancellation.py ROOT PLAN_SHA256 FINISH_SHA256`.
Append `--supplement PLAN_SHA256 FINISH_SHA256` only for a separately
sealed recovery of positions that stopped before traffic. The JSON result
keeps both batches. Exit 0 requires all original trials to pass. Exit 1
preserves setup errors, failures and partial results. Exit 2 rejects invalid
evidence. Keep the source files and all captures private.

This version 1 reader covers a separate unprotected loopback counter check.
Use fresh server processes in the [five-server order](native_observe.py).
Alternate explicit-first and Reset-first pairs, then reverse the entire
ten-position order. Each attempt needs a unique six-byte token prefix and
two client sockets. Register at zero, increment to one, require a fresh
notification, then either reject it with Reset or acknowledge a CON and
explicitly deregister. Increment again and require five seconds of silence
and an independent read of two. Use the same 3.2-second spacing before
writes and deregistration, two-second request and registration ACK budgets,
five-second update budget, 250 ms control budget and 120 ms closing window
as the original counter profile.

Pin the exact bytes of `plan.json` and `finish.json` outside ROOT. The plan
identifies the acquisition source `counter.py`, worker and runtime digests,
versions, input revisions and ordered actor, arm and nonce triples. The
finish receipt binds `started.json` and each `trial-NN.json` in slot order.
The start receipt binds the plan. A recovery in `ROOT/supplement` uses
`worker.py`, a distinct plan and nonces, the previous finish digest and
the original setup-error slots. Only a pre-exchange assertion with no
traffic, observations or diagnostic bytes qualifies. Separate launcher
digests are plan-only. The recorded UDP owner carries the observed worker
image. The reader never executes these scripts.
See [the reader](observe_cancellation.py) and
[synthetic records](test_native_observe.py) for the field checks.

A matching Reset diagnostic still prevents a strict pass. Record a
missing registration ACK even if subsequent service works. A quiet
interval cannot prove removal. [RFC 7641 section 3.6](https://www.rfc-editor.org/rfc/rfc7641.html#section-3.6)
describes cancellation and potential Reset loss. Preserve the observed
notification type, application adapter and order. No comparison of
latency, ranking or replacement of an earlier lifecycle grade follows.

## Compare all direct blockwise fixtures

Use the same inputs as the two-way POST replay below, add `--all-blocks`
and choose a separate output directory. Keep that flag on `--verify`.
Open `index.html` offline to filter by client, server, case, profile, order
and fixture outcome. The Markdown, CSV and HTML use the same JSON record.

The reader checks 64 transfers in the four serial runs. It verifies early
GET negotiation at 64 and 16 bytes, late GET at 1,024 bytes, atomic PUT
and POST uploads and the two-way POST. The intermediate profile repeats
BLOCK_02 and BLOCK_05 with 3,000-byte replies. A different negotiation or a
stateless PUT is outside these fixed profiles. Missing evidence, a changed
role, a duplicate or an unexpected exchange stops verification.

A fixture pass covers only the checked steps. For
[BLOCK_04](../../tests/plugtest/td-coap4/block.yml#L160), two Location-Path
segments and complete handler input do not prove the server retained the new
resource. The optional follow-up GET is absent in this profile. The reader
reports those limitations separately. It gives no client display credit.

## Replay two-way POST transfers

Run `python direct_post.py ROOT --plan PLAN.json --finish-sha256 PIN --out NEW`
here with a private, independently pinned direct study. Add `--verify` to
recompute and check an existing export without writing. Exit 0 means all
16 traces meet this fixture. Exit 1 preserves one or more fixture failures.
Exit 2 means the replay or export could not be verified.

The [direct harness](../../crates/coaptic-plugtest/README.md) supplies
`direct-matrix/3` results and synthetic UDP captures. Pin one interop binary.
Use a fresh `COAPTIC_DIRECT_CAPTURE_DIR` for each run. Set
`COAPTIC_DIRECT_ORDER` to forward then reverse for `td_coap_direct`, then
repeat both orders for `td_coap_retrievals`. Invoke the binary with the test
name and `--exact --ignored --test-threads=1 --nocapture`. Keep the following
acquisition records privately. The harness alone does not generate receipts.

* Freeze PLAN.json before testing. Record full Git IDs in `revision`, `tree`
  and `core` for the suite commit, suite tree and Coaptic commit. Include
  `orders`, `cases` and `pairs` in the exact order defined by ORDERS, DIRECT
  and PAIRS in [direct_post.py](direct_post.py). Repeat these fields in
  `supplement` with EXTENDED cases, `bytes` 3000 and `minimum_response_blocks` 3.
* Use SHA-256 of exact file bytes in lowercase hex for all file references.
  Under ROOT, `build/inputs.json` records the plan digest in `schedule`.
  `build/receipt.json` references those inputs in `start` and `interop.exe`
  in `ids.interop`. Record the plan, build receipt and acquisition script
  `run.py` in `measurement/start.json` as `schedule`, `build` and `runner`.
* Under `measurement`, name the four capture directories `forward`, `reverse`,
  `intermediate-forward` and `intermediate-reverse`. Beside each, retain a
  same-stem `.log` and `.json` receipt with `image` set to `interop`, binary
  `sha256`, argument array `args`, process `rc`, Unix nanoseconds `start` and
  `end`, log digest `log` and a `files` map of every capture and results file
  name to digest. Bind `start.json` in `finish.json` under `pre`, the first two
  receipt digests in `proof` and the last two in `extended`. Keep the digest
  of `finish.json` separately as PIN.

The reader checks all 328 file positions and replays only TD_COAP_BLOCK_05.
Each 2,000-byte upload uses 1,024-byte blocks. The response requires one
retrieval at 2,000 bytes and two at 3,000 bytes. Inspect the Markdown summary,
the per-retrieval CSV and the canonical JSON together. A repeated request body,
a cleared atomic Continue bit and changed retained options can overlap.
A missing Size1 on retrieval fails this fixture's literal retention check.
Keep those conclusions scoped to the specific direct runs. The receipt chain
checks integrity relative to PIN. It cannot prove a build origin or client
delivery, or explain a hosted verdict.

## Exercise FETCH response repair

The [Q-Block2 server checks](Q2-FETCH.md) compare the received body and
metadata with the requested selection. They cover continuation, repair,
refusal, timer behavior and recovery at the storage limit. Use the separate
`--repairs` profile to exercise repeated Q-Block2 options, overlapping
requests and mixed valid and out-of-range selections. Use `--interrupt` for
repair after a local send error and `--retry` to check a retained deferred
completion. Keep immediate and deferred results separate.

## Exercise tagged POST recovery

The [tagged POST checks](Q2-POST.md) verify one handler call across
pending results, refused sends and cancellation. They grade early repairs
separately from completion on the original deferred handle.

## Exercise Q-Block1 cancellation

The [paired cancellation controls](Q1-CANCEL.md) check both App roles
over unprotected IPv4 loopback. They distinguish token profiles, require
matching Reset messages and test whether a third upload can start before
two stalled writes are repaired. Build both endpoints separately from
the regression run. Keep captures outside the checkout.

## Compare an audited register with the clean rebuild

Run `native_comparison.py` beside its HTML template and
`native_prerequisites.py`. Supply the register,
follow-up review and their independently retained file hashes. Keep inputs
and exports outside the checkout. Exports include the supplied private
records in full. Review them before sharing.

```sh
python -B native_comparison.py REGISTER.json REVIEW.json \
  --register-sha256 REGISTER_DIGEST --review-sha256 REVIEW_DIGEST --out NEW_DIRECTORY
```

Open `index.html` locally. Select a view, filter by either endpoint and
choose a status to inspect the requirement, build settings and observations.
Pair rows name the client and columns name the server. A dash marks a position
outside the selection. The Markdown and CSV exports use the same record as
the interactive view. Repeat the command with `--verify` to check every
output byte and the file inventory.

**Participant**, **Participant role** and **Participant version** must match
the same scheduled endpoint. To see a library as the server in a pair, select
the library, choose `server` for its role and `pair` for **Scheduled role**.
Version prefixes refer to that endpoint, even if the other endpoint has a
different version. With no participant selected, either endpoint may match.

**Run revision** searches source prefixes in the selected view. A suite or
shared build revision may apply to many positions, including pairs that
never used one of the libraries in that build. Inspect the scheduled endpoints
and individual receipts before attributing a result. Each match shows the
whole position, including trials with other revisions.

The register and outside-study views use historical trial revisions.
Follow-up review uses its own receipts and skips controls. The clean views
and reverse repeat use the clean build. The separate schedules include the
retained build and their runners. The Observe view uses its own server runs.
The report hides and ignores the run filter in aggregate views and in any
view without recorded revisions.

Run `node check_native_filters.cjs python` here with Node.js and the suite's
Python interpreter to exercise the generated HTML on a synthetic pair and a
single server. This optional check models the filters and table in memory.
Browser layout and assistive technology require separate checks.

Select **Execution coverage** to count each position once. Packet passes,
local derivations, failures, separate checks of historical passes, omissions,
approved exclusions and unresolved prerequisites stay distinct. Selecting a
position shows its clean evidence type and next step. A transfer that fails
before the scheduled drop retains its failure. A recovery pass requires a
recorded injection. Search for `#12` to
find exactly position 12.

To include a separate review of recorded nonpasses absent from the clean
rebuild, supply both `--omissions FILE` and `--omissions-sha256 DIGEST`.
The [join checks](native_comparison.py) require the ordered roster, pinned
register, role review, source identities, capacity plan and matching trial
history. The review owns the observations and any additional source hashes.
Check those against the original captures before relying on the observations.
This report checks consistency and linkage only. Controls, archived results
and later diagnostics confer no additional clean credit.

### Inspect the original sections behind a position

Add `--standards ORIGINALS INDEX` using the [plain-text originals and errata
index](#check-original-rfc-references). This checks the 370 scheduled positions
against the reviewed obligations, including both endpoints and versions.
Keep the same inputs for `--verify`. Grades stay independent of these links.

Use **Section or related Plugtest** to select an exact section such as
`7252/4.2`, a related description, or a reference category. Open a position
and expand its sources. The plain-text links lead to the RFC Editor when
selected. Local review needs no network. The source notes give the suite's
interpretation, affected role and limits. Check applicability against the
cell's obligation before treating a passage as a rule for that endpoint.

The [notes](native_sections.json) cover 313 locations across 66 sections.
**Section context** selects cases citing the ten sections without individual
reviewed passages. Each has a short explanation of its purpose. A parent
heading can have separately reviewed child sections. **Suite policy**
identifies the two workloads with no RFC citation. **Section errata** flags
a verified correction in the section even if it concerns a different passage.
`references.csv` includes original line ranges, explicit links and overlaps.
`cells.csv` keeps catalog citations separate from supplemental references.
The 20 related Plugtest descriptions have 60 scheduled directions. Select
a description and open a cell to see its scheduled pairs. Use the
[execution census](#reconcile-the-hosted-plugtest-schedule) for their results.

### Replay the recorded five-library sources

For the Windows IPv4 loopback archive, add both `--source-matrix MATRIX.json`
and `--rebuild REBUILD_DIRECTORY` to the comparison command. Use the same
options with `--verify`. This requires a full suite checkout, including the
adapter sources. Keep the original receipts and directory layout together.
The register pins the matrix. Its Clean rebuild entry pins `end.json`,
which identifies `start.json` and `common-native/results.json`. The start
receipt binds five manifests named `plan.json`, `rust.json`, `libcoap.json`,
`go.json` and `aiocoap.json`. The reader never executes archived commands.

The [source replay](native_replay.py) checks all 370 scheduled positions,
their historical observations and three attempt sets. Its five-peer roster
is separate from the full benchmark inventory. It compares recorded image
hashes, versions and configurations, checks the bundled source files and
keeps the Python interpreter, installed package and wheel distinct. It does
not hash the original executables or establish that the binaries ran.

Select **Clean source replay** to inspect the saved evidence. UDP replay
checks the captured exchange. Vector replay checks a local known-answer
output. Block2 failure replay reproduces the recorded continuation error,
including whether it preceded a planned drop. Record only leaves a blocked
or untested position ungraded. No historical or clean verdict changes.
Both clean views filter by the recorded endpoint configuration and version.
With source inputs, they also match the clean suite and Coaptic revisions.
The position export includes the SHA-256 of each clean result row, encoded
as compact UTF-8 JSON with sorted keys. Packet bodies stay in the input.

### Check the retained builds and reverse UDP repeat

With the clean source replay inputs, add the following arguments.

```text
--repeat "$evidence" "$plan_pin" "$manifest_pin" "$python_image" "$launcher"
```

Use independently retained SHA-256 pins for `five-owner-plan-296.json` and
`five-owner-296/manifest.json` under the evidence directory. Keep the
archived acquisition script `five-owner-296.py` beside the plan. Supply the
aiocoap interpreter image and the acquisition launcher as separate files.
The [repeat reader](native_repeat.py) only reads local files. It never
runs recorded commands, imports the archived package or extracts the wheel.

Keep the clean rebuild layout including `bin`, `suite`, `wheel`, `site`,
`aiocoap`, `cargo.jsonl`, `cmake.log` and the CMake static library. This
extra check hashes the saved executables and selected build inputs. It
compares the wheel package files with their installed and source copies.
It cannot establish which runtime dependencies were loaded.

Select **Reverse UDP repeat**. Each of the original 190 packet positions
has one separate result. Five client challenges precede them. The reader
checks acquisition order, process identities, commands and socket samples,
then replays packets and client output. Matching CoAP bytes on different
socket pairs are visible. A copied complete exchange fails verification.
The cell details and CSV retain the sample and ownership hashes. A sender
failure before a planned drop leaves recovery untested. Other positions
and endpoint grades remain unchanged. The repeat covers IPv4 loopback only.

### Check the outage and server endurance supplements

With the reverse repeat inputs, add both sealed outage directories in
acquisition order and the server endurance archive. Supply independent
SHA-256 seals and the full acquisition revision of the endurance runner.

```text
--supplements "$first" "$first_seal" "$second" "$second_seal" \
  "$server_archive" "$capture_sha256" "$runner_revision"
```

Each outage directory holds `sealed.json`, `plan.json` and one named
JSON record per implementation. Keep the original filenames. The
[reader](native_supplements.py) checks the ordered hashes, reverse
acquisition order, link to the preceding seal, recorded build inputs,
process identities, sampled sockets and clock windows. No recorded
command runs. The [server endurance reader](soak_report.py) checks
the complete archive against the same clean inputs. Run in the existing
benchmark environment with `psutil` installed.

Select **Separate runs on matching images** to inspect both roles for
Block2 interruption and the **server** role for endurance. A client
restarts in a fresh process. The reference receiver would stop on a
restart request with the Block2 M bit set in A and ignore that bit in B.
Both runs grade the sender strictly. The trials also reverse order, so
avoid attributing differences to either change alone. Discarded requests
include the initial block-one request. A stopped restart has an elapsed
time and no completed body. Mixed means the two sender or server grades
differ. A position counts once even with two observations.

**Recorded outside both studies** shows the historical register grades
for recorded positions outside the original clean run and these
supplements. Use the `study_coverage` column in `cells.csv` to select the
same positions. A separate observation leaves the original clean result
unchanged. Partial capture, a missing role or a different build prevents
this optional comparison from being emitted. The evidence can establish
consistency with the saved inputs, never capture authenticity, current
product qualification or a speed ranking.

### Verify open positions and exclusions

With the clean source replay, add the four original decision inputs and
the independent digest of the approved decisions. In order, the inputs
are the initial archive (`open-positions/1`), approval record
(`native-decisions/1`), register (`native-register/2`) and open review
(`open-paths/2`).

```sh
--decisions "$archive" "$approval" "$register" "$open" --approval-sha256 "$approval_pin"
```

The [decision reader](native_decisions.py) checks the original schedule,
follow-up references and each position against the four pinned files.
It requires 32 approved exclusions and 48 separate open positions on
this frozen roster. It checks that adjacent controls match the reviewed
direction and category. A different version, package test or host
control earns no credit. Use the independent approval digest you retained
at review time. A digest alone cannot establish who approved the decision.

Select **Open prerequisites**. **Participant** includes either peer.
**Missing on** names the exact implementation, version, role and feature
identified by the review. Two features missing on one endpoint still count
as one blocked position. A physical test is separate and requires specific
authorization. Use the position CSV for the structured endpoint list and
the original review's next check. The detail, Markdown and CSV show the
category, actor, profile and link count of adjacent controls without grade
credit. Search by scope, applicability or control type. The version filter
matches the scheduled endpoints, even when a control used a newer build.

### Replay separate Observe server runs

With the source replay inputs, add `--observe-run DIRECTORY SEAL_SHA256`
once for the sealed Reset log review and once per independent repeat, in
display order. Each directory holds `plan.json`, `seal.json` and a `fresh`
directory with its profile (`plan.json`), `record.json` and five
`server-NN.json` files numbered 00 to 04. Supply the seal digests separately.
The first digest must match the role review. Each repeat uses the identical
plan and different process, token challenge and packet timing evidence.
The reader checks recorded hashes and process timestamps. These records
alone cannot authenticate execution. Keep source captures private.

[The independent counter reader](native_observe.py) accepts complete,
quiet runs of this fixture. It checks the exchange on both sockets,
registration ACKs, update order, explicit cancellation, Reset and final
readback. It checks each worker start against the time available for setup
with 20 ms for clock granularity. Only the sealed runs bind the entire
diagnostic stream. A matching Reset message in that stream can explain a
partial grade while the wire checks hold. The original diagnostic digest
alone cannot establish what the server logged.

Choose **Observe server runs** to see each server in its own column.
The status filter groups identical strict grades. Changed grades appear
under Mixed or Mixed including FAIL. Open a cell for each run, the
wire review and any option findings. Missing registration ACKs remain
failures even with a correct final readback. The separate observation
never fills a missing clean position. Unexpected traffic or incomplete
runs require separate review. Keep those inputs and their original grades.

The [small synthetic example](test_native_comparison.py) shows both input
formats. To try it without endpoint files, run this Python from the benchmark
directory and supply a new output directory when prompted.

```python
from hashlib import sha256
from pathlib import Path
import native_comparison as report
from test_native_comparison import sample

register, review = sample()
pin = sha256(report.encode(register).encode()).hexdigest()
review["evidence"][report.BASE] = pin
check = sha256(report.encode(review).encode()).hexdigest()
record = report.reconcile(register, review, pin, check)
folder = Path(input("New private output directory > "))
folder.mkdir()
for name, content in report.render(record).items():
    (folder / name).write_bytes(content)
```

- `native-history/1` contains the ordered schedule, versions, build images,
  common attempts and historical observations. A local derivation can
  support a known-answer test only. Pair directions are distinct.
- `native-follow-up/1` binds the register digest under
  `evidence["Historical role register"]`. Include one row per historical
  pass missing from the clean rebuild, in register order. Include both
  endpoints for a pair. Retain the original trial list after its first
  archive row in `prior`. List control-only sources in `control_sources`.
  Every supplement names a source, its container hash, pointer, slot,
  optional sidecar hash, observation and outcome. The optional `revisions`
  array supplies additional source revisions for filtering.

The input reviewers still have to check the captures, applicability and
oracles. The comparison checks consistency and evidence linkage. It cannot
authenticate a capture or turn separate runs into an identical rebuild.
Every image must match its registered version. The register keeps the
original grade, any historical update, its profile, outcome, limits and
evidence separate from the follow-up review. Updates from an untested
position require a documented partial or failed outcome. The ordered evidence
pointers must match the row's reference list. Each historical update requires
its own pointers and SHA-256 digests. A single follow-up exchange can still
describe both endpoints through distinct role observations.

A follow-up is supported only when every non-control result passes.
All-failure sets are marked failed. Without a pass, failure or partial
observation, the position stays pending. Other combinations are partial.
Separate checks leave both the register and clean grades intact.

## Read a blocked native case

An open position keeps its `NOT TESTED` grade until the scheduled
endpoint behavior is observed. The [prerequisite helper](native_prerequisites.py)
adds three fields after a review of the exact source, build and role.

| Execution | Required capability | Testability |
|---|---|---|
| BLOCKED | UNIMPLEMENTED in a named, frozen peer | UNTESTABLE with that build |
| AWAITING HARDWARE | No missing native prerequisite identified | PHYSICAL TEST REQUIRED |

Record each missing feature against the version of the endpoint that
lacks it. If both endpoints lack a feature, list both on the same case.
On import, each prerequisite must identify exactly one endpoint and version
on that row. Repeated or ambiguous labels invalidate the report. Source
review still determines whether the feature is actually missing.
For example, an OSCORE persistence test cannot run on a build without
an OSCORE context. A build with a native context still needs physical
evidence for a power-loss claim.

Keep both groups open with zero pass credit. A timeout, an incomplete
adapter or a codec result cannot establish that a native feature is
absent. Preserve actual endpoint failures. Track approval for any
exclusion separately. Test a different version or provider under
its own identity and retain the original row.

## Reconcile the hosted Plugtest schedule

Use the uploaded ZIP and external source pins described below. Run from
this directory with the matching version of the suite catalog.

```sh
python -B plugtest_census.py "$archive" --sha256 "$digest" \
  --suite "$suite_commit" --library "$library_commit" \
  --acquisition "$run_id.$attempt"
```

Get the [run ID and attempt](https://docs.github.com/en/actions/reference/workflows-and-actions/variables)
from the workflow that uploaded the archive. A rerun keeps the run ID and
increments the attempt. Supply both values and the source commits independently
of the ZIP. The reader checks all four values on every version 20 receipt.
It lists only present, matching groups in `bound_groups`. A missing group
still counts as missing even when the expected run is known.

For local version 19 receipts, replace `--acquisition` and its value with
`--unbound`. The inventory then shows a null acquisition and no bound groups.

For older suite revisions with a Coaptic-only DTLS_03 server, also pass
`--legacy-dtls` with `--unbound` (version 1) or `--acquisition` (version 2).
For the intermediate fixture with both loss servers but no stock OBS_09
server, use `--pre-update` with `--unbound` (version 3) or `--acquisition`
(version 4). For the fixture with stock updates but no stock cancellation,
use `--pre-cancel` with `--unbound` (version 5) or `--acquisition` (version 6).
For the fixture with stock cancellation but no stock restart, use
`--pre-reset` with `--unbound` (version 7) or `--acquisition` (version 8).
For the fixture with stock restart but no stock OBS_11 server, use
`--pre-loss` with `--unbound` (version 9) or `--acquisition` (version 10).
For the loss fixture before the stock OBS_04 server, use
`--pre-refresh` with `--unbound` (version 11) or `--acquisition` (version 12).
For server refresh before stock OBS_07 and OBS_08, use
`--pre-terminal` with `--unbound` (version 13) or `--acquisition` (version 14).
For the removal roster before stock OBS_05, use
`--pre-off` with `--unbound` (version 15) or `--acquisition` (version 16).
For the client-off roster before the stock OBS_13 and OBS_14 server, use
`--pre-blocks` with `--unbound` (version 17) or `--acquisition` (version 18).
Choose the roster from the pinned source. Earlier fixtures
permit skips and refuse passes for unavailable roles. The current fixture
requires both directions to run. Every group in an archive must use the
same receipt version.

Only a hosted receipt with an independently supplied run ID and attempt detects
unchanged copies from another run or attempt. This check cannot detect someone
rewriting the identifiers before upload or establish that packets match a
claimed outcome.

### Compare hosted schedules

Run [plugtest_history.py](plugtest_history.py) with two to eight independently
pinned archives. Supply the ZIP digest, tested suite and Coaptic commits,
workflow run and attempt, then the hosted receipt version from that suite
revision. Use 2, 4, 6, 8, 10, 12, 14, 16, 18 or 20 as described above. The example compares
the stock client restart roster with the loss roster.

```sh
python -B plugtest_history.py --out comparison \
  --run "$older_zip" "$older_digest" "$older_suite" "$core" "$older_run.$older_attempt" 10 \
  --run "$newer_zip" "$newer_digest" "$newer_suite" "$core" "$newer_run.$newer_attempt" 12
```

Use a new output directory. Open `index.html` offline to filter the full
schedule and expand any verdict. The Markdown and CSV exports use the
same `record.json` data. Input order determines the columns. The report
keeps intermediate failures and flags changes in verdict or required
execution, even when a later run returns to the original result.

Repeat the same command with `--verify` to check all saved files against
the original archives without writing. The command rejects missing, extra
and changed exports. A verified report keeps its evidence status. Exit 1
still signals an unresolved result or control. Invalid input or output
exits 2.

Use **Required in every column** to isolate positions with the same census
problem across all supplied runs. The `same_required_problem` CSV column
contains that status for each matching direction. Matching a single
column leaves this test across all columns. Missing receipts are evidence
gaps. Skipped fixtures, changes in eligibility and supplemental controls
stay separate. An unchanged census can include repeated failures, and
repeated failures can have different causes.

With version 20, the two stock server positions for OBS_13 and OBS_14
show three results. Census is the group verdict. Scheduled is the receipt
for registration with implicit block size. Control is a separate run with
an explicit 1,024-byte block size. A control never replaces a scheduled
result. Only census and fixture changes count toward changed positions.
The census verdict and stock Observe filters must match in the same
column. Choose **Match column** to restrict that match to a single run.
Every column stays visible for context.

In `positions.csv`, empty profile grades mean the profile was outside
that roster or direction. MISSING means a receipt was expected. The
additional `observe-starts.csv` lists six expected starts per version 20
run, including missing starts. OBS_13 starts once per profile and OBS_14
starts twice. The table distinguishes expected body sizes from reported
callback sizes and byte and format matches. Block2 GET counts compare
each request token with the registration token. They do not count unique
tokens. Recheck the captures before drawing conclusions about the wire.

From receipt version 14, the **Separate token control** filter checks
supplemental coap-rs client requests to each server implementation.
These appear once each beside the scheduled Coaptic client rows.
A correct control exchange leaves a wrong-length scheduled request open.
The control, census and column selections must match in one run.

The version 14 format spans the introduction of this export. An absent
file in that version is labeled **No export or missing**. Later rosters
and incomplete files show **Missing evidence** for absent controls.
Earlier rosters have no such comparison. A repeated pair of GET and ACK
bytes across jobs may be a message ID collision or copied evidence.
Every matching entry is flagged, including an earlier observation. The
reader preserves failures and withholds a successful comparison exit for
missing, uncertain, repeated or unsuccessful controls.

In `positions.csv`, `control_grade` and `control_sha256` refer only to
the explicit Observe profile. The `token_control` column gives the separate
assessment and `token_controls_file` points to `token-controls.csv` for
each eligible comparison. That file distinguishes planned lengths from
observed bytes, including zero, and links the scheduled and separate
roles, verdicts, archive pins and packet hashes. Protocol bytes cannot
identify which process sent them or establish application delivery.

Use **Unavailable fixture** to find the positions that the selected roster
cannot exercise. The filter must match the same column as the profile and
census verdict. Counts describe eligibility, including positions missing
a census receipt. They do not count observed skips. The position CSV adds
the reason, prerequisite, next check and references only in unavailable
columns. These positions overlap census totals. The reasons and DTLS notes in
all views describe the reference checkout of the reader. Verify historical
wording and backend choices at the linked revisions.

The version 20 schedule has 16 unavailable positions.

- OBS_02 needs a stock server that issues repeated NON notifications.
  [RFC 7641 §3.5](https://www.rfc-editor.org/rfc/rfc7641.html#section-3.5)
  allows the server to choose the type independently of registration.
  This suite uses a NON GET. The [scenario notes](../../tests/plugtest/td-coap4/block.yml)
  also permit CON registration.
- All three DTLS_02 directions have an alert conflict. The [scenario](../../tests/plugtest/td-coap4/dtls.yml)
  expects `decrypt_error`. For an invalid record MAC, [RFC 6347 §4.1.2.1](https://www.rfc-editor.org/rfc/rfc6347.html#section-4.1.2.1)
  recommends discard and specifies `bad_record_mac` if an alert is sent.
- The 12 DTLS_04 through DTLS_07 directions require [raw public key
  negotiation](https://www.rfc-editor.org/rfc/rfc7250.html#section-7).
  The scenario lists extension numbers 122 and 123. The [IANA registry](https://www.iana.org/assignments/tls-extensiontype-values/)
  assigns 19 and 20. Keep that conflict open alongside the missing fixture.

The DTLS directions share a transport backend. The successful-handshake
descriptions specify `/secure` during setup and `/test` in the GET check.
The [catalog](../../crates/coaptic-plugtest/expectations/catalog.json)
uses `/secure`. A harness pass covers only the exercised path.

The reader rejects repeated run attempts, unbound archives, conflicting
versions for one suite commit and different Coaptic commits. Missing
groups remain visible when at least one group is bound. Exit 0 means
only PASS and allowed SKIP were reported and all required stock
profiles passed. Exit 1 retains a comparison with other outcomes,
including missing profile receipts or failed controls. Exit 2 signals invalid inputs or an output error.
Neither a matching commit nor a receipt identifies the complete peer
build or verifies the packet content. Keep these files private until
reviewed for publication.

The default DTLS-enabled schedule covers 59 scenarios in three directions
each. The reader checks the exact scenario IDs in the expectation catalog
against a fixed roster before it reads group results. The roster test compares
all 177 positions with the identifiers in the
[vendored CoAP#4 files](../../tests/plugtest/td-coap4/). A change to both the
catalog and the group receipts cannot silently shorten the schedule.

The [test harness](../../crates/coaptic-plugtest/README.md#directional-test-receipts)
records each group before reporting its failures. The reader rejects duplicate
positions, unknown directions and unexpected fields. An older archive without
receipts shows missing rows even if its group tests succeeded. Exit 1 preserves
missing or failing positions. Exit 2 means the input was invalid. Exit 0 permits
documented fixture skips, which receive no pass credit. A receipt describes the
harness verdict only. Check the corresponding wire evidence separately.
For CORE_10 through CORE_12, `WRONG_TOKEN_LENGTH` means the request missed
the test condition. It receives no pass credit and exits with status 1.
Historical CORE_10 and CORE_12 receipts alone cannot prove token length.

For the token, refresh, loss, restart and cancellation readers below,
add `--receipt-version 16` when replaying the resource removal roster.
For those readers and the resource removal reader, add `--receipt-version 18`
for the client-off roster. For the roster with stock blockwise Observe,
add `--receipt-version 20` to these readers and the client-off reader.
Use the version of the tested suite.

## Inspect empty token server controls

Use the original observe-notifications archive from a run that includes
[the supplemental tests](../../crates/coaptic-plugtest/README.md#empty-token-server-controls).
Supply the archive digest, source revisions, run and attempt independently.

```sh
python -B token_server_replay.py "$archive" --sha256 "$digest" \
  --suite "$suite" --library "$library" --acquisition "$run.$attempt"
```

The reader shows all six scheduled CORE_10 and CORE_12 statuses and checks
the full 72-position CORE group for omissions. The four extra rows below
`controls` use stock coap 0.28.1 as the client against each server. They
exercise one four-byte token and one empty token per server. The self-pair
shares an implementation. The server can be exercised independently even
when a scheduled client cannot request an empty token.

`VERIFIED` covers the supplemental request and response bytes. Roles and
delivery to the application come from the harness. The bytes alone cannot
prove the process of origin. Swapping two distinct exchanges with the same
token between servers can escape detection. The reader rejects identical
exchanges between controls, including a possible message ID collision. The allowlist
requires exactly the public fixture exchange, which is stricter than the
Plugtest. An absent export cannot establish server failure.

Exit 1 keeps any missing, wrong-length or unsuccessful position visible.
Exit 2 indicates invalid input or ambiguous evidence. Exit 0 requires
successful controls with matching packets and 72 reported CORE passes.
Supplemental controls never replace scheduled outcomes or qualify a product.

## Replay Observe after a client stops responding

Use the version 18 hosted archive from the
[client-off fixture](../../crates/coaptic-plugtest/README.md#observe-termination-after-the-client-stops-processing).
Supply the expected source and run identities from the upload job.

```sh
python -B observe_off_replay.py "$archive" --sha256 "$digest" \
  --suite "$suite_commit" --library "$library_commit" --acquisition "$run.$attempt"
```

The first three rows cover the scheduled directions. The last two are
focused controls against the Coaptic server. Read the scheduled `receipt`
and wire `status` separately. A focused control cannot fill a missing row.

* Two acknowledged notifications precede five unanswered sends. Compare
  `suspended_intervals_us` to the original randomized interval and its
  successive doublings. Each send must carry the next representation.
* Inspect `probe_intervals_us` and `continued_on` on the stock server.
  The publisher must complete each of PUTs 5 to 8 within one second of
  the preceding send, before the expected retry. Starting 96 seconds after
  the first unanswered notification, PUTs 9 to 11 probe the old observation.
  PUTs 12 and 13 drive the new client. Any of these numbers in `continued_on`
  identifies traffic to the old client, even if the new client succeeded.
* `recovery_wait_us` runs from the fifth unanswered send to the fresh GET.
  It must cover the last timeout plus three quiet probes. A local command
  drives the Coaptic server, so its probes have no PUTs on the wire.

`WIRE_VERIFIED` covers this fixture's server tap. The tap alone cannot
establish callback delivery, the time an internal timer fired, or the
moment an observer was removed. `UNRESOLVED_TIMING` marks a boundary
that the capture clock cannot resolve. A definite `WIRE_FAILURE` takes
precedence over timing uncertainty. Inspect `issues` and `timing_limits`
together. Only a definite wire failure paired with a PASS receipt sets
`pass_contradicted` to true. A false or missing flag gives no pass credit.
A malformed or incomplete exchange
can yield `TRACE_MISMATCH` even if its harness receipt says PASS.
Exit 1 keeps these outcomes, missing captures and failures visible. Exit 2
indicates invalid inputs or reused observer histories. Exit 0 requires
all five wire checks and three scheduled passes.

## Replay Observe resource removal

Use a version 16 hosted archive with the
[deletion and format change tests](../../crates/coaptic-plugtest/README.md#observed-resource-deletion-and-format-change).
Supply the expected identities from the upload job.

```sh
python -B observe_terminal_replay.py "$archive" --sha256 "$digest" \
  --suite "$suite_commit" --library "$library_commit" --acquisition "$run.$attempt"
```

Compare each scheduled `receipt` to the packet `status`. The six scheduled
trials cover both scenarios in all three directions. The other four are
focused controls against the Coaptic server. They cannot fill a missing
position. Reusing a complete registration and its two updates, including
the recovery phase, invalidates the comparison even across different taps.

* OBS_07 deletes the resource. Expect a confirmable 4.04 followed by
  an independent GET that also returns 4.04.
* OBS_08 changes the Content-Format. Expect a confirmable 4.06 followed
  by a successful GET of the new bytes in format 42.

These are the CoAP#4 fixture expectations. See
[RFC 7641 section 4.2](https://www.rfc-editor.org/rfc/rfc7641.html#section-4.2)
for the scope of the response codes. Check `terminal`, `readback` and
`continued_on` separately. Seeing the new representation does not establish
removal of the old observer. The stock server tap includes a second client
performing nine mutations. Three PUTs probe the original observation before
a fresh registration. Local server probes leave no publisher packets.

The reader checks three seconds between readback and recovery on each
available tap. A tie at a timing threshold remains unresolved at capture
precision. Exit 1 retains failures, missing evidence and uncertainty.
Exit 2 signals invalid inputs or repeated phases. Packets alone cannot
prove internal removal, probe execution, process identity or delivery to
the application. A harness failure stays visible even with verified bytes.

## Replay an Observe server restart

Use the original version 14 archive with [observe_refresh_replay.py](observe_refresh_replay.py).

```sh
python -B observe_refresh_replay.py "$archive" --sha256 "$digest" \
  --suite "$suite_commit" --library "$library_commit" --acquisition "$run.$attempt"
```

Read each scheduled `receipt` beside its packet `status`. The three scheduled
directions have separate captures. The two focused controls have no receipt
and cannot replace a missing trial. Repeated copies of either observation
phase invalidate the comparison, even with changed times or endpoints.

CoAP#4 OBS_04 uses a 160-second wait for the default Max-Age. The
stock server capture also includes six publisher PUTs. The fourth seeds
changed content on the restarted server before the wait. Read
`restart_put_to_refresh_us` and `last_change_to_refresh_us` separately.
`repeated_server_mids` measures server sends on the same observer route.
A repeated ID before the 247-second default exchange lifetime fails this
profile. A value exactly at a timing boundary remains unresolved at PCAP
resolution. A definite metadata or ID failure stays visible alongside
that uncertainty. Client receipt times cannot establish server ID reuse.

An ACK proves no application delivery by itself. The live fixture checks
each callback against its packet. These are controlled refresh requests
on loopback. The test does not establish automatic renewal or persistence
through a device reboot. Exit 1 preserves failures, gaps and uncertainty.

## Replay notification and acknowledgment loss

Use the version 12 archive for both mixed directions of CoAP#4 OBS_11.
For the server refresh roster, add `--receipt-version 14`.

```sh
python -B observe_loss_replay.py "$archive" --sha256 "$digest" \
  --suite "$suite_commit" --library "$library_commit" --acquisition "$run.$attempt"
```

Read `scheduled` for the harness verdicts and `rows` for packet checks.
The two scheduled mixed trials have server captures. The three focused
controls run separately. The self-pair control cannot fill a missing
scheduled capture. The reader checks the stock client's port-derived
token, both retry histories and the order of the last two notifications.
It rejects reuse of the registration, either loss exchange or recovery.

The stock server tap additionally shows the separate publisher. The last
PUT changes the resource while the fifth CON is still pending. Check
`overlapping_notifications` and `no_retry_us` separately. A new value is
not a retransmission of the previous one. The no-retry windows apply only
to this unchanged-resource profile. See [RFC 7641 section 4.5.2](https://www.rfc-editor.org/rfc/rfc7641.html#section-4.5.2)
for the rule on superseding a transmission.

The PCAP rounds timestamps down to microseconds. `UNRESOLVED_TIMING` means
an interval at a cutoff needs finer timestamps. The live grader checks the
five-second bound in nanoseconds. A valid wire history can accompany a
failed application delivery check. The PCAP alone cannot verify that the
transport discarded a packet or count application callbacks. Exit 1 keeps
these failures, missing histories and inconclusive cases visible.

## Replay an Observe client restart

For hosted versions 10, 12, 14, 16, 18 and 20, check the two scheduled mixed directions
and three separate controls against the original packet histories.
Use `--receipt-version 12` for loss or `--receipt-version 14` for server refresh.
The default remains 10.

```sh
python -B observe_restart_replay.py "$archive" --sha256 "$digest" \
  --suite "$suite_commit" --library "$library_commit" --acquisition "$run.$attempt"
```

Read `scheduled` for the three group verdicts. Only the two rows marked
`census` under `rows` have corresponding group captures. A focused
self-pair run cannot supply the missing scheduled self-pair capture.
The checks follow [RFC 7641 Section 3.5](https://www.rfc-editor.org/rfc/rfc7641.html#section-3.5)
and the [CoAP#4 OBS_06 fixture](../../crates/coaptic-plugtest/README.md).
An ACK instead of the expected RST ends the stock client trial early.
In the other direction the stock server can honor the RST and still
fail the registration and representation checks. For that direction
the reader requires nine publisher PUTs and three full seconds of silence
measured as three separate intervals after Changed responses.

Missing or malformed evidence stays visible. Repeated observer histories
invalidate the input. Exit 1 retains a failed or incomplete result. Exit 2
signals invalid inputs. The archive cannot establish application delivery,
a hardware reboot or compliance beyond this fixture.

## Replay explicit Observe cancellation

Use the upload digest, tested suite and library commits, and run and attempt
numbers from the job. The hosted OBS_12 reader accepts receipt versions
8, 10, 12, 14, 16, 18 and 20. Use `--receipt-version 14` for the server refresh roster.
The default remains version 8 for older archives. Use
`--receipt-version 10` for the stock restart roster and `--receipt-version 12`
for the loss roster. It reads the original ZIP without extracting it.

```sh
python -B observe_cancel_replay.py "$archive" --receipt-version 10 --sha256 "$digest" \
  --suite "$suite_commit" --library "$library_commit" --acquisition "$run.$attempt"
```

Read the three scheduled receipts under `scheduled`. Of the four capture
rows, only the stock server's `census` trace comes from the scheduled trial.
The other three are separate focused tests, with no extra pass credit.
`stock_fault_signature` distinguishes the specific stock metadata, sequence
and message IDs from a generic wire failure. A client can cancel with the original token, see
no more updates and register again with a fresh token even if the server
misses [CoAP#4 OBS_12](../../tests/plugtest/td-coap4/block.yml) requirements
for an ACK and Content-Format. See [RFC 7641 §3.6](https://www.rfc-editor.org/rfc/rfc7641.html#section-3.6)
and [§4.1](https://www.rfc-editor.org/rfc/rfc7641.html#section-4.1).

The exact loopback fixture requires 14 observer datagrams, two matching
taps for the self-pair and all eight PUT exchanges on the stock server tap.
It checks the three one-second quiet periods there with 50 ms tolerance per
interval and at least 2.85 seconds between cancellation and recovery in all
directions. These are fixture checks. They do not establish protocol deadlines.
`missing_format` lists zero-based observer datagram positions. Capture
silence alone cannot establish what an application displayed.

Exit 0 requires all traces to match the success profile and all three
scheduled receipts to pass. Exit 1 preserves failures, disagreements, missing evidence
and unexpected traffic in JSON. Exit 2 rejects invalid inputs or duplicate
observer histories. No endpoint qualification follows from these checks.

## Inspect stock server blockwise Observe receipts

Use the version 20 archive to check the Coaptic client against the stock
coap-rs server. Supply the same independent pins as the census.

```sh
python -B observe_stock_blocks.py "$archive" --sha256 "$digest" \
  --suite "$suite_commit" --library "$library_commit" --acquisition "$run.$attempt"
```

Read `grade` for the protocol verdict. A successful control acquisition can
still record `FAIL`. Only the scheduled profile has a `census` verdict and enters
the 177 positions. It leaves the block
size implicit. The explicit control requests 1,024 bytes and has its own
grade. OBS_13 starts with a 2,000-byte representation. OBS_14 runs twice,
starting with 32 and 2,000 bytes respectively. Each start uses a fresh
server. Read the counts in this order.

| Field | What it tells you |
| --- | --- |
| `publisher_verified` | The server tap confirms the publisher exchanges for the attempted steps. |
| `taps_verified` | The two observer taps agreed on the packets they recorded. |
| `expected` and `deliveries` | Expected byte lengths and actual application delivery lengths, in order. |
| `matching_bodies` and `matching_formats` | Counts of byte-exact callbacks and callbacks carrying text/plain. |
| `reused`, `distinct` and `unknown` | Additional GETs compared with the observation token. Only distinct tokens meet this fixture. |
| `unconfirmed_publications` and `missing_deliveries` | How many of the three steps lack a publication confirmation or callback. A timeout can leave later steps unattempted. |

Exit 0 requires matching pass receipts for both cases and both profiles.
Exit 1 preserves a failure or absent receipt in the JSON. Exit 2 rejects
conflicting grades, impossible counts, invalid inputs or mismatched identities.
For a version 19 local ZIP with the same directory structure, replace
`--acquisition` and its value with `--unbound`. No run identity is checked
in that mode. Counts alone cannot detect relabeled copies, verify packets,
establish why a delivery stopped or qualify a product. Use the
[local capture option](../../crates/coaptic-plugtest/README.md#stock-server-and-blockwise-observe)
for an independent wire check.

## Replay the hosted Observe block exchanges

Run [observe_block_replay.py](observe_block_replay.py) from this directory.
Keep the original `observe-notifications` ZIP outside the checkout. Supply
the upload receipt's SHA-256 and the expected suite and library Git commits
from the job. For a pull request the suite commit may be a merge commit.
Do not derive the expected identities from the archive under test.

```sh
python -B observe_block_replay.py "$archive" --sha256 "$digest" \
  --suite "$suite_commit" --library "$library_commit"
```

These four rows come from focused tests of coap-rs and Coaptic clients
against the Coaptic server in TD_COAP_OBS_13 and 14. They have no census
credit. Use the stock receipt reader above for the opposite server direction.
The verifier checks each registration, notification, ACK and Block2 exchange
in capture order, including ETags and both pieces of every 2,000-byte body.
Follow-up tokens must differ from the observation token
([RFC 7959 Section 3.4](https://www.rfc-editor.org/rfc/rfc7959.html#section-3.4)).
Exact option encodings, payloads, packet order and counts describe these
fixtures. Other valid exchanges may fall outside this profile.

| Report status | Interpretation |
| --- | --- |
| `WIRE_VERIFIED` | The complete fixture trace agrees with its counters and any supplied positions. |
| `RUN_ERROR` | The runner recorded an error. Counters cannot establish packet contents or the cause. |
| `MISSING_COUNTERS`, `MISSING_CAPTURE` | Evidence is incomplete. Keep the case open. |
| `TRACE_MISMATCH`, `COUNTER_MISMATCH`, `POSITION_MISMATCH` | Inspect the original evidence before drawing a conclusion. |

New counter files also record three token comparisons from the literal
fixture GETs. They compare bytes directly, separately from the endpoint
decoder. Positions use zero-based indices in the time-ordered trace after
removing exact repeats by sender, destination and bytes. OBS_13 compares
requests 2, 6 and 10 with registration 0. OBS_14 compares request 4 with
registration 0, then 10 and 16 with registration 8. The only recorded
relations are `same`, `different` and `unresolved`. A different trace length,
endpoint mismatch or unrecognized encoding cannot establish token reuse.
Earlier counters have no position data. Mixing both counter formats within
one archive is invalid.

A run error stays a run error. A `position_conflict` means the decoded
counters cannot account for the observed comparisons. The positions
alone cannot verify a transfer, identify a cause or recover a failed
packet. A complete trace must also agree with any supplied comparisons.

Exit 0 requires four verified traces. Exit 1 retains every row for inspection.
Exit 2 rejects invalid inputs or reused evidence. Identical ordered CoAP
datagrams within a job cannot prove two independent executions, even if
ports or timestamps differ. This check cannot authenticate a relabeled
capture by itself. Preserve the external job receipt and review
`suite_dirty` for preparation changes. No result grants endpoint,
application delivery, benchmark or qualification credit.

## Verify the portable regression baseline

Use the replay environment described below. From this directory, run
`python -B audit_cases.py` to verify the method lists and run the six
groups in separate processes. Use `python -B audit_release.py --require-ready`
for the archived qualification gate. A successful regression run can
coexist with an incomplete qualification run.

The [benchmark roster](audit_methods.txt) covers independently checked
wire messages, Block1 atomicity, discovery matching, Observe cancellation,
extended tokens, client admission, receipt validation and test execution.
The [other five groups](portable_methods.json) cover the selected portable
tests in the existing tools. The runner checks method identities and the
start, success and stop events. A skipped, failed, missing, extra or
duplicate method in a selected module invalidates the run. Changes to
this directory's test modules also require a roster review.

This is a host regression baseline. The inventory omits hardware, prepared
live builds and host-specific jobs. A fixture or codec test cannot qualify
a native endpoint. Keep measurement inputs, credentials, packet traces
and local build paths outside the checkout. Compare retries and timings
only for matching builds, capacities, profiles and network conditions.

The [process runner](../../tools/interop/README.md) and the
[Plugtest harness](../../crates/coaptic-plugtest/README.md) have their own
live prerequisites. Additional peer programs in [peers](../peers) are
suite adapters. Building an adapter does not establish a library capability.
For a concrete admission experiment see the
[libcoap NSTART procedure](../peers/limit-c/README.md).

## Replay the archived evidence

From cross-library/benchmark in a clean checkout, activate a fresh virtual
environment. The rehearsal used CPython 3.14.4 on Windows x64.

```sh
python -m pip install -r requirements-replay.txt
python -m pip check
python -B audit_cases.py
python -B audit_release.py
```

Run both audits in the fresh environment. The portable interop tests
import BLAKE3 for EDHOC credential fingerprints. The archive replay
selects a smaller set of interop tests and can succeed without loading
those modules.

The archive audit verifies the normalized December record digest and runs the full
[benchmark roster](audit_methods.txt) with the same method and lifecycle
checks as `audit_cases.py`. A mismatch stops the replay. The audit replays wire,
resource and timing checks, challenges the oracles with altered observations,
checks the rejected encoder trial, reproduces the Markdown and runs the
selected tool regressions. It does not start a live endpoint campaign,
access a device, or assign current qualification. A successful audit exits
zero even when the evidence contains a measured failure. Add
`--require-ready` to exit 3 after successful replay of an incomplete suite.
An unexpected digest or failed test is an audit error. Historical records
stay bound to the corresponding revision of this procedure.

## Check original RFC references

From this directory, use unmodified RFC Editor plain-text files for the
34 entries under `originals` in [the source map](rfc_source_map.json).
Keep the original bytes under lowercase names such as
[rfc7252.txt](https://www.rfc-editor.org/rfc/rfc7252.txt).
Save the [errata index](https://www.rfc-editor.org/api/v1/errata.json) locally.
Keep the same input files for replay and choose a new output directory.

```sh
python -B audit_sources.py "$texts" --index "$feed" --out "$new"
python -B audit_sources.py "$texts" --index "$feed" --out "$new" --verify
```

The check compares all 71 reviewed reports in scope and records the complete
input digest. Use `audit_errata.py --index "$feed"` to require the exact archived
index or `audit_errata.py --live` to check the current scope for changes.
Review any changed source before updating the pins.

Start with `summary.md` for the 30 cases, supplemental references and the
original lines for 20 verified corrections. The record separates a reviewed
link from a line overlap. An overlap alone says nothing about applicability.
`positions.csv` lists 2,831 keyword locations and 497 contextual passages.
Line numbers count from one with LF boundaries. The 869 rows in `sections.csv`
distinguish exact citations, broader references, additional references and
locations outside the list. A section range stops at the next heading.

The canonical `record.json` also records the 14 profiles, 88 Plugtest
descriptions and 177 scheduled CoAP directions. Check execution separately
with the [hosted census](#reconcile-the-hosted-plugtest-schedule). Related
descriptions can use different roles and fixtures. A keyword can occur in
an example. Neither grants test coverage, pass credit or an exclusion.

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

### Reading interruption results

The interruption runner pauses an existing server after block zero. It also
discards requests for block one from a client, waits for unsuccessful exit,
then starts a fresh client from block zero. The 16-second interruption and
five-second recovery budget belong to this loopback profile.

[RFC 7959 section 2.2](https://www.rfc-editor.org/rfc/rfc7959.html#section-2.2)
requires a Block2 GET sender to clear M and the receiver to ignore it.
The reference responder ignores this bit while serving the transfer. Replay
checks all original request bytes for the strict client grade. Two additional
diagnostics show whether the interrupted request was retried unchanged
before bounded exit and whether the fresh client reported the complete body
within budget. A successful restart cannot erase a sender error or missing
retry. It says nothing about recovery in the original client process.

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

## Thirty-minute server soak

R-SERVER-1800 runs all five servers together on Windows IPv4 loopback.
It reuses the five-minute screen's rotating order and fixed 64-byte blocks.
Every 30 seconds a serial reference client makes 20 steady reads and four
burst downloads per server. It then takes only block zero, closes the socket
and checks a full download and a small read on a replacement socket.
The reader verifies the messages, body bytes, metadata and order independently.

Use the five recorded executables, Python environment and adapter from a
clean common capture. Both P-GET and P-BLOCK2 must have passing **server**
traces. Client results stay separate. Use the pinned dependencies in
`requirements-replay.txt`. Keep the output directory private and outside
the checkout. Each invocation needs a new directory.

```sh
python server_soak.py COMMON/results.json BIN SMOKE --rehearse
python server_soak.py COMMON/results.json BIN SOAK
python soak_audit.py SOAK --common COMMON/results.json --sha256 DIGEST
```

Save the printed digest independently. It covers file names and raw file
hashes. A digest calculated after the fact establishes a review baseline
only. Replay the rehearsal with its own directory and digest. It has one
period and no verdict. Missing finish records stay partial. Keep failed
and interrupted attempts separate. For original archives without worker
receipts replace `--common COMMON/results.json` with `--legacy`. Legacy
mode checks the recorded workload and reports the old process counters.
It cannot attribute those counters to the UDP worker or verify a build.

A complete run requires 60 periods, 1,560 useful reads per server including
300 downloads, and 60 verified abandonments. The service budget is 100 ms
per operation, dispatch slip at most 1 second and quiet time at least
6 seconds before recovery. The absolute steady p95 change between the
first and last ten periods must stay within 5 ms. Peak sampled private
memory growth above the first end sample must stay within 8 MiB.
Keep each peer's failures. Unreviewed server diagnostics prevent a pass.
The reference measures elapsed time including its own work. The five
processes share a host, and CPU and memory samples exclude setup. No speed
or memory ranking, client-library result or product qualification follows.

### Compare one server capture offline

Keep the acquisition commit and the printed digest separately from the
archive. Use a checkout with matching acquisition scripts. The export
accepts either LF or CRLF source files. It rejects a different revision
in the receipt or a change to any of the four recorded scripts.

```sh
python soak_report.py SOAK NEW_REPORT --common COMMON/results.json --sha256 DIGEST --runner ACQUISITION_COMMIT
```

Open `NEW_REPORT/index.html` locally. Filter by server or verdict and expand
a server for its distribution, recovery and process history. Each chart
uses the same scale across servers. The period table also gives the exact
values. `summary.md`, `operations.csv` and `samples.csv` use the same record
as the comparison. The CSV slot index starts at zero. Times are in
nanoseconds except CPU seconds. Memory counters are bytes.

A complete capture can contain failures. The command writes the report
and exits unsuccessfully for any nonpassing or ungraded server. An
interrupted prefix shows observations without a verdict. The export omits
packet bodies, process identifiers, sockets, paths and diagnostic text.
Keep it private because source and executable identities remain visible.
Retain the original capture and independent pins for verification. The
export cannot establish provenance by itself. Legacy captures lack the
required worker receipts and use the separate replay above.

### Inspect variation within a server soak

Add `--variation` to the report command above and use a new destination.
Repeat the command with `--verify` to check every byte in that destination
without writing. Verification supports the original five-file report too.
The additional view uses the same acquisition, deadlines and verdicts.
It is a retrospective description of one run. No peer ranking is eligible.

- `operations.csv` adds dispatch position, offset and absolute service-time
  change. Calculate changes only between consecutive verified reads of
  one type in a period. An error removes both adjacent pairs. A complete,
  error-free run has 1,140 steady and 180 burst pairs per server. The
  nearest-rank p95 describes those pairs. It measures application duration
  including the reference client. [RFC 3393 §1.2](https://www.rfc-editor.org/rfc/rfc3393.html#section-1.2)
  defines a separate one-way packet delay metric.
- `rotation.csv` splits each workload by first through fifth dispatch.
  Slip starts at the scheduled target. All four burst slots share the
  20-second target. Offset starts at the first dispatch in the same slot.
  The first server has zero offset even when the entire slot is late.
  The cyclic order retains the same neighbors. It cannot isolate host load
  or predecessor effects. Subtracting percentiles cannot identify cost.
  Errors count toward dispatch and budget checks. Intentional abandonments
  supply no verified read duration.
- `windows.csv` gives process CPU change within each sampling window and
  time from a verified abandonment through the replacement download,
  including quiet time. A failed abandonment or download has no span.
  The gap check and the later control read remain separate. A measured
  span can accompany a short gap or control failure. When a launcher
  starts a distinct worker the report identifies both images. The UDP
  worker supplies the counters.
  CPU deltas can be zero with useful work. The smallest observed increment
  does not establish timer precision. Private bytes and RSS can overlap.
  Their signed changes compare end samples and never replace the growth test.
- Only completed captures have a useful read rate. Divide all verified reads
  by total wall time, including idle time and errors. This scheduled workload
  cannot measure saturation. Consecutive operations share state, time and
  a reference client. Do not treat them as independent trials. See
  [NIST on time dependence](https://www.itl.nist.gov/div898/handbook/eda/section3/eda35c.htm)
  and [RFC 8239 §1.2 on repeatability](https://www.rfc-editor.org/rfc/rfc8239.html#section-1.2).

The server and verdict filters apply across the page. The workload control
selects a dispatch table and its chart. Each workload has one scale across
all five servers, retained when filtering. The tables provide numeric
alternatives to the charts following the
[W3C guidance on complex graphics](https://www.w3.org/WAI/tutorials/images/complex/).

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
the preflight cases, exact windows and criterion. Regrade it with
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
Measure each reply from the start of its request through the completed
receive. A notification uses the triggering POST as its starting point,
including time spent waiting for the writer's reply. The serial process
trials must occupy separate intervals and have distinct relative event
timings. The fixed schedule can yield identical packet bytes.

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
