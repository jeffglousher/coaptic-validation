# Five endpoint release audit

[Open the offline matrix](evidence/windows-20261211/extended/index.html) or
read [all protocol trials](evidence/windows-20261211/extended/PROGRESS.md)
and [all timing windows](evidence/windows-20261211/extended/TIMING.md).
The [canonical record](evidence/windows-20261211/extended/progress.json)
is a materialized index over immutable input records. It carries the trial
profile, verdict, reason and relative JSON Pointer, including the source
revision for each participating Coaptic build. The original archive stays
intact. A SHA-256 check detects substitution relative to a trusted checkout.
It cannot authenticate the person who collected a file.

The **Upload depth** tab compares release 1e43e51 against 9b7fe6d at
identical storage capacities. Run `python block1_q_receipt.py STAGE NEW`
at validation 63d9c4c with the documented Windows depth controls and clean
`coaptic-benchmark-source` pointing at 1e43e51. Keep the original builds.
Use the registered Cargo lane with two jobs, incremental disabled and
the same Rust 1.99.0 release flags. The driver requires a fresh library
and application rebuild and checks compiler, lock, source and both units.
It reuses the original offer and peer binaries. Use build.core and build.binary
for the measured Coaptic server. The reference field records the earlier
control and the current collection script. Keep NEW private. The
[byte comparison and both service grades](evidence/windows-20261211/extended/BLOCK1.md)
link to the frozen loopback capture. A smaller App is a local storage
result. The matched service failures remain failures.

The original direct write test at f90a27c returned offset zero for
both outgoing Q-Block roles. The fixed public test in `tests/block_sweep.rs`
requires IdentityMismatch with the entire transfer unchanged across all
seven datagram SZX values. Run `cargo test --locked --test block_sweep`
and `cargo test --locked --all-features --lib q_receipt_ -- --nocapture`.
The latter prints the Q window, transfer, pool and whole App sizes.
These measurements overlap. Do not sum them. The network regression uses
the shared storage under classic Block1. It supplies no Q-Block wire grade.

In **Gaps**, expand a requirement to inspect each untested direction
and source build. Search by a precise role such as `go-coap 3.6.0 → coaptic`.
The Go and separate-provider evidence stays attached only to matching
directions. Optional coap-rs mapping records are visible from the setup
and sequential cells. They do not satisfy a combined exchange. Profile
failures remain visible under Release, independently of missing evidence.

The **First protected PUT** tab follows each independent EDHOC setup with
an authenticated CoAP application exchange. Coaptic f90a27c and e07fcad
each completed eight initiator and eight responder trials across four
balanced rounds. libedhoc 0363bd3 processed the handshake. The Python
envelope and aiocoap 0.4.16 application peer have separate responsibilities.
The native aiocoap handshake failures retain their original grades.

Only the two native children restarted on each attempt. A single Python
driver created fresh OSCORE contexts throughout. The observer recorded six
datagrams per attempt. Trailing traffic after the final observation was
outside the measurement. The initiator's PUT can queue during context
validation. The responder's observed PUT begins after request protection.
The retained record binds checks, roles, bytes, counts and timestamps.
Rechecking the application contents and exporter freshness requires a
fresh live run. No context or credential bytes are retained.

Run `python first_put.py CORE STAGE LIBEDHOC NEW_PRIVATE_FILE` at validation
758e752 with `tools/interop` on PYTHONPATH and the checked build directories
`STAGE/edhoc-candidate` (15 codegen units) and `STAGE/edhoc-rs-1` (18).
Use the pinned independent libedhoc build with its manifest from the
method 3 suite below. The driver checks both images and manifests before
and after measurement. The Windows run used Python 3.14.4 with blake3
1.0.8, psutil 7.2.2, cryptography 49.0.0 and cbor2 5.8.0. See the
[32 observer records](evidence/windows-20261211/extended/first-put-1.json)
for source digests and timings. The result is descriptive only.

The **Direct EDHOC** tab compares the optional coap 0.29.0 router and
EDHOC build with Coaptic f90a27c and aiocoap 0.4.16. Both handshake and mapping
cells for the four directions link to these trials separately. Both Rust directions
finished with paired session receipts on the repeat. Shared Lakers ancestry
and unverified exporter equality limit the result to PARTIAL. The Python
responder omitted format 64 on message 2. The client omitted 65 on messages
1 and 3. These fail the selected explicit-format profile. The original
Python client observer stop is BLOCKED and has no packet credit.
No application request was forwarded. These are setup observations only.

For a fresh run, use the locked optional Rust fixture and Python environment
described by the two input records. Build the Coaptic example with
`rs_pair_build.py` at 2928fd2 on the registered Windows lane. Run
`python rs_direct.py STAGE NEW_PRIVATE_FILE` at 443cccb for the original
policy or 3715bab for the amended order. Keep the two policies separate.
Build and observation receipts bind the compiler, options, code, images,
dependencies and host. Use a fresh private destination and review the new
pins before replay. PID and timing metadata stay local. Neither keys nor
datagram bodies are in the redacted records. The replay checks message
shapes and correlations against those records. It cannot rederive the
cryptographic results from the retained metadata.

The **Go versions** tab keeps 40 original OSCORE and Q-Block decisions
beside later native and provider tests. Filter for `go-coap` to see the 12
roles involving 3.6.0, all originally untested. The 16 original passes
in this view involve other stacks. The result selector grades only the
original schedule. A free-text search also covers the later results.
Expand each control to inspect the exact role, commit and raw record.
One direction can have multiple distinct controls. Never count them as
additional scheduled passes. See [the Go procedure](PLGD.md).

The [Discovery tab](DISCOVERY.md) compares unicast directory delivery
and optional filtering. The 37 initial observations include three queries
per non-Coaptic server from the native Coaptic client. A further 65
observations cover every query direction at 8116fba with fresh reference
sequences. Coaptic repeats stay attached to the same cells. All five
servers passed. Only libcoap and aiocoap demonstrated filtering. The
C, Go and coap-rs query adapters use separate images from full-directory
clients. The earlier timing observations use different builds. The 45
additional discovery checks carry no performance or parser grade.

## Common cases with the current Block2 executables

[All 370 decisions](evidence/windows-20261211/extended/COMMON-392.md) use
the same executable and package fingerprints as the current Block2 timing
campaign. Compare protocol status and timing for those artifacts only.
Client fixtures and traffic profiles differ between campaigns. Keep the
original Go 3.6.0 schedule and all earlier failures in the release view.

At validation 2171959 run `python -B common_refresh.py STAGE NATIVE NEW.json`
from this directory. Reuse the private builds described in the current
Block2 instructions. This check starts new processes for each trial.
It records five nonce-based controls and every datagram. The two aiocoap
C.1 cases lacked cryptography in the base interpreter. At 48b74eb run
`python -B common_vector_repeat.py NEW-VECTOR.json` with requirements-replay.txt
to check just those cases. The same aiocoap package and script passed
in both roles. Retain the original blocked outcomes. Only public C.1
inputs and outputs are used. No protected UDP inference follows.

## Current development profile coverage

[All 32 native socket measurements](evidence/windows-20261211/extended/FIXED-PROFILES.md)
are from the original [development suite](../../tools/benchmark/development_suite.md)
version 3 at validation 21f66d6 and Coaptic 6b539f1. Only PLAN.md differs
from dc685f9. Cargo rebuilt Coaptic and all four fixtures. The prepared
suite verified 1,024 bodies totaling 6,950,912 bytes. The 20 concurrent
cells each observed 31 completions overlapping another client Call,
distinct loopback sockets and equal completed bodies per endpoint.

Follow the original prepare and run commands from a clean source pair.
Retain prepared.json, build.log, the four binaries and result.json in a
new private directory. The project function in development_replay.py
checks this exact acquisition, strips hostnames and private paths, verifies
binary hashes and preserves the samples and loopback socket identities.
New executions require separate receipts. Replay reuses the original
validators and checks phase bounds, lane counts and storage accounting.

The synchronous and asynchronous Service implementations each request
282,000 bytes for startup-allocated pools. Adding pool ownership to the
App gives 2,528 more bytes than fixed Service in both modes. The same
16 KiB representation heap is separate. Neither adapter nor scratch
is added twice. All clients use allocated pools. Process CPU stayed
at zero or one tick on each side. This short run gives no CPU ranking.
Separate synchronous Observe checks cover both security modes.
The older version 2 receipt cannot be paired with version 3.

## Withheld memory experiment

[All paired server measurements](evidence/windows-20261211/extended/TABLE-PINS.md)
compare 6b539f1 with f26e66a at validation 370ffd4. Use the same version 3
prepare and run commands for both clean revisions. Pass the baseline
preparation with `--client-from` on the second run. Run the original
`compare` on the two receipts. The baseline reused the exact binaries
from 21f66d6 with identical toolchain, native inputs and Coaptic source.
The candidate rebuilt Coaptic and all four executables. The local
`development_replay.project` step binds both acquisition digests and
removes private paths and hostnames. Replay verifies pinned evidence and
separates the follow-up process check from the original size hypothesis.

A focused check failed on the baseline's 24-byte empty vector header.
Using a zero-length array on just the three allocated protocol tables
saved 72 inline bytes. All four affected server working sets increased,
by 16 KiB synchronously and 20 KiB asynchronously. Across the 28 fixed
controls the change ranged from −40 to +24 KiB. This one ordered pair
per configuration cannot identify a cause. The candidate was reverted
at 8bfa76b. The earlier 42be1f7 loss remains a separate result.

## October benchmark archive

[October benchmarks](evidence/windows-20261211/extended/OCTOBER.md)
rebuilds the CoAP portion of the October 22 Windows campaign from its
three archived plans and all 1,980 server windows. The benchmark reads
the pinned archive in memory. It verifies ten files and 2,289 indexed
members, checks the schedule, readiness and work counters, and
reconstructs 396 configuration summaries from the original timings.
The offline view provides 72 combinations of driver, message type,
payload and concurrency. Select a metric and expand the cell to see
every scheduled attempt. Window indices start at zero in both views.

Of 264,000 planned operations, 263,945 completed. Go 3.5.4 missed seven
NON requests in one Rust-driven window. Two invalid Python-driven
windows and one invalid DTLS window left 48 operations unaccounted.
No credit comes from the patched compiler control. HTTP/3 stays outside
the totals. The original 393 eligible rows include the reference and
codec fixtures. No new ranking follows. In 510 of 1,977 windows with
samples, the coarse server-tree CPU difference was zero. The driver
wall interval covers process setup and warmup. Never turn these samples
into a per-operation CPU or memory claim.

[October 23](evidence/windows-20261211/extended/OCTOBER23.md) adds 72
CoAP views with 504 configurations at b9b83d8. Recompute 2,520 windows
from the original receipts, check timing boundaries and rank table,
and verify case and server order after sorting by timestamp. The Python
strata share one schedule. Each CoAP group cleared the 60-second gap.
There are 336,000 completed requests including the codec fixtures. Four
local probe edits were present. Keep October 22 losses on their original
builds. The CoAP totals exclude 90 HTTP/3 windows. The optional idle
check failed during protected readiness. No idle grade follows.

The clean export includes comprehensive-windows-20261022 and
current-windows-20261023. Other historical benchmark directories
remain separate. The export uses a temporary folder with a 170 MiB cap.
The strict gate must still report incomplete coverage while work remains.

## Earlier independent profiles

The Profile history tab and [per-attempt table](evidence/windows-20261211/extended/PROGRESS.md)
include the complete [independent inventory](../../tools/interop/independent-profiles.json).
Its seven original receipts contain 33 attempts for 18 selectors. Seven
Observe and token directions include 15 earlier failures. The 11 older
EDHOC option selectors overlap both later campaigns. Only the Observe
and protected-token work pairs two native endpoint stacks. The EDHOC
option fixture uses native libedhoc with a custom aiocoap mapping.
Retain the unresolved reverse Q-Observe server exit even though the next
capture passed on the same source pair. A queued cancellation produced
no result. These runs are separate from the 181 process cases.

Offline verification restores each original digest, checks selectors and
build identities and replays protected_tokens.grade on the four Linux
controls. The 64-byte GET / received an authenticated refusal. Only the
32-byte positive trials reached a successful POST /counter. The viewer
links to receipt metadata and an index. It copies no raw commands,
credential material or process logs into these rows. The historical raw
fixtures still require private handling. This is evidence replay.
No live interoperability campaign runs as part of the offline command.

## Paired Block1 uploads

[Counter checks and timings](evidence/windows-20261211/extended/BLOCK1.md)
cover 36 original and 42 current windows. Select **Paired Block1** to
expand an arm and inspect its six windows. The supplemental fixture
uses identical data on both senders. Each server compares the body
against the expected bytes before incrementing its counter. An aggregate
readback cannot prove which sender caused an effect. Check the Continue
M bit separately under the selected atomic contract in
[RFC 7959 section 2.3](https://www.rfc-editor.org/rfc/rfc7959.html#section-2.3).
The 108 observed writes on coap-rs remain visible alongside 1,620
Continue responses with M cleared in each campaign. All 60 group
deadlines per arm were met, including groups with refusals. The nearest
rank p99 of 60 observations is the maximum.

Use a clean Windows checkout with the private upload-1 and clients-2
inputs required by block1_retry.pin. At dbdb6f9 run block1_paired.py
STAGE NEW_OUTPUT, first with --pilot and a fresh directory. At 8b17dcc
run block1_slots_build.py STAGE/upload-slots-1 under the registered
Cargo lane with two jobs and incremental off against Coaptic 801e306.
The core matches dc685f9 except for PLAN.md. Check that both Rust targets
rebuilt. At 268e6bf use block1_slots.py with the same two arguments as
the original, again with a separate pilot. Retain plan.json, each
numbered window and finish.json. The dated replay reconstructs these
files from each local JSON bundle and verifies the collection digests.
Raw samples start and end on the same monotonic clock. Each event
records lane, send start, request hex, receive time, reply hex and
verification time. Lane 2 reads the counter. The 500 ms timeout applies
per block round. This historical collector expects the selected response
options. A different response such as Max-Age on a 5.03 would interrupt
that window without an atomic grade. All recorded windows completed.

The one-slot profile returned 4.08 on block zero from the second sender
48 times in each arm. The code alone cannot prove resource exhaustion.
Varying only receive capacity in one executable restored all 48
completions and increased inline App size by 4,792 bytes. Of that
difference 4,096 bytes are the additional receive body. The remainder
includes metadata and alignment. Retain the original capacity loss.
The two-slot results do not change the one-slot profile or the historical
370-cell schedule. Thirty-seven of 78 server windows registered zero
CPU ticks. Never rank these costs.

## Fixed-capacity timing control

The [polling campaign](evidence/windows-20261211/extended/BLOCK1.md#fixed-capacity-timing-control)
compares Coaptic waiting for socket readiness or the next App deadline
with a request to sleep for 1 ms after each poll. The comment about
matching poll intervals in the archived Rust example describes only the
sleep modes. The host scheduler determines actual sleep time. The two
timing modes use one binary with two receive bodies and a 35,552-byte
bound App. Both retained Coaptic library artifacts match the fresh
8b17dcc build byte for byte. The example recompiled. The collector checks
each Coaptic worker's actual argument list before the idle interval.

At b565bb6 use block1_wait_build.py STAGE STAGE/upload-wait-1 with the
same lane, settings, Coaptic 801e306 and earlier slot build. At 46722ef
use block1_wait.py STAGE NEW_OUTPUT. First add --pilot with another fresh
output directory. The first pilot on c6a7552 stopped before traffic when
the observer read an uninitialized binding. It earned no credit. The
corrected pilot covered eight configurations. For the 64 full windows
archive plan, finish and each window in order as the JSON object produced
by block1_slot_view.assemble. Use sorted compact keys, UTF-8 and gzip
level 6 with mtime 0. The compressed record has a separate digest.

Timing is from scheduled group release through the independent counter
check. Each group covers one or two uploads. The first includes the
initial readback. The eight pairs of window maxima all cleared the largest
of 16 identical-mode differences. The paired median change was −95.24%.
This measures the Windows adapter and wait policy. The CPU floor remains
unmet. All eight primary readiness windows reported zero CPU ticks.
Keep the four peer trials per round and the earlier capacity loss visible.

## Block1 storage refusal and recovery

The [storage refusal table](evidence/windows-20261211/extended/BLOCK1.md#storage-refusal-and-reuse)
compares Coaptic 801e306 with 61683af. This is a selected explicit storage
policy under [RFC 7959 section 2.5](https://www.rfc-editor.org/rfc/rfc7959.html#section-2.5)
and [section 2.9.3](https://www.rfc-editor.org/rfc/rfc7959.html#section-2.9.3).
A saturated atomic receive pool has no useful smaller block or request
size to suggest. The Coaptic gap response remains 4.08. The capacity
response is 4.13. The old version echoed the incoming Block1 M flag on
refusal. The new version omits the control option. Both versions rejected
a 4,160-byte upload at block 64 with 4.13 and no effect. The new version
also omits the old final-block echo on that path. Overflow is a separate
Coaptic control. No new one-slot concurrency credit follows.

At validation 9753e19 use the same existing lane and settings to run
block1_refusal_build.py STAGE STAGE/upload-refusal-1 with core 61683af
and the earlier upload-wait-1 artifacts. Verify fresh compilation of both
targets and unchanged per-mode App sizes. At 451e3be run
block1_refusal.py STAGE NEW_OUTPUT. Retain all 26 trials and pack as for
the timing control. Reuse the identical upload server from each prior
peer build. The two service windows reverse arm order. The extra return
trial interchanges ports without a restart. Each checks the effect count
after both initial admissions but before the first completion. Complete
all admitted bodies and read the counter again. Then the second sender
starts a new operation on the same port. Verify one more effect and
repeat with opposite roles. This is controlled reuse on loopback.
No automatic client retry, persistence, memory parity or timing rank follows.

The atomic pool and fixed byte limit are distinct. The overflow probe
observed no Size1 on either version. Keep the known-limit recommendation
in [RFC 7252 section 5.9.2.9](https://www.rfc-editor.org/rfc/rfc7252.html#section-5.9.2.9)
open. The existing oracle checks the rejection and absence of an effect.
It does not award credit for advertising a limit.

## Repeat with the storage fix

Run `block1_wait.py STAGE NEW_OUTPUT --candidate` at validation 43c4b68
after a separate --pilot and the refusal build above. Keep 801e306
available in the control source directory. Use the same 64-window order,
four unchanged peer images and timing rules. Retain both pilot records
privately. The first candidate pilot used the correct binary but still
labeled the active profile with the old core. It earned no credit. Replay
checks both the core label and executable against the build record.

[Candidate timing](evidence/windows-20261211/extended/BLOCK1.md#candidate-timing-repeat)
on 61683af reproduced the timing effect. All 576 Coaptic uploads across
the four modes completed with the required atomic replies. The worst
group time decreased in all eight pairs, with a median reduction of
95.26% and a range of 94.87% to 95.67%. The largest identical-mode
difference was 1.177 ms. Seven of eight primary readiness windows recorded
zero server ticks. This comparison isolates the socket wait policy within
the new binary. It cannot attribute any speedup to the storage fix or
establish a peer CPU rank. All four independent controls confirmed all
144 writes apiece. The coap-rs Continue replies still cleared M.

## Fixed byte limit and immediate reuse

At 206d864 run `block1_refusal_build.py STAGE STAGE/upload-size-1` on
802ad69 with the same registered lane and earlier control directory.
At a790b3e run `block1_refusal.py STAGE NEW_OUTPUT --limit`. Archive
the 26 trials as in the first refusal comparison. This repeats the
61683af fixture and the four unchanged peer controls. The two fixed
4,096-byte one-slot builds have an additional check for
[Size1 on 4.13](https://www.rfc-editor.org/rfc/rfc7252.html#section-5.9.2.9).
The [encoding rule](https://www.rfc-editor.org/rfc/rfc7959.html#section-4)
permits one unsigned integer of up to four bytes. Here the receive
capacity is known and the recommendation applies. A vacant slot is a
separate prerequisite. This number describes reassembly. The application
accepts only its 1,024-byte fixture, so there is no claim that it stores
a 4,096-byte request.

The [replay](evidence/windows-20261211/extended/BLOCK1.md#fixed-byte-limit-and-reuse)
separates rejection, size indication and recovery. Both versions
returned 4.13 at NUM 64 without changing the counter. Only 802ad69
reported the 4,096-byte limit. Both then refused the first block of a
valid, differently tagged 1 KiB upload from another port. The count
stayed at zero. This fails the immediate reuse target. Keep the
successful port reuse after a completed transfer separate. Neither
trial tests waiting for expiry or physical persistence.

The lower-level Rust regression at 802ad69 uses a 1,024-byte pool.
A trial 31-byte profile was rejected at configuration. The corrected
test failed on 61683af before the change. A separate review case
reproduced the incorrect hint on oversized request options during
development. The final test requires no hint in that case. The OSCORE
control reads the size only after authenticating the reply. These
core tests do not qualify an independent protected peer.

## Longer process CPU windows for paired Block1

The [CPU window table](evidence/windows-20261211/extended/BLOCK1.md#longer-block1-cpu-windows)
includes the pilot, full observations, misses and identical-image variation.
The **Long CPU** view separates the server from the independent Python driver.
Each process row refers to the same useful work. Inspect the raw window for
each individual pair's first dispatch, second dispatch and verified completion
in ns from active start. The samples include the two counter checks in every
pair. No release is skipped. A miss at the next release is evaluated against
the exact next integer timestamp. A separate count keeps the earlier 125 ms
threshold. Neither count determines CPU resolution.

Reuse the depth stage, release binaries and Python environment. The two
programs are the three-slot, 4096 B Coaptic profile and libcoap 4.3.5. This
tests measurement resolution for these two programs only. Both had confirmed
all three unfinished uploads in both orders. Other servers also passed the
service requirement. This experiment cannot select a strongest peer.

For a fresh collection at 9227c15 run the following with a clean checkout
from cross-library/benchmark. Use the same stage and two fresh directories
on the local evidence disk. Allow 2 MiB of raw windows per invocation.

```text
python -B block1_pace.py STAGE PILOT --pilot
python -B block1_pace.py STAGE FULL --pilot-folder PILOT
```

The first measured pilot at 62e1c99 preceded the guard. The guard
at 9227c15 accepts that exact sealed receipt or a new pilot from the
identical collection checkout. It verifies both workers and all uploads
before creating the full capture. Keep partial attempts. Repack both
directories with the same assemble and gzip procedure as the depth study.
A new release needs its own reviewed seals. Do not overwrite earlier data.

The independent reconstruction in test_block1_pace.py rebuilds each
expected request and reply directly. The digest covers each sender index,
request and response length (one byte each), then the actual two messages,
in lane order. Receipt order is not inferred. Only expected byte streams
get full timing grades. Each window sends 4,211,723 CoAP bytes. Coaptic
echoes Block1 on the final ACK. Its responses total 496,565 bytes against
487,349 for libcoap. Either reply form can satisfy the atomic fixture.
This difference matters for endpoint costs.

Windows reports user and kernel time in [process times](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-getprocesstimes).
The 15.625 ms accounting increment was observed on this host. It is not
a portability assumption. Keep [process cycles](https://learn.microsoft.com/en-us/windows/win32/api/realtimeapiset/nf-realtimeapiset-queryprocesscycletime)
as a separate raw counter. Never convert cycles to elapsed time.
The independent driver includes packet construction, waiting, exact byte
checks and hashing. The server cost includes its local runtime. There is
no idle subtraction. Rates and work differ from the phase experiment.

## Three unfinished uploads and the cost of a third slot

The [Block1 register](evidence/windows-20261211/extended/BLOCK1.md)
and **Upload depth** table start with the same five servers as the
paired upload study. Every operation has its own Request-Tag. The
three UDP endpoints take turns issuing requests. Their unfinished
uploads overlap. An independent GET checks each counter transition.
The common body permits aggregate effect checks only. All evidence
is from local unprotected Windows UDP. No device inference follows.

Use the verified Python, native builds and stage from the calibration.
At d4c85fa run `python -B block1_hold.py STAGE NEW_OUTPUT` for the
original two-operation target. In both orders the Coaptic server
declined the third prefix with 4.13, completed both admitted PUTs and
accepted a fresh operation on the refused sender's socket. The other
four servers acknowledged all three prefixes. coap-rs cleared M on
60 Continue replies in each order. Its writes completed but it
failed the selected atomic policy. This difference in the amount of
service explains why these private byte readings cannot rank memory.

At 3e17f09 with the Coaptic source link at 9b7fe6d run
`python -B block1_depth_build.py STAGE STAGE/upload-depth-1` on the
same two-job release lane. The core only differs from 472b188 in
PLAN.md. The Rust 1.99.0 library outputs must match both hashes from
the verified recovery build. The new example must compile. The
2 x 4096 B control must still measure 35,552 B as a bound App.
The larger slot size is a storage setting. The handler accepts only
the exact 1 KiB test body. No 4 KiB service was tested here.
All Coaptic configurations use the original handler, readiness loop,
2 x 1152 B receive and transmit datagrams, 1 x 4096 B transmit
body, four duplicate entries and two Observe entries. Only incoming
body storage differs. At b71ef11 run
`python -B block1_depth.py STAGE NEW_OUTPUT` for both targets and
all seven configurations in both orders. Pack each directory with
block1_slot_view.assemble, sorted compact JSON, default ASCII escapes
and gzip with mtime zero under the pinned interpreter.

Three full slots added 4,792 B, including 696 B beyond the nominal
4,096 B body. The 3 x 1024 B treatment removed 9,216 B from the
three-body App solely by lowering its byte limit. Both three-slot
profiles completed three original writes plus reuse in both orders.
The two-slot control failed the new three-operation target twice.
Keep that failure visible even though it passed the two-operation
target. The same peers confirmed all writes. Both coap-rs trials
again failed the selected atomic profile. No claim about maximum
peer capacity, equivalent buffering, CPU rank or sustained stability.

## Recovery after an oversized request

At 7a02baf use `block1_refusal_build.py STAGE STAGE/upload-size-2` with
472b188 and the same lane. At e775493 use
`block1_refusal.py STAGE NEW_OUTPUT --reuse`. Keep the two slot counts,
two reversed service rounds, successful-release tests, four peer images
and same 4,160-byte input. Use the previous packing and digest rules.

[Results and wire pointers](evidence/windows-20261211/extended/BLOCK1.md#recovery-after-overflow)
keep every result from both comparisons. The earlier collection had
no explicit upper bound for an immediate restart. Neither sender
completed. For the repeat we froze 500 ms from receipt of 4.13 to
the next sender's first block including the counter read. This is
a local recovery objective. A later successful upload is partial.
Missing the actual overflow gets no recovery credit.

Both versions returned 4.13 with Size1 of 4,096 at NUM 64 and the
counter stayed zero. On 802ad69 the new sender began after 1.3250 ms,
received 4.13 and left zero effects. On 472b188 it began after 1.5521 ms
and completed 16 blocks with one effect confirmed in 26.248 ms from
its first send. This is one directed observation per build. There is
no speed or general endurance verdict. One-slot concurrent service
still fails at 20 of 36. Two slots serve 36 of 36. A valid Size1 on
a competing request's 4.13 is retained without a size grade.

On the clean 472b188 checkout use Rust 1.99.0 on x86_64-pc-windows-msvc,
incremental off, two jobs, the registered lane and locked offline tests.
Run `--test plugtest --test block_sweep` and separately
`--features std --test std_fixed_storage`, both with
`-- --test-threads=1`. All 8 Engine Plugtest functions, 12 sweep
functions and 2 fixed-storage checks passed. The Engine skips for
6LoWPAN and DTLS stay in place. These tests cannot change earlier App
directions. Private combined stdout log SHA-256
`b38686199118c72e8fa24943cdb1b62077e900771de5546ae385fb461d46da8b`.

## CPU accounting control for the same two servers

Run `python -B block1_phase.py STAGE NEW_OUTPUT --pilot` on Windows
at eff5941 with the stage above. Check the four complete windows before
running the same command without --pilot in another new folder.
The collector checks the exact Coaptic 472b188 and libcoap 4.3.5
server images and the same driver inputs against the archived timing run.
Use block1_slot_view.assemble, sorted compact JSON with LF and gzip level
9 with mtime zero to retain all 32 windows. Replay verifies both the
archive and the original capture hashes. The original driver is retained
as block1-paired-25e0f37.py.txt for older receipt checks.

The 125 ms interval equals eight observed 15.625 ms CPU increments.
To test sensitivity to release timing, shift the middle eight groups
across that interval's CPU increments while holding both single releases
and the total observation time fixed. Offsets are relative to each window.
The experiment does not measure the phase of the operating system clock.
Dispatch uses timestamps immediately before sendto on both sockets.
Each shifted pair targets the middle of
one of eight bins spanning a single increment. Require both first
sends to be within 976,562 ns of their target. The ungraded pilot
included one late dispatch in the fixed libcoap arm. All other work
and dispatch criteria stay fixed for the separate calibration.

[Individual windows and both process counters](evidence/windows-20261211/extended/BLOCK1.md#cpu-accounting-control)
cover 9,888 exchanges and 576 confirmed atomic writes in 64.278 s
including setup and idle. All 320 groups met 125 ms. Two Coaptic
groups exceeded the separate dispatch tolerance, one per schedule.
The server zero counts fell from 7 to 3 on Coaptic and from 7 to 5
on libcoap. The repeat for libcoap tied. During the libcoap subset the shared
driver had seven fixed zeros and one spread zero. All four comparisons
retain the same campaign-wide dispatch requirement. The experiment remains
inconclusive. None of the 64 process measurements met 20 ticks.
The 100 ns unit of [Windows process times](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-getprocesstimes)
does not establish effective resolution. Preserve
[process cycles](https://learn.microsoft.com/en-us/windows/win32/api/realtimeapiset/nf-realtimeapiset-queryprocesscycletime)
as cycles. Do not infer clock implementation, processor speed or a winner.

## Timing on the recovered candidate

Validation c827021 runs `block1_wait.py STAGE NEW_OUTPUT --candidate`
against the identical 472b188 executable and controls from e775493.
Use a fresh pilot with --pilot first. Verify the core, binary, schedule
and observed worker modes. Keep the pilot out of all comparisons.
Archive the 64 windows by the same rules as the first wait experiment.

[All eight rounds](evidence/windows-20261211/extended/BLOCK1.md#recovery-build-timing-repeat)
showed a lower worst group time with readiness. The paired median change
was −96.02% (−96.53% to −95.16%). The second sleep arm reached 83.546 ms
in round 2, counting from zero. Keep the resulting 31.100 ms repeat
difference as the bound. The smallest paired improvement exceeded
50 ms. Both modes refer to the same binary. This measures its Windows
UDP adapter policy. There is no comparison of library speed across
revisions. All 1,152 writes were confirmed independently. The 144
coap-rs writes still failed the atomic signaling check. No group
missed its 125 ms deadline. Seven primary readiness windows recorded
zero server ticks. The displayed CPU costs cannot support a ranking.

The [Engine and fixed tests](evidence/windows-20261211/extended/block1-core-472b188.txt)
preserve the original named stdout in UTF-8 with LF. The SHA-256 above
identifies the private UTF-16 transcript. The Plugtest tab keeps those
22 Rust function results separate from App direction grades.

## Current Block2 campaign

[Results by endpoint and scheduled window](evidence/windows-20261211/extended/CURRENT-BLOCK2.md)
compare Coaptic dc685f9, libcoap 4.3.5, plgd 3.9.2, coap-rs 0.29.0,
aiocoap 0.4.16 and a bit-identical Coaptic repeat. The Windows UDP driver
offered 3,048 downloads per window. It verified 103,632 downloads across
34 full windows and 4,124 more before two reported timeouts. All 4,124
were late. The remaining 1,972 planned downloads include unsent work.
No endpoint attribution follows from a driver timeout alone. The
[earlier campaign](evidence/windows-20261211/extended/SUSTAINED.md)
retains its interrupted Go window with 1,455 late of 2,000 verified.

The two late Coaptic downloads count even though the schedule stayed within
the guard. The paired CPU difference from C included zero. Only the coap-rs
difference exceeded identical-image variation in every round with the
schedule maintained and all cycle signs agreeing. These processes have
different retention and service guarantees. Never pool the earlier and
current sets. Coaptic and Go both changed. No allocation or CPU qualification
follows from the process totals.

Replay with the normal release command below. For fresh acquisition use
the [recorded inputs](evidence/windows-20261211/extended/blocks-current/plan.json)
and exact retained executables or record new digests for a separate run.
At f3ae173, blocks_build.py takes a new stage/blocks-dc685f9-1 directory
and checks the 107 Cargo units with the companion source at 6b539f1
(only PLAN.md differs from dc685f9). Use the registered lane with two
jobs and incremental compilation off. At 143dc56 run blocks_current.py
with stage, the native C directory and a new output folder. First run
with --pilot and a distinct folder for the six ungraded checks. Do not
retry individual windows. The timed record occupies 27,306,039 bytes
before checkout line-ending conversion. Build logs and executables stay
local. Replay needs neither sockets nor devices.

The [Windows process cycle counter](https://learn.microsoft.com/en-us/windows/win32/api/realtimeapiset/nf-realtimeapiset-queryprocesscycletime)
includes kernel and user work across threads. Compare cycle differences
as an independent sign check. Do not convert cycles to elapsed time.
The process clock is a separate measurement. A control that fails the
clock or service guard cannot settle direction.

## Duplicate PUT readback

The [strict retry fixture](BLOCK1-RETRY.md) has one retry per arm, four
arms per server. At 8de8152, the direct observer verified 450 exchanges.
An ACK-only check would have credited four ordinary retries with two
accepted PUT calls apiece. Separately observing the counter catches them.
The ordinary variant requires two extra counter probes relative to
reading only before and after both PUTs. One disappears in the isolated
repeat. Each segmented variant also uses two prefix reads. Each retry
has a 2 s drain. These costs are outside the throughput benchmarks.

The intervening counter read did not change any result. Coaptic e07fcad,
Go and aiocoap returned the same success receipt with one observed effect.
Libcoap and coap-rs repeated the ordinary PUT handler with the same success
receipt. For Block1, both held at one effect. Libcoap returned an Empty ACK
and coap-rs returned 4.00. The latter also cleared M on all 30 intermediate
responses per Block1 trial. All 20 fresh uploads added a single effect.
The scope is application invocation and ACK policy for these five builds.
The strict cases retain the idempotent PUT allowance and the earlier
atomic Continue verdicts.

## Local device readout

The [LAN and proxy views](evidence/windows-20261211/extended/index.html)
use the earlier [two checked captures](DEVICE_REVIEW.md) without a new
deployment. The projection checks their digests before deriving any
statistics. Proxy C alone served unprotected CoAP. The six encrypted
management observations during the relayed bursts are compared with
468 whole probes during service outside bursts. Preserve the original
994 outside-burst comparison over the longer monitor interval as well.
These groups overlap. The one C probe crossing the start is in neither
service group. The three devices have no specified radio orientation.
No Bluetooth throughput, library ranking or location effect follows.

## Q-Block server observations

The Q-Block servers view separates ordinary control, option handling and
whole-body transfer. Eight loopback tests at validation d9f65b6 and one at 034e236 do
not fill the six native client/server obligations for the 2,000-byte
bidirectional profile. The Coaptic server is da69b49. The common libcoap
image differs from the Q-enabled peer in the original paired exchange.

* For Q1, offer two 512-byte PUTs to /sink with the same Request-Tag.
  Use a fresh process for the classic comparison. Measure effects over
  a separate socket before, between, after and after a new ordinary PUT.
  Go offered 64-byte classic blocks and explicitly rejected option 19.
  Both Rust coap-rs and Python returned 4.00 to Q1. This fails the
  requested continuation. Neither reply proves that Q1 is unimplemented.
  The classic Rust control signalled per-block handling with M=0 even
  though only one complete effect was observed. All three Q1 arms
  returned counts 0, 0, 0, 1.
* At validation 034e236, use the same command with the q1-small selector
  and a new output. The matched Go control accepted all 16 ordinary
  64-byte fragments, with effect counts 0, 0, 1, 2. It refused the first
  Q1 request with 4.02 naming option 19. This is NOT IMPLEMENTED for
  that build and option. The full native profile stays NOT TESTED.
  Classic blocks use the serial Go token policy. Q1 allocates new
  tokens. The two initial requests follow the same token policy.
  Each collection now also checks process births against recorded UTC.
* For Q2 each server completed both ordinary 1,024-byte controls.
  Ask individually for 64-byte blocks under RFC 9177 §4.4. Coaptic
  returned two exact bodies with Empty ACK and separate replies. Go
  correctly refused unknown option 31 twice, with zero Q bytes.
  Common libcoap returned 4.02 with the option echoed and no Size2.
  Record the refusal and keep that profile partial. Rust coap-rs and
  aiocoap sent success replies without Q2 twice each. This fails
  critical option handling. No throughput or congestion claim follows.

From the benchmark directory, set CARGO_TARGET_DIR to the parent of the
retained debug binaries. With the pinned interpreter, adapter versions,
host and staged fixtures in the inputs of each record, run
`python -B collect_q_servers.py q1 STAGE FRESH1.json` and
`python -B collect_q_servers.py q2 STAGE FRESH2.json`.
Both reject a changed host or image. Replaying the captures has no
executable dependency on those Windows binaries. For other environments
collect and review a separate identity before comparing.

The private first Q2 pilot (SHA-256
760d3b73ffc92a5781c97a6331a5ced99b7ec9b063709bfe76ab7714f559e318)
misclassified the separate reply as extra traffic. The second pilot
(62b17125c5cdb5b7a45a0c021657ea691fafbfb617d79b4f5104dedfc49c191f)
predates final source binding. Neither contributes a verdict. Independent
rechecks covered both arrival orders, late and extra datagrams, teardown
diagnostics, readiness at and beyond five seconds, process birth times
and malformed errors. Only the fresh source-bound cohorts are indexed.

## What this covers

The original 370 cells cover five endpoints. A pair belongs to its client.
Added pairs and differential controls have a separate denominator.
Any observed failure stays visible. Different passing and incomplete
configurations remain partial. An untested baseline row is retained when a
later run measures the same requirement. A shared pair can inform both
endpoint roles. Count that traffic once. No revision inherits a different
revision's qualification. The original [gap audit](READINESS.md) describes
the starting population, codec fixtures and additional stacks.

The Plugtest tab shows all 88 CoAP#4 IDs including the deferred ones.
The 25207ac rerun and the da69b49 receipts agree on 52 grouped Engine scenarios and
138 passing App directions with 39 explicit skips. The 20 Engine and 94 App
test functions are different units. The existing jobs tab includes initial
errors, rechecks and the other host suites. The [existing test procedure](EXISTING.md)
distinguishes live execution from replay. The older process and LAN records
remain at their original sources. See [original comparisons](evidence/windows-20261211/comparison.html).
The original Syn and fixture failures and their prepared reruns are distinct.

### Protocol findings

* **Block1** ran all ten client/server reference roles and all 20 directed
  pairs. The fixture selects atomic CON PUTs. It checks offsets and bytes,
  including the final client receipt and independent server effects where
  observable. Five coap-rs server trials returned 2.31 with M clear during
  the atomic upload. This misses the selected signaling objective under
  [RFC 7959 §2.3](https://www.rfc-editor.org/rfc/rfc7959.html#section-2.3).
  The sixth failure was coap-rs to libcoap. Repeating with a reference
  endpoint and varying the final option isolated the caller error to the
  omitted option in both orders. The differential check does not impose a
  universal final-option requirement. A successful write and a failed caller
  receipt can coexist.
* **Request-Tag** used the same origin and socket, stable and rotating tokens,
  a different final tag B, then valid A and fresh C. Both coap-rs runs applied
  a mixed operation. Both libcoap runs gave an empty ACK without the expected
  separate response within two seconds. These are different failures. See
  [RFC 9175 §3.3](https://www.rfc-editor.org/rfc/rfc9175.html#section-3.3).
  Client generation and concurrent complete operations remain separate.
* **Interruption** paused Block2 after the first 64 bytes for 16 seconds.
  All five origins resumed. Four client fixtures completed after a fresh
  process restart. The Go request had M set. The sender and receiver
  obligations differ under [RFC 7959 §2.4](https://www.rfc-editor.org/rfc/rfc7959.html#section-2.4).
  Five historical failures stopped before the planned loss. The
  [second-request follow-up](evidence/windows-20261211/extended/go-loss-1.json)
  used the same binaries and unmodified traffic. In all five cases the
  client set M on the second request. The relay discarded that request
  and listened for 12.5 seconds. No retry arrived. The client reported
  its context deadline and exited 1. Only block zero reached each server.
  This trial provides no evidence of server handling of an incorrect M
  bit. The earlier sender violations remain failures.
* **Observe** checks order, serial wrap, stale delivery and cancellation in
  distinct roles. A separate response to CON needs acknowledgment within the
  selected two-second check. coap-rs returned NON with neither registration
  acknowledged in time, then completed both cancellation sequences. Its
  adapter makes extra local PUTs, excluding it from a matched CPU comparison.
  The [coap-rs client](evidence/windows-20261211/extended/rs-watch-1.json)
  delivered 0, 1, 2 across wrap. With an older CON inserted after 1,
  serial 0xfffffd followed 0xffffff and reached its callback as 9
  inside 25 seconds. The delivery objective failed under
  [RFC 7641 §3.4](https://www.rfc-editor.org/rfc/rfc7641.html#section-3.4).
  Native termination after two updates issued same-token deregistration.
  The native task discards the reply. The fixture verified it on the wire.
  Both controls ACKed the two later probes, remained quiet for five seconds
  and read back 4. The stricter Reset objective failed independently.
  The explicit and passive cancellation checks have different stimuli under
  [RFC 7641 §3.6](https://www.rfc-editor.org/rfc/rfc7641.html#section-3.6).
  Report post-cancellation reactions separately from delivered updates.
* **Extended tokens** used 8, 9, 12, 13, 32 and 8 bytes at default servers.
  All recovered at 8. Default Coaptic rejected longer tokens. Wide Coaptic
  and libcoap with maximum 32 passed the selected lengths in both roles
  and directions. The separate wrong-suffix ACK then correct ACK with the
  same MID left C incomplete. Its clean GET passed. See
  [RFC 8974 §2](https://www.rfc-editor.org/rfc/rfc8974.html#section-2).
  The [client boundary probes](evidence/windows-20261211/extended/token-1.json)
  sent a private random challenge with each valid ACK. coap-rs 0.29.0
  issued the nine-byte GET and retried once. The origin sent two matching
  ACKs. The application timed out. The Go API gave a typed local rejection
  for lengths 9, 12, 13 and 32. Both clients passed the surrounding
  eight-byte controls. aiocoap's public context chooses the token, so its
  ordinary GET remains a control only. Rust lengths above nine are open.
  A local rejection gives NOT IMPLEMENTED for that build. It is not an
  approved exclusion. The discovery oracle now accepts an exact extended
  echo in a valid error response under [RFC 8974 §2.2.2](https://www.rfc-editor.org/rfc/rfc8974.html#section-2.2.2).
  Application GET still requires the declared 2.05 representation.
* **Q-Block** selected the two enabled native peers. Each direction checks
  both options with 2,000 useful bytes split 1,024 + 976, the exact payload
  and one upload effect. The relay excludes support discovery from payload
  accounting and rejects classic fallback. No loss or congestion claim.
  See [RFC 9177 §§4.3–4.4](https://www.rfc-editor.org/rfc/rfc9177.html#section-4.3).
* **OSCORE** tested both roles against [RFC 8613 Appendix C.1](https://www.rfc-editor.org/rfc/rfc8613.html#appendix-C.1)
  in Coaptic, stock C and aiocoap. The native C KDF adapter uses internal
  headers to inspect derived values. The six directed [§8](https://www.rfc-editor.org/rfc/rfc8613.html#section-8)
  state trials authenticated the readbacks after wrong-key and unprotected
  overwrite attempts. Only public test keys and volatile state are in scope.
  Python directions share verifier crypto. Setup costs and physical recovery
  have no grade from these trials.

### Rechecks from the volatile state audit

The process client pair used 09e8357 historical summaries followed by
da69b49 native traces. Coaptic and the C fixture accepted the clean serial
wrap. With one stale notification inserted the libcoap callback delivered
0, 1, 9. The Coaptic process delivered 0, 1, 2 but exited without
deregistration. Its dedicated cancellation command requires OSCORE. The
separate e07fcad App example uses the public deregister_call API in the
same unprotected client oracle as Go. It passed deregistration, returned two
resets after cancellation and completed a new GET. Preserve both profiles.

The original effects-1 record contains an oracle FAIL for libcoap to
Coaptic. It required a 4-byte Request-Tag on the authenticated initial
read. That packet has three bytes. The randomized uint32 in stock C
include/coap3/coap_session_internal.h 178 and src/coap_session.c 482 is
encoded with coap_encode_var_safe at src/coap_net.c 1501–1508. That helper
uses zero through four bytes here. The [RFC 9175 §3.2.1](https://www.rfc-editor.org/rfc/rfc9175.html#section-3.2.1)
format permits zero through eight opaque bytes. The corrected build-specific
check still requires the option and canonical counter encoding. Both the
regraded original and source-matched effects-2 rerun passed six directions.
The first failure remains in the original details. Each test checked an exact
duplicate, a replay with a changed outer envelope and a fresh write. Counters
were 0, 1, 1, 1, 2. Silence on the Coaptic path is a bounded observation.
Subsequent authenticated readback uses the same relay. It cannot establish
that a silent UDP datagram reached the target.

### Capacity and tagged client controls

The Observe profile used two waves of three subscribers. Each wave kept a
writer and six client sockets available. Coaptic admitted two and returned
2.05 without Observe to the third. The raw collector's cancelled list records
all completed Observe=1 exchanges. Across both waves four removed relations
and two were no-op controls. The integrated check requires two seconds of
silence after confirmation of the final change in each wave. libcoap,
aiocoap and coap-rs demonstrated at least three relations. Their capacity
remains partial. coap-rs had six missing registration ACKs in this fixture.

The [Go server](evidence/windows-20261211/extended/go-observe-1.json)
uses an application-owned table of two and one notification worker with
go-coap 3.6.0. Each writer admitted two, notified them once per wave,
returned ordinary 2.05 to the third and reused both slots. This measures
the fixture's admission policy. It provides no Go runtime memory ceiling.
The default writer emitted a new CON with value 5 after a matching Reset
on 4. The single-datagram build remained quiet for five seconds.
Explicit cancellation worked in both. Both waited 250 ms after sending
Reset before changing the resource on another socket. This corroborates
the earlier pilot with no added wait. In the pinned module,
net/blockwise/blockwise.go 538-547 copies a request without the supplied
MID and udp/client/conn.go 678-714 assigns a missing MID. The fixture
records the supplied MID for correlation. This is a source explanation
for a measured integration failure. The trace does not observe the
internal ID. Keep both configurations out of a matched CPU comparison.

The [additional clients](evidence/windows-20261211/extended/tag-pairs-1.json)
used a single UDP socket, explicit application tags A and B, two overlapping
1 KiB PUTs of different bodies and the same 64-byte blocks in two rounds.
B starts after an Empty ACK for A. Its final digest must arrive before the
separate CON Continue for A. The existing Coaptic test has this same wire
schedule plus separate admission and refusal checks. A client can change
tokens between blocks. It may not alias another live exchange. C, Python
and coap-rs delivered 64 unique PUTs and four final receipts each. These
controls verify tag preservation and reuse for concurrency only. They
cannot establish automatic tag allocation, collision refusal, integrity,
or the point at which a stalled client would retransmit.

Go's default whole-operation limits are one. After the launch command the
reference saw no B datagram for two seconds. That arm is partial. With
both limits explicitly two and NSTART still one, B completed. The reply
to the separate CON contained a PUT with A's correct tag and next block
in an ACK envelope. The exchange failed under [RFC 7252 section 5.1](https://www.rfc-editor.org/rfc/rfc7252.html#section-5.1)
and [section 5.2.2](https://www.rfc-editor.org/rfc/rfc7252.html#section-5.2.2).
See the [acknowledgement format in section 4.2](https://www.rfc-editor.org/rfc/rfc7252.html#section-4.2).
The default timeout does not establish that the child was healthy or
that the request was queued. The 64-PUT counts describe observed requests.
No extra UDP drain was performed after the last receipt.
The oracle checks that failure on the original bytes. Its diagnostic
parser inspects the nested PUT fields only after rejecting the envelope.
The test never sends a reply to that invalid packet. See v3.6.0
options/config/common.go 59-60, net/blockwise/blockwise.go 870-905 and
udp/client/conn.go 907-915. No Request-Tag collision was observed.

The Coaptic tagged client used two Call slots and two TX bodies, filling both at
once. A duplicate tag was refused before reaching the ceiling. A third
operation was refused at the ceiling. The reference acknowledged A0
separately, completed B, then continued A under NSTART 1. Repeated with
new bodies and the same tags. All 64 PUTs and four digest-bound receipts
were verified independently. Both rounds reported zero monitored occupancy
on release. This checks the joint limit only. See
[RFC 9175 §3.5.2](https://www.rfc-editor.org/rfc/rfc9175.html#section-3.5.2).

### Source evidence and applicability

These findings concern the pinned source configurations. They give no credit
to an unmeasured cell. Option numbers alone do not establish transfer support.

| Stack | Source and profile | Limits |
|---|---|---|
| Coaptic 0.0.10 | 09e8357 common and 30-minute server soak, da69b49 retained UDP and protected peers, e07fcad upload, wide and Observe examples | The latter commit updates PLAN only. Distinguish builds, capacities and compiler settings even with identical core sources. |
| libcoap 4.3.5 | 851533c3cf63d16984d370ce39d586ecb3694971, stock process reports 4.3.5b. No local protocol patch. | Common unprotected configuration differs from the Mbed TLS 3.6.7 security build. The process peer enables [TRY_Q_BLOCK](https://libcoap.net/doc/reference/4.3.5/man_coap_block.html). |
| plgd/go-coap v3.6.0 | go.sum module h1:GczDqDxS2ZKBfaXD4LkCOuJ8WH+1HLJd3igqgtPNeQI=, message/message.go 9–10 and udp/coder/coder.go 73–74,117–119 | Token maximum 8. message/option.go 72–73 and net/blockwise/blockwise.go 350–373,419,517 handle classic blocks. No native Q transfer or matched OSCORE backend found. Observe server scheduling is application managed. |
| coap-rs 0.29.0 | Cargo.lock SHA-256 d2b89d22fe04192d5a08c6cc0e518c822fe172a522defb03dc31d3408c1bdbe6. coap crate SHA-256 62a1cfa0a389055ce9440b2ab40c77463c22f49c4b5354f319aa36e9e4777e11. src/client.rs 963–970. coap-lite 0.13.3 SHA-256 87d56a0c1bcd331e7758fd3dd95ed7dd87d118a3b7dc57d60332e17bc97c3f91 | Codec src/packet.rs 68–69,97–98,384–386,517–521 and header.rs 342–352. No native Q transfer or extended tokens. Optional EDHOC disabled here. |
| aiocoap 0.4.16 | [Published features](https://aiocoap.readthedocs.io/en/0.4.16/), message.py 342–347,365–369, numbers/optionnumbers.py 46,52,186–187 and blockwise.py 30–31,60,95 | Direct token length nibble. Q option identifiers exist without a native Q transfer path. The OSCORE site wrapper supplies protected resources. |

coap-rs src/edhoc/mod.rs and Cargo.toml.orig select optional Lakers 0.8,
method 3 and suite 2. Coaptic uses a vendored Lakers 0.8 fork. aiocoap
edhoc.py can use lakers-python 0.6.2. Pairing those bindings cannot
establish independent transcript implementations. The [standards register](capabilities.json)
and conditional obligations require rechecking with each new profile.

### Client capacity and UDP recovery

The Capacity tab is a second view of R-CAPACITY. Compare like resources.
The Go path and connection limits, Coaptic Call/body saturation and NSTART
transmission limits admit work at different layers. None of the new traces
establishes heap ceilings, saturation throughput or comparable maximum
concurrency. The server rows retain their own Observe relation limits.

The four follow-ups use suite ce4c97295348e4039a1a4edd302e48244c3cfc8c.
Use the [Windows tools and packages](CLIENT-SOAK.md) and one fresh output
per command. Read each JSON policy for complete timing budgets and input
rules. Each run uses an independent random challenge disclosed in the
record. SHA-256 pins cover the full acquisition including raw exchanges,
native outcomes, source and compiler receipts. Recheck a single capture
with its script followed by RECORD --suite SHA --sha256 DIGEST.

* [libcoap](evidence/windows-20261211/extended/libcoap-limit-1.json)
  returned native message IDs for both submissions. [aiocoap](evidence/windows-20261211/extended/aiocoap-limit-1.json)
  showed the second submission queued while the first was active.
  Neither sent B during the 400 ms hold. Each completed two pairs on one
  socket. The holds run from the recorder receiving admission evidence to
  the start of the ACK send. C includes its explicit event-loop progress
  check. Timing across these paths has no comparative grade.
* [coap-rs](evidence/windows-20261211/extended/rs-limit-1.json)
  delivered GETs through 1,280 bytes and refused 1,281 before transmission.
  A new small GET succeeded. Responses through 1,500 bytes arrived intact.
  After 1,501 bytes the client reported the English Windows error 10040
  text. Both fresh small GETs reached the origin. Neither delivered the
  verified response. The receive loop exits on error and the synchronizer
  retains a cloned error at coap 0.29.0 src/client.rs lines 108–146,
  161–204 and 252–299. The three identical strings can arise from one
  stored error. The failure is lack of recovery in this profile.
* [Coaptic](evidence/windows-20261211/extended/coaptic-limit-1.json)
  accepted 1,151 and 1,152 bytes. It indicated InvalidData for 1,153,
  1,154 and 1,501. Each original request still held one Call and a TX
  slot. A distinct valid response on that MID and token completed each
  Call. Both subsequent small reads passed. One extra byte fits the
  transport scratch. Larger probes exercise the path beyond that byte.
  The adapter normalizes errors, so no specific kernel error was measured.
  This is a different receive ceiling and rescue procedure from coap-rs.
  The first pilot's receipt check wrongly expected an occupied reply row
  while waiting for a reply. Keep it incomplete and outside the release.

Rebuild the retained C profile using the [C recipe](../peers/limit-c/README.md).
Its private MSVC archive has an exact build digest. A new native build
requires independent provenance. For Rust, run the respective FLAGS
array from rs_limit.py or coaptic_limit.py in cross-library, through the
registered lane where installed. Store compiler JSON stdout in build.log
and copy the reported artifact next to it. Require fresh=false for the
fixture and measured libraries. Append one JSON object on its own line
to each log. Use reason rs-limit-build or coaptic-limit-build, command
equal to FLAGS, rustc equal to stripped output from rustc +1.99.0 -vV
and raw SHA-256 fields binary (exe), source (Rust example), lock
(cross-library/Cargo.lock). For Coaptic include actual=BUILT,
candidate=CANDIDATE and helper (SHA-256 of examples/support/udp_wait.rs).
Verify the clean external Coaptic checkout at BUILT fe13422 differs
from CANDIDATE c4d7478 only in PLAN.md before and after the build.
Use the exact Git IDs and flags in the modules.

```text
python -B aiocoap_limit.py NEW-A.json --capture
python -B libcoap_limit.py NEW-C.json --capture C_STAGE
python -B rs_limit.py NEW-R.json --capture RUST_STAGE
python -B coaptic_limit.py NEW-APP.json --capture APP_STAGE
```

Independent review reproduced invalid elapsed intervals hidden between
events, an aliased socket, a fake Windows error suffix, a late final body,
and boolean substitutions for integer results. The final offline controls
check causal budgets, native identities where observable, complete error
text and type-sensitive results. Go’s historical admission capture checks
UDP continuity and the original digest. It cannot independently establish
socket ownership. Its stricter replay retains the original five completions.

### Established OSCORE at 400 GETs per second

See the [measurement profile](SECURE.md) and [measured rounds](evidence/windows-20261211/extended/SECURE.md).
They include a separate pilot, four balanced rounds of the two binaries
and their repeats, exact CPU attribution limits and a socket-free Rust
timer control. This is a diagnostic comparison of one protected response
shape. Qualification still requires consistent timing, matched retention
and supported comparisons across other loads and roles.

### Independent source rebuild and security provider examples

The [second C archive trial](evidence/windows-20261211/extended/libcoap-source-1.json)
and [provider tests](evidence/windows-20261211/extended/providers-1.json)
use revision a0b19a5. See [the C build recipe](SOURCE-C.md) and
[provider provenance](PROVIDERS.md). The new native build repeated both
queue holds, four completions and zero immediate refusals. A separate
SHA-256 over the source-build receipt binds the compiler, generated headers,
archive, both programs and log independently of the trial pin. The provider
examples have their own table and denominator. None converts a missing
stock endpoint into a measured endpoint.

The independent Go [protocol and recovery trials](PROVIDERS.md#protected-peer-acquisition)
at 2d88ff0 added two sequential CoAP directions through a protected PUT,
two exporter checks, five corruption cases, six established OSCORE directions
and two recovery controls. The Protected peers table binds each result to
its source, exact procedure and record. This is a separate 17-case population.

### Incomplete critical options

The [six negative controls](evidence/windows-20261211/extended/q-critical-1.json)
at 1be2377 measure the adapter and the selected stack together.
[RFC 9177 §4.1](https://www.rfc-editor.org/rfc/rfc9177.html#section-4.1)
and [RFC 7252 §5.4.1](https://www.rfc-editor.org/rfc/rfc7252.html#section-5.4.1)
define critical option handling. Full Q transfers are optional. These tests
check a different requirement. A full-body application must avoid an early
commit or successful delivery of an incomplete representation.

| Stack | Q-Block1 server, 1,024 of 2,000 B | Write counts | Q-Block2 client, 16 of 32 B |
|---|---|---|---|
| plgd/go-coap | PASS, 4.02 specifically named option 19 | 0, 0, 1 | FAIL, success with exact prefix |
| coap-rs | FAIL, 2.04 stored | 0, 1, 2 | FAIL, success with exact prefix |
| aiocoap | FAIL, 2.04 stored | 0, 1, 2 | FAIL, success with exact prefix |

The deliberately incomplete confirmable PUT carries Size1, Request-Tag
and M=1. Its first fragment is also a complete ordinary fixture body.
The write counter is read before the fragment, after it and after a
separate complete PUT. The client receives an unsolicited piggybacked
response with Size2, ETag and M=1 between two successful ordinary reads.
The result is scoped to the adapter that reports a complete response.
An API exposing options or fragments to the caller may require application
handling. No claim about native transfer support, discovery or whole-stack
compliance follows. All six positive Q transfer cells stay open.

With the pinned clients-2 and upload-1 builds available, run
`python -B q_ext.py PRIVATE_OUTPUT.json --capture STAGE` from a clean tree.
Each probe verifies the executable, UDP worker, actual options, body,
quiet period, receipt and recovery. An interrupted pilot and three completed local
diagnostics are separate from the fresh capture. Bindings, wrong critical
options, receipt bodies, codes, reused challenges and early timestamps
are among the negative replay tests. No failure is inferred from silence.

### Native queueing and extended-token controls

The [Python client boundary](evidence/windows-20261211/extended/python-token-1.json)
at d87a5a0 initialized 8, 9, 12, 13, 32 and 8 bytes in six fresh
aiocoap 0.4.16 simple6 clients. All completed ordinary GETs using
their own two-byte tokens. The measured counter, native assignment,
wire echo and delivered challenge all agreed. The four attempted
extension sizes receive NOT IMPLEMENTED on this selection path.
No ordinary control establishes an eight-byte selection.

A separate TokenManager changed only next_token. Both 8-byte controls
and the 9- and 12-byte exchanges passed. The encoder omitted the extension
at 13 and wrapped the length to zero at 32. Both failures depend on
the actual request bytes, with no grade from silence. See
[RFC 8974 §2.1](https://www.rfc-editor.org/rfc/rfc8974.html#section-2.1).
These forced requests do not count as native client tests. No maximum
discovery or negotiation claim. The 32-byte-capable reference origin
was preconfigured.

From a clean checkout use the replay Python environment and run
`python -B aiocoap_token.py NEW.json --capture`. Keep the three-second
process budget, two-second exchange deadline and five-second watchdog.
A first private diagnostic exceeded the process budget during repeated
distribution checks. The revised driver checks the full distribution at both campaign
boundaries and retains per-worker module checks. The second diagnostic
and the hardened third trial agreed. The reviewer rejected 14 altered
inputs on the latter, including duplicate and late receipts. No
comparative startup timing follows.

The [Go client capacity trial](evidence/windows-20261211/extended/queue-1.json)
reaches two native limits on one UDP connection. With two calls waiting
for separate responses after Empty ACKs, the same-path request hit its
400 ms context deadline in the path queue. A different path hit the
connection queue. Neither probe reached the wire. Five responses reached
the caller in total, three after release. This measures queueing and reuse,
without establishing a bound on memory. The Go profile is distinct from
the Coaptic tagged upload refusal profile.

Use the Windows setup in [CLIENT-SOAK.md](CLIENT-SOAK.md). From
`tools/benchmark/peers/go`, run
`go build -mod=readonly -trimpath -o limit-client.exe ./cmd/limit-client`
and the analogous command with `extended-client`. From `cross-library`
use the exact Cargo command in `token-1.json#/programs/coap-rs/flags`.
Verify the coap, coap-lite and rs-extended units rebuilt. Put limit-client
in QUEUE, extended-client in TOKENS/go and rs-extended in TOKENS/rust.
Beside each executable, keep UTF-8 build.log with one line each prefixed
`toolchain `, `Flags: `, `Source SHA256 ` (adapter, LF-normalized),
`Executable SHA256 ` (raw binary), then the compiler artifact JSON for
Rust or the complete `go version -m` output for Go from that directory.
Use lowercase hashes. The scripts verify the build identities.

Run `python -B go_limits.py NEW.json --capture QUEUE` and
`python -B token_clients.py NEW.json --capture TOKENS` with separate outputs.
Replay either with `NEW.json --suite COMMIT --sha256 DIGEST`. For the
five loss cases use `python -B go_block_loss.py NEW.json ORIGINAL PYTHON`.
ORIGINAL holds coaptic-udp, common-coap, common-libcoap and coap-rs-peer
matching the original candidate_common hashes. PYTHON is that record's
base interpreter. Retain the original profiles, envelopes and versions.
The release auditor pins and rechecks all three acquisitions.

### Sequential EDHOC on the native CoAP endpoints

The [two native directions](evidence/windows-20261211/extended/mapping-1.json)
failed. Coaptic e07fcad requires Content-Format 65 on each POST and 64 on
Changed. The aiocoap 0.4.16 initiator sent two matching POSTs without
65. There was no message 2. With Coaptic initiating, two POSTs with 65
each received Changed without 64. There was no message 3. Neither side
completed. These observations establish an incompatibility for this
mapping. They do not isolate the cause of every missed response or show a
general authentication defect. See [RFC 9528 Appendix A.2.1](https://www.rfc-editor.org/rfc/rfc9528.html#appendix-A.2.1)
and [RFC 9668 Section 2](https://www.rfc-editor.org/rfc/rfc9668.html#section-2).

In the environment pinned by requirements-replay.txt, run
`python -B edhoc_aiocoap.py --coaptic PEER_EXE --core CORE --output NEW.json`.
Use the e07fcad edhoc_udp_peer build and corresponding build.log below.
Replay with the same tool and `--verify NEW.json`. Two loopback endpoints
use public test identities and random ephemeral values with method 3,
suite 2, message 4 enabled and combined disabled. The relay forwards
unaltered datagrams during an eight-second observation. It retains
metadata and fingerprints. No session keys, raw transcripts or stderr
enter the record. This measures the mapping across implementations with
common Lakers ancestry. Two [bare S-EDHOC directions](evidence/windows-20261211/extended/py-agreement-1.json)
have matching material under pure Python cbor2. The shared ancestry keeps
both partial for independence. Eighteen directions are untested. The
[libedhoc and aiocoap comparison](evidence/windows-20261211/extended/py-agreement-c-1.json)
is a separate independent handshake. See [decoder prerequisites](PROVIDERS.md).

### Independent method 3 with libedhoc

The [new redacted campaign](evidence/windows-20261211/extended/edhoc-current.json)
binds clean core e07fcad and validation f912b2b to the same independent
libedhoc 0363bd3 executable across 24 profiles, 17 UDP cases, 11 option
cases, 12 error controls and 16 recovery cases. All 80 passed. These cover
method 3, including suites 2 and 3 in the profile driver. The UDP, option,
error and recovery drivers have their own inputs. See the EDHOC tab for
each role, fault and evidence pointer. Prior results and failed attempts
remain separate. Neither host process restart nor a second user of the
same cryptographic implementation proves physical recovery or independent
interoperability. No combined EDHOC request or CPU ranking follows.

Use the [five driver commands](README.md#replay-the-archived-evidence)
under EDHOC with clean sources. This run added
`--config profile.dev.package.coaptic.codegen-units=15 --message-format=json-render-diagnostics`
to the offline locked Rust 1.99.0 debug build. Save stdout as build.log
beside the three staged executables. All four relevant units rebuilt.
The capture environment included Python 3.14.4, aiocoap 0.4.16, blake3
1.0.8, cbor2 5.8.0 and cryptography 49.0.0. Keep the outputs private.
Use `python edhoc_current.py RAW STAGE CORE/Cargo.lock OUT` for this
exact retained build. A different build needs its own receipt and review.
Offline verification checks the pinned summary and packet commitments.
Full cryptographic revalidation requires the private inputs or a fresh run.
With Node installed the replay tests also exercise every matrix tab,
filter and detail dialog in a simulated DOM.

## SmallDevice transfers and inline storage

[The paired record](evidence/windows-20261211/extended/body-layout-1.json)
comes from validation 7286548. The Block2 memory tab compares two Coaptic
revisions. Coaptic 72ef786 and 25207ac used the same 28 Cargo unit
signatures and lock, Windows x64 and rustc 1.99.1. The EDHOC feature was
off. The participating storage change packed the history key and length.
Each App reserves four entries. The observed reduction of 32 bytes per App
matches the earlier eight-byte reduction per entry.

* Both modes reserve one OSCORE context and four bindings. The same
  executable selects unprotected or installed OSCORE at startup. Equal
  inline sizes across modes do not establish zero security cost.
* At four routes, one Call and zero deferred jobs, each endpoint has
  two 1,152-byte datagrams each way, one 4,096-byte body each way and
  two Observe entries. The 1,153-byte scratch is within the 1,168-byte
  adapter, which is inside the bound App. The scoped sum counts two
  Apps, the 2,001-byte static source and a separate 2,000-byte output.
  The short slice uses the same output. [Rust object sizes](https://doc.rust-lang.org/std/mem/fn.size_of.html)
  are specific to this build. Exclude observer state and copies, code,
  allocator, stack peaks, process and socket overhead. No physical or
  matched independent peer memory claim follows.
* One worker runs both endpoints over IPv4 UDP loopback. Per run, request
  two sequential 2,000-byte bodies in 1,024-byte blocks. Refuse pickup
  into a 1,999-byte slice without writing it. Verify full recovery and
  immediate slot release before probing duplicate collection. Shift the
  second body by one byte so every position changes. Verify every byte
  inside the fixture and replay the two weighted sums independently.
  Report sent datagrams once. Aggregate counts at receive agree. OSCORE
  uses a disposable, public deterministic fixture with one context across
  both requests. This test does not independently decode protected packets.
* All eight runs completed. Each run sent eight datagrams, containing
  4,148 unprotected or 4,248 OSCORE CoAP bytes. All 32,000 useful body
  bytes across 16 downloads verified. The scoped pair sum changed from
  55,361 to 55,297 bytes. The earlier same-body pilot omitted the extra
  byte of static input and delayed the release check. It receives no credit.

To repeat, use a clean validation checkout at the collecting revision
and a Coaptic repository containing both commits with core.autocrlf=false
for byte-identical Git archives. Use the approved shared Cargo build lane,
the pinned compiler and local locked dependencies. In this directory run
`python -B inline_body.py PATH_TO_COAPTIC NEW_DIRECTORY`. The launcher
exports both commits and requires fresh optimized library artifacts. It
hashes each library before and after the fixture link and saves the
executable digest, plan and individual outputs. The artifact digest
documents link-time identity. The shared lane may replace the library
after use. The [Cargo profile](https://doc.rust-lang.org/cargo/reference/profiles.html)
and graph are part of the comparison. Different targets need separate
evidence. The pilot, raw captures and binaries stay private.

## Performance interpretation

The [earlier server tables](evidence/windows-20261211/extended/SERVERS.md)
cover eight workload shapes, 40 stack/workload combinations and 200 windows.
The repeated GET and Block2 shapes map to 30 distinct server obligations.
The server-workload tab exposes every rotation. Each matching protocol
cell links the summary by case and role. All 200 server and driver CPU
windows fell below 20 ticks. The 27,000 verified completions and two late
finishes support descriptions of this load only. See [measurement
rules](METHODOLOGY.md) for eligibility, clocks and noise controls.

The dated comparison retains both pacing experiments. Each uses seven
rotations, two independent sockets, one in-flight CON per socket, changing
tokens, a barrier after each pair of fragments, 500 ms idle, eight warm-up
groups and 512 measured groups. It checks every 64-byte segment and validator.
The driver includes verification and logging. A missed boundary includes
dispatch delay. This is a workload diagnostic with unequal implementation
and adapter ownership costs. coap-rs copies its body where Coaptic can
borrow a static representation. Process memory includes different runtimes.

The 128 Hz manifest at e62c12b supplied fractions to a percent API. Its
p50, p99 and jitter fields are invalid. Replay discards all three, recomputes
nearest ranks from the raw timestamps, and checks the remaining counters.
A Go timeout leaves 26 complete downloads plus 28 replies in an unfinished
group. Keep its prefix metrics separate. The earlier MID and token coincide.
The 127 Hz run at 54ab776 changes pacing and separates the identifiers.
This tests the combination. It cannot isolate causality. The paired CPU
floor was met by zero of seven identical-binary pairs at 128 Hz and six
of seven at 127 Hz. At 127 Hz the paired candidate minus libcoap median
was −106.8 µs per completion, range −183.1 to +61.0, including sub-floor
windows. The identical-binary spread was −122.1 to +137.3 µs.
No CPU win follows. The [Windows process CPU counter](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-getprocesstimes)
is quantized in these runs. Keep [cycle counts](https://learn.microsoft.com/en-us/windows/win32/api/realtimeapiset/nf-realtimeapiset-queryprocesscycletime)
in their original units. Do not convert them to elapsed time or add
private bytes to the peak working set.

## Sustained Block2 windows

[All 36 windows](evidence/windows-20261211/extended/SUSTAINED.md) reuse
the binaries from the 127 Hz trial. The Go and C executables in the
retained debug directory are identified by reported build and hash,
independent of the directory name. Coaptic is the actual da69b49 binary.
Its tree differs from fe13422 only in PLAN.md. The Go and Python cache
policies, ETag choices, Size2, allocation, timing and runtime services
differ. Use libcoap as the strongest observed independent CPU comparison
in this workload. Keep coap-rs as the exact metadata peer. An independent
client failure cannot disqualify the same stack's server.

At validation ebdf7dd, run
`python -B long_blocks.py NEW_DIRECTORY STAGE NATIVE BASE_PYTHON` with the
recorded Windows 3.14.4 replay environment. STAGE contains five-release
and scaled-replay/udp-features, NATIVE contains the two matching binaries,
and BASE_PYTHON is the aiocoap interpreter. The identity check isolates
its package import, hashes the actual Python source tree, verifies the
running image and checks both processes' loopback ports before and after
the timed operation. Diagnostic mode exercises only eight measured pairs.
It is ineligible for release. Phase order and thresholds appear in the
[sealed plan](evidence/windows-20261211/extended/long-blocks/plan.json).
To replay, pass the run directory, loaded original archive, collecting
revision and separately pinned finish digest to check_long_blocks.replay.
Use release_progress.py to check the integrated copy and render both views.

The first 512-group trial often lacked enough CPU ticks. This follow-up
uses 1,524 groups per window. Each window has 49,024 distinct request MIDs
including warmup. Each ordered pair of arms occurs once in the within-round
order. Run the two identical binaries in different positions. Each tick
corresponds to about 5.13 µs per verified download. Compare integer ticks
before display conversion. An adversarial tie at 60, 71 and 49 ticks
had incorrectly resolved under floating-point subtraction. Other rejected
edits changed Size2 within a transfer, compressed warmup, forged idle CPU,
reused timestamps or continued past the service timeout.

35 windows completed with 106,680 verified downloads. Each reached 20
CPU ticks on both processes. The final Go window stopped on a 200 ms
overrun with a further 2,000 verified prefix completions. The scheduled
deadlines expose large queues even where individual service intervals are
short. Every complete Python window and all five complete Go windows missed
the load-maintenance requirement. Coaptic, the identical repeat, libcoap
and coap-rs maintained the schedule with zero late completions. Coaptic
minus libcoap CPU ranged from −92.27 to +87.15 µs per download. The
repeat spread reached 92.27 µs. Only the comparison with coap-rs resolved
below the noise bound. No qualification follows.

## Local reproduction

Run the [replay environment](README.md#replay-the-archived-evidence) from
cross-library/benchmark. Python 3.14.4 was used here. The audit sets
PYTHONPATH to tools/interop. For standalone scripts add that directory
explicitly. Use python -B release_progress.py --write to regenerate the
offline page, Markdown and machine views. The default invocation checks
all of them without writing. The benchmark audit runs every top-level test_*.py and *_tests.py module.
The [required modules](audit_modules.txt) and [individual method IDs](audit_methods.txt)
guard against a missing test, including a substitution at the same count.
The [rehearsal](EXISTING.md) checks the five portable families separately.
Node is needed for the interactive control checks. A skipped test, empty
group or missing module fails the audit. The separately selected tool
checks here supplement the full host jobs in run_existing.py.
The strict gate checks the original archive,
receiver supplement, Plugtest and existing jobs, all extended captures,
the timing windows and altered evidence. Exit 3 signals an incomplete
suite after successful verification. Other nonzero exits are audit errors.

For fresh collection use a new private directory STAGE. Retain unchanged
capture policies and store new revision and binary receipts separately.
Several replay programs deliberately require exact retained executables.
A fresh compile elsewhere produces a new population. Cross-host turnkey
builds are still open. The recipes below reproduce the Windows layout.
Use the registered Cargo lane with its lease where installed.

* In cross-library use Cargo +1.99.0 build --offline --locked --release
  --message-format=json-render-diagnostics with the examples below. Retain
  the output as build.log beside each staged executable. Require fresh=false
  for both library and example, and match the executables to the receipts.
  Use --config profile.release.package.coaptic.codegen-units=N and the same
  setting for coap when built. Use N=8 for coaptic-upload and rs-upload in
  upload-rust/final, N=10 for coaptic-observe and rs-observe in
  upload-rust/observe and N=12 for coaptic-extended in upload-rust/extended. For the standalone
  coaptic-watch use N=11 and -p coaptic-udp in upload-rust/watch. For tagged-upload use N=13 and the same package in upload-rust/tagged.
* CMake 4.4.3, Visual Studio 17 2022 x64 MSVC 19.44.35228, Release. Point
  LIBCOAP_SOURCE at the pinned checkout. Build cross-library/peers/upload-c,
  observe-c, extended-c and kat-c under upload-native/c, observe, extended
  and kat respectively. For kat-c use BENCH_DTLS_BACKEND=mbedtls and
  CMAKE_PREFIX_PATH set to the Mbed TLS 3.6.7 install prefix.
* In tools/benchmark/peers/go use Go 1.26.9 windows/amd64, local toolchain,
  workspace off, go build -mod=readonly -trimpath with ./cmd/upload-coap
  and ./cmd/observe-coap. Stage as upload-native/upload-coap.exe and
  upload-native/observe/observe-client.exe. For the Go server build
  ./cmd/observe-server under upload-native/watch-go. Stage the single mode
  as observe-server.exe. For the default control write the bytes from
  observe_go.default_source() to a private file and use go build -overlay
  with a Replace mapping from the absolute main.go to that file. Stage as
  observe-server-default.exe. Both programs report 3.6.0. The overlay
  reproduced the earlier default executable byte for byte.
* For rs-watch use -p coap-rs-peer --example rs-watch with N=14 for coap
  and coap-lite under upload-rust/rs-watch. See watch_rs.POLICY and UNITS.
* For tag_overlap use the pinned aiocoap interpreter, rs-tagged built
  like rs-watch with N=15 under upload-rust/rs-tagged, and
  ./cmd/tagged-client built like observe-server as upload-native/tag-go/tagged-pair.exe.
  The Go build log is build-2.log. Configure cross-library/peers/tag-c in
  upload-native/tag-c with LIBCOAP_SOURCE and LIBCOAP_UPLOAD_BUILD set
  to the pinned C source and upload-native/c. Build tag-libcoap Release.
  Preserve build.log and the archive identified in tag_overlap.FLAGS.
* For the protected and Q peers use the prepared f5314ec tree, da69b49
  core and prepared lock digest recorded in protected-1.json. Use Cargo
  +1.99.0 build --offline --locked -p peer-coaptic --bin peer-coaptic
  --message-format=json-render-diagnostics with dev package codegen-units=14
  for coaptic and peer-coaptic. Retain the log in upload-rust/protected.
  The C binary is the stock interop-stock/Release build.
* The original five release, udp-features and common C and Go programs are
  the artifacts identified in /five_server/inputs and /udp_features of the
  base archive. Python is the retained aiocoap interpreter. Identical
  executable hashes are mandatory when reusing these historical controls.

Example PowerShell after staging the programs. Set $s to STAGE, $native to
the common executable directory and $python to the retained interpreter.
Use new output names and record failures even when an adapter exits early.

~~~powershell
$r = "$s/upload-rust"
$c = "$s/upload-native"
python -B retained_cases.py gaps.json --capture "$s/five-release" $native "$s/scaled-replay/udp-features" $python
python -B upload_campaign.py uploads.json --capture "$r/final" $c
python -B upload_closure.py final.json --capture "$r/final" $c
python -B observe_peer.py python-observe.json --capture
python -B observe_native.py native-observe.json --capture "$r/observe" "$c/observe"
python -B extended_profile.py wide.json --capture "$r/extended" "$c/extended"
python -B vector_cases.py vectors.json --capture $s
python -B protected_pairs.py protected.json --capture $s
python -B observe_more.py more.json --capture "$r/protected" ../target/interop-stock/Release
python -B watch_client.py watch.json --capture "$r/watch"
python -B watch_rs.py rs.json --capture "$r/rs-watch"
python -B observe_go.py go.json --capture "$c/watch-go"
python -B replay_effects.py effects.json --capture $s
python -B qblock_campaign.py qblock.json --capture $s
python -B observe_capacity.py relations.json --capture $s
python -B tagged_client.py tagged.json --capture "$r/tagged"
python -B tag_overlap.py pairs.json --capture $s
python -B paced_blocks.py new-127 --capture $s $native $python
~~~

## Full CoAP#4 run on the repaired Block1 server

The collector at caa788e uses the original Engine and App jobs from
plug_current.py with Coaptic 472b188 and fixture 893cde4. It selects
29 codegen units for the two packages to force a rebuild. Every
relevant compiler artifact must name the temporary source tree and
report fresh=false. This is a functional check. The compile flags
differ from the earlier test jobs and the timed servers.

Use local Git repositories containing the two pinned commits, Rust stable
1.99.1, two Cargo workers, CARGO_INCREMENTAL=0 and the existing capture
environment. Place the verified Python 3.14.4 environment's Scripts
directory first on PATH for the original python3 helper. The separate
launcher with the same version string failed the hash check before
either job ran. From cross-library/benchmark set PYTHONPATH to the
checkout's tools/interop, then run
`python -B plug_recovery.py VALIDATION_REPO COAPTIC_REPO NEW_OUTPUT`.
The host collector uses the registered target lane. It needs complete
Git checkouts for provenance and creates temporary working files using
shared local Git objects. The source budget is 768 MiB. Preserve the
preparation report, private packet evidence and raw compiler logs.
The checked receipt contains job outcomes, hashes and synthetic policy
results. No packet capture is embedded.

The [full-run record](evidence/windows-20261211/extended/plug-472b188.json)
binds every one of the 88 definitions and all four per-definition cells
to this run. For compact storage the index references the previous cell
text after full regrading and records any changed cells by ID. The
**Plugtest** view lists older attempts under each outcome. It keeps
the policy controls separate from the original applicability decisions.
The coap-rs version in this fixture is 0.28.1.

## CoAP#4 after the Q-Block repair

For a fresh run check out validation 893cde4 and core dc685f9 under
its coaptic directory. Use a dedicated prepared checkout as documented
above and keep the preparation report outside it. The original runner
calls python3 by name for the two DTLS record policy captures. Confirm
that python3 resolves to the intended real interpreter on PATH and run
`python3 -B tools/verify_prepared_capture.py --expected-core CORE --expected-suite SUITE --prepared-report REPORT`
in that checkout with the full commit IDs. The collector at 73c2f70 runs
`python -B plug_current.py PREPARED_CHECKOUT REPORT NEW_OUTPUT` from the
benchmark directory, using Rust stable 1.99.1, CARGO_INCREMENTAL=0 and
two build workers in the registered lane. Reused Rust artifacts are
rejected. Use the pinned sources and a fresh local output path.

The earlier temporary source exports omitted manifest examples, then the
DTLS bridge. A third hit cached artifacts and was rejected. A complete
archive export lacked Git provenance. The full Git run had a Windows
Store python3 alias. Each complete App invocation exited 101 with 92
passing functions and two setup failures. Keep all five setup attempts
local. The focused rerun at bb80eb6 used the unchanged App executable
from the prepared Git run and Python 3.14.4 on PATH. Use
`python -B plug_dtls_recheck.py PREPARED_CHECKOUT REPORT NEW_OUTPUT FRESH_RECHECK`
only to reproduce that specific retry after both setup failures.
No skipped direction acquires credit from the focused controls.
The two DTLS backend policies share the same vendored implementation.
Packet captures stay private. The matrix includes hashes and synthetic
outcomes without addresses.

## Remaining release work and ownership

The matrix names the remaining cells by role and peer. The versioned
[coverage check](scope_gate.py) verifies the original population, pending
counts and CPU sample coverage. Nine broader requirements have explicit
review decisions outside that denominator. New evidence and verified
applicability decisions are necessary to close these requirements. The
check cannot qualify an arbitrary future candidate. The original
[gap register](READINESS.md) also covers missing axes. Priorities include
independent five-stack security applicability, protected setup and steady-state
comparisons, Observe loss and re-registration, tag collision refusal, resource
ceilings and refusal, reconnect, long client soaks, capacity sweeps,
source-matched endpoint CPU and matched block storage. Repeat tests with a
single candidate and independent build and timing controls before ranking.
The 30-minute earlier server profile is a lower-load screen. The two
[client endurance campaigns](CLIENT-SOAK.md) measure burst, single
request loss and recovery at one outstanding CON. They leave protected,
concurrent and longer-duration stability open. Physical power
loss, flash history, routed paths and off-site deployment remain open.
The three private proxy series and PC LAN campaign cover only those links.
Keep private records and build stages under validation ownership until
security review and settlement. No public service, publication, paid
resource or new firmware is needed to replay this batch.
