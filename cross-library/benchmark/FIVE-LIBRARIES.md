# Comparing the five libraries

Open [the offline matrix](evidence/windows-20261211/extended/index.html).
The first view uses the same verified record as the individual tables.
Fifteen rows cover 13 workloads. There are 62 complete benchmark cells, one
incomplete cell with observed timing failures and 12 untested combinations.
The two runs of the shared GET workloads stay
separate. These counts include both sets of results.
The 483 protocol cells below them have a separate denominator.

Open **Coverage by library and role** with filters cleared. Select
the original or additional scope, then all roles, a standalone client
or server, or directed pairs. Pairs count under the initiating client.
The counts update from the same results as the verdict buttons.
The [64 B server path diagnostic](evidence/windows-20261211/extended/NATIVE-PATH.md)
uses one client. It stays outside those two-client cohorts.

* Two [Shared GET rows](evidence/windows-20261211/extended/FIVE-NATIVE.md)
  compare all five servers with the same two native Coaptic clients.
  Search for `HOST-FIVE-C1-200`. Both client processes target the server
  named in the column. Open **Shared GETs** for individual samples and
  CPU differences against each peer. The timing result requires all
  eight windows per server and size. Consult [the procedure](FIVE-NATIVE.md)
  for exact limits, worker counts, routing and retention differences.
* Nine other unprotected rows compare five servers on Windows loopback. The
  Block1 row opens ten windows for each server. The other eight rows
  open five each. Switch the measure to inspect timing, completions,
  CPU or process memory. Each bar uses its own workload as its scale.
  Read the unit beside each row. The uploads count late pairs, verified
  writes and CPU per write. Their jitter includes scheduled backlog.
  Search for `timed FAIL` to include the upload, shared GET and
  protected timing failures. The Protocol result menu selects protocol rows.
  Search for `client`, `server` or `pair` to select an exact role.
* CPU below the 20-tick floor in any window is shown as unresolved.
  Raw CPU values remain available. A client driver includes checks and
  cannot stand in for the native client in another library.
* Below the benchmarks, each assigned cell has a verdict. On a directed
  row, the named server receives requests from the library at the top of
  the column. Entries labelled Extra stay outside the 370-cell schedule.
  Select a verdict for the tests, evidence, limitations and catalog.
  Missing measurements remain visible. A dash is outside the assignment
  and a dot is hidden by a filter.
* The earlier [two unprotected shared-server rows](evidence/windows-20261211/extended/TWO-PEER.md)
  compare Coaptic and stock libcoap using two native Coaptic processes at
  200 GETs/s each. Search for `HOST-TWO-C1-200`. For each window, take the
  worse of the two client percentiles or jitter values. The overall table
  shows the median and range of those eight values. Client CPU combines
  both process costs over all verified GETs. The floor applies separately
  to each process. **Two clients** shows individual records. The other
  three servers were untested in this earlier run. See Shared GETs for the five-server run.
* The two established OSCORE rows use a native Coaptic client at
  1cb9dfc. They show eight windows for each payload on Coaptic and
  stock libcoap 4.3.5b (851533c3). Go, coap-rs and aiocoap have no
  matching measurements here. These six empty cells carry no grade.
  The column headers identify the protocol fixtures.
* Block1 uses 1efed8b. The other eight five-server rows use 72ef786.
  Protocol checks span multiple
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

## Attributing the accepted upload

Run `python -B block1_marked.py STAGE NEW_OUTPUT` at validation
0d9b2f41994a2c7da231d734d1930b7ff0037476. Use the prepared private
Windows stage for Upload depth, including its original controls and
`q-receipt-1/build` from the 1e43e51 recheck. Use the comparison Python
environment. The producer verifies the image digests and the original
worker and source identities before and after the campaign. A different
build requires its own record. No remote hosts or firmware are involved.
See [the procedure and observations](evidence/windows-20261211/extended/BLOCK1.md)
and **Upload identity** in the interactive matrix.

The first three PUTs use independent sender ports and Request-Tags.
Only one matches the fixture. Its position among the three senders changes
each round. All senders use the same final block. A separate port reads
the application counter before the trial, after each prefix and final,
and on both sides of reuse. The atomic service requires M set on Continue
under [RFC 7959 section 2.9.1](https://www.rfc-editor.org/rfc/rfc7959.html#section-2.9.1).
The expected 4.00 for a different application body belongs to this fixture.
Changing both port and tag cannot isolate use of either identity alone.

The acquisition records the plan, 30 numbered windows and a final set of
hashes. The gzip archive stores those objects as plan, windows and finish.
Replay reconstructs every request and counter query from independent
constants, checks the corresponding response and validates the port owners,
timestamps and memory sampling boundaries. A regression swaps the accepted
and rejected replies between two senders and moves the corresponding
counter increase. The final count and reply totals remain correct.
The per-sender check fails. The experiment took 8.857 s on this host,
including process startup and quiet intervals. It provides no CPU rank.

## Separating the sender port from the Request-Tag

Run `python -B block1_axis.py STAGE shared-port FIRST_OUTPUT` then
`python -B block1_axis.py STAGE shared-tag SECOND_OUTPUT` on the same
private stage at 87e49eb86d219fef09565e6a9c9bddbc32c9f617. Both output
directories must be new. These are independent service controls for
[RFC 9175 section 3.5.2](https://www.rfc-editor.org/rfc/rfc9175.html#section-3.5.2).
The profile requires the three overlapping transfers to complete. It does
not require every CoAP implementation to offer three slots.

* Shared-port keeps every request byte and sends all PUTs from one socket.
  Server replies differ from the marked control in four final responses and
  14 counter probes. All differences occur in the coap-rs 0.29.0 fixture.
  Four windows returned 4.00 on all three initial operations and counted
  zero effects. In each of those windows, the fresh PUT returned 2.04 and
  advanced the counter from zero to one.
* Shared-tag keeps the original sender ports. Each sender now uses the
  same tag on its first transfer. Across 960 changed request datagrams,
  only the one-byte tag differs. All 2,190 replies match the original.

In both profiles the other four servers confirmed all six designated
uploads and all six reuse operations. All 60 fresh uploads succeeded.
The coap-rs replies still cleared M on all 720 Continue responses. In
the one-port trials the designated upload succeeded only when opened
last and finished first. The schedule couples those two conditions.
These results alone do not explain which implementation detail mattered.

## Separating the opening and finishing positions

Use validation 67648e7130063b929563fe62d379698bc81b3795 with the same
private stage and new output directories. Run
`python -B block1_order.py STAGE middle-first THIRD_OUTPUT` followed by
`python -B block1_order.py STAGE first-first FOURTH_OUTPUT`. Each campaign
adds 30 windows. In zero-based opening positions, the three completion
orders are 210 (shared-port above), 102 and 021. Within each window only
the three initial final PUTs move. The sender, tag, token, MID and payload
of each request stay fixed. Both opening directions occur at each pair
of positions. Each observation starts a fresh process on the same host.
The two new campaigns took 8.933 and 9.039 seconds including startup
and quiet intervals.

Read **Upload order** across the row to vary when the designated upload
finished. All four of Coaptic 1e43e51, libcoap 4.3.5, go-coap 3.6.0 and
aiocoap 0.4.16 correctly credited 18 of 18. For coap-rs 0.29.0 the
observed result depended on both positions.

* Opened first or second, no original PUT took effect in 12 trials.
* Opened third and finished first, both designated uploads received
  2.04 stored and the counter rose on the expected final.
* Opened third and finished later, the first final received 2.04 stored
  and the counter rose on that operation in all four trials. The
  designated operation received 4.00. The same totals would have passed
  a check based only on the number of successes and the final counter.

All 90 fresh reuse attempts succeeded. Atomic service passed 72 times.
All 18 coap-rs trials cleared M on Continue. The probe reveals the
effect count, without exposing the server's internal representation.
Neither causation nor universal protocol support follows from these
particular adapters and configurations. The 30 shared-port trials
are reused here and are counted once in the evidence.

## Reading worker memory

The order study retains six observations per server worker from
`psutil.Process.memory_info()`. The replay checks the socket owner,
worker identity, event sequence, clock and nondecreasing peak. In
**Upload order** expand **Worker observations** for all fifteen groups,
including failed trials. Each order has its own median and range. The
unfiltered groups stay fixed when the trial grid is filtered.

[Windows process counters](https://learn.microsoft.com/en-us/windows/win32/api/psapi/ns-psapi-process_memory_counters_ex)
distinguish private commit from the lifetime high water of the working set.
Both include runtime overhead. The driver and a separate aiocoap launcher
are outside these readings. The stages match traffic events, at different
elapsed times. The first point follows the initial GET and the last precedes
the quiet interval. There is no idle baseline, heap breakdown or common
retained-body ceiling in this study. These observations have no grade.
Do not combine either series with the separate
[Rust layout measurement](https://doc.rust-lang.org/std/mem/fn.size_of.html)
from the fixed release build.

## Rechecking the compact Q-Block window

At validation b1b9b9f94de4941b90899dd8c57aa1737c17d8e1 use
`python -B block1_window.py STAGE NEW_OUTPUT` with the pinned private
upload stage and its earlier q-receipt-1 control. Point both Coaptic
paths at a clean 18909fa73a92b9ee328a08359ddd6bb5708e8f4f checkout.
Use the registered lane, Cargo 1.99.0, two build jobs and incremental off.
Require the same lock, feature set, profiles, fresh library and fixture
artifacts, identical request and reply bytes per lane and each service
outcome. The whole App must save eight bytes for each configured transmit
and receive slot in every arm. The two-slot refusal and the coap-rs
Continue failures remain. **Upload depth** shows both storage changes.

At validation da77dbe129e6f6bd7f47d725c6ad4ab157dfd6dd repeat
`plgd_rust.py VALIDATION PREPARED STAGE/q-18909fa CORE` and
`plgd_window.py STAGE STAGE/q-18909fa/wire-1.json` in the Go 3.9.2
stage. Keep the same C and Go images as the earlier receipt comparison.
The updated peer repeats twelve local native wire cases. A passing repeat
of the Go to C exchange gives no evidence of a Coaptic repair in that
direction. The two-block native transfers do not reach a ten-block
rollover. The separate Rust sweep covers rollover, holes and final sizes.

Use `plug_window.py VALIDATION COAPTIC NEW_OUTPUT` with the earlier
CoAP#4 fixture repository and the same verified Python helper first on
PATH. Both original jobs use the prior flags and fresh compiler outputs.
The collector runs in a temporary copy. Keep the receipt and local
captures together. The replay reads bounded gzip JSON files from the
evidence folder. The Observe bundle records the six named captures
for each of 472b188, 1e43e51 and 18909fa as hexadecimal PCAP bytes
alongside the full core revision and receipt digest. Its only addresses
are synthetic IPv4 loopback endpoints. It stays private.

**Plugtest** distinguishes the interface where each observation was
made. OBS_01 checks acknowledged notifications. OBS_02 checks
non-confirmable notifications. OBS_09 includes two ordinary GETs with
separate tokens and checks the bodies against the corresponding updates.
The additional tests require the exact fixture values for both clients.
See [RFC 7641 sections 3.1–3.4](https://www.rfc-editor.org/rfc/rfc7641.html#section-3.1)
and [RFC 7252 sections 4.2–4.3](https://www.rfc-editor.org/rfc/rfc7252.html#section-4.2).
The self-test capture appends both endpoint views. Each must agree
in order and contents before collapsing a pair. A missing view or third
copy is a mismatch. Capture collection is retrospective. These results
add no entries to the release denominator.

## Independent 32-block upload

Use validation `855782920b2cf28f4e754cfc14ef1f0d82373b92` for collection.
Run `python -B q64.py STAGE GO STAGE/NEW` in the same prepared Go 3.9.2
environment as the receipt and window comparisons. STAGE contains the
two Rust build directories `q-1e43e51` and `q-18909fa`. Use the pinned
stock C process peer and Go 1.26.9. Reuse the prepared Go build and
module caches. All module verification and compilation run offline.
Reserve 12 MiB for the private image, source and capture through review.

The only client source change selects SZX64. The server occurrence in
the Go fixture stays untouched. Three fresh server processes receive
the same synthetic 2,000-byte POST. The committed collector freezes
the schedule, deadlines and receipt requirements before collection.
The long transfer reuses the original relay and traces and compares
the earlier and compact layouts against the same independent sender.
The [Go client table](evidence/windows-20261211/extended/PROGRESS.md#go-392-client-across-q-block1-boundaries)
shows the results. The same rows appear in **Go 3.9.2**.

The stable Request-Tag and exact Size1 follow [RFC 9177 §4.3](https://www.rfc-editor.org/rfc/rfc9177.html#section-4.3)
and [§4.6](https://www.rfc-editor.org/rfc/rfc9177.html#section-4.6).
The unique tokens, fast acknowledgement path and exact wire encoding
are checks on this native fixture. [§7.1](https://www.rfc-editor.org/rfc/rfc9177.html#section-7.1)
covers CON traffic. The ten-block boundary belongs to the Coaptic
implementation in this run. No NON congestion conclusion follows.

For a new capture, call `q64_view.outcomes(json.loads(raw))` to check
the expected path on uncompressed bytes. Keep incomplete and divergent
captures for review. A verifier exception alone gives no product verdict.
The release reader also checks the archived source and binary identities,
run order, metadata and compressed and uncompressed digests. The private
bundle contains the compressed canonical JSON with a zero gzip timestamp.

## Independent 32-block download

At validation `0d0fc6f86d80717a6d645253caeb810101b21599`, run
`python -B q64_get.py STAGE STAGE/NEW.json`. Keep the preceding
verified Go client and its `capture.json` under `STAGE/q64-1`, the
two pinned Rust peer directories, and the original stock C image.
Reserve 512 KiB for the new observation. All operations are local.
The collector checks these inputs before and after the transfers.
Each server sees a new Go process. The relay continues observing for
at least 100 ms after process return. Response data must precede client
exit. The final client ACK can reach the observer during the retained
interval. The report counts these late observations separately.

The reader replays every datagram, including the follow-up selections
at NUM 10, 20 and 30 on the NON path and the Empty ACKs on the CON path.
See [RFC 9177 §4.4](https://www.rfc-editor.org/rfc/rfc9177.html#section-4.4)
for selection, representation metadata and response behavior, and
[§7](https://www.rfc-editor.org/rfc/rfc9177.html#section-7) for message
types and congestion control. The matching body and application receipt
establish delivery for this run. Raw CoAP byte counts exclude IP, UDP
and the extra copies from the relay. Keep the different delivery
guarantees visible. A different valid exchange path needs its own review.

Inspect [the individual results](evidence/windows-20261211/extended/PROGRESS.md#go-392-client-across-q-block2-boundaries)
in **Go 3.9.2**. For fresh data run `q64_get_view.outcomes(doc)`
on the decoded JSON for the observed paths. The dated release reader
also checks the original seals. Retain any exception and the raw trial.

## Paired timing at the smaller release size

At validation `94497f36144498c9281d2a7926be0061707b8568` run
`python -B block1_repeat.py STAGE PILOT FULL` with the original upload
stage, the 18909fa bound release image in `STAGE/q-window-1/build`
and two unused private folders. Use the verified replay environment
with the original Python and psutil. Retain up to 2 MiB of observations
per phase plus the small receipts until review. Keep the measured
programs and the suite unchanged until the end of the full run.
The pilot runs automatically and its transcript gates all 16 full
windows. Retain failed windows and review them before using this
complete-run renderer. The temporary clean checkout now has a 171 MiB
limit to include both compressed observation files. It is released on exit.

In **Long CPU**, select the Coaptic source to see the matching stock C
control, per-process CPU, jitter and deadlines. The historical results
remain on the other selection. Compare each release only with the
C controls acquired alongside it. Each numbered round compares the same
two executables twice. The p99 rows show the median of eight separate
window percentiles and their range. There is no pooled percentile.

The time origin precedes the initial GET. A group misses at or past its
next scheduled release, even if service started late. First-send time is
sampled immediately before send. A late group can include sender delay,
server time, counter checks and scheduler effects. The two PUTs in a group
have distinct Request-Tags and the same bytes. The exact replies and the
increase of two in the application counter establish aggregate work.
The separate **Upload order** control checks which body triggered effects.
The driver's measured CPU includes verification and polling. The receiver
and driver costs include idle waits in the active interval. Peak working
set and end private bytes overlap and are reported separately.

Keep [Windows process time](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-getprocesstimes)
separate from [process cycles](https://learn.microsoft.com/en-us/windows/win32/api/realtimeapiset/nf-realtimeapiset-queryprocesscycletime).
The 15.625 ms increment is an observed property of these runs. It differs
from the API's storage unit. Keep the 20-increment threshold and all
identical-image controls. [Criterion's analysis guidance](https://bheisler.github.io/criterion.rs/book/analysis.html)
explains why warm-up and outliers matter. Here each window deliberately
includes a fresh worker's first operation, as in the original schedule.
Keep extreme samples. No claim about warmed steady state or significance
follows from four rotations.

## Comparing the five servers under simultaneous PUTs

Select **Five-server PUTs** in the [offline report](evidence/windows-20261211/extended/index.html).
[Every observation](evidence/windows-20261211/extended/BLOCK1.md#simultaneous-uploads-across-the-five-servers)
links to the recorded window. The summary uses ten windows per server.
A protocol failure or a single late pair prevents a timed service pass.
The 97 Hz offered load is fixed. Each window contains 512 pairs and
each group deadline is the next intended dispatch. Late pairs remain
in the latency distribution and the achieved rate uses actual elapsed time.
A late first send means the group had already reached its deadline.
The pilot precedes the five rotations and stays outside all aggregates.

At validation `9e9d615a00a10e6c4b75352cbe1bd048cbb0b2c8`, run
`python -B block1_field.py STAGE STAGE/NEW` with the previous release
stage and replay environment. The pinned windows use the verified
18909fa three-slot release, stock C, Go 3.6.0, coap-rs 0.29.0 and
aiocoap 0.4.16. Slot and retention limits vary. Do not combine these
samples with the longer 1,536-group windows. Keep up to 4 MiB for this
private series until review. The release export limit is 184 MiB
including the new compressed evidence, released at rehearsal exit.

The body and offer are fixed across libraries. The sender constructs
and checks exactly 17,409 request and response pairs per window. Go
includes an empty Content-Format on counter reads and final replies.
C omits the final Block1 option. Coaptic and aiocoap have identical
expected wire transcripts. Their process images and workers differ.
The other Rust implementation clears M in its Continue replies.
Those replies fail this [atomic profile](https://www.rfc-editor.org/rfc/rfc7959.html#section-2.9.1).
The diagnostic sender still completes the body to expose resource costs.
Each pair has two separate tags and one expected total count increase.
These readbacks cannot attribute writes individually.

The active CPU cost includes probe GETs. Measure the Python interpreter
worker and driver separately. The idle launcher has its own observations.
No subtraction is applied to low-resolution samples. Compare CPU only
between eligible contemporaneous arms, and keep all same-image comparisons
and misses. This control does not qualify any device, protected operation,
long-duration load, client library, or full release.

## Inspecting the aiocoap memory increase

The **Five-server PUTs** view also links a one-worker observation.
At validation `751cd811c7b03a88014d6986fae11eef9f449030`, use the same
environment and run `python -B block1_rest.py STAGE STAGE/NEW.json`.
Reserve 128 KiB through review. After the identical application load,
keep the worker and sockets alive and take seven private-memory readings.
The 247-second default in [RFC 7252 §4.8.2](https://www.rfc-editor.org/rfc/rfc7252.html#section-4.8.2)
sets a useful observation point. The RFC does not require a process
to return private memory by that time.

After 260 seconds verify a fresh pair with new MIDs, tokens and
Request-Tags. The evidence preserves those requests and replies,
the counter readings, observation clocks, worker identity and the
first 512 pairs' transcript digest. The reuse grade applies only to
that fresh work. The active increase is the private memory sampled
after the 512 pairs minus the value before the initial GET. The
reported fraction uses the same pre-GET baseline. Keep this separate
from the ten measured windows, an allocation breakdown and a soak.

## One release while other transfers remain

Open **Capacity reuse** for every counter, order, refusal, process reading
and source. The base and repeat campaigns share the five original server
adapters. Both use the same exact 1024-byte handler and 64-byte blocks.
One control port doubles as a sender throughout. No multi-core throughput
or attribution of effects to distinct content follows. At depth four the
independent peers may still have spare capacity. A successful response
does not identify a particular memory slot.

1. Use validation `3dbb676c14425e7da63cceedbee2deba6e70c04f` for the
   first campaign on the same stage and environment as **Five-server PUTs**.
   Run `python -B block1_reclaim.py STAGE STAGE/BASE`. Each worker sees
   four attempts to retain the first 960 bytes. Any permitted capacity
   refusal must occur on the initial block. Complete one admitted body,
   make a new PUT on the last offered socket and only then finish the
   earlier bodies. Check all counter transitions and final silence.
2. The three-slot configurations failed the four-operation target.
   At validation `9ca2ef96ee9320dfccc12923855ef80f34ad7d7e` use Coaptic
   `08b200c0d8bdfb9a84fd6dc327a6804196e88d3f`. Only PLAN.md differs
   from the measured `18909fa` release. The new example has the same
   handler and loop. It retains three full slots as a control, with
   separate four-slot settings at 4096 and 1024 bytes per receive body.
   Keep OSCORE compiled in and traffic unprotected. The four-slot
   comparison changes no library code.
3. Use the registered release lane for
   `python -B block1_four.py STAGE STAGE/BUILD` with the original Rust
   1.99.0 settings and two jobs. Require the same library artifacts
   and a fresh example. Then run
   `python -B block1_four.py STAGE STAGE/BUILD STAGE/REPEAT`.
   Keep all directories private, with 768 KiB per series for observations
   plus plans, and 12 MiB for the build. Archive plan.json as plan,
   finish.json as finish and the 14 numbered observations in order as
   windows. Retain the build and log for independent verification.
4. Compare only like-sized slots. The bound App includes one transmit
   body of 4096 bytes, four duplicate entries, two Observe entries and
   two receive and two transmit datagrams of 1152 bytes each. Keep
   platform cost, peak working set, private bytes and inline size
   separate. The two directions reverse both port order and server
   order. Comparing a four-slot deployment with another stack still
   needs matched retention limits, exchange pools and security state.

The [per-window tables](evidence/windows-20261211/extended/BLOCK1.md#reuse-after-a-single-release)
show independent two-, three- and four-upload verdicts. Reproducible
losses remain in their respective profiles. No exclusions were added.

## Shared Block1 metadata

Use validation `1b806014d49e7de0240c8c45ad269c55c412b82d` with
Coaptic `1efed8b86be1bf9380de3fc3862292826501db95` for collection.
Keep the two existing private build controls at `q-window-1/build`
and `four-build-1` under STAGE. Use the same Rust 1.99.0 release
lane and five server prerequisites as above. Allow 24 MiB total
for the two builds and two captures. Run the following in order
with a new private OUT directory directly under STAGE.

```text
python -B block1_meta.py build STAGE OUT
python -B block1_meta.py collect STAGE OUT
```

The first build must compile both units from the changed source.
The second links the four-slot fixture against the exact same
library artifacts. Each capture uses its own before and after
pair, including the three-slot control. Preserve `depth` and
`four` as separate archives with the same plan, finish and windows
structure as the original schedules. The [report](evidence/windows-20261211/extended/BLOCK1.md#retained-metadata-across-both-builds)
keeps changed storage and service grades separate. Filter
**Capacity reuse** by the short core revision to see either series.
Classic PUT traffic does not exercise large Observe notifications.

Use validation `4b144a7cf49fe677c9966a0da16df7b0ef15b166` for the
separate CoAP#4 regression with the same candidate source. Select
the pinned Python 3.14.4 helper on PATH before running
`python -B plug_meta.py VALIDATION_REPO COAPTIC_REPO NEW_OUTPUT`
in the registered stable lane. The collector reads the earlier
fixture revision from the local Git history, checks the private
768 MiB checkout budget and uses the same build flags as the
18909fa job. Preserve the resulting recovery.json. The **Plugtest**
view keeps Engine test functions, directed App outcomes and
unimplemented or untested assignments distinct.

### First-block Size1

At validation `0a456bf88edc3dd871cdf71f583ef3919a089e62` keep the two release builds in
`STAGE/meta-1`. With the original five peer images run
`python -B block1_size.py STAGE STAGE/SIZE`. The new directory
holds at most 768 KiB of trial rows plus the two manifests.
Use the same compact archive format. The estimate of 1,024 B is
constant. Send it only on each first PUT block, including fresh
work and offers that may be refused. It is an elective option.
[RFC 7959 section 4](https://www.rfc-editor.org/rfc/rfc7959.html#section-4)
keeps M as the completion signal. The
[inline errata edition](https://www.rfc-editor.org/rfc/inline-errata/rfc7959.html)
retains that rule. The replay checks both deltas around option 60,
the uint, the payload and total message count. Only then does it
compare the remainder with the unmodified trial. Look for
**Size1** under **Capacity reuse**. A match can include an
unchanged service failure.

## Release timing after the metadata change

Use validation `3997e2365094458d8da94473460f5f0f711f13ed` with
the same `STAGE/meta-1/build` and original five-server inputs.
Use the same host controls, peer images and interpreter as the
original 97 Hz run. Keep timing separate from the archive replay.
Run `python -B block1_meta_field.py STAGE STAGE/FIELD_META` on a
clean checkout. Allow 3 MiB for raw windows plus manifests.
Preserve pilot and measured windows 00 through 54 in index order,
including unsuccessful windows. Each raw group contains the initial
send offset for both lanes and the independent final counter time.

Open **Five-server PUTs**. Each server has a separate row for each
Coaptic revision. Filter `1efed8b` or `18909fa` to see a single
campaign. Each comparison uses only its own five primary and
five reversed windows per server. Read the same-image gaps in
the CPU section before using any paired margin. A late completion
is a timing failure even when the write succeeds. Idle time, host
load and scheduler variability can differ across campaigns. No
observed shift between campaigns can be credited to the code
change alone.

The strict export includes all required timing records and reports.
The local temporary extraction limit is 184 MiB, including retained OSCORE
controls and both two-client campaigns. The collector budget for each 97 Hz series stays unchanged.

## Native Go follow-up on shared metadata

At validation `3c1fc9371d8c6fc4501b0a9acb22d7a356d43a5d` use
Coaptic `1efed8b86be1bf9380de3fc3862292826501db95`. With the
Go 3.9.2 stage from above repeat
`plgd_rust.py VALIDATION PREPARED STAGE/q-1efed8b CORE` in the
same Rust 1.99.0 lane. Allow 12 MiB for the copied peer and build
record. Run `plgd_meta.py STAGE STAGE/q-1efed8b/wire-1.json`.
Keep the 512 KiB trace limit. Both Coaptic and stock C run as
client and server against the pinned Go peer. The two unprotected
Q-Block directions and OSCORE exchange use the same exact wire
checks as before. Go to C is an unchanged control. These runs
do not measure setup latency or qualify arbitrary security suites.

**Compare libraries** uses the current 97 Hz server run. The earlier
one remains under **Five-server PUTs**. Each pilot checks verified work
and the transcript. Only the measured windows enter the deadline
and CPU comparisons.
