# CoAP validation checkpoint, 2026-12-17

**Suite readiness is PARTIAL. Coaptic qualification remains open.** The goal is a
reproducible common release matrix from constrained endpoints to cloud hosts,
then source-matched correctness, predictable timing, CPU, memory and sustained
stability against the strongest eligible peer per profile. See [the recorded
matrix](evidence/windows-20261211/matrix.md) and [procedure](README.md).

### Current release evidence

[Earlier serial captures](EARLY-SERIAL.md) add 96 Windows loopback
windows. Of 153,600 verified reads, the first 51,200 bound late
finishes to 2–1,118. The other 102,400 recorded 18, ten already late
at dispatch. Every one of the 24 earlier wire summaries has a later
counter match on a different server image. Keep the receipts separate.
Across 352 timing windows all 608 service and delay series differ.
The eight early CPU comparisons remain PARTIAL.
No C mode confirmation, CPU ranking or release grade follows.

The [adapter wait control](WAIT.md) now has an independent byte check
for 3,584 datagrams in eight historical windows. Idle counters do not establish
CPU savings. All 66 [driver input hashes](WAIT.md#historical-driver-inputs)
were reproduced from 23 distinct file contents at seven suite revisions.
Eleven files across the seven receipts have mixed line endings.

The [source review queue](standards.md#review-queue) now shows each
detected section in 34 original texts. Of 13,635 nonblank blocks,
10,916 lack a link to a keyword or supplemental reading. These include
references, artwork and page headers. A link locates text and gives no
grade. Two restatements about Observe aggregation and proxy timeouts now
point back to the original rules.

The suite reproduced the public 46-byte combined EDHOC and OSCORE request
in [RFC 9668 Figure 4](https://www.rfc-editor.org/rfc/rfc9668.html#section-3.4).
This checks wire layout alone. All twenty combined directions remain
untested. The earlier sequential format failures remain on their selected
profile.

[Concurrent reads](GROUPS.md) covers 128 windows on a Windows host
across two client builds at one offered rate. The first 51,200 reads
bound late finishes to 1–165. The later 51,200 have three measured
late finishes across two releases. Service p99 rose in all 16 adjacent
four-wide comparisons in each capture. Width two went both ways.
All bodies passed client verification. No per-read independent wire
check, capacity conclusion or timing rank.

[State and token replay](BOUNDARIES.md) adds 22 historical records
and links the six existing protected directions. All 96 steps have
wire traces. Three wrong-key trials show a client timeout despite an
unprotected 4.00 reply. The 64-byte token refusal stopped at a
protected GET probe before an application POST. None changes the
current release obligations.

The [release rehearsal](EXISTING.md) now compares the exact benchmark
method roster and observed execution order. It checks the five portable
families against their own method digests and preserves names by job.

[Native host timings](ROTATIONS.md) cover 128 windows with a single
Coaptic client on Windows loopback. Of 204,800 verified reads, 26
finished at least one period after the scheduled start, including 15
already a full period late at dispatch. The 64 B OSCORE median server
cycle comparison changed sign when switching between two repeats of
the same binary. The proposed change failed its separate 64 B
unprotected adoption rule. Neither build receives a ranking.

The [retry offset control](RETRY-PHASE.md) varied dispatch relative
to each client's READY signal. All 90 full positions met the offset
window and returned verified bodies. Go missed the six-second service
limit at all six 1,750 ms positions. The retries already arrived late.
The other 84 met that limit. The delays depend on the offset in these
observations. Internal timer state and process creation times remain
unknown. Both pilots stay outside the comparison. No timing rank or
change to the earlier grades.

[Server reuse and soak](soak_history.py) reconciles 925 recorded
server periods against 1,250 planned. Three complete screens across
five servers passed their respective limits. Two stopped attempts
remain partial, with 8,775 missing positions. The 24,925 observed
operations include 875 intentional abandonments. The two full
30-minute runs matched direction and bytes in all 300 corresponding
server periods. Their process CPU readings differ even on unchanged
images. Keep both observations without a CPU ranking. One clean
preflight reused matching Rust outputs from a dirty rebuild.

The [client replay](client_lifetime.py) retains both overlapping
30-minute schedules. All 16,200 GETs returned verified payloads.
Go exceeded the six-second service budget on 15 and 14 retries.
Both trials exceeded the absolute drift limit. Steady p95 decreased
in the first and increased in the second. Run 1 aiocoap remains
untested for resource attribution because the launcher did not
own its socket. The second run checked the worker every period.
These results keep the ten original Historical R-SOAK client
grades and the five original candidate server grades in place.

The [common schedule](schedule_comparison.py) joins the original 370
positions to 1,110 later attempt rows by case, role and direction.
[Packet replay](host_attempts.py) leaves all 25 interrupted aiocoap
server positions blocked. Of those, 22 show complete exchanges, two
show invalid Go client follow-ups and one yields the expected 1,024
bytes without an original assembly receipt. The retry and clean runs
both recorded 184 passes, ten Go client failures, 172 untested and four
blocked. Five drop scenarios never reached injection. The 238 related
trial links for 45 open positions retain their own profiles and grades.
No server receives a failure for an invalid client request.

The [historical loopback replay](network_archive.py) reconciles two
three-case schedules across all 20 directed pairs. Each reached 56 of
60 planned faults. The Go client failed four times on its second
Block2 request before injection in each acquisition. Four coap-rs
stops lacked full receipts in the first run. The repeat recorded four
exits before the held ACK. All 120 new-client checks against the same
server process passed. None restores the original client. The
[directional view](network_view.py) keeps both grades and 2,656
relay observations. Six separate process-server tests expose all
90 atomic steps and 15 counter reads. The two libcoap timeouts followed
Empty ACKs. The 22 coap-rs 2.31 responses matched NUM and SZX with M
clear, outside this selected atomic profile.

Run `python -B network_sources.py GO_MOD_CACHE` in this directory
with the original suite Git objects and v3.6.0 module zip and tree.
The [source verifier](network_sources.py) checks both acquisition
drivers, the five original adapter hashes and four timer source files
against the module checksum. The four-second Go expiration cadence is
consistent with the 16 observed retries near four seconds. No scheduler
trace establishes cause. Observations, source analysis and fresh-build
claims remain separate.

The [private Ethernet replay](physical_lan.py) reconciles 636 datagrams,
168 verified reads and all 4,704 stable-phase management probes. It
keeps 480 reboot probes separate. C timed out on attempts 5–8 during
all four transitions. Each relayed monitor has 474 whole probes in
the original nominal 30 seconds. One of these began after the host
received CLEANUP. Between readiness and cleanup receipts there were
473 per monitor, six inside bursts and 467 elsewhere. This describes
host observations. The two client paths, timing and metadata differ.
The [report](lan_display.py) retains the direct codec attribution and
the relay’s distinct client build and collector. Firmware identities
and packet values stay in the [restricted archive](DEVICE_REVIEW.md).

The [earlier host inventory](earlier_host.py) links 51 pinned inputs
to the trials that cite them. The 30-job campaign at 25207ace had one
ESPHome import error, 30 skips and 9,381 passing names. A separate
environment recheck passed 42 methods. Across 16 common profiles
8,032 exact label occurrences match, including repetitions. Two
examples moved unchanged. Q-Block2 refusal inputs changed. The
[span verifier](host_labels.py) checks the original objects.
The newer 80d08de0 Plugtest run exercised 12 additional Observe directions
across eleven descriptions, with eight passes and four failures. Keep
the 29 link scenarios open and count the three smoke controls separately.

The [storage diagnostic](storage_view.py) compares two Coaptic builds
on Windows loopback. Eight positions contain four distinct records.
Each describes successful pickup after a short output refusal and
a second transfer. Mirrored positions are identical except for their
index, so they cannot establish independent repetitions. The measured layout was 32 bytes smaller per App in
25207ace than in 72ef786a. Totals include the two Apps, one static
backing array and one output. No peak RAM or peer ranking follows.

The [provider archive](provider_archive.py) reconciles 48 positions from
nine retained files. Two share the original bare-message trials in the
historical ledger. Of 46 added positions, 32 are partial and eight have
scoped OSCORE fixture passes. The six remaining observations cover
delivery of a matched ACK. Both builds retried while the ACK was held.
With prompt forwarding, e07fcadd retried twice across two attempts and
25207ace had no retry in either observation window. That finding leaves
mapping and authentication credit unchanged.

The [sequential EDHOC evidence](sequential_view.py) adds 39 indexed
positions and 216 distinct packet digests. All 32 first-PUT attempts
passed at collection and remain partial in the new comparison. The four
rounds give 16 matched repeats across two builds and two roles. Both
optional coap-rs directions involving aiocoap failed the selected
explicit-format profile. One earlier setup remained blocked. The four
Rust attempts remain partial given shared Lakers code and the limits
of the retained receipts. These observations leave all eight related
base handshake and sequential application cells open.

The [Group OSCORE review](https://www.rfc-editor.org/rfc/rfc10021.html)
covers all 247 indexed positions and 21 additional passages, including
mandatory algorithms in Section 10 without uppercase keywords. Distinguish
group and pairwise processing, external signature checking, manager actions
and ordinary OSCORE. Track each sender and context generation for responses
within a long exchange. Compression examples alone cannot establish
cryptographic success. All endpoint evidence requirements remain in force.

The [RFC 4861](https://www.rfc-editor.org/rfc/rfc4861.html) audit includes
all 246 positions and 13 further passages. The index now recognizes
Appendix D and keeps numbered diagram steps distinct from headings.
Verified corrections affect terminology, the neighbor state table, router
advertisement defaults, the advertised hop limit variable and a cache
reference. Record applicable link overrides, especially registration
retention and timers. Keep the unsolicited NA spacing in Section 7.2.6
open until the stated seconds and the timer's millisecond units are
reconciled. No link verdict follows from an application exchange.

All 167 [RFC 6775](https://www.rfc-editor.org/rfc/rfc6775.html) positions
are covered, including the previously indexed compression rule. Keep both
columns of the informative checklists separate. [EID 8338](https://www.rfc-editor.org/errata/eid8338)
removes two obligations for a nonexistent ABRO field. Sections 4.4 and
8.2.1 disagree about nonzero Code on received DAR/DAC. Leave that outcome
open. A successful registration after unanswered retries in Section 8.2.6
does not establish confirmed uniqueness. Check the LAN and link-specific
prerequisites separately for every Plugtests case.

The extended Neighbor Discovery audit covers 124 positions and ten
other passages in [RFC 8505](https://www.rfc-editor.org/rfc/rfc8505.html).
Keep 32 Appendix B positions as design goals. In particular, the 80-octet
re-registration target sets no verdict threshold. Apply verified corrections
[8433](https://www.rfc-editor.org/errata/eid8433),
[5574](https://www.rfc-editor.org/errata/eid5574) and
[8484](https://www.rfc-editor.org/errata/eid8484) to the relevant prose
and registry. Separate 6LN, 6LR and 6LBR versions, local and domain capacity,
and mesh-under and route-over paths before testing.

The DTLS 1.3 readings cover all 197 indexed positions in
[RFC 9147](https://www.rfc-editor.org/rfc/rfc9147.html) and 18 other passages.
[Verified EID 8100](https://www.rfc-editor.org/errata/eid8100) identifies
ACK as content type 26. Nine reported proposals have no automatic grading
effect. Separate each negotiated version, transport, record layer, flight
and replay policy. The retained DTLS 1.2 controls give no DTLS 1.3 credit.

The [EDHOC archive review](EDHOC-ARCHIVE.md) checks 160 indexed
positions, 98 earlier positions and 46 October controls. The 11 October
option cases remain in the existing fixture history. The resulting 315
distinct cases share native images across several source revisions.
Preserve the original build and decoder failures. No five-stack endpoint
result or ranking follows from these fixtures.

The [independent example audit](PROVIDERS.md) matches 13 package examples
to original case and event records. The **provider** role keeps them
separate from 46 **derivation** positions. Those positions use the
client or server inputs locally. Twenty-two passed, 12 were blocked
and 12 remain untested. The package results add no endpoint credit.

In [five-client Echo trials](ECHO.md) all 30 controls passed and all 50
initial challenges reached application code without automatic retries.
The managed libcoap configuration completed eight single challenges but
sent two Echo options together on both second challenges. The reference
then withheld the final response. The original pilot rejected tagged
requests, blocking all 16 managed slots. The corrected comparison repeats
both modes in the same executable. Each attempt and the original fixture
verdict remain visible. A clean stock build at dcf1016 repeated all 32
outcomes, including the two malformed retries. Four observations across
two builds describe the same issue. No other implementation inherits this
finding.

The [native Q-Block supplement](NATIVE-Q.md) separates 19 scheduled outcomes
from five checks on their discovery setup. An otherwise successful libcoap
self-pair lacked ETag and Size2 on the setup payload. Six cold trials used
two fragments and a full GET each. All three libcoap trials reproduced
both omissions on both fragments. Coaptic supplied both options in all
three. The revision is 1efed8b. Token reuse limits attribution on six
Coaptic downloads. Timer qualification remains open.

The 106 replayed Go 3.9.2 observations include a Coaptic exit with unknown
upload effect and an unresolved missing ACK to libcoap. The package cases,
protected ACK controls, Q-Block downloads and uploads retain their own
scope. They leave the common Go 3.6.0 obligations unchanged.

The [clean role fixtures](ROLES.md) use 32 native executables and the
pinned Python package. All 40 repeat PUT and tag-isolation verdicts matched
the earlier campaign. Of 30 additional PUTs with post-completion checks,
24 passed. Five coap-rs server trials signaled intermediate blocks with M
cleared despite a single observed effect. The coap-rs client to libcoap
did not report completion after a successful response and effect.
No extra datagrams appeared during the closing windows.

Four tagged-client profiles completed two rounds. Go defaults left
overlap unresolved. With two requests enabled, Go sent a PUT in the ACK
to a separate CON Continue. These host results establish neither equal
capacity nor protected body integrity.

Two [paced host controls](PACED.md) retained 200 process windows and
100 identical-image pairs. Three one-socket Go windows stopped at the
time guard. Of 50 four-socket server windows per campaign, 18 recorded
zero active CPU ticks at fixed cadence and none did at shifted cadence.
Clock resolution, the sequential runs and unequal capabilities preclude
a ranking. In 59 of 97 complete pairs, service p99 changed by over 5%.
The rotation charts retain both orders and every unresolved pair. The
clock export includes idle measurements before interrupted windows.
The [memory plots](PACED.md#process-snapshots) retain 2,195 snapshots
of both processes and five missing positions. Short-window changes
cannot establish long-term drift or separate runtime and library costs.

An [exploratory audit](PACED.md#exploratory-audit-of-late-completions)
accounts for all 810,427 late replies in the two paced controls.
The first late timestamp was dispatch for 377,688, receive for 410,106
and verification for 22,633. A further 7,634 scheduled positions are
unobserved. These stages do not identify a cause.

The [quiet interval follow-up](RETENTION.md) verified both timed
windows for ten fresh processes. Of 327,680 useful replies, 19,934 were
late. Coaptic missed 3,418 and 283 deadlines in its boundary-only trial
and none in its other trial. Five server and six driver windows met the
CPU clock floor. Both Go and aiocoap arms remained over 1 MiB above
the first warm private baseline after 260 idle seconds. Profile differences
and uncontrolled host activity prevent ranking or causal attribution.

The [origin controls](ORIGIN.md) ran 120 scheduled inputs. Reviewed
results are 70 passes, 18 failures and 32 partial outcomes. Both Coaptic
replies to unsupported critical NON requests violated the rejection
rule. A reserved SZX in a coap-rs reply concealed a 2.05 response on the
first reading. The additional sender findings stay separate.

The [five-server discovery controls](DISCOVERY.md#five-server-controls)
cover 480 transfers in 570 exchanges. In the Block2 comparison, 232
passed and 68 complete transfers lacked an explicitly requested option.
In the separate attribute controls, aiocoap returned every link for
three empty prefixes in both orders. Keep the six failures separate
from the original transfers. Coaptic, Go and coap-rs demonstrated
unicast fallback only. Neither campaign qualifies native clients.

The [No-Response schedule](NO-RESPONSE.md) pairs unmasked baseline and
recovery GETs with all eight masks. All 240 requested replies arrived.
Of 160 optional replies, 48 arrived, 56 requests received an Empty ACK
alone and 56 were silent. No application effect or option adoption
follows from silence. The 31 named local tests and six older process
summaries have their own evidence and no share of those 400 exchanges.

The [process inventory](PROCESS.md) lists both 181-case schedules. The
109 other model or trace checks are separate from 40 partial upload workflows,
eight protected receipt pairs, ten IPv6 reference probes, 20 startup
records, 28 partial DTLS workflows, 121 summary-only results and 26
[OSCORE histories](PROCESS.md#oscore-transfers-and-state). Every position
now has at least a summary review. The 60 OSCORE observations include
12 scoped Q-Block1 passes and 48 partials. Four classic transfer losses
dropped only an Empty ACK. Both permanent Q-Block1 reply losses left
the client with a timeout and an observed upload effect.

In four loopback
campaigns a relay cap dropped nine oversize replies. All four large GETs
timed out as expected and a fresh client succeeded after cap removal.
Across 956 PSK attempts the two Rust fixtures shared one DTLS backend.
The 634 Rust-to-Rust attempts selected CCM-8. The 322 involving
libcoap selected GCM. These include 22 failed handshakes. The retained
records do not verify application delivery. Keep the six early C errors
and the 16 short client Alert records open in the [DTLS review](PROCESS.md#dtls-12-records).
The historical Q-Block losses have 30 scoped outcomes and six partial
traces. Ten selective GETs reused a token. All 24 Q-Block2 downloads
used a relay that changed the requested block size.
The 22 separate-response traces have 16 partial IPv4 outcomes and six IPv6 fixture results. Two
libcoap responses omit Content-Format. In two other exchanges a coap-rs
client repeated its GET after the relay forwarded an Empty ACK. The 80 upload receipts
cover only a rejected request and final readback per workflow. Ten GET timeout trials originally carried write
labels. No write effect is inferred. The ten restart summaries are partial.
The separate independent inventory retains all 15 failed attempts
alongside the 18 later or originally selected fixture passes.

The [method archive](METHODS.md) has 40 workflows with 1,160 checked
process responses and 16 partial patch summaries. The checks apply to
application fixtures. Wire encoding and concurrent atomicity stay open.
The 424 related local executions cover 81 distinct owner and test pairs.
Across all 52 host contracts, 288 tests ran 1,482 times in six profiles.
Of those executions, 377 already appear under methods or No-Response.
The eight historical selector lifecycles used a reference client. Pacing
remains partial. The application DELETE fixture expects 4.04 where
RFC 7252 recommends 2.02 for an absent target.

The [named local inventory](EXISTING.md#named-local-executions) joins
8,264 executions from three attempts. It retains the original Tokio
failure, blocked admission listing, 52 empty targets and 2,689 unlisted
test and profile combinations. The 1,688 existing trial links remain
single observations.

The [ten origin error bodies](ORIGIN.md#reading-the-ten-matching-errors)
include four matching format 257 response-code fields. Both Coaptic NON
responses still fail the rejection requirement. Earlier mixed Block1
checks retained a code and readback only.

The original-language index has 2,307 scoped readings and 524 context entries
across all 2,831 positions. These are search positions. They give no
compliance credit. Of the 487 additional passages, 41 overlap indexed lines. The review covers
block completion, changed size estimates, tag lists, concurrent operations,
discovery, Echo authority, No-Response, FETCH, patch methods, 4.29, Hop-Limit, reliable transports, problem details, registry scope, CBOR encoding profiles, EDHOC handshake and transport rules, examples, combined requests, Resource Directory registration and lookup, group Block2 selection, DTLS 1.2 and 1.3, AES-CCM, raw public keys and OSCORE message processing.
The [extended token schedule](TOKEN-ROLES.md) keeps
stateful UDP, capability discovery and bounded service distinct.

The [source register](standards.md#source-register-and-transport-review)
pins 34 originals, 191 section locations and 69 scoped errata. An additional TLS
review covers nine passages and 22 errata in the two source documents
supporting the DTLS interpretation. All 30 common rules and 88 CoAP#4 descriptions have mappings or explicit suite
policies. Clause review, literal DTLS conflicts and all 29 link scenarios
remain open. The link register binds setup, direction and observation
requirements to each original description. It rejects synthetic passes
in all four transport placeholders. The 390 source lines preserve the
distinction between compression features and delivery checks. The term
export identifies 495 adjacent negations. No grades changed from source review.

In the [paired CPU sensitivity check](PACED.md#how-much-depends-on-tick-resolution),
five server and three driver changes could reach the 5% margin under
one-tick adjustments to both process deltas. These observations are on
the same binaries. The original screen remains visible.

The [Location correction campaigns](LOCATION.md) recorded 180 failures
in 180 reserved-option probes across separate CON, piggybacked ACK and
separate NON responses, including 36 on Coaptic. All 135 valid controls
passed. The 15 separate critical-option probes have three passes, nine
failures and three inconclusive silent outcomes. The ten Block2 receiver
arms all passed.

The [clean five-build host comparison](FRESH-HOST.md) separately confirms
184 passes, ten Go client failures, four blocked derivations and 172 open
slots at Coaptic 80d08de. The verdict and loss status matched for each
obligation, including 12 directions without Coaptic. The original
multi-revision schedule below retains its own results.

[Combined matrix](evidence/windows-20261211/extended/index.html) · [Remaining work, findings and reproduction](BATCH.md). Rebuild from pinned local captures with `python -B release_progress.py --write` and recheck with `python -B audit_release.py --require-ready`. The new comparison retains the five-source control, interruption failures, OSCORE state, Observe modes, extension trials and scoped soaks. Evidence remains local pending security review.

The updated schedule has 242 PASS, 27 FAIL, 9 PARTIAL, 90 NOT TESTED and two NOT IMPLEMENTED
across 370 cells. The stock aiocoap client replaced every initialized
token with a managed two-byte token. A separate selector override exposed
malformed 13- and 32-byte requests. All ten Observe roles have a trial. The Go application's
default writer missed Reset cancellation. Its single-datagram control
passed. A stale coap-rs notification reached the client callback. The
new method 3 campaign with independent libedhoc verified 80 controls on
e07fcad. The two native sequential Coaptic and aiocoap directions failed with
missing Content-Format options. Their shared Lakers ancestry and repeated
wire evidence are distinct from independent handshake testing. The two standalone
key agreements at a143bfd passed with the pure Python cbor2 backend.
They remain partial for independence. There are 56 unmeasured EDHOC
directions including combined requests. Both independent libedhoc and
aiocoap directions matched, separate from the stock libcoap endpoint.
The extension backend blocked the responder stream fixture. Preserve
that control and the original CoAP mapping failures. See [profiles](PROVIDERS.md).

The [candidate OSCORE ledger](evidence/windows-20261211/extended/SECURE.md)
binds capture b79da7d to preparation 9290ee1 and core 25207ac. All 204,800
reads verified. Coaptic missed eight deadlines and libcoap missed five.
Neither size resolves server CPU. Keep repeat spread, both endpoint costs
and all earlier losses. The fixed Block2 comparison saves 32 bytes per
App on Windows x64 for this candidate. Matched peer memory remains open.

The coverage check at 06165be now requires the directed roster and the
trial, source and server screening seals. [Unicast discovery](DISCOVERY.md)
at 00f549e added 29 cells from 37 traces. All 20 directions delivered
the directory. Five server sequences and 12 native Coaptic client query
trials distinguish libcoap and aiocoap filtering from permitted unfiltered
responses in the other three fixtures. At 8116fba all 20 directions ran
the same three queries, including the Coaptic repeat. Of 60 requests,
24 received filtered answers and 36 received full directories. Dedicated
query adapters at 20eb568 cover libcoap, Go and coap-rs. All 102 traces
map to 45 additional cells. The 113 additional checks now have 86 PASS,
23 FAIL, three PARTIAL and one NOT IMPLEMENTED. Endpoint directory parsing,
default port and multicast remain open. Continue the remaining
[review and deployment work](READINESS.md). Validation owns the private
query-roles, discovery-roles, secure-25207ac and py-agreement captures through review
and settlement. No device, public service or shared runtime change.

The [retry control](BLOCK1-RETRY.md) at 8de8152 verified all 450
exchanges. One retry per arm, four arms per server. A strict receipt
and one effect held in 12 of 20 trials. Libcoap and coap-rs ordinary
PUTs repeated the handler despite identical success ACKs. Their Block1
counts stayed at one with an Empty ACK or 4.00. All fresh uploads
added one effect. Passes use earlier server images including e07fcad.
Retain q-ext captures within the 4 MiB budget until review and settlement.

The LAN and Proxy monitoring tabs now replay both earlier physical
records. Direct and relayed reads have different identities, ACK modes,
metadata and timing. For each monitored proxy, six relayed probes fell
inside bursts, 468 elsewhere in the nominal 30 s, and 994 outside bursts across
the longer monitoring interval. All stable snapshots showed scanner
activity. Each reboot interrupted four of 40 C probes, separate from
the deployment identity failure. No device action or new physical claim.
Keep this history private under [device review](DEVICE_REVIEW.md).

At 2d88ff0 all 17 supplemental [protected Go trials](PROVIDERS.md)
passed. These include Coaptic e07fcad in both sequential EDHOC directions
and da69b49 in both established OSCORE directions. In those 17 trials only Go received tampered messages. Keep the independent adapter and the original five builds separate.
The validation session retains the private Go stages including
providers-rebuilt-1 (8 MiB budget) until security review and settlement.

The first 200 server windows and two later 49-window experiments are
indexed together. The sustained Block2 repeat at ebdf7dd verified 106,680
downloads in 35 complete windows and another 2,000 before a Go overrun.
All complete windows reached the CPU floor. The paired libcoap margin
crossed zero. See [every window](evidence/windows-20261211/extended/SUSTAINED.md).
No CPU qualification follows. All five native clients have a
tagged overlap trial. Go preserved the tag but put the next request in an
ACK. Test client resource ceilings and refusal independently of tag support.
Go admitted two requests after Empty ACKs. Its two native queues
expired at the caller deadlines and subsequent reads verified reuse.
The four new client traces at ce4c972 cover different limits. Both aiocoap
and libcoap queued the second request twice. coap-rs passed the transmit
boundary but failed both recovery reads after a 1,501-byte response.
Coaptic refused three oversized responses and recovered each original
Call. The Capacity tab separates datagram, queue and state ceilings.
None establishes matched pool size or memory cost. All five
previously unreached Go Block2 loss trials now demonstrate the drop
and absence of a retry. coap-rs timed out on a nine-byte token. Go
rejected four extended lengths locally. The latter remains open for
applicability review.
The a0b19a5 acquisition repeats the C trial on a verified clean build and
checks 11 OSCORE and two EDHOC published examples through separate Go
providers. See [the security profile](PROVIDERS.md). Keep provider tests
separate from plgd and stock transport capability claims.
The 30-minute single-flight client repeat verified 8,100 deliveries, 300
losses and 300 socket-owner samples. Four clients met the profile. Go
had 14 late retries and 13.9319 ms positive p95 drift. The first
acquisition also missed the Go targets. Its Python launcher counters
are excluded. See [client endurance](CLIENT-SOAK.md). Preserve private
raw evidence, rebuild receipts and staged peers under validation ownership
until security review and settlement. The local PC LAN lacks a routed or
off-site peer. No proxy changes required to reproduce these captures.

At 1be2377, the six Q-Block critical-option controls produced one pass
and five failures. All six native transfer cells remain open. These are
measured adapter results, including premature writes and prefix delivery.
The 70e8fa0 clean export passed 322 checks, with the strict readiness gate
still open. Retain the Python and Q diagnostics in the private validation
stage until security review.

[Established OSCORE results](evidence/windows-20261211/extended/SECURE.md)
at 51e3130 used the current 2bcc976 Coaptic binaries from 822ad64.
The separate 7b06e03 observer verified 128 reads with both servers.
31 windows verified 198,400 reads. Windows error 10048 blocked slot 19
before startup. The 64-byte and 4,096-byte paired server CPU differences
were −60.32% and −36.94% at the median, with timing and repeat gates
unmet. Coaptic had 10,904 late 4 KiB completions against 7,337 for C.
Keep the failed timing, missing pair, five timer controls and earlier
four-window pilot.

Validation 0a8f1ff replaced the competing bind. All 32 repeat windows
completed with the same images and policy, verifying 204,800 reads.
Six windows failed timing. Coaptic and libcoap missed 2,839 and 3,172
deadlines at 64 B and 119 and 3,094 at 4 KiB, each out of 51,200.
Neither CPU direction cleared the predeclared conditions. Both runs
remain separate. A clean f362db4 export passed 370 tests and the
readiness fix passed 407 local replay checks. The 7de15a7 clean export replayed 408 checks.
Both C and Go initiator roles passed fresh protected PUTs at validation
843b540, alongside six direct handshake and identity checks. The RFC
Editor feed matched all 30 records under review. At cb5f45f two fresh
controls agreed on five exports each. Coaptic rejected altered Go M2,
M3 and M4 with no further output. A clean export of 03a7762 replayed 429 checks. Validation 62ce22f
exercised both roles of optional coap-rs EDHOC with libedhoc and verified
two independent protected Go controls. Original e07fcad retried twice in
two trials after matching Changed ACKs without format. Corrected 25207ac
sent no duplicates in two repeats and retried on a withheld ACK. The
[44 supplemental rows](PROVIDERS.md) preserve both original failures.
They do not change the 370 scheduled grades.

Validation 7286548 compared 72ef786 and 25207ac on Windows x64 with
SmallDevice, one Call and 1,024-byte blocks. The bound App shrank by
32 bytes at each endpoint with the same capacities. The 16 verified
downloads cover pickup refusal, recovery and changed-body reuse in both
unprotected and installed OSCORE modes. The same executable reserves one
context in both modes. See [procedure and limits](BATCH.md#smalldevice-transfers-and-inline-storage).
Matched peer memory and sustained work remain open.

The 30 candidate host jobs selected by validation 893cde4 ran against
25207ac. Across overlapping feature builds and baseline checks the initial
receipt recorded 9,381 passes, 30 skips and one failed import. The six
ignored idle tests have a separate release run. Twenty-three skips require
Linux and one requires a POSIX QEMU process group. The ESPHome interpreter
initially lacked aiocoap. With the same prepared source, interpreter and
command and an isolated 0.4.16 package, all 42 ESPHome tests passed.
These are host configuration checks. No firmware was installed.

The candidate repeats all 88 Plugtest IDs. It passed 52 grouped Engine
scenarios and 138 App directions. Keep 23 Observe skips, 16 DTLS skips and
29 6LoWPAN fixtures separate. The fixed-storage tests verified a protected
2,000-byte response after refusing a 1,999-byte output without allocating.
The finite admission fixture verified 70 protected responses, including
replacement after release, and 26 budget refusals. The 42 timing series are
two-sample diagnostics only. See [current receipts](EXISTING.md).

At validation 39a18ee the nine Q-Block server checks separate option
handling and transfers. Go accepted 16 ordinary blocks at 64 bytes and
explicitly rejected Q1. Coaptic da69b49 returned two complete Q2 bodies.
The six missing native Q roles stay open. The combined record includes
58 earlier additional checks outside the 370, with 35 PASS, 19 FAIL, three
PARTIAL and one NOT IMPLEMENTED. Validation owns the private q-ext and
plug-25207ac-1 staging folders through review and settlement.

Validation owns secure-window-build, secure-windows*, bind-dev, cgo-dev,
reverse-dev, rust-edhoc-dev and ack-after-1 in the private stage through
review and settlement. No live benchmark remains. Publication is on hold.

### Original release coverage audit

[Audit and remaining requirements](READINESS.md). The current common run
at e074b50 / 09e8357 records 184 passes, 10 client failures and 176 open
cells across the five endpoints. Five loss objectives were never reached.
The older five-server timings overlap six of 30 case IDs. The local release
replay now checks an index of every row and rejects changed prerequisites,
erased measurements and invented drop claims. Exact readiness and product
qualification remain distinct. Retain private evidence through review.
Collector 1712206 verified 12 complete downloads on the five retained
servers and the newer Coaptic build. All 96 control and probe reply pairs
matched byte for byte. The 12 altered receiver records were rejected. No
server process remains. No change to Go client grades. Next map applicable
independent Observe and protected roles to the current source, including
which transport and cancellation semantics each adapter supplies. The
validation session retains the small receiver supplement with the archive
pending security review. No device or build-lane change.

### Reviewed measurement changes

The [methodology](METHODOLOGY.md) and [matched replay experiment](SCALE.md)
explain CPU resolution, repeatability and where the costs come from. Local
Coaptic da69b49 retains the 256-byte inline reply limit and saves 8 bytes
per duplicate slot on x64. The prepared App and Engine rechecks match the
previous 88-ID inventory. Unprepared App --locked still required lock
selection. That failed prerequisite stays visible under replay_plug.

The latest matched UDP run at 555810d measured a median +0.41% server CPU
per pair relative to 72ef786, range −9.84% to +13.46%. Relative to the
retained coap-rs 0.29.0 fixture the change was −47.08% [−48.60%, −40.21%].
These are diagnostic results. No overall CPU improvement established.
The earlier compiler and dependency mismatches remain separate. The
84c11a4 CPU and tail risk remains visible. Recheck under paced load with
matched peer guarantees before drawing conclusions about scheduling.
All campaigns finished. The validation session retains the private build
receipts and scratch checkout under a 1 GiB budget pending review and
settlement. Nothing has been published.

### Integrated host suites

Validation d438814 against Coaptic 72ef786 exercised six feature builds
(7,957 successful test invocations with overlap), default Plugtest and
block sweeps, peer, runtime, admission, timing and Python checks.
All 52 Engine scenarios passed. The App harness recorded 138 passes and
39 documented skips across 177 distinct scenario-direction checks.
The separate DTLS control failed with Windows UDP error 10054. Validation
d61f223 kept endpoint ports bound until relay shutdown. The focused check
went from two failures in five to zero in five. All 94 App tests passed
on recheck, with the same directed results. The durable export and ESPHome
dependency reruns also passed. See [host test details](EXISTING.md).
The collector session owns private receipts under the existing-285 test
directory until local security review and settlement. No device action.
The open work includes 23 Observe and 16 DTLS scenario-direction gaps,
29 deferred 6LoWPAN scenarios, tests on the other stacks using comparable
fixtures, and remaining resource and performance work below.

**Five-way comparison.** [Interactive results](evidence/windows-20261211/comparison.html)
and [fairness audit](COMPARISON.md). Runner 6527df9 with core 72ef786 used
five fresh windows per workload and server. All 27,000 useful operations
verified. Two aiocoap operations missed the next dispatch, one already
late at send time. All 200 idle and 77 active server readings showed
zero CPU ticks. No CPU ranking. The next independent performance gap is
a longer CPU window with matched protected server service guarantees.
No benchmark job remains. Keep local evidence private through security
review and settlement. The validation session owns the five-release and
five-run outputs under the existing 2 GiB private stage budget.

**09e8357 additional local evidence.** Runner 75af47b tested six atomic
uploads (Coaptic 2 PASS, C and coap-rs 2 FAIL each). Its 60 link cases
had four missing exit receipts. At 8f8b49e all 40 retry trials passed,
12/20 stale Block2 cases passed, four Go requests failed before injection
and four coap-rs clients exited early. All 60 fresh requests passed.
The 64 f601feb paired and dispatch windows verified useful work, with
higher unprotected async cycle costs and unresolved quantized CPU deltas.
See the candidate tables for overlap, late finishes and protected results.
The interrupted 75af47b attempt retained 43 intervals as PARTIAL.
A fresh 51d74b3 / 09e8357 run passed all five servers over 60 periods,
7800 verified reads and 300 deliberate abandonments. Coaptic steady p95
drift was +7.4 us and sampled private growth was zero. No soak remains live.
Six reverse protected stages at 8a99c0e passed, including changed-tag
refusal and authenticated counter recovery. The 6fa4521 empty-table trial
failed adoption (+2.05% overlapping cycles at 64 bytes unprotected).
72ef786 restores every file except the plan to 09e8357. The 64 windows
include eight late finishes. Next isolate async scheduling under matched
load, retaining both same-binary and C controls. The local validation session owns the
finite five-server run and private D-drive captures (2 GiB total budget
through security review and settlement). Both worktrees remain local pending publication approval.

**Local only.** The owner has withheld publication pending security review.
See [device review](DEVICE_REVIEW.md). Keep private branch history local.
Use the PC as the first LAN endpoint. A separate private route and off-site
service remain untested. No paid resources or public listeners.

- R-SERVER-1800 at c9ebb5b / 5da2509 passed on five servers with
  7,800 useful reads including 1,500 downloads and 600 recovery reads.
  Another 300 transfers were abandoned deliberately after block zero.
  All 61,200 datagrams are retained. Zero late or slow operations. Each
  peer met its own private-growth and drift limits. The interrupted first
  attempt remains PARTIAL. Debug Rust adapters and concurrent host activity
  preclude CPU ranking. This run predates the Observe fix.
- R-SELECT-CANCEL at 24e0c97 verified eight selected GET and FETCH
  lifecycles. Deterministic cancellation failed on 293fbcd and passed
  on 09e8357. Gaps after cancellation rose from 4.63 ms to about 3000 ms.
  The C control retained its independent response behavior. The candidate
  passed 933 default, 769 no-default and 990 alloc library tests plus
  strict library Clippy and formatting. The 09e8357 candidate then passed all 181
  Windows process cases at fd13ceb. The build at 24e0c97 used identical
  suite input trees. Rechecked both OSCORE state traces and the new Observe
  counter trace offline. The subsequent strict common run
  e074b50 / 09e8357 matched 4d57037 on all 1026 cells. Ten Go M-bit failures
  produced exit 1. All 227 passes were replayed. See candidate_common.
  Separate candidate timing and soak receipts are listed above. Retain the private D: stage and earlier executables
  under validation ownership until review and retention checks complete.
- P-TOKEN-NATIVE at adcce91 reused the 03403bb / 41ea693 native builds.
  Both clients passed 9, 12, 13 and 32 byte GETs plus compact recovery.
  Protected C to Coaptic readbacks were 1, 1, 1, 2 across acceptance,
  refusal, tag damage and recovery. See reverse_tokens for the separate candidate direction.
- Full 4d57037 against 5da2509 recorded 227 PASS, 10 FAIL, 776 NOT TESTED,
  13 NOT APPLICABLE. Only P-DISCOVERY changed from the prior common run.
  Five server directories passed on ephemeral ports. Two were static fixture
  directories. Default-port testing remains open. See discovery_run in JSON.
- Common bfa243b against 41df7b7 recorded 222 PASS, 10 FAIL, 12 NOT APPLICABLE
  and 782 NOT TESTED. All ten failures involve the go-coap client setting M in
  a Block2 follow-up. Retain them until the same cases pass on a new revision.
- Reverse d272ccb native aiocoap client readbacks passed for both process
  servers. C exercised Echo and an unprotected 4.00. Coaptic dropped the
  wrong-key write. See aiocoap_client_state, including the cleanup experiment.
- Separate b1f6176 state run with the same Coaptic and stock C process
  clients against aiocoap 0.4.16 passed both volatile server checks.
  Each produced one write and two protected readbacks after refusals.
  The clients handled the unprotected 4.00 differently. See aiocoap_state.
- Process suite 03403bb against 41ea693 recorded 181 Windows loopback cases,
  all passing. The latter tree matches Coaptic squash merge 09b8147. Only the
  two independent OSCORE state cases have offline decryption in this report.
  Check process_campaign.manifest.gaps and all common NOT TESTED rows.
- Historical host e8392ef against 41df7b7 found an unprotected server cycle
  deficit against stock libcoap. A 48-window encoder trial failed its frozen
  criterion. [PR 874](https://github.com/jeffglousher/coaptic/pull/874) kept
  regression tests and the plan update. No production optimization landed.
- The two baseline CI failures passed at 61f0585. The common record, process
  captures and trial have different source identities. Never transfer grades
  between them. The short reuse screen has its own build and policy.

- Reuse at 34fc04e verified all 1300 reads on five servers, including 250
  complete Block2 reads. The five-minute diagnostic is separate from a soak.
  At 23d2105 the slowest of twelve reads in each window took
  41.38–41.52 ms with sleep and 1.93–2.04 ms with readiness in the debug fixture.
  The strict rerun at ec173dd changed no common verdict. The native server
  uses another runtime and its CPU deficit remains open.

- Interruption d3d9aa7 passed five server continuations and four client
  restarts. Go again set M. Selected independent method-3 checks passed
  24 raw profiles, 17 UDP, 11 option, 12 wire-error and 16 recovery rows.
  Compare each campaign at its recorded source. A misrouted receipt changed
  15/16 to 16/16 with unchanged f593015. Coaptic #875 merged as 293fbcd
  with tree matching 5da2509. Wrong-token retry passed at suite 23e6ff0.
  The active fixture worktree and private captures remain in this session.

- Native driver 0ad0f1c ran 64 same-binary grouped windows on release
  build f151f40 / 5da2509. 51,200 verified reads and one missed start.
  The protected 16 KiB service median window p99 rose from 863 to 1502 us
  at width four. The harness changes client slots and burst spacing too.
  CPU quantization and shared association preclude a peer ranking.

- Classic ESP32 build checks linked the independent Ethernet client with
  Bluetooth forwarding and separately built the Coaptic network archive.
  The original manifest conflicted with current blake3. The staged selection
  leaves both historical files intact. No physical or memory grade follows.

- Independent atomic Block1 process trace 2398e35 with retained binaries
  from suite 03403bb and core 41ea693. Three servers rejected a corrupt body
  and recovered on one socket. coap-rs 0.28.1 cleared M on all 14 Continue
  responses and failed the atomic signaling case. Keep this separate from
  the common 0.29.0 client and server cells.

- Process Observe runner 994349c, same retained Coaptic and libcoap peers.
  Both explicit and RST cancellation stayed quiet for five seconds after
  each increment. Live NON only. These checks supersede the original
  half-second quiet probe for this pair of server fixtures.

- Paired release driver ff4ca7b with the same 5da2509 server binary.
  All 51,200 reads completed, one start and three finishes reached the next
  scheduled group. Start delays accounted for at least 95% of elapsed time
  in those three reads. Five server and four client windows reported zero
  CPU ticks. Do not use these unresolved readings for a ranking. Keep older
  unpaired windows bounded separately (1 to 165 late finishes).

- Suite 330e5f2 rotated the same client and server against the retained
  stock libcoap binary. Of 51,200 successful reads, 11 finished at or after
  the nominal next dispatch. All six Coaptic 64-byte OSCORE misses were in
  one window. Unprotected median server cycles were higher by 32.21% at
  64 bytes and 23.02% at 4096 bytes. The OSCORE differences were -26.93%
  and -37.57%. Only 4096 OSCORE CPU time ranges were disjoint. No ranking.
- The latest full common run includes 370 required endpoint cells across
  five stacks. 184 passed, ten failed and 176 are open. Five failures
  preceded a planned loss. No recovery evidence follows from those rows.
  The 1,026-cell catalog also retains codec and other candidate observations.

- Independent aiocoap check 45d0796 validated 512 reads across 16 shapes
  and C handler retry/refusal recovery. Four-arm diagnostic 3c668e7 on
  the same binaries verified 51,200 more unprotected reads. Mio median
  server cycles fell below both C controls at 64 and 4096 bytes, async
  stayed above both. C ranges overlapped. The original C executable
  lacked a startup mode receipt. Keep handler attribution launch-only.

- Rebuilt the C fixture separately at 3bede4c. Eight mode checks validated
  the selected handler, representation heap, security and packet counts
  across 256 reads. Duplicate startup fields and missing receipts now fail.
  Older binaries keep their historical scope. Use a fresh host receipt to
  rerun the four-arm trial with the new C fixture.

Next isolate the async
runtime cost without weakening cooperative scheduling or timer semantics. Expand protected pair replay,
Block1 and Observe in the common adapters. Reconcile the process catalog and
its open gaps with exact RFC sections, conditional applicability and errata.
Expand EDHOC profiles, concurrent load and disruption sweeps,
matched body and replay storage accounting, long-duration recovery and fresh
release rehearsal before declaring any release profile qualified.

LAN-ESP32-GET-01 used one authorized Ethernet proxy running libcoap 4.3.5~8
and the host socket fixture at a61dbdf. All 96 reads verified. Each proxy
answered 12 API probes in the 30 s window, none inside the three brief bursts.
The next run LAN-COAPTIC-GET-02 verified 72 Coaptic host reads including
24 identity checks against the same physical libcoap server image. C median
management RTT was 7.135 ms for six probes in bursts and 3.155 ms for 994
outside. A and B stayed near 3.3 ms. The 50 ms target yielded about 64 ms
spacing. Isolate API load, server task scheduling and transport cost before
attributing the difference. Only C changed firmware, returning to a rebuilt proxy-only ESPHome 2026.9.1
application after the test. All three scanners and encrypted APIs recovered.
Manual reinstall by the operator is the fallback. No live trial remains.
Coaptic Ethernet integration, protected exchanges, a named cloud endpoint,
and durable-state qualification remain open under
[#130](https://github.com/jeffglousher/coaptic/issues/130). The validation session owns
the ignored cross-library/target diagnostic outputs until PR settlement and
evidence retention checks. The shared Cargo lane stays with its existing owners.
