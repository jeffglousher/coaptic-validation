# Historical process schedules and their limits

Read the process inventory separately from the common endpoint matrix.
It covers two archived Windows loopback runs with 181 scheduled entries
each. Every schedule index differs from its execution index. The join
uses unique IDs. The [source capture](evidence/windows-20261211/results.json)
remains unchanged.

## Audit procedure

In this directory, use the same environment as [the release checks](EXISTING.md)
and run `python -B -m unittest test_process_inventory test_profile_history`.
[The projection](process_inventory.py) checks the original campaign,
candidate sources, manifest, executable identities and process receipts.
Missing, duplicate and extra IDs are errors. The comparison exports
process.csv in schedule order with both zero-based indices. Its entry
numbers start at 1. The two campaigns recorded 362 original passes.

| Review scope | Entries | Independent evidence |
| --- | ---: | --- |
| Application model | 40 | [Method histories](METHODS.md), 29 responses per workflow |
| Relay and result | 30 | Loss and repeat cases described below |
| OSCORE state | 6 | Three directions per run with five protected traces and one unprotected receipt |
| OSCORE transfer | 12 | Inner Block1 and Block2, three schedules each |
| OSCORE counter | 6 | Two client receipts per workflow. Attribution remains open |
| Protected Q-Block1 | 2 | Six upload schedules per run, including two distinct timeout controls |
| Counter trace | 1 | Candidate Observe counter |
| Separate trace | 18 | 22 separate-response traces, including six IPv6 schedules with client receipts |
| Summary only | 121 | Selected fields. The breakdown and missing evidence are below |
| Server startup | 20 | Stack, transport, peer and readiness message. No retained application response |
| IPv6 reference probe | 10 | Python GET with sender address, matching port, message ID, token and exact payload |
| Protected receipts | 8 | Client timeout and one counter read. The position of that read depends on the profile |
| Upload receipts | 40 | Two retained client receipts per workflow. Each workflow is partial |
| Datagram cap | 4 | 16 relay schedules, including four expected timeouts and four fresh-client recoveries |
| Q-Block loss | 16 | 36 schedules. Six have packet evidence only |
| DTLS records | 28 | PSK record framing and server selection. All partial |

For 38 entries the two runner revisions use a Python reference socket.
The 16 patch workflows use the declared client and additional Python
requests. Another 30 entries use a Python IPv6 probe as well as a
named client. In 20 Observe workflows a Coaptic writer drives the
updates. Four concurrent counter entries use both Coaptic and coap-rs
clients. The sender note in process.csv identifies those fixtures.
Use the function and runner revision to inspect each binding. A blank
note carries no independent sender assessment. The original client
and server filters keep the declared labels.

Both problem-details entries came from a reference Python client, despite
the declared client label. Each mixed Q-Block1 and Block1 on an upload.
The [runner](../../tools/interop/run.py) checked Content-Format 257 and a
nonempty body. The retained summaries are identical and contain only
code 130 (4.02) and readback `0:0`. No payload can be decoded from those
summaries. They give no independent wire credit for the problem fields
or the [mixed-option rule](https://www.rfc-editor.org/rfc/rfc9177.html#section-4.1).

The inventory links 255 schedule entries to 325 trial rows.
Entries 79–81, 115, 156–160 and 177–179 group three trials each,
as do the corresponding entries 181 positions later. Entries 180,
181, 361 and 362 group four. Entries 108 and 289 each group six.
Use linked_trial through sixth_trial in process.csv. Every nonempty pointer
resolves to exactly one row in trials.csv. Three are earlier
Observe summaries already shown as partial in the common history.
A declared client image identifies the campaign build. Some stimuli
come from a Python driver. Do not infer a native client result from the
manifest. The 11 recorded gaps in process-gaps.csv keep their original
issue numbers, scope and rationale. No exclusion was approved.

The evidence digest covers the canonical evidence object alone. There
are 290 distinct digests across 362 entries. Thirty groups contain 102
entries with matching evidence. Fifty case IDs have the same evidence
in both campaigns. Equal summaries can be expected for deterministic
fixtures. The equality check neither proves copying nor certifies
independence. Nonmatching hashes can reflect only different timestamps.
Across both schedules 1,490 events have paired elapsed and total host
durations. Another 128 error events have host durations only.
The paired readings are unique. The 128 host-only values are also
distinct. A repeat would require inspection.

## What the retained fields can establish

[The field audit](process_summaries.py) checks both original runner
blobs against their source commits. Keep the local Git history for
03403bb and fd13ceb available when reproducing these projections.

The original IPv4 GET workflows saved readiness events. The separate
serial timing samples cannot recover the missing responses. The IPv6
server diagnostics use the ten retained Python GETs on loopback.
All returned 2.05 with the exact body. Both libcoap replies included
Content-Format 42 and Max-Age 60. The other eight had neither option.
A server probe does not identify the address family used by the named
client. Block2 assembly, refusal and recovery require their own receipts.

For six protected Block1 workflows the retained counter is from
**before** the wrong-key POST. Both runners tested a corrupt body
earlier. The original runner checked a later
read but returned the earlier one. Both protected Q-Block1 workflows
retained the counter from **after** the wrong-key POST. The counter is 2:3
in all eight entries. Each has one client timeout error. None has
both counters or a protected trace. These eight results stay partial.
A client timeout cannot identify the server action.

The 121 summary-only entries have these evidence limits.

| Entries | Scope | Still missing from these summaries |
| ---: | --- | --- |
| 52 | Six No-Response, 16 patch, ten restart, eight Observe client, six delayed-response, four separate-response and two mixed Block1 | Step receipts, application state or message bytes as applicable |
| 10 | Block1 faults and size transitions | Block options, ordered exchanges and individual effects |
| 26 | Twelve Q-Block1 and 14 Q-Block2 | Packet trains, loss or reorder evidence, validators and exact delivered bytes |
| 13 | Original counter observation and twelve protected observations | Registration, notification order, cancellation and protection evidence. Protected response counts include all server traffic through the relay |
| 4 | Conditional operations | The seven returned status codes match the expected sequence. Bodies and ETags before and after a refusal are absent |
| 4 | Concurrent POSTs | Two requests and a readback of 2 cannot establish timing overlap |
| 4 | OSCORE Echo and restored replay state | Wire challenges, sequence transitions and independently verified effects |
| 4 | Two discovery and two empty Request-Tag | The link text omits response headers. A final readback cannot prove which option was sent |
| 4 | Two protected Q-Block1 and two concurrent OSCORE server summaries | Packet trains, application receipts and overlap. The two request-count summaries are identical |

## OSCORE transfers and state

The [offline checks](process_protected.py) bind the public
[RFC 8613](https://www.rfc-editor.org/rfc/rfc8613.html) C.1 fixtures to
the original runners and images. aiocoap 0.4.16 provides the independent
decoder. All 26 detailed entries concern Windows IPv4 loopback.
They appear once each in the inventory. The protected.csv export
distinguishes 60 observations. It includes 365 checked datagrams across
the state, classic and Q workflows. Neither the original pass flags nor
these rechecks are additional independent runs.

| Schedule | Observations | Checked packets | Limits |
| --- | ---: | ---: | --- |
| State writes and reads | 6 | 76 | Five protected traces per entry. No trace for the unprotected PUT |
| Counter controls | 6 | 0 | Only timing, metadata, timeout and final counter receipt checked |
| Inner Block1 or Block2 | 36 | 220 | Control and subsequent read have receipts only |
| Protected Q-Block1 | 12 | 69 | Counter reads have client receipts but no trace |

Each of six state histories contains readbacks of alpha after the
wrong-key and unprotected writes. Both libcoap server histories include
an Echo round on the initial GET. Both also have a visible unprotected
4.00 on the wrong-key control even though the client reported a timeout.
The other four have no captured response to that request. These records
differ from the separate protected-1.json supplement in packets, clocks,
readbacks and control receipts. Only the latter records a trace of the
unprotected control. The counter histories end with value 2. Missing
intermediate receipts prevent assigning either increment to a specific call.

### Inner block schedules

In 18 uploads and 18 downloads we can verify the protected operation,
the exact 1,024 and 976 bytes, continuation identity, sender and receipt.
A libcoap server uses separate responses. Its six final Created messages
lack Block1. The other twelve include it. Retain this distinction without
a failure verdict based only on [RFC 7959 §2.5](https://www.rfc-editor.org/rfc/rfc7959.html#section-2.5).
The libcoap client changed Token and kept a stable Inner Request-Tag.
The Coaptic client used the same Token across the two sequential requests.
Check the cryptographic request binding in each case under RFC 8613 §8.
[RFC 9175 §4.2](https://www.rfc-editor.org/rfc/rfc9175.html#section-4.2)
distinguishes protocols without such a binding.

| Relay schedule | Coaptic server | libcoap server |
| --- | --- | --- |
| No change | Eight transfers | Four transfers |
| Drop first reply | Eight protected responses lost, followed by identical request and response bytes | Four Empty ACKs lost. Separate protected response forwarded |
| Duplicate first request | Eight repeated protected responses. Six after the next request and two before | Four extra unprotected 4.01 replies after the first protected response |

The historical relay name dtls-reconnect means pass-through here.
These were OSCORE exchanges over UDP. The optional diagnostic in RFC
8613 §7.4 cannot establish the cause of the 4.01. All 36 transfer
histories stay partial. Warm-up exchanges, wrong-key requests and the
subsequent readbacks lack captures. The first upload readback is also
missing. A later 1:1 receipt cannot prove when the effect occurred.

### Protected Q-Block1

The retained [six-step oracle](../../tools/interop/oscore_qblock1.py)
rechecks both Coaptic to libcoap runs. Each uses a single server
with eleven distinct request bindings in the relayed uploads. The
readbacks show accepted bodies followed by handler calls. These twelve
local passes apply to the specific outcomes in the table. They confer
no additional protocol, storage, durability or throughput credit.

| Condition in order | Client | Before → after |
| --- | --- | --- |
| Initial transfer | Created | 0:0 → 1:1 |
| First upload request lost | Created after request retry | 1:1 → 2:2 |
| First Created lost | Created after response retry | 2:2 → 3:3 |
| All Created replies lost | Timeout. Three replies lost in the first run, two in the second | 3:3 → 4:4 |
| Wrong key | Timeout with an unprotected refusal visible | 4:4 → 4:4 |
| Fresh transfer | Created and final readback | 4:4 → 5:5 |

The original client budgets differ. The permanent loss schedule used
6,500 ms and the wrong-key schedule used 700 ms. The last schedule
also has a separate final GET after the immediate readback. Its source
is the sibling final_readback field in the archived evidence. Both
durations and their distinct source paths are in protected.csv.

The suite applies an additional check to the dated decoder output.
For classic and Q-Block1 transfers, measure each retry gap relative
to the preceding transmission. Use the protected Q-Block2 capture
bounds of 1.95 to 3.25 seconds for the first gap and scale by powers
of two. Later intervals must also match the observed first gap times
that factor within 100 ms plus 25 ms times the factor. These tolerances
are archive consistency checks. They do not grade a general protocol
deadline. Check the exact Q-Block1 flight through settlement, including
the terminal ACK on a delivered Created and no ACK on permanent loss.
All fifteen observed retry gaps fit. Duplicating a request at the relay
is distinct from a sender retry.

The negative key fixture exposed only its initial 1,024 bytes to the
offline decoder. It gives no successful body credit. Read times must
fit between relay windows. The checks compare the earliest possible end
of each process with the next observed packet. Host totals include setup.
No timing here qualifies as a comparative performance sample.

## DTLS 1.2 records

The [record review](process_dtls.py) checks 10,152 forwarded datagrams
containing 14,618 records. It groups each new client socket separately.
In IPv4 campaigns the relay presents one socket to the server. The
IPv6 campaigns change the relay too. These Windows loopback attempts
come from the 03403bb and fd13ceb runners. The original success flag
includes assertions that can no longer be checked independently.

| Original schedule | Entries | Attempts | Independently visible |
| --- | ---: | ---: | --- |
| IPv4 reconnect | 12 | 60 | Three application exchanges, one control and a further exchange per entry |
| IPv4 counter sequence | 6 | 846 | 141 pairs of opaque application records per entry. Final value unavailable |
| IPv6 service | 10 | 50 | Five attempts per entry. Two pairs of application records in the large GET slot |

The archive identifies 956 initial ClientHellos, each with a distinct
random value. A client repeats the offer with the server cookie.
The check binds both hellos, record versions, handshake and record
numbers, sender, relay, epoch and framing. It retains time spans and
lengths in dtls.csv. These are capture bounds. Blank error time means
there was no saved error receipt. A digest covers the original array
slice including absolute times. No payload, cookie, random or identity
from a handshake is exported. Verification stops at the record layer.

The offer count in `offered_suite_count` counts cipher suite codes.
All 956 HelloVerifyRequest and ServerHello versions were FEFD in their
respective message bodies. Both fields are retained independently.
Version agreement is ungraded under [reported EID 4103](standards.md).
The [supplementary TLS review](tls_references.py) covers the suite
code and alerts from RFC 5487 and RFC 5246, including the vector and
ClientHello corrections. Review the specific [DTLS rule](https://www.rfc-editor.org/rfc/rfc6347.html#section-4.1.2.7)
before interpreting a TLS alert requirement on a datagram transport.

The checker rejects a repeated opaque application fragment across these
fresh attempts, inconsistent PSK vector lengths, or a large response
too short for 2,000 bytes even allowing zero token and option overhead.
It limits the interval from the first hello through the last required
application response to the runner's ten-second outer budget. Later
terminal records are outside that screen. These constraints cannot
demonstrate timely service, authentication or the content of the body.

### Shared implementations and selected suites

The two Rust fixtures use the same vendored webrtc-dtls 0.12.0
tree 4c15adefdb41e6b6afd07b2381fd6ff3c10b8b1b in both Rust builds.
The C fixture build reports mbedTLS 3.6.7. Both suite identifiers
appear in every offer. These counts include selections before an error.

| ServerHello selection | Application records both ways | Wrong-key slot | Relationship |
| --- | ---: | ---: | --- |
| [C0A8 PSK AES-128-CCM-8](https://www.rfc-editor.org/rfc/rfc6655.html#section-4) | 620 | 14 | Rust fixtures only |
| [00A8 PSK AES-128-GCM](https://www.rfc-editor.org/rfc/rfc5487.html#section-2) | 314 | 8 | All pairs involving libcoap |

Selection alone cannot demonstrate all supported suites. There are
1,888 opaque application records. The traces cannot prove Finished
verification, successful shutdown, correct CoAP replies, counter
effects, missing-resource status or completed body assembly.
A changing client port and a fixed relay port do not establish whether
an earlier association remained live. Keep each workflow partial.

### Negative controls

All 22 fourth attempts labeled wrong-key by the runner show zero
application records and a server epoch-zero Alert with bytes 02 14.
[The alert registry in RFC 5246 §7.2](https://www.rfc-editor.org/rfc/rfc5246.html#section-7.2)
identifies fatal bad_record_mac. The related [DTLS_02 test](../../tests/plugtest/td-coap4/dtls.yml)
asks for decrypt_error with CCM-8. Preserve this distinction and the
[different test prerequisites](standards.md). The label describes
the scheduled control. A trace cannot independently verify its key.
RFC 6347 §§4.1.2.1 and 4.1.2.7 also distinguish discard from alert
behavior. No Plugtest or conformance credit transfers.

* The 16 Rust-client attempts end with an epoch-one client Alert
  record carrying two bytes. This is less than the overhead for
  either negotiated suite. Keep the event as a length discrepancy.
  Its protection and meaning are unverified.
* Six libcoap client attempts report “request timed out” despite total host
  durations of 10.33 to 12.60 ms, below the 1,500 ms budget. The
  C fixture at a871a4f, blob ed6799c9994759038771080fce553e8688e1173b,
  also exits the loop on negative I/O status and uses that message for
  either incomplete outcome. There is no saved branch result. Treat
  these as early errors. No deadline expiry or specific cause follows.

## Q-Block loss

[Replay the retained packets](process_qloss.py) from the two Windows
runs using [the independent decoder](qblock_campaign.py). The archive
covers 36 schedules and 382 relay events, including 46 drops. The
[original runner](../../tools/interop/run.py) used the same loss
functions at 03403bb and fd13ceb. The capture identifies both runner
revisions and the campaign builds separately. Each application body
uses byte index modulo 251, length 2,000.

| Schedule | Transfers | Observed at the relay and client |
| --- | ---: | --- |
| CON Q-Block1 over IPv4 and IPv6 | 12 | Four workflows. Each lost the second POST, recovered, timed out on a new upload under sustained loss, then recovered on another new upload |
| CON Q-Block2 over IPv4 and IPv6 | 12 | Four workflows with a piggybacked block 0, then CON. One outstanding CON at a time in each trace. Four sustained-loss timeouts |
| NON Q-Block2 over IPv6 | 6 | Two workflows with one missing block. Four complete and two timed out |
| NON Q-Block2 payloads over IPv4 | 6 | Only packet evidence. The original runner also checked delivery but did not retain the client receipt |

The first three rows use Coaptic clients and libcoap servers. Each
three-step workflow preserves the server port. Fresh sockets support
each new transfer. Sustained loss here means that both observed
attempts for block number 1 were dropped. The six-second client timeout
ended observation. It cannot prove that the sender stopped retrying.
The retained host duration includes process overhead. Clients got 12
seconds for other POSTs and 20 for other GETs. No timing ranking follows.

For Q-Block1 the independent replay checks Size1, a constant Request-Tag,
both body fragments, the initial Empty ACK and exact retransmission.
The accepted and handler counters move from 0:0 to 1:1, stay at 1:1,
then reach 2:2. This is readback from the libcoap fixture. Its GETs
bypassed the relay. The previous post-transfer read and next
pre-transfer read must fit in sequence between captured transfers.
The check carries forward the earliest possible finish time for each
host call. A duration that fits in isolation may be impossible when
combined with adjacent receipts. The partial transfers forwarded 1,024 bytes each.
Repetition of the same payload cannot establish tag uniqueness across
different bodies.

For all 24 Q-Block2 downloads the relay changed only SZX in the initial
/large GET from 6 to 4. A server saw a request for 256-byte blocks
while the client asked for 1,024. The checks include Size2, one ETag
throughout, offset, M bit, body bytes, MID ownership and ACK order.
An incomplete CON transfer forwarded 256 bytes. An incomplete NON
transfer forwarded 1,744. Each missing-block request selected just
number 1 with M clear. In ten NON traces Coaptic reused the initial
GET token. The recovery packet arrives after that request but its token
cannot identify which GET caused it. In two libcoap client runs tokens
differ and a separate 19-packet discovery probe precedes /large.
Coaptic servers returned an Empty ACK to the CON GET before sending
the NON payloads. Requests to libcoap in the NON series used NON.

The relay clock checks the delay between identical CON attempts
(1.95–4 s) or from the last initial NON payload to the missing-block
request (3.95–5 s). The first window follows the upload fixture.
Extending it to the CON downloads and adding the NON window are
retrospective consistency checks. These bounds are neither RFC limits
nor preregistered performance thresholds. See RFC 9177 §§4.3, 4.4,
4.6, 6 and 7. In qloss.csv the source pointer identifies the original
row, packet_hex precedes the edit and forwarded_hex is blank on loss.
Offsets include discovery. Direction names follow the relay sockets,
so the request path also carries Empty ACKs sent by the client.

## Silent relay cap

[The datagram oracle](process_cap.py) checks the two Windows runs on
IPv4 and IPv6. Both runner revisions use the same
[workflow](../../tools/interop/relay_cap.py) blob
6d61dc910cfe45eed1cd0774994bbda1a5ccdf7b. Each schedule has four
distinct loopback sockets. The server stays on the same port through
all four schedules. The clients and relays change. In cap.csv the
packet column gives the captured CoAP datagram before the relay acts.
A blank forwarded_hex means it was dropped. Offsets start at the
first GET in each schedule. Raw traces retain the socket addresses.

| Coaptic → libcoap | Evidence in each of four runs |
| --- | --- |
| Uncapped GET /large | 2.05 delivered 1,024 and 976 body bytes with one ETag |
| Capped GET /test | 2.05 delivered 17 bytes under the 256-byte datagram cap |
| Capped GET /large | All first-block responses dropped. Repeated GET and client timeout |
| Uncapped GET /large again | Fresh client received the same complete body |

For the third step the relay dropped nine 1,048-byte replies. The
second IPv6 run has three attempts. The others have two. Each initial
retry interval falls inside the historical 1.95 to 4 second capture
window. The 6.5 second client budget and host process durations are
distinct. The timeout error lacks a client elapsed time.

The repeated GETs are byte-identical. ETags on their dropped replies
change from 02 to 03 and once to 04. RFC 7252 §4.5 permits relaxed
duplicate handling for idempotent requests. No handler count is
available. There is no mixed ETag within a delivered body. Removing the
cap and starting a new client cannot establish path MTU discovery,
resizing, sustained capacity or recovery on the original client.

## Upload receipts

[The receipt check](process_uploads.py) joins the five archived directions
for IPv4 and IPv6 with unprotected UDP and PSK-DTLS in both runs. It
reconstructs the intended input hashes from byte positions modulo 251.
Each wrong-byte receipt carries 4.00 with an empty body. Each final
readback carries 2.05 with `2:3` for accepted bodies and handler calls.
There are 80 distinct duration pairs. None is a performance comparison.

Coaptic and coap-rs servers use the same
[UploadResource](../../tools/interop/support.rs#L400) application handler.
The libcoap server uses a [C handler](../../tools/interop/libcoap/peer.c#L393).
The runner expected two 2.01 responses and intermediate counts of
`1:1` and `1:2`. The archive omits those receipts and the actual blocks.
The request datagram counts for 2000 and 4096 bytes are 2 and 4 over UDP
and 6 and 8 with DTLS. Handshake traffic can contribute. Counts alone
cannot verify [Block1 ordering](https://www.rfc-editor.org/rfc/rfc7959.html#section-2.5),
content, Content-Format, duplicate suppression or the effect of each
request. Both entries in process-uploads.csv repeat the workflow counts.
Use the entry number to join them to process.csv. All 40 original passes
remain partial here. This adds no credit to other upload campaigns.

## Separate responses

[The independent replay](process_separate.py) follows 18 scheduled
entries into 22 traces. The 100 packets include 12 dropped responses.
Each exchange checks the request, Empty ACK, token and fresh response
message ID, separate 2.05 body and any final ACK. Both directions have
stable loopback sockets. All retries repeat the original bytes.
The [response rules](https://www.rfc-editor.org/rfc/rfc7252.html#section-5.2.2)
and [response matching](https://www.rfc-editor.org/rfc/rfc7252.html#section-5.3.2)
apply to the corresponding messages. A forwarded message is evidence
at the relay. The captures end too soon to prove that all later retries
stopped. One retry cannot test the full backoff algorithm.

| Evidence | Traces | Workflow result |
| --- | ---: | --- |
| IPv4 ordinary delivery | 10 | Partial. No client receipt retained |
| IPv4 drop the first separate CON | 6 | Partial. Application delivery and fresh-client recovery lack receipts |
| IPv6 drop the first separate CON | 2 | Retried response delivered and acknowledged with exact body |
| IPv6 forward Empty ACK and drop both CON responses | 2 | Client timeout errors. The configured budget was 6 s |
| IPv6 fresh client after timeout | 2 | Delivered on a new path to the same server socket |

Both IPv6 runs retained a loopback probe, IPv6-only relay settings,
three distinct client sockets and complete process results. Each CON
response on that path requires exactly one text/plain Content-Format.
In both archives successive first request timestamps are farther apart
than the preceding host call duration. This checks consistency for
these captures. The relay cannot time process startup or exact expiry. With a
coap-rs responder the [standalone listener](../../tools/interop/separate_listener.rs)
owns retransmission. These ten traces use **fixture** in the trial
filter. The client in that direction is Coaptic. The reverse direction
uses the stock coap-rs UDP client through the peer adapter. In both of
its loss runs, it repeated the GET about two seconds after the relay
forwarded the first Empty ACK. Coaptic returned a second Empty ACK.
Whether the client received the first ACK in time remains open.

The pinned [CORE_09 description](../../tests/plugtest/td-coap4/base.yml#L261)
includes Content-Format. [CORE_11](../../tests/plugtest/td-coap4/base.yml#L307)
specifies a nonempty token but omits that option from its response
check. The [suite catalog](../../crates/coaptic-plugtest/expectations/catalog.json#L64)
selects format 0 for both. The two libcoap server responses have the
expected bytes but omit Content-Format. The archived C fixture at
a871a4f adds the payload without a format. This misses the CORE_09
format step and the stricter local option check. Under
[RFC 7252 section 5.5.1](https://www.rfc-editor.org/rfc/rfc7252.html#section-5.5.1)
the option here is a quality expectation. It gives no general RFC failure.
[CORE_16](../../tests/plugtest/td-coap4/base.yml#L418) includes response
loss. These traces leave the lost request ACK case open. There is no
whole Plugtest grade from these observations.

Use separate.csv for per-packet timing relative to the first GET and
hex bytes. The schedule, client receipt type, token length and response
format repeat on each event. The four Python-sender entries have only
a summary of the request ACK message ID and payload. They do not
contribute any packets or trials here.

## Relay evidence

[The independent replay](process_reliability.py) checks the request method,
path, token, message ID, payload, loopback socket relationships and action
sequence. Each reply must match the exchange. The application result must
agree with the first forwarded ACK. A dropped packet still has prepared
bytes in the relay record. Only the action determines forwarding. A
duplicate action sent two copies of one recorded datagram. Times in
relay.csv start at the first relay receipt. A direct GET after a write
left a process readback, without a separate packet capture.

* Twelve POST readbacks returned 1. Only the Coaptic counter fixture
  measured repeated non-idempotent effects in this slice.
* Eight PUT readbacks returned the four bytes of `once`. Each trace
  includes both 2.01 and 2.04. The candidate coap-rs duplicate case
  delivered 2.04 first. The other seven saw 2.01 at the relay first.
  Relay order cannot establish server execution order. The idempotent
  exception in RFC 7252 §4.5 applies. The readback cannot count writes.
* Ten blackhole cases dropped a GET before it reached the scheduled
  server. The original write labels are retained only for provenance.
  These are client timeout checks. The fixture requested a 500 ms limit.
  The runner allowed four extra seconds for the process. These values
  are separate from protocol retransmission timing.
* Ten restart entries retain only a port and a note. The original target
  was restored service and a zero counter after an in-memory restart.
  The independent assessment is partial. No persistence claim follows.

The separate serial.csv keeps 60 paired request and host process times
on ten UDP or DTLS directions per run with three samples each. The
process duration includes startup. Host clock resolution was recorded as
100 ns. The request clock has its own columns and no recorded resolution
for the 48 Rust client observations. Neither measurement gives per-endpoint
CPU or negotiated session evidence. These samples are unranked.

## Earlier independent profiles

The [separate inventory](../../tools/interop/independent-profiles.json)
maps 18 selected cases to seven receipts. The original 15 failed attempts
remain with the selected 18 passes, including failed controls and a server
exit with unresolved cause. One cancelled run has no result. Historical
option fixtures use libedhoc and a custom envelope. The critical
initial option used the recovery executable. The other ten used the
ordinary UDP peer. The projection matches each recorded command against
the full fixture path before discarding local paths. A campaign image
alone cannot confirm an invocation. Their application
results overlap later campaigns and cannot count as more native peers.
Three Q-Observe attempts ran with a later Python grader at 208cb149
and unchanged binaries from da96572c. The build digest covers the
original Windows build object. The separate result digest covers the
complete receipt. Both source revisions are searchable.
Original profile outcomes, common trials and process schedule entries
must never be summed into a total compliance rate.
