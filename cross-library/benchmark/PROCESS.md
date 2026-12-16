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
| State trace | 4 | Two OSCORE state directions per campaign |
| Counter trace | 1 | Candidate Observe counter |
| Separate trace | 18 | 22 separate-response traces, including six IPv6 schedules with client receipts |
| Summary only | 52 | Six No-Response, 16 patch, ten restart, eight Observe client, six delayed-response records, four separate-response summaries and two mixed Block1 checks |
| Upload receipts | 40 | Two retained client receipts per workflow. Each workflow is partial |
| Roster only | 177 | Matching named record. Independent outcome review remains open here |

For 38 entries the two runner revisions use a Python reference socket.
The 16 patch workflows use the declared client and additional Python
requests. The sender note in process.csv identifies those fixtures.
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

The inventory links 163 schedule entries to trial evidence. Entries 115 and 296 each group three trials. In process.csv use
linked_trial, second_trial and third_trial. Every nonempty pointer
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
