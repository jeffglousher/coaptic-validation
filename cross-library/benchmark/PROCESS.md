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
| Summary only | 48 | Six No-Response, 16 patch, ten restart, eight Observe client, six delayed-response records and two mixed Block1 checks |
| Roster only | 239 | Matching named record. Independent outcome review remains open here |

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

The inventory links 105 existing trial positions. Three are earlier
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
