# Q-Block1 cancellation controls

These tests use separate IPv4 loopback processes with prior knowledge of
Q-Block support, an unprotected App and deterministic test identifiers.
The driver advances the App clock in milliseconds. It records every
datagram at the application transport boundary and the independent socket.
The clock does not measure real latency. Neither run tests discovery,
protected cancellation, or an asynchronous executor.

## Rules and limits

[Section 4.3 of RFC 9177](https://www.rfc-editor.org/rfc/rfc9177.html#section-4.3)
requires a cancelling client without an overriding local policy to forget
the tracked tokens for that body. A subsequent 4.08 report elicits an
empty Reset. The server's deletion of a partial body on Reset is a
recommendation. The test applies that recommendation as a declared
recovery profile. A miss alone establishes no unconditional RFC violation.
[Section 4.4 of RFC 7252](https://www.rfc-editor.org/rfc/rfc7252.html#section-4.4)
requires the remote endpoint and Message ID to match. A reported change of
MID during retry is a separate control for the selected App behavior.

* **Client.** The external origin observes three distinct NON requests,
  with a 3,000-byte body. It simulates the omission of one block and
  returns a missing-block report using one of the two received tokens.
  All three token positions are exercised. With an active Call, the
  origin requires the exact missing fragment and a successful completion.
  With cancellation, require an explicit cancellation result followed by
  one empty Reset matching the report. Run both before and after starting
  the next upload. Require a new full transfer and its completion.
* **Server.** Hold two distinguishable partial 1,024-byte bodies on a
  single socket with different Request-Tags. Observe both 4.08 reports.
  Exercise no Reset, current Reset, different endpoint, different MID,
  a Reset queued at the overdue poll, and the old or latest report after
  replacement. The sibling must still commit exactly once. Use the omitted
  original fragment with a fresh token as a diagnostic for residual state.
  It must complete only in the retaining controls. An original fragment
  after cancellation is a probe, not a prescribed client operation.
  Verify exact handler bytes, the external GET count and one further
  complete transfer. The last transfer proves usable service after repair.
  It cannot establish the precise time memory was released.

For both roles run each case on each image twice in opposite orders, using a
fresh process per trial. A schedule that cannot reach a prerequisite stays
incomplete. A lost or copied record, a delivery mismatch, or a changed
stimulus cannot produce pass credit. Review positive controls and all
incomplete outcomes before attributing any profile miss. Keep separate
receipts for the exact source, build options, compiler, fixture and image
hashes. Never use the fixture with production credentials or addresses.

## Reproduction

Use the [replay environment](README.md) and two clean, compatible Coaptic
revisions. In each suite checkout, place the pinned product source at
`coaptic-benchmark-source` in the repository root. From that root build
the [fixture](../peers/coaptic-udp/examples/q1-cancel.rs) with the same
toolchain, profile and features for both images.

```sh
cargo build --manifest-path cross-library/Cargo.toml --locked -p coaptic-udp --example q1-cancel
```

The fixture gives every role an 8 MiB host worker stack. Windows debug
builds can otherwise exhaust the main stack when binding the body pools.
Use the same fixture source for both images. This host stack budget gives
no device memory estimate. A readiness line alone confirms only the socket.
Missing command output leaves the trial incomplete. The driver reports the
command and whether it observed an early exit or timed out waiting.

Keep a private copy of each executable from the target's
`debug/examples` directory before switching sources. Confirm the library
and fixture were rebuilt for the selected source. Record their digests and
build logs. Stop if the lock or public API is incompatible. The driver
checks executable identity but cannot infer a source revision from it.

From `cross-library/benchmark`, give the driver a new private directory
outside the repository and both executable paths. Retain the printed finish
digest separately. Verification needs the original driver and both images.
Profile version 2 normalizes CRLF to LF only when hashing source text.
It checks the exact bytes of the images, plan, trials and finish record.
It also requires the App to log receipt before any response or write in
a step that delivers a datagram.

Within one capture, replay rejects repeated step histories even
when process IDs, socket ports and absolute timestamps differ. It compares
the commands, packet bytes by channel, other fixture events and every
step's start and end relative to the first step. Identical wire bytes
alone are expected in deterministic trials. If the clock cannot distinguish
two otherwise identical histories, retain the ambiguous run without
credit. This check detects exact copies under those substitutions.
It does not authenticate a capture or detect arbitrary rewrites.
Interrupted trials stay incomplete and bypass this comparison.

```sh
python -B q1_cancel.py NEW_DIRECTORY FIRST_IMAGE SECOND_IMAGE
python -B q1_cancel.py NEW_DIRECTORY FIRST_IMAGE SECOND_IMAGE --verify FINISH_SHA256
```

The process exits 3 for incomplete trials and 1 for a completed comparison
with profile failures. No native register grade changes automatically.

## Separate shared-token client profile

Add `--body-token` to both commands to run only the client controls with a
single token within each upload. The next upload must still use a different
token. All three block Message IDs must differ. Each omission is a distinct
schedule. The three reports exercise three missing block numbers, not three
distinct token identities. [RFC 9177 §6](https://www.rfc-editor.org/rfc/rfc9177.html#section-6)
describes general token use. This diagnostic makes no judgment about token
policy or protected exchanges. A shared-token result cannot close a
distinct-token trial.

## Response token selection

Add `--response-tokens` to both commands for a separate client schedule.
Each of the 35 cases runs twice on each image in opposite orders, with a
new process per trial. Keep all 140 records, including prerequisite misses.

[Section 4.3 of RFC 9177](https://www.rfc-editor.org/rfc/rfc9177.html#section-4.3)
allows the origin to use a token from any request it received for the
body in a 4.08 report or a 2.04 receipt. The client can receive a receipt
using an earlier token even after a repair. This schedule uses two
1,024-byte blocks and a final 952-byte block. It checks the complete 3,000
bytes, three different Message IDs, the Request-Tag, Size1 and Q-Block1
options, and one consistent Content-Format or its absence throughout
the body. See [RFC 9177 §4.1](https://www.rfc-editor.org/rfc/rfc9177.html#section-4.1).

| Cases | Stimulus | Required observation |
|---|---|---|
| 3 direct | Return 2.04 on each of the three tokens in turn | Pending before delivery and one stored result afterwards |
| 18 live | Omit each block and select either received token for 4.08 | Exact missing fragment with a new MID, then completion via either original received token or the repair token |
| 6 cancel | Cancel before each of the six report choices | Empty matching Reset followed by a successful new upload |
| 6 reuse | Start the new upload before those reports arrive | Empty matching Reset while the new upload remains pending and can complete |
| 2 unrelated | Send a NON 4.08 or 2.04 using a same-length token never sent in this trial | Silence or one matching empty Reset, no repair, still pending and successful completion on a valid token |

The 33 direct, live, cancel and reuse cases require three distinct tokens per
upload. The driver uses the client's actual tokens. A repair may use the
omitted request's token. If its token aliases either received token,
the receipt positions cannot be distinguished. Record that prerequisite
miss as INCOMPLETE. Keep an observed Reset failure if the fresh upload
later misses its token prerequisite. Malformed uploads fail this profile.

The two unrelated-token cases work with one or three initial tokens.
The trial records the count. Neither case establishes distinct-token
support. They apply the matching and rejection rules for unrelated
NON responses in [RFC 7252 §5.3.2](https://www.rfc-editor.org/rfc/rfc7252.html#section-5.3.2)
and [§4.3](https://www.rfc-editor.org/rfc/rfc7252.html#section-4.3).
The cancellation controls still require the explicit Reset.

The test separates the positions within one upload. It does not exercise
a 2.31 across multiple payload sets, ordinary random token generation,
or protected exchanges. The earlier schedules keep their original order.
Replay archived captures with the exact driver recorded in their plans.

## Early admission under slot pressure

Use `--slot-pressure` on both commands for a separate two-slot server
experiment. With both original gaps unresolved, try a third tagged upload
after the Reset stimulus and before repairing either body. Require a complete
third write only after the current, overdue or latest matching Reset.
Otherwise require an explicit, correlated capacity refusal (4.13, 4.29 or
5.03) on the third body's prefix. Check that the surviving upload repairs,
probe the original operation, then complete a fourth tagged upload. Verify
the independent counts before and after each operation. This demonstrates
available service at the observation point and does not identify a particular
internal allocation or establish a wall-clock deadline.

## Recover a Q-Block2 reply after a Q-Block1 PUT

Build the server fixture as above. Use one image per run. Run the same
schedule separately on each revision, and keep each finish digest outside
its capture directory.

```sh
python -B q1_cancel.py NEW_DIRECTORY SERVER_IMAGE --reply-recovery
python -B q1_cancel.py NEW_DIRECTORY SERVER_IMAGE --reply-recovery --verify FINISH_SHA256
```

This unprotected origin-server profile assumes prior knowledge of Q-Block
support. A fresh process receives a 3,000-byte NON PUT in three Q-Block1
fragments with distinct tokens. Each requests a Q-Block2 reply. Check the
single complete upload at the handler and the 48-byte 2.04 reply in three
16-byte fragments. Read the invocation count through a GET on a second
socket before and after the recovery step. The handler log shows which
bytes it saw. The GET reads the same counter through the protocol.

| Dimension | Cases |
|---|---|
| Request identity | One Request-Tag or two in order, each with and without two ordered Uri-Query options |
| Simulated reply loss | Block 0, 1, 2, or both 0 and 2 |
| Repair token | The answering token or a fresh token |
| Quiet control | No omission and no new request, once per request identity |
| Order | Forward and reverse in separate processes, 36 attempts each |

Record the complete original train at both sockets. Simulate loss by
requesting only the omitted blocks in a bodyless NON PUT at 4,005 ms.
Use the original path, query and ordered Request-Tags. Require one response
per selected block, the requested token, fresh Message IDs, the expected
code, block fields, exact bytes, ETag, Size2, octet-stream Content-Format
and the original 37-second Max-Age or its remaining lifetime (33–37 s).
The counter must stay at one. A second handler invocation fails even if
all reply bytes match. A write before the final upload fragment also
fails. A reply on the upload prefix without a write leaves the recovery
exercise incomplete.

[RFC 9177 §§4.4–4.7](https://www.rfc-editor.org/rfc/rfc9177.html#section-4.4)
describe block selection, representation identity, sizes and combined
operation. Retaining a copy of the reply is recommended. The one-write
rule, counter and clock window are explicit service requirements for this
profile. The fixture always returns the same representation. Its result
cannot identify where a response came from or prove isolation from a
different operation. The request variations check preservation on a
matching repair. They do not test changing a key during a transfer.
[Request-Tag processing](https://www.rfc-editor.org/rfc/rfc9175.html#section-3.3)
allows independent interpretation in some cases. No unrestricted
conformance judgment or wall-clock measurement follows from this run.

### Full-size blocks and a partial final block

Use a fresh directory for the large-reply profile. One image contains both
response constructors. The fixture records the constructor with each write
so the replay can reject a trace attributed to the wrong role.

~~~sh
python -B q1_cancel.py NEW_DIRECTORY SERVER_IMAGE --reply-large
python -B q1_cancel.py NEW_DIRECTORY SERVER_IMAGE --reply-large --verify FINISH_SHA256
~~~

Send 2,305 bytes to /upload in three NON PUTs at 0, 1 and 2 ms. Each
Q-Block1 fragment requests Q-Block2 NUM 0, M 1, SZX 6. Expect a 2,501-byte
2.04 reply in pieces of 1,024, 1,024 and 453 bytes. At byte offset i the
upload contains (i + 17) modulo 251 and the reply contains i modulo 251.
Check the original reply and the requested fragments byte for byte.

Use the same request identities, omissions, repair tokens, one-write rule,
metadata checks and clock as above. For example, omit block 1 after
recording it. At 4,005 ms send a bodyless NON PUT from the same socket
with the answering token, the same Request-Tag and Q-Block2 NUM 1, M 0,
SZX 6. Require the middle 1,024 bytes without another handler invocation.
Preserve a correlated error code separately from a missing response.

Run each case with both with_static and payload_borrowed, then reverse
the entire order. Each constructor gets 64 repairs and eight quiet
controls in fresh processes. Both read identical immutable bytes. This
tests the chosen API paths and cannot establish storage lifetime, copy
cost or whether a durable side effect occurred.

## Isolating two retained replies

Build the same fixture and run the isolation role on one image at a time.

```sh
python -B q1_cancel.py NEW_DIRECTORY SERVER_IMAGE --reply-isolation
python -B q1_cancel.py NEW_DIRECTORY SERVER_IMAGE --reply-isolation --verify FINISH_SHA256
```

The server has two 4,096-byte receive slots and two 4,096-byte transmit
slots. Complete two different 3,000-byte uploads from one socket before
requesting block 1 from each reply. The handler selects a representation
from the uploaded body alone. Require two exact writes, distinct 48-byte
replies with ETags v1 and v2, Max-Age 37 and 51 seconds respectively, and
no further writes. Check all fragment fields as in the reply recovery
profile. For these paired repairs, 4,008 to 4,028 ms have elapsed since the
corresponding final upload fragment. Allow the original Max-Age or remaining
whole seconds including downward rounding, 32–37 and 46–51 respectively.
A second socket must read counts 1, 2, 2 and 2.

Run both upload orders and both repair orders for each variation below.
Repeat the schedule in reverse, for 48 fresh processes per image.

| Variation | Difference between the two identities |
|---|---|
| First query | First value of two Uri-Query options |
| Last query | Last value only |
| Query order | Same options in the opposite order |
| Repeated key | Last value of two options with the same key |
| Request-Tag | Second of two tags only |
| Combined | Last query and second tag |

For the same upload order, the two schedules use the same token and MID
at each repair position. Only the query or tag options can distinguish the
selectors. A server returning replies in upload order will fail one order.
A reply on an upload prefix without an early write leaves this profile
incomplete. Preserve any refusal for separate capacity analysis.

The service contract requires the two replies to remain independently
retrievable at 4,020 and 4,030 ms. These cases cover matching bodyless
selectors on one unprotected origin. They provide no evidence about
internal storage, requests beyond capacity, expiry or protected operation.
See [RFC 7252 §5.10.1](https://www.rfc-editor.org/rfc/rfc7252.html#section-5.10.1),
[RFC 9175 §3.3](https://www.rfc-editor.org/rfc/rfc9175.html#section-3.3)
and [RFC 9177 §4.7](https://www.rfc-editor.org/rfc/rfc9177.html#section-4.7).

## Q-Block1 client progress across sets

Use the same build instructions above. Run one image at a time with the
same schedule on each source revision. Save each finish digest separately.

```sh
python -B q1_cancel.py NEW_DIRECTORY CLIENT_IMAGE --continue-recovery
python -B q1_cancel.py NEW_DIRECTORY CLIENT_IMAGE --continue-recovery --verify FINISH_SHA256
```

This client sends a 24,213-byte NON PUT to a scripted origin. The first
two sets each contain ten 1,024-byte blocks. The last contains four blocks
including a short tail. The driver checks every byte, sequential block
numbers, M and SZX, fresh Message IDs, the shared eight-byte token, path,
Size1 and Request-Tag. The App has one 32 KiB outgoing body slot and a
24,000 ms deadline. No other upload is active.

The 17 cases run forward and backward in fresh processes. Each set starts
its own clock at the poll or send that emitted it.

| Stimulus | Expected observable behavior |
|---|---|
| Current 2.31 at +50 ms | Emit the next set on this poll. Keep the Call pending. |
| Lose either or both 2.31 responses | Stay quiet at +1,999, +2,000 and +2,624 ms. Emit the next set at +2,625 ms. |
| Prior, future, absent or mismatched Q-Block1 field at +25 ms | Stay pending without advancing. Accept matching feedback afterwards. |
| Unissued token or different endpoint | Ignore or send only a matching empty Reset to that endpoint. |
| Duplicate first response, stale NUM with a new MID, or a future NUM after set two | Keep the second wait intact. Check recovery by current feedback or, in a separate stale case, by timer. |
| Cancel during the first or second wait | Collect cancellation and observe silence on a poll 4,000 ms later. |

For every non-cancellation success require all 24 blocks, a pending Call,
then a correlated 2.04 with the expected payload and a successful collection.
Poll again 4,000 ms later for extra transmissions. A returned block error
fails this service profile even if the transfer later completes. The trace
retains both observations. Unclassified poll errors, interrupted workers and
a missing comparable ten-block prefix are incomplete. A later unclassified
poll cannot erase an observed block error or wrong destination. Review the prefix and
all related controls before attributing a failure. A missed due poll says
nothing about later progress or eventual deadline expiry.

[RFC 9177 §4.3](https://www.rfc-editor.org/rfc/rfc9177.html#section-4.3)
describes the meaning and token of a 2.31 response.
[Section 7.2](https://www.rfc-editor.org/rfc/rfc9177.html#section-7.2)
requires spacing between sets unless the current set receives a Continue.
It permits immediate transmission after that feedback. Immediate progress,
strict feedback field matching, error-free polling and the exact due poll
are explicit requirements of this service profile. The fixture supplies a
625 ms sample over a 2,000 ms base, then changes the sample to zero after
the initial send. This checks observed spacing at the chosen polls. It
does not characterize the random distribution. Different-token transfers,
wall-clock performance, full discovery and protected operation remain
separate exercises.

## Client transition from upload to reply

Use one fixture image and a new private output directory per run.

```sh
python -B q1_cancel.py NEW_DIRECTORY CLIENT_IMAGE --combined
python -B q1_cancel.py NEW_DIRECTORY CLIENT_IMAGE --combined --verify FINISH_SHA256
```

Use the same long NON client as the progress checks. Require a Q-Block2
request on all 24 PUT fragments. Send matching 2.31 responses at 50 and
100 ms. In the upload-repair controls, report missing block 21 at 5,100 ms
and require just that block with a fresh MID. The scripted origin next
sends blocks 0 and 2 of a three-block 2.04 reply at 6,003 and 6,006 ms.
One case per distinct stimulus runs in each order, 46 fresh processes.

| Cases | Service under test |
|---|---|
| 2 baseline cases | Recover with and without the earlier upload repair. |
| 6 delayed feedback cases | Repeat 2.31 or the earlier 4.08 missing-block report. Vary NUM and MID. Include two consecutive stimuli at 6,100 and 6,101 ms. |
| 2 unrelated cases | A different token or a different source port must leave the Call pending. |
| 4 timing cases | Repeat either feedback type just after the first reply block or just after the repair request. |
| 9 terminal errors | Return the exact single-datagram response to the caller. Check 4.00, 4.04, 4.08 and 5.00 with empty or binary payloads and an additional text 4.08. |

Count only delivered probes. If the first terminates a Call, retain the
failure and stop that attempt. During delayed feedback, accept silence or
one matching empty Reset to its source. Require a pending Call and no
request at 10,005 ms, then an exact block 1 selector at 10,006 ms. Supply
block 1 at 10,008 ms and compare the assembled body, the bytes and MID of
the first accepted reply datagram, and its metadata. Require silence at
14,008 ms.

For ordinary errors use a distinct MID and omit the missing-block media
type. Require immediate collection and a quiet poll at 10,006 ms. Verify
peer, token, type, MID, code, Content-Format, Max-Age, ETag, payload bytes,
length, truncation and presence or absence of assembled data. A stale tag
or body from the partial success fails the check.

The ten-block prefix establishes profile eligibility. An unavailable
prefix or unclassified poll leaves the attempt incomplete. A wrong
destination or reported block error fails this profile. The 24,000 ms
deadline, exact polls, shared token, caller fields and feedback policy
are explicit service constraints. See [RFC 9177 §4.3](https://www.rfc-editor.org/rfc/rfc9177.html#section-4.3),
[§4.7](https://www.rfc-editor.org/rfc/rfc9177.html#section-4.7) and
[§7](https://www.rfc-editor.org/rfc/rfc9177.html#section-7) for the
protocol context. These controls apply only to the configured client and
the scripted unprotected origin. They provide no independent server grade.

## Complete multi-set reply after delayed upload feedback

Run this client profile separately from the three-block controls above.

```sh
python -B q1_cancel.py NEW_DIRECTORY CLIENT_IMAGE --combined-delivery
python -B q1_cancel.py NEW_DIRECTORY CLIENT_IMAGE --combined-delivery --verify FINISH_SHA256
```

Each image runs 14 cases in forward and reverse order, one process per
attempt. Use the same unprotected loopback client, Request-Tag, token and
24,213-byte PUT. Withhold the first Continue. Check the second upload
set at 2,625 ms, send Continue for block 19 at 2,627 ms, then request
upload block 21 at 6,003 ms. The origin scripts the loss report. This
test makes no observation of server-side loss detection.

Send reply blocks 0 and 2 through 9 at 6,006 ms. At 6,007 ms run one
of seven stimuli. Leave the gap alone, supply the delayed Continue,
repeat the upload loss report, send the Continue from another port, or
deliver an ordinary 4.08 with no format, text, or binary content. Allow
one matching empty Reset to the other port. Defer the first collection
until after the 10,006 ms poll. An ordinary error must reach the caller
intact with no residual body, repair or later transmit.

For recovery require silence through 10,005 ms, one exact request for
reply block 1 at 10,006 ms and a pending call. Deliver block 1 at
10,008 ms. Record whether the client asks to continue at block 10.
If it does, verify the selector and model loss of that request. Send
the remaining set at 13,009 ms either way. Require pending status until
the final block and silence at 17,009 ms.

The 2,819-byte reply ends in three bytes. The 4,096-byte reply fills
the receive slot. Each 256-byte block has a different prefix. Compare
the entire assembled representation and independently match the MID,
source length, 128-byte inline preview, truncation flag and metadata
to the first accepted reply datagram. Checking the missing-block
request alone does not establish delivery.

Both combined profiles use version 2 of the caller check. The Coaptic
App snapshot contract retains the first accepted fragment's header.
Both schedules supply block 0 first. Even a consistent MID and preview
from the repaired block or the final block fail this check. This is an
API requirement for these client profiles. Other endpoints need their
own documented collection contract. Keep version 1 receipts with their
original driver and verdicts.

### Full response collection

This separate profile needs an App with both `take_response_into` and
`take_response_with`. Build the opt-in fixture from the suite root
using the same pinned library and lockfile procedure as above. Record
the library revision, build flags and binary digest. An unavailable
accessor blocks this profile on that revision. Keep the snapshot
profiles and their results separate.

```sh
cargo build --manifest-path cross-library/Cargo.toml --locked -p coaptic-udp --example q1-cancel --features full-response-probe
cd cross-library/benchmark
python -B q1_cancel.py NEW_DIRECTORY CLIENT_IMAGE --combined-full
python -B q1_cancel.py NEW_DIRECTORY CLIENT_IMAGE --combined-full --verify FINISH_SHA256
```

Each API gets the same seven delayed-feedback controls in both orders.
The PUT carries 23,553 bytes. The two receive slots each hold 12,288
bytes. The test sets the initial delay sample to zero, requires silence
at 1,999 ms and observes the next set at 2,000 ms. Continue for block
19 arrives at 2,002 ms. The scripted origin requests block 21 at
6,003 ms and sends 1,024-byte reply blocks with a gap at block 1.
The delayed input arrives at 6,007 ms. Preserve ordinary 4.08 replies
and their metadata. Otherwise require the single-block repair at
10,006 ms and retain the first accepted header through delivery of
the final three bytes at 13,009 ms.

Before collecting each successful reply, supply a one-byte-short buffer.
Require the exact required and available lengths, unchanged sentinel
bytes and a successful retry. Compare all 11,267 bytes of both payload
and body. On the copy path, also compare the destination after return.
This checks an unprotected client against a scripted origin with a
controlled clock. It provides no server dispatch or latency measurement.

### Relay the complete transfer between processes

Use [q1_pair.py](q1_pair.py) with the same opt-in image as the full
response profile. One worker runs the client and one runs the server.
The relay forwards the observed datagrams unchanged, except for the
scheduled delays and losses. Both endpoints use the same implementation.
This provides a service check on loopback. It cannot establish
interoperability between different libraries.

Run from this directory. Use a new private directory outside the checkout
and keep the printed finish digest separately. Retain the suite revision,
library revision, compiler, enabled features, build log and image hash
with each acquisition. Replay checks the image digest and reads the
captured steps without starting either worker.

```sh
python -B q1_pair.py NEW_DIRECTORY IMAGE
python -B q1_pair.py NEW_DIRECTORY IMAGE --verify FINISH_SHA256
```

Each order covers two server response constructors (static and borrowed),
two collection APIs, three feedback cases and two delivery conditions.
The second order reverses the first, giving 48 trials. The first response
set starts only after the server receives upload blocks 23, 20 and 22
and recovers missing block 21. Verify all 23,553 bytes at one handler
invocation. Withhold reply block 1, then deliver either no late packet,
the actual delayed Continue for upload block 9, or the original 4.08
missing-block report again.

The client requests block 1 at 10,006 ms. After repair, the relay either
forwards the next-set request or drops it. In the loss arm, require
silence at the 12,006 ms poll, then allow transmission at the 12,007
or 13,007 ms poll. Otherwise the client must request the final set
at 14,008 ms using a fresh MID and either a next-set request or both
individual block numbers. Check the first response header and complete
11,267-byte reply, retry collection after the short buffer, then verify
quiet operation and the handler count again.

These poll points and recovery options define a local service profile.
See [RFC 9177 section 4.4](https://www.rfc-editor.org/rfc/rfc9177.html#section-4.4)
and [section 7.2](https://www.rfc-editor.org/rfc/rfc9177.html#section-7.2)
for the underlying selector and pacing rules. A profile failure alone
does not establish a protocol violation. The archive budget is 8 MiB
with at most 1 MiB expanded per trial. A missing worker or interrupted
observation earns no credit.

[RFC 9177 ?4.4](https://www.rfc-editor.org/rfc/rfc9177.html#section-4.4)
defines the selectors and [?7.2](https://www.rfc-editor.org/rfc/rfc9177.html#section-7.2)
describes pacing. Recovery is a service requirement of this profile.
Exact App ticks, preview capacity and late collection are fixture
conditions. These checks give no timing, protected or server credit.

## Spacing between upload repair sets

Use the long client fixture with one shared token. Capture and verify
each image separately in a fresh private directory.

```sh
python -B q1_cancel.py NEW_DIRECTORY CLIENT_IMAGE --repair-spacing
python -B q1_cancel.py NEW_DIRECTORY CLIENT_IMAGE --repair-spacing --verify FINISH_SHA256
```

Do not send Continue. Establish the original upload at 0, 2,625 and
5,250 ms with quiet polls one millisecond before each later set.
After another 4,000 ms, return a single 4.08 with Content-Format 272
and a sorted CBOR sequence of missing block numbers. Twelve inputs run
in both orders. Four request blocks from one set. Eight cross at least
one boundary, including 9/10, 19/20, a skipped middle set and a request
for ten blocks. The origin has already captured the upload. The omissions
are scripted.

Require immediate repair of the first affected set and reuse the original
2,625 ms spacing between successive nonempty repair sets. Check the block
numbers, bytes, ordering between sets, identifiers, Size1, token and tag.
Allow any ordering within a set. Poll at offsets 1,999, 2,000, 2,624,
2,625, 2,999 and 3,000 ms until an emission is observed. A missed due
poll or a burst spanning sets fails even if every requested byte arrives.
If all requested blocks arrive, check collection of a 2.04 with payload
`stored` and poll for additional sends after four seconds. The scripted
response proves no server write.

[RFC 9177 §5](https://www.rfc-editor.org/rfc/rfc9177.html#section-5)
describes the missing-block report. [Sections 7.1 and 7.2](https://www.rfc-editor.org/rfc/rfc9177.html#section-7.1)
describe the delay and its reuse. The immediate first repair, the selected
interval and the exact observation points are service checks. They apply to
the App clock with the configured sample. No wall-clock latency is measured.

## Repair timing with one byte in the last block

Use the long client fixture with a 23,553-byte unprotected NON PUT,
a shared token, one Request-Tag and 1,024-byte blocks. The fixture selects
a 2,000 ms interval. No Continue is sent. Run this profile separately.

```sh
python -B q1_cancel.py NEW_DIRECTORY CLIENT_IMAGE --repair-boundary
python -B q1_cancel.py NEW_DIRECTORY CLIENT_IMAGE --repair-boundary --verify FINISH_SHA256
```

Send one NON 4.08 with Content-Format 272 and an ascending CBOR sequence
of missing block numbers per case. The runner executes the 15 cases in
forward and reverse order for 30 trials. Each report time includes both
single-set and mixed-set requests. See [BOUNDARY_CASES](q1_continue.py)
for the sequences.

| Report at | Cases per order | Original blocks sent | Example of expected transmissions |
|---|---:|---|---|
| 2,100 ms | 5 | 0-19 | Repair 8, 9 at 2,100 and 10, 12 at 4,100. Send 20-23 at 6,100. |
| 4,100 ms | 8 | 0-23 | Repair 8, 9 at 4,100, 10, 12 at 6,100 and 20, 23 at 8,100. |
| 8,000 ms | 2 | 0-23 | Repeat the three-set repair at 8,000, 10,000 and 12,000. |

The 2,100 ms cases also probe the old 4,000 ms deadline. The unsent
tail must wait for the repairs and a fresh interval. Check the ascending
block order, original bytes and options, distinct message IDs, and caller
completion. A burst crossing sets fails even when the call succeeds.

[RFC 9177 section 5](https://www.rfc-editor.org/rfc/rfc9177.html#section-5)
defines the missing-block report and [section 7.2](https://www.rfc-editor.org/rfc/rfc9177.html#section-7.2)
covers congestion control. Report timing is a client stimulus. The suite
checks immediate first service and exact due polls on the injected clock.
It makes no server-timer or wall-clock performance claim.

## A second report while repairs are pending

Use the same long upload, shared token and controlled clock as the spacing
profile. Run this schedule separately.

```sh
python -B q1_cancel.py NEW_DIRECTORY CLIENT_IMAGE --repair-feedback
python -B q1_cancel.py NEW_DIRECTORY CLIENT_IMAGE --repair-feedback --verify FINISH_SHA256
```

The first report requests blocks 9, 10 and 20 at 9,250 ms. Require a
paced repair queue before testing new feedback. Send a second report
1,999 ms after repair 9 or repair 10. In the cancellation case, cancel
at 1,999 ms and send the report at 2,000 ms. Each input runs at both
positions in forward and reverse schedule order.

| Second input | Expected behavior |
| --- | --- |
| Exact copy of the first datagram | Preserve the queue. |
| New MID with all outstanding blocks | Keep the original deadlines. |
| New MID adding 12 or 22 to the next set | Repair the enlarged set at its original deadline. |
| Descending list or repeated number | Ignore it and preserve the queue. |
| Different token or source port | Ignore it and preserve the queue. |
| Cancel first, then report outstanding blocks one millisecond later | Collect cancellation and send no further repairs. |

Allow a single matching empty Reset to the sender for a duplicate
datagram, unrelated feedback or feedback after cancellation. Check
silence at 2,000 and 2,624 ms after each repair and require exactly the
expected blocks at 2,625 ms, in any order within the set. For completed
uploads, collect the scripted 2.04 with payload `stored` and check for
extra sends after four seconds. For cancellation, poll through the
original repair deadlines and four seconds beyond the last one.

[RFC 9177 §5](https://www.rfc-editor.org/rfc/rfc9177.html#section-5)
covers ordered missing-block reports. See also
[§7.2](https://www.rfc-editor.org/rfc/rfc9177.html#section-7.2) for
pacing and [RFC 7252 §4.5](https://www.rfc-editor.org/rfc/rfc7252.html#section-4.5)
for duplicates. Queue preservation, merging additional numbers into a
pending set, exact observation times and cancellation are service checks.
A missing paced prefix leaves the second report untested. Record the
prefix as incomplete and retain the original spacing result separately.
An observed wrong destination or block error still fails the service.
Cancel refusal also fails, even if no subsequent report is delivered. No server write or wall time is
measured.

## Filling and draining the client repair queue

Use a client with the distinct Q-Block1 token API and build the
`q1-cancel` example with `--features distinct-upload-probe`. This flag
enables a second client role in the same image. Run each image separately.

```sh
python -B q1_cancel.py NEW_DIRECTORY CLIENT_IMAGE --repair-capacity
python -B q1_cancel.py NEW_DIRECTORY CLIENT_IMAGE --repair-capacity --verify FINISH_SHA256
```

Nine cases run once with a shared token and once with a fresh token
per request, including repairs. Repeat in reverse order for 36 fresh
processes. Check the 24,213-byte upload in three sets at 0, 2,625 and
5,250 ms. Never send Continue. Use the latest request token for each
new report and terminal response.

At 9,250 ms the single-set control requests 10 through 19 and expects
all ten immediately. Every other case requests 9 through 18, expects
only 9 immediately and checks silence after 1,999 and 2,000 ms.
The next set is due at **11,875 ms** on the controlled App clock.

| Case | Further reports before the deadline | Due set | After draining |
| --- | --- | --- | --- |
| Single | None | Silent | Finish |
| Prefix | None | 10–18 | Finish |
| Fill | 19 at 11,873 | 10–19 | Finish |
| Overlap | 18 and 19 at 11,873 | 10–19 once each | Finish |
| Full | 19 at 11,873 then 4 at 11,874 | 10–19 | Retry 4 |
| Partial fit | 19 and 20 at 11,874 | 10–18 | Retry 19 and 20 |
| Delayed | None | 10–18 | Request 19 for the first time |
| Hold full | Same as full | 10–19 | Withhold the retry of 4 |
| Hold partial | Same as partial fit | 10–18 | Withhold the retry of 19 and 20 |

Require silence at 11,874 ms. Before each retry or delayed report, check
silence at 14,499 and 14,500 ms. At 14,501 ms replay the refused datagram
unchanged or send the delayed report. Require 4 or 19 immediately.
For partial fit, check silence after 2,000 and 2,624 ms, then require
20 alone after 2,625 ms. Each hold case uses the same polls as its
retry case, supplies no retry and requires silence. Compare the two
outcomes before attributing traffic to a retry. These observations
cannot establish how the client stored the first report internally.

Check every transmitted block, including its destination, fresh MID,
token policy, path, tag, size and bytes. Order within a set is free.
Require a pending Call until a scripted 2.04 with payload `stored`,
then collect the caller result and check for silence four seconds later.
Missing initial setup is incomplete. The paced prefix ends at 11,250 ms.
A missing prefix fails the prefix control and leaves dependent cases
`INCOMPLETE`. A wrong set at 11,875 ms fails the individual trial.
Confirmed wrong destinations, malformed requests and explicit block
errors fail even during setup. A generic poll error with only valid
blocks or silence is incomplete. An unexpected block still fails.
See `trial-NNN.json` for details.

[RFC 9177 §§5–7](https://www.rfc-editor.org/rfc/rfc9177.html#section-5)
describe missing reports, token handling and pacing. The ten-entry
pending queue, exact observation times, atomic refusal and acceptance
of a verbatim retry are service requirements of this profile. These
controls measure neither server behavior nor wall-clock throughput.

## Spacing between server repair sets

Use the long GET role of the same fixture. This is a separate Q-Block2
server profile. Use one new private directory per image.

```sh
python -B q1_cancel.py NEW_DIRECTORY SERVER_IMAGE --reply-spacing
python -B q1_cancel.py NEW_DIRECTORY SERVER_IMAGE --reply-spacing --verify FINISH_SHA256
```

The handler returns a 373-byte representation with an ETag, Content-Format
and Max-Age. Request the whole representation at SZX 0 and verify the
initial ten blocks. Send a Continue for block 10 at 50 ms. For a completed
stream, also send a Continue for block 20 at 100 ms. Observe handler calls
directly and query a separate counter from a second socket. Require one
handler call before sending the repair request. A missing response prefix
leaves the repair exercise incomplete. Retain independently observed wire,
destination and block errors.

Wait 4,000 App ms after the last requested set, then ask for selected
blocks that the driver already recorded. The omissions are scripted.
Use each of the following lists with the original token and a fresh token,
in forward and reverse schedule order. There are 48 attempts.

| Response state | Requested block numbers |
| --- | --- |
| Live and completed | 6, 9 · 11, 19 · 9, 10 · 8, 10 |
| Completed only | 20, 23 · 19, 20 · 6, 23 · 6, 8, 11, 19, 21, 23 |

Require exactly the requested blocks, fresh message IDs, the request
token, correct bytes and representation metadata. Allow Max-Age to fall
by up to the elapsed time rounded up to seconds. Expect the first
affected set immediately. Poll at 1,999, 2,000, 2,624, 2,625, 2,999 and
3,000 ms from each preceding repair emission until another set appears.
Reject a burst across sets, a send at 1,999 ms, a missing set by 3,000 ms
or a changed observed interval between repairs. Check for extra repairs
four seconds later. These polls bound the delay. Two different timers
can fire in the same polling interval.

For a live response, require one handler call. Distinguish automatic
delivery of original blocks 20–23 by block number and the original token.
Request that final set only if it remains outstanding. If the original
response finishes in the repair poll and the handler runs again in that
poll, the live state is ambiguous. For a completed GET, allow one new
handler call in the repair poll. Keep this observation distinct from a
cached reply. Never allow new handler calls on later polls.

See [RFC 9177 §4.4](https://www.rfc-editor.org/rfc/rfc9177.html#section-4.4)
for the selectors and [§7.2](https://www.rfc-editor.org/rfc/rfc9177.html#section-7.2)
for timing. Observation windows, handler retention and exact response
fields are service checks. This profile uses explicit Continue messages,
unprotected loopback and a synchronous App clock. It does not establish
automatic progress without Continue, wall-clock latency or protected
behavior.

## Progress without a timely Continue

Run the original-response control separately from missing-block repairs.

```sh
python -B q1_cancel.py NEW_DIRECTORY SERVER_IMAGE --reply-progress
python -B q1_cancel.py NEW_DIRECTORY SERVER_IMAGE --reply-progress --verify FINISH_SHA256
```

Request the same 373-byte NON response. Use a timely Continue after
both sets, withhold it after the first, withhold it after the second,
or withhold both. Run each policy with same-token and fresh-token
Continues and repeat in reverse order. These are 16 scheduled attempts.
When a withheld Continue is never sent, its token choice has no effect
and provides no additional token coverage.

A timely Continue goes out 50 ms after the preceding set. At a withheld
boundary, poll at offsets 1,999, 2,000, 2,624, 2,625, 2,999 and 3,000 ms.
Require the next set between 2,000 and 3,000 ms for this service. If
still quiet, poll at 4,000 and 7,999 ms, then send a delayed Continue at
8,000 ms. Keep missed deadlines as failures even if recovery delivers the
whole response. Require one handler read, all 24 blocks with exact bytes
and metadata, silence four seconds after the tail and a counter of one.

Continue advances the original response. Check its original token even
when the Continue carries a different token. See
[RFC 9177 §7.2](https://www.rfc-editor.org/rfc/rfc9177.html#section-7.2)
and [Figure 12](https://www.rfc-editor.org/rfc/rfc9177.html#figure-12).
The 3,000 ms service deadline, immediate progress on a timely Continue
and late recovery are explicit profile choices. This exercise measures
controlled polls, with no wall-clock latency or actual link-loss claim.

## Resuming after a late poll

Run this profile separately. A regular polling schedule can hide a
server that sends several overdue sets on its first opportunity.

```sh
python -B q1_cancel.py NEW_DIRECTORY SERVER_IMAGE --reply-late-poll
python -B q1_cancel.py NEW_DIRECTORY SERVER_IMAGE --reply-late-poll --verify FINISH_SHA256
```

Use the same 373-byte response and two paths through the server.

* For a completed GET, request blocks 6, 8, 11, 19, 21 and 23 together.
  Test both the original token and a fresh repair token.
* For an original GET, send no Continue at either boundary.

Run these three cases in forward and reverse order. After the first
set of each transfer or repair, leave the App unpolled for 8,000 ms.
Require exactly the middle set on resumption. Poll again at the same
instant, then 1 and 1,999 ms later. All three polls must be quiet.
Use the normal 2,000 to 3,000 ms window from the actual middle set
to check the final set. Keep the same bytes, metadata, handler and
post-completion checks as the corresponding regular profiles.

The deliberate polling gap prevents a deadline measurement during
that interval. This service check tests the separation of sets after
a stall. It does not estimate scheduler delay or link latency.

## Full-size Q-Block1 report history

```sh
python -B q1_cancel.py NEW_DIRECTORY CLIENT_IMAGE --upload-history
python -B q1_cancel.py NEW_DIRECTORY CLIENT_IMAGE --upload-history --verify FINISH_SHA256
```

This controlled service sends a 32,768-byte unprotected NON PUT to a
scripted receiver. The client fills one transmit slot. Require SZX 6,
Request-Tag A, Size1, a shared eight-byte token, no success suppression,
and four sets of 10, 10, 10 and 2 blocks. Compare every block with the
expected bytes at its own offset, including repairs. Require a new
Message ID for each send.

Each of the 16 cases runs in a fresh process and repeats in reverse order.

| Cases | Expected behavior |
| --- | --- |
| Valid and all Continues withheld | Advance immediately on current feedback or at the 2,625 ms due poll with no feedback. |
| Stale, future and both | After NUM 9 advances the transfer, ignore its replay, the same NUM under a fresh MID and a premature Continue for NUM 29. Accept NUM 19. |
| Single and immediate duplicate | Repair NUM 1 once. Ignore a duplicate 4.08 with the same Message ID and preserve the next send time. |
| Five intervening reports, with and without a replay | Repair NUM 1 through 6 individually. Only the last new report moves the next scheduled send. |
| Five after a set change, with and without a replay | Repair NUM 1, then 11 through 15 in the second set. Repeat the first report only in the replay case. |
| Lost repair and tail duplicate | Withhold NUM 30. Report it after 4,000 ms. In the matched loss cases discard the repair and wait another 8,000 ms. A fresh MID must cause a new repair. An identical report must leave the call pending until cancellation. Separately replay after accepting a repair. |
| Cancellation | Cancel after one repair and collect a cancellation result. |

A report carries a one-item CBOR sequence in Content-Format 272.
The receiver simulates loss by withholding selected datagrams from
assembly. It only returns 2.04 after reconstructing the exact body.
After success or cancellation require silence, then a new 3,000-byte
PUT with different contents, token, receipt payload and Request-Tag B on the same client.
The peer's recorded writes describe scripted acceptance only. A native
server handler, independent token-per-block clients, OSCORE and physical
loss require their own evidence.

See [RFC 9177 sections 4.3, 5 and 7.2](https://www.rfc-editor.org/rfc/rfc9177.html#section-4.3)
and [RFC 7252 section 4.5](https://www.rfc-editor.org/rfc/rfc7252.html#section-4.5).
The suite requires silence on duplicate reports, immediate progress on
current Continue and a fixed sampled interval for this service. The
fixture supplies 625 over a 2,000 ms base at startup and zero afterwards.
Observe silence at 1,999, 2,000 and 2,624 ms after the last new emission.
The initial 100 ms prompt and subsequent 50 ms report spacing stress client state.
These early prompts run before the suggested receive timeout. The five-report
cases compare a duplicate against silence. Only the matched lost-repair
cases vary the report MID with identical missing bytes and timing.
It supplies no peer timing or throughput grade. A case that stops at an
earlier error supplies no evidence for later steps.

### Report Message ID boundaries

Run `--report-ids` separately with one client image. Keep the original
`--upload-history` results on their own schedule.

```sh
python -B q1_cancel.py NEW_DIRECTORY CLIENT_IMAGE --report-ids
python -B q1_cancel.py NEW_DIRECTORY CLIENT_IMAGE --report-ids --verify FINISH_SHA256
```

The receiver sends six different 4.08 reports with Message IDs
`fffe`, `ffff`, `0000`, `0001`, `feff` and `ff00` in that order.
These values check both octets, the transition through zero and matches
that would cross the boundary between two consecutive IDs. Each report
names a different withheld block. Require exactly one repair per report.

Use the two six-report schedules above, first within one set and then
across two sets. For each schedule, run a no-duplicate control and six
trials that each repeat a different report byte for byte from the same
socket, 25 App ms after the last new report. A duplicate must cause no
additional repair or shift of the next send. Require both the original
body and the fresh PUT to complete. Run the 14 cases forward and in
reverse in separate processes, for 28 trials.

This uses the service expectations and timing limits above.
[RFC 7252 section 4.4](https://www.rfc-editor.org/rfc/rfc7252.html#section-4.4)
defines the 16-bit field. [Section 4.5](https://www.rfc-editor.org/rfc/rfc7252.html#section-4.5)
allows exceptions to NON duplicate suppression based on message semantics.
The receiver supplies the IDs. This profile cannot establish the client's
own allocator behavior over a full Message ID cycle.

### Same missing block under a second Message ID

```sh
python -B q1_cancel.py NEW_DIRECTORY CLIENT_IMAGE --report-match
python -B q1_cancel.py NEW_DIRECTORY CLIENT_IMAGE --report-match --verify FINISH_SHA256
```

A client could remember only the missing block number and still pass
the six-report duplicate checks. Use this separate schedule to distinguish
that behavior. Withhold NUM 30 and discard its first repair. Send the
first 4.08 with MID `ffff` at 4,150 App ms. At 12,150 App ms send the same
report from the same socket. The token, option, CBOR sequence and timing
stay fixed across cases. Only the second MID varies.

| Second MID | Expected action on the second report | First PUT |
| --- | --- | --- |
| `ffff` | Stay silent and pending | Cancel explicitly |
| `00ff`, `ff00` or `0000` | Repair NUM 30 exactly once | Accept after full reconstruction |

Each of the four cases runs forward and again in reverse in a new process.
Require the fresh PUT to complete in every case. The service expectations
and limits above apply. This tests observable responses to two reports.
It does not identify the client's internal lookup method.

## Deferred response pacing

Use one debug server fixture with `--deferred-reply` for both capture and
verification. Run each image separately. The 14 cases run in forward and
reverse order in new processes. This exercises an unprotected deferred App
on IPv4 loopback, separate from the immediate and Observe profiles. Both
images need the same 8 MiB host worker stack. A startup fault is an
incomplete measurement. No device memory or elapsed-time inference follows.

The initial CON GET requests block zero (1,024 bytes). Confirm handler
dispatch, an empty ACK and a separate completion on the next App tick.
Request 512-byte blocks 8 through 9, 11, 20 and 21 using Q-Block2 options
8/M1, 11/M0, 20/M0 and 21/M0. Require each block exactly once with a new
server MID, the correct token, ETag, Content-Format, Size2, M bit and body
slice. A CON follow-up needs its own empty ACK before the NON data.
Each resource has 11,264 bytes. The second has different bytes and ETag.
Compare requests spanning a single set, overlapping options and independent
retained transfers. A final external GET checks the total handler count.

[RFC 9177 section 4.4](https://www.rfc-editor.org/rfc/rfc9177.html#section-4.4)
defines selections and overlap. Apply [section 7.2](https://www.rfc-editor.org/rfc/rfc9177.html#section-7.2)
with sets of ten and fixed entropy 625 at every draw. Check silence at
1,999, 2,000 and 2,624 App ms, then require the next group at 2,625 ms.
A late poll after 8,000 ms starts the next interval at actual emission.
Check the ordinary full stream separately with and without Continue.
The fresh-token repeat after explicit Continue requests selected blocks
4,100 ms after the last set. This does not prove network loss or automatic
client repair.

The deferred selection profile version 2 records how each fresh selection
is served. A direct reply must deliver blocks 8 and 9 immediately without a
new offer. A new offer requires silence until completion one tick later.
In both cases require the fresh selector token, time later sets from the
first delivery, and verify the matching total of one or two handler calls.
Silence without an offer, mixed delivery and a wrong counter all fail.
Version 1 required a second call. Preserve its outcomes under its original
driver and schedule. Run version 2 separately for every image.

The exact delivery ticks, silence on a repeated NON
or competing early selection, service after a fresh retry, and 12,000 ms
original lifetime are fixture requirements. Distinguish a failure of these
controls from a violation of the RFC pacing minimum. Early requests stress
server state before a normal receive timeout. Confirm that duplicate CON
requests still get an ACK. After expiry require a new handler call and
check that any old queued reply stays silent past its former deadline.
Keep the whole timeline on failure. A missing prerequisite cannot establish
success for a subsequent dependent check. An unknown poll with no prior
failure leaves a case incomplete.

### Lost Continue and delayed recovery

Select `--deferred-progress` separately. Compare CON and NON initial GETs
at SZX 5 with Continue sent promptly, withheld at the first or second
boundary, or withheld at both. Send a prompt at +100 App ms. A withheld
prompt requires automatic progress at +2,625. If absent, poll again at
+3,000 and +3,999 before trying a Continue at +4,000. Only request the next
set after observing the preceding one. Record the recoveries even when
the earlier deadline failed. Reuse the same two resources, entropy,
lifetime and counter controls as above. Eight cases run in both orders.
No physical packet loss or automatic client behavior is implied.

An unknown poll leaves missing observations incomplete. Extra or malformed
data on the same poll and any earlier proven failure still count as failures.

## Immediate selection with one transmit body

Use `--immediate-reply` on one server image. Eleven cases run in each
order. The fixture offers a single 4,096-byte transmit body and distinct
184-byte resources. A CON GET requests blocks 8 and 10 at SZX 0. The
empty ACK must precede NON data. Verify block 8 immediately and 10 at
+2,625 App ms, with a new MID and unchanged representation metadata.
Include same-set, NON, late-poll, eight-byte tail and duplicate controls.
See [RFC 9177 section 7.2](https://www.rfc-editor.org/rfc/rfc9177.html#section-7.2)
for pacing and [RFC 7252 section 5.2.2](https://www.rfc-editor.org/rfc/rfc7252.html#section-5.2.2)
for separate responses.

The following are service requirements of this fixture. A competing
selection with a new token for the same path must receive 5.03 without
another handler call. A classic Block2 or Q-Block2 read of a different
resource at +2,624 or +2,625 may reach the handler once before refusal.
Accept an empty 5.03 with either no options or a one-second Max-Age.
A refusal at the deadline must leave the original selection free to send
its due block on that poll. Check both messages in either order. Repeat
the competing read with a fresh token and MID after the scheduled work.
Verify its bytes and the final handler count. If the first response burst
early, later requests cannot establish behavior under pressure. These
controls describe the tested service, without a general 5.03 or retry
requirement for other servers.

An empty ACK or an independently due block can precede a read of another
representation. The read must precede its own response. If the server has
already delivered the queued group early, keep the timing failure and
classify a byte-correct 2.05 for the competing request as successful
service without pressure. It gives no refusal credit.

## Observe progress, repair and cancellation

Select `--notify` with **one** [notification fixture](../peers/coaptic-udp/examples/q2-notify.rs).
Use the same clean source and build checks described above, replacing
`--example q1-cancel` with `--example q2-notify`. Install the pinned
[OSCORE dependencies](requirements-oscore.txt) for the client. This fixture
is the exception to the unprotected scope above. It runs both unprotected
and OSCORE requests, each in a fresh process with a fresh client context.
Only use isolated loopback with the public
[RFC 8613 Appendix C.1](https://www.rfc-editor.org/rfc/rfc8613.html#appendix-C.1)
example material. It is unsuitable for any live service.

```sh
python -B q1_cancel.py "$NEW_PRIVATE_DIR" "$NOTIFY_IMAGE" --notify
python -B q1_cancel.py "$NEW_PRIVATE_DIR" "$NOTIFY_IMAGE" --notify --verify "$FINISH_SHA256"
```

The [driver](q2_notify.py) runs 37 cases in each mode, forward and reverse
for 148 fresh workers. Keep all attempts. Review the per-trial `marks`,
including the first failed poll and any blocked prerequisites. A trial that
fails while establishing an observation cannot prove later cancellation.
An unclassified response cannot establish a pass. Keep the frozen input,
image, build receipt and finish digest together outside the repository.

| Service check | Cases per mode and order | Expected result |
|---|---:|---|
| Ordinary NON GET, Observe registration and subsequent change | 9 | Withhold both Continue requests, withhold just the second, or send both explicitly. Reassemble 22 blocks of 32 bytes. |
| Repair after the final set | 2 | Discard NUM 11 at the receiver, request it separately and verify all 704 bytes. |
| Matching Reset | 20 | Target one MID per trial, covering each block of the second set for registration and change. Require silence after delivery of the Reset. |
| No Reset, unrelated MID or different source port | 6 | Preserve the final two blocks and the observation. Check a later signal on registration trials. |

For all three notification schedules, the fixture records the next deadline
after each poll, following all datagrams and any poll error. Replay rejects
a reordered receipt. A missing or invalid scheduler value cannot earn a
pass, even on a poll with no required deadline. Keep any independently
observed wire failure.

The clock starts at zero. A change at 5,000 App ms follows a complete
registration with prompts at 100 and 200. Check the deterministic wake
at 2,000 ms from the preceding set, one tick early and on the boundary.
An early Continue at +100 moves the second deadline to +2,100. Late
requests can show recovery without changing a deadline miss. This delay applies only to
the deterministic test clock. See
[RFC 9177 section 7.2](https://www.rfc-editor.org/rfc/rfc9177.html#section-7.2).

Require a stable original stream token, unique MIDs, ETag, exact Size2,
Q-Block2 numbering and body bytes. A repair uses its own token and omits
Observe per [RFC 9177 section 4.5](https://www.rfc-editor.org/rfc/rfc9177.html#section-4.5).
The client authenticates protected stream responses with the registration
binding and repairs with the repair binding. It checks Observe presence
in decoded messages. Only the unprotected stream has an exact serial
check because aiocoap reconstructs protected Observe values.

Send a matching empty Reset 50 App ms after the second set. Require
suppression of NUM 20 and 21, then signal once at 8,100 on registration
trials. Change trials check only the remaining transmission. Poll through
15,000. This profile tests the retention of ten MIDs together. It cannot
separate NUM from send order or recency. Reset itself is unauthenticated
in both modes. See [RFC 7641 section 4.5](https://www.rfc-editor.org/rfc/rfc7641.html#section-4.5)
and [RFC 7252 section 4.4](https://www.rfc-editor.org/rfc/rfc7252.html#section-4.4).
A miss identifies a service gap for investigation. It does not establish
a general conformance failure.

For both notification schedules, per-trial files record raw observations.
Silence on a matching Reset remains provisional until replay checks the
no-Reset, foreign-port and unrelated-MID controls for that stream, image,
mode and direction of the schedule. A missing positive control makes
otherwise passing silence `INCOMPLETE` in the verified results. A witnessed
failure stays a failure.

## Cancellation and repair with explicit Continue

Use `--notify-continue` in both commands above with a new private directory
and the same notification image. This separate schedule exercises an
endpoint even when it cannot send the second set on its own. Preserve its
original `--notify` outcomes. Each mode runs 48 cases forward and backward
for a total of 192 new processes in profile `app-q2-notify-continue/2`.

* Request both following sets at offsets of 100 and 200 App ms. Verify the
  complete registration before testing cancellation. Deliver one empty
  Reset at 250 for one of the 22 MIDs, varying the position across trials.
  Signal a change at 5,000. Expect no further output through 15,000.
* In separate controls, keep silent, send an unrelated MID, or send the
  same targeted MID from a different port for each of the 22 positions.
  Require the complete changed body with
  two explicit Continue requests. Interpret silence only alongside passing
  controls on the same image, mode and order, using the foreign-port
  control for the exact block position. A worker must still complete
  every poll. A failed registration leaves cancellation unassessed.
* For registration and change separately, discard the final block (NUM 21)
  at the receiver. This avoids acknowledging an incomplete preceding set.
  After 4,100 App ms without another payload, request just NUM 21 with a
  fresh token. Check the response binding, lack of Observe, original ETag,
  Size2 and full reconstructed body. Keep polling for 2,000 more App ms.

The Reset cases measure retention after the entire initial body has been
sent. They do not test in-flight cancellation or a Reset on the changed
representation. A matching Reset is unauthenticated. Order, block number
and age vary together. Keep this service expectation separate from an RFC
compliance verdict, including the implementation note in
[RFC 7641 section 4.5](https://www.rfc-editor.org/rfc/rfc7641.html#section-4.5).

## Matching the age of rejected blocks

Run `--notify-age` with the same notification image and its own private
directory. This additional profile holds the elapsed App time between
sending the targeted block and receiving its Reset at 250 ms. Compare
with the fixed Reset time in `--notify-continue`. Both schedules keep the
same initial registration, Continue polls, changed body and signal time.

| Target NUM | Sent at App ms | Reset at App ms |
|---|---:|---:|
| 0 through 9 | 0 | 250 |
| 10 through 19 | 100 | 350 |
| 20 and 21 | 200 | 450 |

Each of the 22 positions has a different-port twin. Silence and unrelated
MID controls run separately at each of the three Reset times. Both modes
and both orders give 200 fresh trials. Verify with `--notify-age --verify`
and the finish digest. Compare the controls for the same Reset time.
Keep these results separate from the earlier schedule. Block number,
send order and set membership remain linked. The App clock cannot measure
the network delay or establish which internal state the server kept.

## Reset after a final-block repair

Use `--notify-repair` in both notification commands with a fresh private
directory. Profile `app-q2-notify-repair/1` runs eight cases in each mode
and repeats them in reverse order, for 32 separate processes.

Register and request the next sets at 100 and 200 App ms. Withhold NUM 21
from reassembly. At 4,400 request just that block with a fresh token.
Require a complete, byte-matched representation and a distinct response MID.
The original observed NUM 21 and its repair carry identical payload bytes.
Only the original has Observe, as required by
[RFC 9177 section 4.5](https://www.rfc-editor.org/rfc/rfc9177#section-4.5).

At 4,450 send one empty Reset or leave the stream alone.

| Target | Port | Expected after the change |
|---|---|---|
| Observed NUM 0 or 21 | Original | Silence |
| Observed NUM 0 or 21 | Other | All 22 blocks |
| Repair response | Original or other | All 22 blocks |
| Unrelated MID or no Reset | Original | All 22 blocks |

Signal at 12,000 and expect the three sets at 12,000, 14,000 and 16,000
on live streams. Poll through 59,999. Send no more GETs after the repair.
This keeps the changed representation independent of further client requests.

[RFC 7252 section 4.4](https://www.rfc-editor.org/rfc/rfc7252#section-4.4)
defines Reset matching. [RFC 7641 section 4.5](https://www.rfc-editor.org/rfc/rfc7641#section-4.5)
covers rejection of a notification. Continuing after rejection of a separate
repair and the chosen deadlines are service expectations. Interpret the
original-port repair case only with complete no-Reset, unrelated-MID and
all three other-port controls in the same mode, order and image. An absent
control leaves that comparison incomplete and preserves its raw verdict.
Verification prints a JSON line for each affected trial, including its
file, case, mode, raw and assessed outcomes, missing controls, interruption
flag, blocked prerequisite, faults and unknowns. Inspect the corresponding
private trial file for the full worker record.
A failed repair prerequisite leaves the Reset untested. A silent peer alone
cannot establish why delivery stopped. No authenticated Reset or protected
Observe serial claim follows from this profile.

## Deferred notifications and Message ID reuse

Use the `q2-notify` image and the same environment as the notification
commands above. Choose a new private directory for each build.

```sh
python -B q1_cancel.py "$NEW_PRIVATE_DIR" "$NOTIFY_IMAGE" --notify-expiry
python -B q1_cancel.py "$NEW_PRIVATE_DIR" "$NOTIFY_IMAGE" --notify-expiry --verify "$FINISH_SHA256"
```

The [expiry profile](q2_expiry.py) separates how long a representation
can be retained from how long a Reset can reject a notification.
Register a NON observation at 0 ms and complete the deferred response
at 1 ms. Both 32-byte Q-Block2 blocks carry Observe, the same ETag,
Max-Age 600 and Size2 64. The deferred lifetime is 494,000 ms.
All times use the controlled App clock on IPv4 loopback.

| Age since completion (ms) | Original port, either observed MID | Other port, unrelated MID or no Reset |
| --- | --- | --- |
| 144,999 | No changed blocks | Both changed blocks |
| 145,000, 145,001 or 247,000 | Both changed blocks | Both changed blocks |
| Same MID newly used for an ordinary response | Both changed blocks | Both changed blocks |

Signal once 5,000 ms after the Reset step and check both the bytes and
metadata of any expected notification. Poll again 5,000 ms later. The
four ages each run six cases in unprotected and OSCORE modes. The reuse
row adds six unprotected cases. Run all 54 cases in both orders, with
one fresh process per trial. The 108 results are service checks.

For reuse, a separate loopback socket exchanges 65,534 NON GETs with the
same server at tick 2. The fixture checks every response, including its
token, payload and sequential MID, and logs batch ranges. It closes that
socket before the original client requests the same ordinary resource twice at
247,002 and 247,003 ms. Both wire views must show the two original MIDs
on new responses with fresh tokens before the Reset step at 247,004 ms.
Missing reuse evidence leaves the case incomplete. The filler exchanges
have aggregate receipts only and provide no throughput measurement.

Check verdicts after verification. A matching Reset needs the no-Reset,
unrelated and both wrong-port controls in the same build, mode, order
and age group. A positive result after expiry also needs the corresponding
live cancellation and its controls. The verifier lists affected trial
indices, cases and reasons. Inspect `trial-NNN.json` for the private trace.

[RFC 7252 section 4.4](https://www.rfc-editor.org/rfc/rfc7252.html#section-4.4)
defines Reset matching. [Section 4.8.2](https://www.rfc-editor.org/rfc/rfc7252.html#section-4.8.2)
gives the default lifetime values. [RFC 7641 section 4.5](https://www.rfc-editor.org/rfc/rfc7641.html#section-4.5)
covers rejection of notifications. The exact cutoff, consecutive allocation
and delivery ticks are suite expectations. This profile makes no claim
about authenticated Reset, protected serial values, inherited pacing,
interrupted sends, wall time or product qualification.

## Ordinary GET with one receive body

Use the opt-in `full-response-probe` build of `q1-cancel`. The retention role
uses the snapshot accessor. It requires a client exposing the next timeout,
the number of occupied receive bodies and the original receipt time. Run
from this directory with a new private destination and one image.

```sh
python -B q1_cancel.py NEW_DIRECTORY IMAGE --retention
python -B q1_cancel.py NEW_DIRECTORY IMAGE --retention --verify FINISH_SHA256
```

These are unprotected IPv4 UDP exchanges with a scripted origin and a
programmed clock. Support for Q-Block2 is known in advance. Each of the
38 cases runs in forward and reverse order in its own process. Archive
the printed digest separately along with the source, toolchain, build
options and image identities. An interrupted trial earns no credit.

A NON GET selects `data?left`. Deliver blocks 0 and 2 of a 2,819-byte
response at 2 ms and withhold block 1. There is one 4,096-byte receive
body. Use Max-Age 1, 5 or 180 seconds, or omit the option. The two
initial payloads have the same validator, age and arrival time. For this
profile the limit is the earlier of the partial timeout (247 seconds)
and Max-Age (60 seconds if omitted), measured from that arrival.
[RFC 9177 ?4.4](https://www.rfc-editor.org/rfc/rfc9177.html#section-4.4)
recommends this limit. See also [?7.2](https://www.rfc-editor.org/rfc/rfc9177.html#section-7.2)
and [RFC 7252 ?5.10.5](https://www.rfc-editor.org/rfc/rfc7252.html#section-5.10.5).
A service failure alone does not establish a mandatory protocol violation.

* Check the first wake-up against both the recovery timer and the limit.
  Poll at the programmed timer boundaries. On reaching the limit, release
  the partial body before requesting repairs or accepting late completion.
  Before expiry verify the original header, timestamp, 128-byte prefix
  and every retained byte. After expiry this adapter expects `TimedOut`.
* Start a second NON GET for `data?right`. Its first block arrives two
  milliseconds after launch. Use this arrival to decide whether the
  receive slot should still be full. Verify explicit saturation while
  full and the complete 1,529-byte response when free.
* Compare the normal 230,000 ms absolute deadline with a deadline set to
  1,002 ms for Max-Age 1. In the latter control expect `DeadlineExceeded`.
  Separately cancel before or after expiry. Check every call result and
  the final empty timer and slot. A late repair before cancellation still
  counts as a failure even when the next request succeeds.

The exact wake-up, error names and storage checks are local API criteria.
The trial records can contain more than one fault. Count each trial once.
This profile gives no Observe, protected traffic, wall-clock or hardware
credit.

### Arrival at the expiry boundary

Use the same fixture with a separate destination for the boundary schedule.

~~~sh
python -B q1_cancel.py NEW_DIRECTORY IMAGE --retention-boundary
python -B q1_cancel.py NEW_DIRECTORY IMAGE --retention-boundary --verify FINISH_SHA256
~~~

Place the missing block of the first response or the first block of the
rival response one millisecond before expiry, exactly at expiry and one
millisecond after. The second GET starts two milliseconds before its
first response block. Use Max-Age 1, 4, 5, 12 or 28 seconds or omit the
option. The 4, 12, 28 and default 60 second limits also coincide with
scheduled recovery polls.

Under this profile, the missing block completes the first transfer only
before expiry. The rival needs an explicit full-slot refusal before
expiry and successful delivery at or after expiry. Check the same timer,
storage, metadata and body criteria as the original schedule. A correct
call result alone cannot establish a pass.

Run all 36 cases in both orders. Seven cases also appear in the original
38. Report the two schedules separately. Their union has 67 distinct cases.
Verify each receipt with the same suite revision used for acquisition.

## Replacing a partial Observe notification

Use the [feature build command](#full-response-collection) with a client that
exposes the retained Observe sequence, receipt time, timer and receive
slot count. Run from this directory on IPv4 loopback. The scripted origin
assumes Q-Block2 support. It sends unsolicited NON responses to one
unprotected NON GET registration. The clock is supplied by the driver.

~~~sh
python -B q1_cancel.py NEW_DIRECTORY IMAGE --observe-replacement
python -B q1_cancel.py NEW_DIRECTORY IMAGE --observe-replacement --verify FINISH_SHA256
~~~

Use a new private directory for each image. Save the printed digest
separately with the suite revision, endpoint sources, build configuration
and binary digest. An interrupted process earns no credit. Keep the trial
order and every failure. Use the original suite revision for verification.

Each body has three 16-byte blocks. Choose any of the three blocks of the
older notification and any of the six arrival orders of the replacement.
Run those 18 cases for each row, then repeat in reverse order. Report 90
distinct cases and 180 observations per image.

| Case | Observe sequence | ETag | Max-Age in seconds | Expected outcome |
| --- | --- | --- | --- | --- |
| Refresh | 1 to 2 | Same | 1 to 2 | Deliver at 2,899 ms |
| Wrap | 16,777,215 to 0 | Same | 1 to 2 | Deliver at 2,899 ms |
| Changed | 1 to 2 | New, with different bytes | 1 to 2 | Deliver at 2,899 ms |
| Short | 1 to 2 | Same | 2 to 1 | Deliver at 1,899 ms |
| Retire | 1 to 2 | Same | 2 to 1 | Withhold the final arrival and release at 1,900 ms |

The older fragment arrives at 2 ms. The first fragment of the newer
notification arrives at 900 ms. Send a different old fragment at 925 ms
and duplicate the newer fragment at 975 ms. Neither may change the
replacement deadline or produce a complete response. Poll at the old
expiry when it comes first. Deliver another replacement fragment at
1,100 ms. Check that collection is still pending two milliseconds before
expiry. After successful collection, read again immediately, before the
expiry poll. A second queued response fails the trial even if the next
poll would discard it. A confirmed send to the wrong peer also fails.
Missing or inconsistent socket evidence leaves the trial incomplete.

For each completion, check all bytes and the metadata of the first
accepted replacement fragment, even when its block number is nonzero.
The full body must be available exactly once. Check for premature
delivery, verify the slot and timer at expiry and cancel the observation.

[RFC 7641 section 3.4](https://www.rfc-editor.org/rfc/rfc7641.html#section-3.4)
defines freshness ordering. [RFC 9177 section 4.5](https://datatracker.ietf.org/doc/html/rfc9177#section-4.5)
requires a consistent Observe value across these blocks.
[Section 4.4](https://datatracker.ietf.org/doc/html/rfc9177#section-4.4)
describes partial-body retention. The exact wake-up, storage occupancy
and header snapshot are service criteria. This profile gives no grade
for protected traffic, Confirmable messages, asynchronous operation,
wall-clock latency or a whole RFC.

## Replacing a notification during repair

Use the [full response build](#full-response-collection). From this directory,
run one client image at a time against the scripted IPv4 loopback origin.
Use an empty destination that does not yet exist. Keep the printed finish
digest outside that directory with the source, compiler, feature selection
and image digest. Replay with the same suite revision.

~~~sh
python -B q1_cancel.py NEW_DIRECTORY IMAGE --observe-repair
python -B q1_cancel.py NEW_DIRECTORY IMAGE --observe-repair --verify FINISH_SHA256
~~~

This service profile uses an unprotected NON GET registration and one receive
slot. Each process has a deterministic token sequence. It assumes prior
Q-Block support. The origin sends blocks 0 and 2 of notification A in both
orders, with the first at 2 ms and the second at 3 ms. At 4,003 ms it checks
for a real request for missing block 1. The driver never sends a repair
without observing that request. A failed prerequisite earns no credit for
the later transition.

Profile `unprotected-app-observe-repair/2` echoes the missing-block
request's actual token on every solicited repair. Notifications retain
the registration token. The unprotected service check accepts a reused
or independent repair token of one to eight bytes. It does not grade
token generation. A classic follow-up must use a token distinct from
both, so a delayed repair cannot be mistaken for its response. Replay
`/1` records with their original driver. That profile required reuse of
the registration token and could reject a valid independent request
before testing the transition.

Notification B has a new Observe sequence and ETag. The table counts distinct
cases. Run the 102 cases once in the specified order and once in reverse for
204 trials per image. Keep the four rows separate.

| B representation | Arrival in ms | Repair of A | Cases |
| --- | --- | --- | ---: |
| Short plain | 4,004 or 5,003 | Omit or return one tick after B | 16 |
| Short plain control | 4,005 | Complete and read A at 4,004 | 2 |
| Same 48 bytes with Size2, plain or a single Block2 or Q-Block2 | 4,004 or 5,003 | Omit or return one tick after B | 48 |
| Two 16-byte Block2 payloads | 4,004, 5,002 or 5,003 | Omit, return during assembly or return one tick after completion | 36 |

A expires at 5,002 ms. The single-message cases at 5,003 include a poll
at expiry. Two-block cases deliver the first block directly at the stated
time, without an intervening expiry poll. The origin requires a NON GET
for classic block 1 on a distinct token. It responds two ticks after
block 0 on that token. A missing or invalid request fails admission.
Withhold the final block and leave completion untested. The probe still
checks for unintended delivery and attempts a subsequent notification.

Except for the timely control, collect B at completion or one tick later.
Check the body, first arrival time, identifier, peer, token, format,
ETag, sequence, Max-Age and deadline. Read again immediately to detect
duplicates. Require the slot to be free after collection, delivery of
the subsequent notification C exactly once and successful cancellation.
A command receipt, external datagram or worker identity that cannot be
verified never earns a pass.

[RFC 7641 section 3.4](https://www.rfc-editor.org/rfc/rfc7641.html#section-3.4)
covers freshness. [RFC 9177 section 4.5](https://www.rfc-editor.org/rfc/rfc9177.html#section-4.5)
omits Observe from the missing-block request and response.
[RFC 9177 section 6](https://www.rfc-editor.org/rfc/rfc9177.html#section-6)
and [RFC 7252 section 5.3.2](https://www.rfc-editor.org/rfc/rfc7252.html#section-5.3.2)
describe how response tokens match requests.
[RFC 7959 section 2.6](https://www.rfc-editor.org/rfc/rfc7959.html#section-2.6)
describes Observe with classic Block2. The two block formats occur in
separate messages. The exact clock, token selection, format transitions
and one-slot behavior are suite service criteria. These trials give no
wall-time, asynchronous, protected, CON, native peer or whole-RFC grade.

## Renewing an observation with a missing block

Build the [full response client](#full-response-collection) from this
revision. Keep each run in a new directory. Retain the printed digest
separately with the library and fixture revisions, compiler, features
and image hash. From this directory run and replay the same schedule.

~~~sh
python -B q1_cancel.py NEW_DIRECTORY IMAGE --observe-renewal
python -B q1_cancel.py NEW_DIRECTORY IMAGE --observe-renewal --verify FINISH_SHA256
~~~

Profile `unprotected-app-observe-renewal/1` uses one receive slot and
a scripted IPv4 loopback origin. The caller uses NON GET, known Q-Block2
support and a deterministic token source. Each trial starts a new process.
Run the 40 combinations forward and then in reverse, for 80 trials per
image. The two application clock origins are 0 and 589,000 ms. They check
the same relative schedule on either side of the former fixture clock
limit. No wall-clock wait or endurance claim follows from the offsets.

| Offset in ms | Required event |
| ---: | --- |
| 0 and 2 | Register and read A, three 16-byte parts with Max-Age 1. |
| 7,020 and 11,020 | Omit part 0 or 1 of B and verify the request for exactly that part. |
| 11,502 | Re-register on the same token, or cancel locally and register on a new token distinct from both earlier requests. Release the partial body. |
| 11,503, 11,505 or 11,508 | Return the missing B part on its request token without Observe, before, during or after the new C response. Require the immediate read to stay pending. |
| 11,504, 11,506 and 11,507 | Send the three new parts. Require the complete body, first arrival time, peer, token, MID, code, content format, ETag, Max-Age and Observe sequence. |
| 11,510 | Read the next notification D, a single four-byte payload without a block option. |
| 15,512 | Poll again and check for duplicates or unexpected sends. |

Two additional controls omit the delayed repair. One delivers C and D
normally. The other returns B as an ordinary complete 2.05 response to
the renewed or replacement GET, without Observe. It must reach the
application exactly once. No D is sent in this control. A missing or
invalid prerequisite request fails the trial and leaves the dependent
response untested. Missing or inconsistent evidence cannot earn credit.

The caller also checks for pending reads between partial blocks and
immediately after each delivery. A synchronous registration, renewal or
cancellation refusal is a recorded failure. A missing receipt is incomplete.

When a repair and renewal share a token, a first non-Observe B block
can answer either request. A server MID or a clock offset cannot identify
which one. In the early-repair and declined-registration controls, keep
the observed deliveries and faults and return `INCONCLUSIVE` for this
ambiguity. Earlier failures and unexpected or misdirected sends still fail.
An inconclusive trial
earns no pass and the command returns exit status 3. The cancellation
and fresh registration control requires a distinct token.

[RFC 7641 section 3.1](https://www.rfc-editor.org/rfc/rfc7641.html#section-3.1)
and [section 3.3.1](https://www.rfc-editor.org/rfc/rfc7641.html#section-3.3.1)
cover registration and re-registration. The fixed renewal time is a
controlled sample after A expires. This profile does not test random
backoff. [RFC 9177 sections 4.5 and 6](https://www.rfc-editor.org/rfc/rfc9177.html#section-4.5)
cover missing Observe payloads and token matching. Slot occupancy, exact
commands and application delivery are service criteria. The driver records
the next wake-up without grading its value. These checks do not qualify
protected traffic, CON, asynchronous clients or a complete implementation.

## Ordinary responses to a missing-block request

Use the [full response build](#full-response-collection) in a fresh
directory per image. Retain the printed seal outside it with the exact
source, compiler, features and executable identity.

~~~sh
python -B q1_cancel.py NEW_DIRECTORY IMAGE --observe-replies
python -B q1_cancel.py NEW_DIRECTORY IMAGE --observe-replies --verify FINISH_SHA256
~~~

Profile `unprotected-app-observe-repair-replies/1` checks an unprotected
NON client against the loopback origin. After delivering notification A,
the origin omits block 0 or 1 of B. Require the client's matching Q-Block2
request before proceeding. Run the two gaps and five conditions forward
and in reverse, for 20 trials per image. C and D use the registration token.

| Response after the request | Required application behavior |
| --- | --- |
| No reply | Stay pending, then deliver C and D. |
| Requested part of B with Q-Block2 | Collect B once, then C and D. |
| Plain 2.05 on the repair token | Stay pending, then deliver C and D. |
| Plain 4.04 on the repair token | Stay pending, then deliver C and D. |
| 4.04 on the registration token | Deliver the error once, end the relationship and ignore C and D. |

The last three conditions need distinguishable tokens. When the tokens
coincide, withhold the response and retain the trial as inconclusive with
no credit. A failed prerequisite still fails. Check application reads
between parts and after collection. Require successful cancellation only
for a live registration. After termination, allow silence or one matching
empty Reset per late notification. The driver records slot counts and wake
times without scoring them.

[RFC 7641 section 3.2](https://www.rfc-editor.org/rfc/rfc7641.html#section-3.2)
describes terminal notifications. [RFC 9177 section 4.5](https://www.rfc-editor.org/rfc/rfc9177.html#section-4.5)
covers missing payloads and [section 6](https://www.rfc-editor.org/rfc/rfc9177.html#section-6)
covers tokens. The specific application delivery and cancellation rules
are suite service criteria. These results do not cover automatic recovery
timing, protected traffic, CON or asynchronous clients.
