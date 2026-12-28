# Whole FETCH and Q-Block2 repair

Use this diagnostic to check an App server's handling of one unfragmented
FETCH request, a retained representation and later Q-Block2 requests.
Run it against each compatible, independently built image. The test
requires prior knowledge of Q-Block support. It runs over unprotected
IPv4 loopback using an injected clock. A result applies only to this
server profile. It gives no client, discovery, security, device or
performance credit.

## Run and replay

Use a clean suite checkout with a compatible clean product checkout at
`coaptic-benchmark-source` in the repository root. Build the
[fixture](../peers/coaptic-udp/examples/q2-fetch.rs) from the suite root.

```sh
cargo build --locked --manifest-path cross-library/Cargo.toml -p coaptic-udp --example q2-fetch
```

Keep each executable from the target's `debug/examples` directory and its
build receipt outside the checkout. Retain both source revisions and
trees, the lockfile and fixture hashes, toolchain, options, compiler output
and binary hashes. Confirm the measured library and example were rebuilt
for the selected sources before changing revisions. Keep incompatible builds
open. The driver binds the bytes of the receipt and image to the campaign.
The caller must establish their provenance separately.

From `cross-library/benchmark`, use the [replay environment](README.md)
with Python 3.11 or newer and psutil. Give each run a new private directory
under an existing parent. Hold the printed SHA-256 digest separately from
the samples. Use the same checkout to replay. The base
profile now binds the image digest inside each sample as well as in the
plan. Replay earlier captures with their original suite revision.

```sh
python -B -m unittest test_q2_fetch
python -B q2_fetch.py capture "$NEW_DIRECTORY" --image "$IMAGE" --receipt "$BUILD_RECORD"
python -B q2_fetch.py verify "$NEW_DIRECTORY" --image "$IMAGE" --receipt "$BUILD_RECORD" --seal "$SAVED_DIGEST"
```

For the separate repair-list run, use a different directory and seal.
Pass `--repairs` on both commands. Verification rejects a different profile
even when the same server image handled both campaigns.

```sh
python -B q2_fetch.py capture "$LIST_DIRECTORY" --repairs --image "$IMAGE" --receipt "$BUILD_RECORD"
python -B q2_fetch.py verify "$LIST_DIRECTORY" --repairs --image "$IMAGE" --receipt "$BUILD_RECORD" --seal "$LIST_DIGEST"
```

Capture success means the records were written. Verification checks the
whole inventory and writes JSON to stdout. Each result gives the trial
index, case, mode, CON flag, order, sample digest, verdict and differences
by injected millisecond. Index 3 refers to `003.json`. Exit 0 means every
service check passed. Exit 1 with a complete JSON report means at least
one service check failed. A missing seal, capture error, invalid evidence
or interrupted run gives no pass credit. Keep partial records separate.
The driver checks both socket and fixture observations, process identity,
stimuli, source hashes and image bytes. Source text normalizes CRLF to LF.
Both process observations must identify the same worker, creation time and
UDP port using integer fields. A datagram observed on the other bound
socket is a service failure. A noninteger destination, an unbound port or
a packet over the 1,472-byte capture limit invalidates the evidence.
For a scheduled dispatch the recorded handler read must precede the
response it produces. A separate empty ACK may come first. Reordered
evidence cannot establish a pass. Step intervals must follow serial order.
Replaying the same steps with translated timestamps or renumbered sockets
invalidates the campaign. Clock samples are evidence checks only. Replay older captures with the suite
source recorded in their plans.
Keep logs, receipts and raw packets private.

## Scope of the checks

The base profile runs 13 cases with immediate and deferred replies and CON and
NON requests, then repeats them in reverse order with a shifted clock.
Each of the 104 trials starts a fresh process. The fixture has one
12,288-byte transmit body slot, one deferred row, a 1,472-byte datagram
limit and a host worker stack of 8 MiB. The driver receives all datagrams
and deliberately withholds or issues a Continue. The clock and deterministic
test entropy are unsuitable for production.

* The [FETCH selector](https://www.rfc-editor.org/rfc/rfc8132.html#section-2)
  uses Content-Format 60 and a CBOR byte string. For the fixed representation,
  require the exact 11,264 bytes in 22 blocks, grouped 10, 10 and 2.
  Check every block's ETag, Content-Format, Size2, position, token, type,
  message ID and destination. Require one handler read for that selection.
* [RFC 9177 section 4.4](https://www.rfc-editor.org/rfc/rfc9177.html#section-4.4)
  describes continuation and missing-block requests. Check an explicit
  NUM 10 Continue, lost Continue, one repair and three successive repairs.
  Continued sets use the original token. A single repair uses its own token.
  Two cases omit the request ETag throughout. The others exercise selector
  retention with a request validator that differs from the response ETag.
* The [pacing checks](https://www.rfc-editor.org/rfc/rfc9177.html#section-7.2)
  expect this deterministic fixture's 2,625 ms interval after a set or
  successful repair. At one millisecond before a deadline, submit either
  an idle poll or a repair with changed query bytes, ETag, format or a
  number just past the last block. Require the refusal to preserve the
  pending deadline and the complete original response. Check the earliest
  active timer, including duplicate retention after CON requests.
* The six-byte ETag, path, format, header and payload marker cost 21 bytes
  in this profile's stored selection. The deferred key has 512 bytes.
  The immediate key can use 1,024 spare bytes less a two-byte length.
  Probe one byte over the resulting 491 and 1,001 byte payload limits,
  then admit an exact fit. Verify release after the immediate tail or
  12,000 ms from deferred admission. A second source port with the same
  token makes a separate request and must receive no retained bytes.

These are service expectations. In particular, the exact timer restart,
early repair probes, requested error codes, and CON requests followed by
an empty ACK and separate NON payloads are implementation diagnostics.
[RFC 9177 section 3](https://www.rfc-editor.org/rfc/rfc9177.html#section-3)
discusses constraints on mixing message types. The fixture returns 4.00
itself when no deferred handle is available. Attribute that outcome to
the adapter. A polling error with no response is recorded independently
of whether the original transfer later completes. Inspect each discrepancy
before drawing a protocol conclusion.

## Repair lists

The separate profile runs ten cases, each with and without a request ETag,
across both reply modes, both message types and both orders. Each of the
160 trials starts a fresh process. The initial FETCH requests the complete
body. At 40 ms from admission the driver sends another FETCH on the same
socket with a new token and one or more Q-Block2 options.

| Block numbers in the second request | Expected service response |
| --- | --- |
| 0, 9 or 21 individually | Only that block, including block zero |
| 0 and 3 | Both requested blocks in order |
| 3 with M set, then 5 | Blocks 3 through 9 once each |
| 0 and 22, or 3, 12 and 22 | One 4.00 and no partial reply |
| 30 with M set | One 4.00 for a Continue beyond the representation |
| 3 twice, or 5 followed by 3 | One 4.00 for each invalid list |

All other M bits in the second request are clear. A successful repair uses
the second token and restarts the 2,625 ms wait. Refusal must preserve the
existing deadline. In both cases check the entire original representation
on the original token and require a single handler invocation. The last
block is 21. An early request for that block still has to leave the
scheduled original tail intact.

[RFC 9177 section 4.4](https://www.rfc-editor.org/rfc/rfc9177.html#section-4.4)
requires increasing, distinct block numbers from clients and a single copy
of each overlapping block from servers. It recommends 4.00 for duplicate
or decreasing numbers. The two malformed lists deliberately exercise that
recommendation. The precise treatment of out-of-range selections, response
order, early timing, optional validator and timer restart are service checks.
Inspect the transaction before assigning any interoperability finding.

## Local send interruptions

Use `--interrupt` or `--retry` on both capture and verify. Each option selects a
separate NON profile with its own private folder, manifest and seal. The base
and `--repairs` profiles remain separate. Build the fixture from the same
checkout as the driver. Earlier captures require their original checkout.

The fixture returns an I/O error **before** writing one 2.05 Content datagram
to the loopback socket. It disarms the fault first. The trace must show the
exact attempted block, recipient, bytes and error at the selected send. The
external socket must receive exactly the successful sends. A missing fault
or inconsistent capture invalidates the evidence. A complete capture with
a wrong repair, extra handler call, stale handle or retained slot records a
service failure. An eventual successful response cannot erase that failure.

| Option | Scenarios | Attempts including reverse order |
| --- | --- | ---: |
| `--interrupt` | Immediate and deferred. Stop after 3, 9, 13 or 19 accepted blocks. Request the unsent part of the affected set with a list, a tail selector or two disjoint lists. | 80 |
| `--retry` | Deferred. Stop after 3 or 9 accepted blocks. Keep the handle and repeat completion at 201 ms. Test retry alone, repair after retry, and repair both before and after retry. | 24 |

Each scenario runs with and without the request ETag. A one-block remainder
cannot be split into two nonempty lists. All offsets are relative to the first
request on the controlled clock. In the retry profile, the early repair is
at 101 ms and the later repair at 301 ms. Verify each independently. The
second completion must issue a fresh first set. Its subsequent sets must
complete the original 11,264-byte representation. Repeated content across
attempts is expected. Reused successful NON Message IDs are a failure.

The suite compares every block to an independently encoded response,
including ETag, Content-Format, Size2, Q-Block2, token and payload. It checks
the original application's read count, outgoing storage and pending handle.
The timer after the injected error is recorded. Polls at 12,000 and 12,001 ms
check cleanup. These are deterministic service requirements. RFC 9177
[section 4.4](https://www.rfc-editor.org/rfc/rfc9177.html#section-4.4)
describes Q-Block2 selection. The scripted client deliberately requests
repair early to probe server state. This does not evaluate the recommended
client wait before requesting missing NON payloads. Local I/O failure handling and the completion
API are suite scenarios. This profile gives no evidence of packet loss,
real-time pacing, power loss or hardware recovery.

## Deferred GET and FETCH during paced repair

Use the same server image, private receipt and setup as in
[Run and replay](#run-and-replay). The ownership profile uses one outgoing
body slot. Each process starts with a fresh socket and an empty slot.

~~~sh
python -B q2_fetch.py capture NEW_DIRECTORY --image IMAGE --receipt RECEIPT --ownership
python -B q2_fetch.py verify NEW_DIRECTORY --image IMAGE --receipt RECEIPT --ownership --seal FINISH_SHA256
~~~

Exercise each combination of GET or FETCH, a Confirmable or Non-confirmable
initial request, an interruption after 3 or 9 successful blocks and one
of three competing requests. Use either another repair of the same type,
a Confirmable Continue or a Non-confirmable Continue. Run all 24 cases
forward and backward for 48 trials. The initial request and the repair
use the same message type. Judge the competing request by its own type.

All offsets below are milliseconds from the original request on the
injected clock. The clock starts at 6 ms on the first pass and 235 ms
on the reverse pass. The fixture selects a 2,625 ms set interval.

| Offset | Service check |
| ---: | --- |
| 0 and 1 | Admit one deferred read. Fail one local content send after the scheduled count. Preserve the handle. |
| 100 | Request blocks 3, 11 and 20 under a fresh token. Send only block 3. |
| 101 and 2,726 | Reject retries of the original completion without sending or changing the repair deadline. |
| 110 | Return one 5.03 response on the competing token. A Confirmable refusal must echo the request MID in a piggybacked ACK. |
| 2,725 and 5,350 | Deliver blocks 11 and 20 on the repair token. Check silence one tick before each set. |
| 5,352 through 10,602 | Retry the original handle. Check all 22 blocks on the original token across three sets. |
| 12,000 | Release the body. An exact duplicate of the initial Confirmable request still gets an empty ACK without a second dispatch. |
| 12,001 and 12,002 | Reuse the original token with a new MID. Check a new admission and its first ten blocks. |

An accepted Confirmable request gets an empty ACK before the separate
response in this profile. The error injected at the transport boundary
must appear in the fixture log and the interrupted send must be absent
on the receiving socket. No fixed timer is required immediately after
that error. Check the timers again from the first repair request onward.

See [RFC 9177 section 4.4](https://datatracker.ietf.org/doc/html/rfc9177#section-4.4)
for block selection and [RFC 7252 section 4.5](https://www.rfc-editor.org/rfc/rfc7252.html#section-4.5)
for duplicate handling. The exact retry, refusal, pacing and slot behavior
are local service requirements. A complete trial with any missed requirement
fails even if the original body eventually arrives. The API marker shows a
completion error without identifying its internal cause. This synchronous,
unprotected test provides no asynchronous, OSCORE or cancellation coverage.

The ownership profile reports each error as the clock tick, the list of
failed checks and the zero-based step index. Steps 16 and 17 share an
expiry tick on Confirmable trials. The first polls for expiry and the
second sends the duplicate.
