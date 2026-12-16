# No-Response on unicast GET

[The policy](response_rules.py) selects unprotected IPv4 UDP on the
loopback interface, the [five sealed server images](FRESH-HOST.md) and
an independent reference client. There is no Coaptic endpoint in four
of the five server columns. This is a delivery test of each application
and its server stack. It cannot establish whether a particular stack
implements the option.

## Frozen decisions

- Run two passes with a new process for each server in each pass.
  Reverse the server order and the eight mask values on the second
  pass. For each of four combinations of path and message type, start
  and end with a control that omits the option. Retain all 400
  observations, including 80 controls. Every send has its own socket,
  message ID and token. Do not retry a missing reply.
- Use GET /test for 2.05 with the 13 bytes of `qualification` and
  GET /missing for 4.04. Exercise CON and NON. Record the actual
  class and mask bit for every matched reply separately from the
  expected one. A different code is a fixture failure. The selected
  resources cannot induce a known 5.xx. Leave that class open.
- Encode option 258 as empty for zero and as a single byte for 2, 8,
  10, 16, 18, 24 and 26. This deliberately includes the default as an
  explicit input. Normal senders should usually omit it under
  [RFC 7252 §5.4.4](https://www.rfc-editor.org/rfc/rfc7252.html#section-5.4.4).
  [RFC 7967 §2.2](https://www.rfc-editor.org/rfc/rfc7967.html#section-2.2)
  discourages conventional GET for this application. Neither probe
  qualifies a native client.
- [RFC 7967 §§1–2.1](https://www.rfc-editor.org/rfc/rfc7967.html#section-1)
  allows a normal reply even to a masked class. A delivery pass means
  the expected reply was observed. An Empty ACK can confirm a CON
  acknowledgement only. An ACK to NON fails. Silence always stays
  partial. Both suppression and loss can produce it.
- [RFC 7252 §§4.2–4.3](https://www.rfc-editor.org/rfc/rfc7252.html#section-4.2)
  and [§5.2](https://www.rfc-editor.org/rfc/rfc7252.html#section-5.2)
  apply to acknowledgement, message ID and separate response checks.
  Accept separate responses in either order with the matching Empty
  ACK to CON. Check matching tokens and respond to matching CON replies.
  Require text/plain, application/octet-stream or an absent format for
  /test. Unexpected metadata and incomplete fragments stay partial.
  Retain errors even when other packets require review.
- Wait up to two seconds for the first datagram, then 120 ms from
  the first arrival. Record up to four packets, then drain up to
  four more per socket before rechecking ownership. A delayed wake-up
  cannot extend the passing interval. A late arrival keeps an otherwise
  successful exchange partial. Missing baseline or recovery evidence
  also keeps dependent passes partial. No claim about later traffic,
  maximum latency, retransmission or congestion behavior.
- Cap the measurement at 900 seconds and raw evidence at 8 MiB. The
  plan binds observer source, schedule, seed, server images and policy
  before the first request. Use the exact plan and record bytes for
  replay. Preserve any interrupted attempt in a separate folder.

## Run and verify

From a clean suite revision use the environment from the five-image
build and a new private output directory. The acquisition verifies the
original build before and after the run. Keep the printed SHA-256
separately. A successful replay verifies observations and can include
failed or unresolved exchanges.

```powershell
& $py -B response_capture.py $folder --stage $clean
& $py -B response_capture.py $folder --verify $recordHash
```

## Scope and other tests

The pinned CoAP#4 descriptions in [the Plugtest corpus](../../tests/plugtest/td-coap4)
contain no explicit No-Response requirement. A GET control overlaps their
method and message types only. Keep this campaign outside Plugtest totals.

[The interop cases](../../tools/interop/run.py) exercise a different
contract on Coaptic. A masked NON POST has a counter readback. The
4.xx and 5.xx examples use separate unmasked controls. In those cases
the fixture specifically requires silence. A reply alone cannot
establish an RFC 7967 violation. Silent error probes do not prove that
the masked operation reached its handler. The current host unit tests
and upload profiles are separate application and protocol evidence.

Match client listening and token reuse, writing and reading back state,
5.xx responses, cache and reverse proxy behavior, group policy,
OSCORE Inner processing and Outer handling independently. No unicast
GET result closes those cells. See [RFC 8613 §4.1.3.6](https://www.rfc-editor.org/rfc/rfc8613.html#section-4.1.3.6)
and [RFC 10020 §3.1.2](https://www.rfc-editor.org/rfc/rfc10020.html#section-3.1.2).

## Observed on the sealed images

All 80 controls and all 160 probes that still requested the expected
class returned the selected response. For the 160 remaining probes,
the optional class arrived 48 times. There were also 56 Empty ACKs
without a response and 56 silent intervals. The two orders agreed.
No late traffic was observed. Of 288 returned responses, 144 were
piggybacked, 120 were NON and 24 were separate CON replies to NON.
Those 24 have an acknowledgement from the reference client.

| Server | Expected class masked | Returned reply | Empty ACK only | Silent interval |
|---|---:|---:|---:|---:|
| Coaptic 0.0.10 | 32 | 0 | 16 | 16 |
| libcoap 4.3.5 | 32 | 0 | 16 | 16 |
| plgd/go-coap 3.6.0 | 32 | 0 | 16 | 16 |
| coap-rs 0.29.0 | 32 | 32 | 0 | 0 |
| aiocoap 0.4.16 | 32 | 16 | 8 | 8 |

The 16 optional aiocoap replies all carried 4.04. The other 16
aiocoap requests in this table targeted /test. These observations
describe responses at two resources. They cannot isolate route,
application or library behavior. A count of delivered replies would
favor always responding even where silence is desired. No server wins
this comparison.

Use `--response DIRECTORY` in [the combined report](EXISTING.md#inspect-the-combined-record).
The observer is `f1f1bc8d7ff65b823009ced7b2e831a69dd7c9e4`.
The raw record SHA-256 is
`3103fcc24838789d38c871c97f2df1830a99b7c8af277b3721fb63be781b54d0`.
The plan SHA-256 is
`d72697009741b140ad05c053e7f7605413322fbd2e3c2fb1f2ada75246436b56`.
Replay checks the schedule by position, server owner, socket identities,
unique request bytes, counters and actual reply classes. The report
keeps payloads, options, observation clocks and drain times. Source
ports, process identities and diagnostics stay in private receipts.

The [overlap check](response_evidence.py) retains three cases at positions
77, 78 and 87 in each earlier process capture. Their coverage positions
are 109, 110 and 123. Match by case name, then check the original readback
or visible code. These six summaries keep their original status. The
current packet assessment remains partial. The host records include 159
named executions, with 31 distinct test names across six feature profiles.
The selection covers every owner or test name containing `no_response`,
including all three upload targets. The driver independently reconciles
the named listing with execution per target. This search does not cover
all indirect tests. The separate suppression reservation test inspects
Observe bookkeeping without sending option 258.
