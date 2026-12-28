# coaptic-plugtest

Workspace test crate. Not published. The `coaptic` library stays `no_std`; OSCORE is enabled by default. This harness disables default features and explicitly selects plaintext unless its OSCORE mode is requested.

```bash
cargo test -p coaptic-plugtest
cargo test -p coaptic-plugtest --features dtls
cargo run -p coaptic-plugtest --bin dogfood
cargo run -p coaptic-plugtest --features oscore --bin dogfood -- --oscore
cargo run -p coaptic-plugtest --bin dogfood -- --iterations 2 --compare crates/coaptic-plugtest/baselines/dogfood.json
cargo run -p coaptic-plugtest --features oscore --bin dogfood -- --oscore --iterations 2 --compare crates/coaptic-plugtest/baselines/dogfood-oscore.json
```

### Directional test receipts

Set `COAPTIC_OBSERVE_CAPTURE_DIR` to a fresh directory for each run. The default
integration groups write `census/{CORE,BLOCK,LINK,OBS,DTLS}.json` there. DTLS
requires its feature. The expanded LINK capture mode uses a separate schedule.
The focused CORE_01 repeat does not add another position.

On GitHub Actions, each `plugtest-census/20` receipt includes the prepared
suite and library commits, workflow run ID and attempt. Captures require
`COAPTIC_PREPARED_CAPTURE_SUITE` and `COAPTIC_PREPARED_CAPTURE_CORE` from
the workflow inputs. Missing or malformed IDs stop the write.
Local runs outside Actions emit `plugtest-census/19` without this identity.
See the [archive reader](../../cross-library/benchmark/README.md#reconcile-the-hosted-plugtest-schedule)
for the two verification modes.

Each receipt lists the group and one row per scenario,
client and server. The default schedule with DTLS has 59 scenarios and three
directions, for 177 positions. The harness checks the full roster before writing
and retains failed groups. Only `PASS` represents a successful harness grade.
`FAIL`, `UNEXPECTED_SKIP` and `EMPTY_CAPTURE` fail the group. `SKIP` records a
known fixture gap and grants no credit. A missing file or row leaves a gap.

`WRONG_TOKEN_LENGTH` also fails the group. It means the captured request
did not exercise the selected [CoAP#4 case](../../tests/plugtest/td-coap4/base.yml).
CORE_10 and CORE_11 require one through eight bytes. CORE_12 requires zero.
The request hint alone cannot establish this. Check the client and adapter
before drawing a conclusion about the server. Both empty and nonempty tokens
are valid in [RFC 7252 Section 5.3.1](https://www.rfc-editor.org/rfc/rfc7252.html#section-5.3.1).
Older CORE_10 and CORE_12 passes without packet evidence leave the token length
unverified.

The census receipt omits packets and diagnostics. Keep the enclosing archive and its
source identity together. Use separate wire evidence for independent replay.
A group result alone cannot assign individual grades.

### Empty-token server controls

Run `cargo test --locked -p coaptic-plugtest --test interop token_server_controls`
for four additional unprotected IPv4 loopback exchanges. Stock coap 0.28.1
requests /test from each server, once with four token bytes (CORE_10) and
once with an empty token (CORE_12). Require the two actual datagrams,
matching message ID and token, ACK 2.05, text/plain and delivery of the
fixture body. The stock self-pair shares its SDK and serves as a control.
These trials do not change the 177 scheduled positions or give another
client credit for generating the request.

The pinned Coaptic App adapter uses the default token generator.
`cargo test --locked -p coaptic-plugtest --lib token_fixture_app_binding -- --nocapture`
checks whether that App profile can bind explicit lengths zero and eight,
without sending. A binding refusal describes capability. It cannot grade a
server or diagnose a protocol violation.

With `COAPTIC_OBSERVE_CAPTURE_DIR` set, `token-controls.json` sits outside
the census. It contains only role and test identifiers, fixed verdicts,
the hosted identity when applicable and allowlisted direct CoAP frames.
Unexpected traffic cannot be exported as a successful control. See the
[offline reader](../../cross-library/benchmark/README.md#inspect-empty-token-server-controls).

Timed mixed-stack dogfood (coap-rs client → coaptic server and the swap): GET/PUT/POST, Observe register/deregister, Block2/Block1. The run fails if mixed-stack `observe_register` / `observe_cancel` or Block assemble stay cold — not only `--compare`. A third leg is coaptic↔coaptic Observe **notify collect** (`App::notify` → client `take_response`) so `observe_notify` is not left cold — coap-rs is a register/deregister stub. `--oscore` (feature `oscore`) adds a coaptic↔coaptic OSCORE GET/PUT/POST loop plus Observe register/notify collect and Inner Block-wise (Block2 GET /large, Block1 PUT /large-update) with mirrored caller-owned `SecurityContext`s; the run fails if protect/unprotect, protected notify, or protected Block stays cold, or a token-matching plain 2.xx / plaintext notify completes a Call. The `coap` 0.28 peer has no OSCORE API. Default is 50 iterations; short CI smoke: `--iterations 2` and `--oscore --iterations 2`. Prints wall min/mean/p50/p99/max, Engine occupancy, `app.metrics()`, and a **coverage** section (mixed vs still coaptic-only).

**Covered (coap-rs, both directions):** GET/PUT/POST `/test`, Observe register/deregister `/obs`, Block2 GET `/large`, Block1 PUT `/large-update`.

**Still coaptic-only:** Observe notify collect; OSCORE (`--oscore`). **Not covered by dogfood:** DTLS, coap-rs OSCORE, full ETSI plugtest matrix. Separate [process tests](../../tools/interop/README.md) exercise PSK DTLS with independent Rust and C stacks.

`--json PATH` writes schema `coaptic-dogfood/1` (Metrics + series timings). `--compare PATH` diffs this run against that file: **fail** if path-proving counters drop (`observe_notify`, `block1_assemble`, `block2_assemble`, mixed-pair `sum(block1_assemble)` / `sum(block2_assemble)`, …) or error counters rise; **print** wall-timing deltas (host/load specific, not a fail). Pair-local Block assemble of 0 on one mixed direction is expected (server Block1 vs client Block2); the cross-pair sums are the name-independent floor so a silent swap cannot hide a cold assemble type. `progress` stays informational. CI compares the `--iterations 2` smokes to [`baselines/dogfood.json`](baselines/dogfood.json) and [`baselines/dogfood-oscore.json`](baselines/dogfood-oscore.json) (a lock, not a perf SLA). Refresh those files with the same flags after an intentional Metrics change:

```bash
cargo run -p coaptic-plugtest --bin dogfood -- --iterations 2 --json crates/coaptic-plugtest/baselines/dogfood.json
cargo run -p coaptic-plugtest --features oscore --bin dogfood -- --oscore --iterations 2 --json crates/coaptic-plugtest/baselines/dogfood-oscore.json
```

This crate is the **App SUT**. The in-crate `cargo test --test plugtest` harness is Engine↔Engine only (no sockets).

- [`Peer`](src/peer.rs) — start/stop server, client request, local UDP addr. Backends: `coaptic`, `coap-rs`. Add a library by implementing the trait.
- Pcap writer + golden JSON grader (`expectations/catalog.json`). CORE goldens assert type, token echo, and CON↔ACK MID, and omit `allow_extra`. OBS / BLOCK / LINK / DTLS keep `allow_extra` (notifications, block trains, mixed-peer extras). Ports / time are wildcards.
- DTLS: feature `dtls` uses webrtc-dtls 0.12 via explicit transport adapters as a **harness** `DatagramIo` adapter. The library has no DTLS dependency. Mixed pairs (`coap-rs→coaptic`, `coaptic→coap-rs`, `coaptic→coaptic`) run handshake + GET `/secure` with coaptic as SUT.
- The inventory lists 29 `TD_6LoWPAN_*` transport scenarios separately.
  They remain unimplemented and receive no credit in the CoAP schedule.

### Qualification boundary

The default DTLS-enabled group schedule has 177 positions. The
[archive reader](../../cross-library/benchmark/plugtest_census.py) permits
a skip in exactly 16. Each position still needs a receipt. The table shows
which positions require execution. Read the actual grade from the receipt.

| Group | Coaptic → Coaptic | Coaptic → coap-rs | coap-rs → Coaptic |
| --- | --- | --- | --- |
| CORE, BLOCK and LINK | All 39 | All 39 | All 39 |
| OBS | All 13 | OBS_01 and OBS_04 through OBS_14 | All 13 |
| DTLS | DTLS_01 and DTLS_03 | DTLS_01 and DTLS_03 | DTLS_01 and DTLS_03 |

OBS_02 still needs stock NON notifications. With coap-rs
as client, OBS_06 checks the response after a restart and OBS_11 checks
application delivery after ACK loss. A failed check in any of these
mixed directions must stay visible. The focused tests below have their own
peer selections.

The 15 DTLS skips cover all three directions of DTLS_02 (literal alert
mismatch) and
all directions of DTLS_04–07 (RFC 7250 raw public keys). X.509 runs and
shared-provider controls carry no credit for these positions.

CORE separate responses, loss and retransmission, BLOCK trains, and DTLS_01
cipher offer, selection, and Finished are graded from the capture. The Engine
tests, dogfood and process tests retain their separate, narrower coverage. See
[#199](https://github.com/jeffglousher/coaptic/issues/199).
The DTLS grader requires captured decrypted responses for success and visible
plaintext fatal alerts for its alert expectation. It does not interpret encrypted
alerts or reassemble fragmented handshakes; unavailable evidence fails grading.

## Direct UDP matrix

The separate `td_coap_direct` test runs the 24 CORE, 6 BLOCK and 9 historical
LINK cases with each client against each server. The four ordered pairs
include coap-rs talking to itself. One order gives 156 positions. Of these,
117 overlap the default schedule. The coap-rs self-pair also overlaps the
four focused conditional cases and nine historical LINK controls. Count each
position once per profile. Keep repetitions and typed LINK separate.

After [preparing the pinned library](../../README.md#run), set
`PRIVATE_ROOT` to an existing private directory outside the checkout.
Use fresh subdirectories. Leave the alternate LINK settings unset.
Run both orders even if one reports failures.

```sh
: "${PRIVATE_ROOT:?choose an existing private directory}"
status=0
for order in forward reverse
do
  COAPTIC_DIRECT_ORDER="$order" COAPTIC_DIRECT_CAPTURE_DIR="$PRIVATE_ROOT/$order" \
    cargo test --locked -p coaptic-plugtest --features dtls,oscore --test interop \
      td_coap_direct -- --ignored --exact --test-threads=1 || status=1
done
test "$status" -eq 0
```

Each order writes one PCAP per position and a private `results.json`
(`direct-matrix/3`) with the direction, verdict, suppressed packet index
and upload handler inputs. Keep the process exit, source pins, prepared
locks, binary digest and file hashes with each run. A nonzero exit can
accompany a complete failing matrix. Missing or repeated positions, absent
captures and conflicting orders require investigation. Never publish these
raw files. The optional run leaves the hosted 177-position census unchanged.

The default and direct matrices grade the 2,000-byte transfer. With a
1,024-byte block, the first retrieval is already final. A successful
transfer alone leaves the intermediate retrieval in BLOCK_02 and BLOCK_05
unverified. To exercise the extra step, repeat both commands with
`td_coap_retrievals` and new capture directories. This separate profile
runs just those two cases across four pairs. The response is 3,000 bytes
and the BLOCK_05 upload remains 2,000 bytes. A pass requires an intermediate
retrieval with M=1 on its response before the final exchange. Compare
the profiles separately. Keep the eight additional runs per order out of
the 156-position count. Discovery handlers share suite filtering logic.

- CORE_15 and CORE_16 suppress one request on the selected transport tap.
  Require a drop at index zero, a later byte-identical retry on the same
  socket pair and the complete reply sequence. A duplicated log entry alone
  cannot establish a drop. The coap-rs listener supplies the initial empty
  ACK for separate responses. Its CORE_31 client uses a raw ping adapter.
- BLOCK_01, BLOCK_02 and BLOCK_06 require one complete, ordered GET and
  piggybacked response per slice on the same socket pair. Verify each
  request, token, Message ID, negotiated size, text format and payload
  against the 2,000-byte fixture. Late negotiation can reduce the block
  size at the first follow-up if its number preserves the byte offset.
  The client must also deliver the full body.
- BLOCK_03–05 compare the full 2,000-byte request with the server handler
  input. On this direct CON profile, check each request and piggybacked
  reply in sequence, including the negotiated size, Continue code and M bit,
  and exact payload slices. For BLOCK_05 an empty later POST may reach the
  handler to retrieve a response block. The handler visits must follow the
  witnessed retrievals in order. A cached response can avoid another visit.
- [BLOCK_05](../../tests/plugtest/td-coap4/block.yml#L274) asks for the same
  options during response retrieval apart from the block options. The
  literal check includes any Size1 on the final upload. Record a difference
  as a fixture mismatch. [RFC 7959 section 4](https://www.rfc-editor.org/rfc/rfc7959.html#section-4)
  describes Size1 as elective and describes its use with Block1.
  [Section 2.7](https://www.rfc-editor.org/rfc/rfc7959.html#section-2.7)
  specifies sequential response retrieval. This profile makes no general
  protocol, performance or security claim.


## Historical LINK profile

All nine LINK TDs compare complete assembled discovery results
against explicit expected membership, including exclusion of nonmatching links,
and require Content-Format 40. They run in both mixed peer directions and the
Coaptic self-pair. Refusal tests cover missing, extra, duplicate and truncated
links and missing/incorrect Content-Format. This fixture comparison is not a
general-purpose RFC 6690 parser qualification. LINK_04 includes the specified
empty `rt` group and proves its exclusion from Type2 results. LINK_03 includes
that group in `rt=*` results while excluding absent attributes. LINK_09 checks
both child links, content format, selection from received links, and the exact
final sub-resource response; malformed/partial/extra/duplicate child sets fail.

## Separate typed LINK profile

The offline comparison keeps the original directory, queries, matcher and golden
file available. Separate test processes run the same binary on the historical
profile, a typed fixture, then five typed size controls without Block2. Each
profile includes both mixed directions and both self-pairs. Both servers share
the application filter. No verdict qualifies a native Link Format parser.

The typed directory uses lowercase relation names under RFC 6690 §2. LINK_04
uses a nonmatching fourth type `other`. LINK_05 uses `if=if*`. These are
adaptations. Query values are predetermined. Live type extraction, UI display,
default-port support and literal equivalence stay open. The `/test` size of
123 is a synthetic estimate. The `/large` representation is 2000 bytes.
The historical matcher also treats `sz=12` as a substring of `sz=123` and
fails to match `sz=12*`. Preserve those outcomes as fixture failures.

## DTLS

The legacy coap-rs DTLS feature is disabled. Test-only bridges use its public
transport traits with webrtc-dtls 0.12, keeping CoAP behavior independent while
retiring the old ring/webpki chain. Dedicated tests qualify mutual X.509 GET in
the two mixed directions and Coaptic self-pair, and require a certificate-verifier
error for unrelated trust roots on either endpoint. They do not upgrade skipped
RPK TDs to passes; independent DTLS-backend coverage remains libcoap/OpenSSL.

### Literal confirmable Observe qualification

`cargo test --locked -p coaptic-plugtest --test interop confirmable_observe_notifications_reach_each_client_backend`
runs the original TD_COAP_OBS_01: CON registration for `/obs`, initial ACK
representation, then two complete CON notifications with matching empty ACKs.
The fixture requests CON explicitly through `App::notify_confirmable`; caller
time is not accelerated and ordinary adaptive `notify` remains unchanged.
Both clients collect the full expected bodies. The grader checks endpoint
roles, token/MID ownership, content format and increasing Observe values;
12 mutation cases per client reject incomplete or corrupted evidence.
Set `COAPTIC_OBSERVE_CAPTURE_DIR` to retain `obs-01-coaptic.pcap` and
`obs-01-coap-rs.pcap`. Duplicate client/server capture taps are deduplicated;
only the six prescribed unique datagrams are accepted.

This plaintext socket proof is separate from protected interoperability and
sustained-loss qualification. This focused test uses the Coaptic server.
The default group for OBS_01 also checks the coap-rs server response type and
Content-Format. See [#410](https://github.com/jeffglousher/coaptic/issues/410).

### Literal Observe client restart qualification

`cargo test --locked -p coaptic-plugtest --test interop observe_client_restart_resets_on_same_endpoint_and_recovers`
executes TD_COAP_OBS_06 with a Coaptic client and server. After two acknowledged
CON notifications, the client consumes its App and binds fresh protocol state
around the same UDP transport. The next CON is discarded and receives matching
RST. Three attempted updates during three one-second quiet intervals produce no
traffic or application delivery. Fresh registration on that same endpoint then
receives two complete CON notifications and acknowledges them.

Strict grading requires the fourteen-datagram registration/reset/recovery trace;
altered traces are refused. A separate live socket test sends wrong-peer
and wrong-MID resets and verifies the legitimate observation still delivers.
`COAPTIC_OBSERVE_CAPTURE_DIR` retains `obs-06-coaptic.pcap`. Quiet duration and
application non-delivery are runner assertions; the packet grader validates the
wire sequence. This is protocol-state restart on loopback, not physical reboot,
protected peer authentication, or sustained availability. The default group for
OBS_06 also runs the coap-rs client and the reverse direction.

With the stock coap-rs server, an independent publisher sends nine PUTs.
The server trace must include a matching reset, three subsequent PUTs with
one second of silence after each Changed response, and recovery on the
same socket with a new token. Use `Catalog::grade_stock_restart` to check
all 32 datagrams, including the publisher. A reset alone cannot earn a
pass if either registration or the notification metadata fails. The focused
`stock_server_restart_requires_reset_quiet_puts_and_recovery` control
checks the known failure signature separately from the scheduled grade. See [#416](https://github.com/jeffglousher/coaptic/issues/416).

### Same-owner Observe GET and cancellation

`cargo test --locked -p coaptic-plugtest --test interop same_owner_get_preserves_observation_and_explicit_cancel_stops_it`
executes literal TD_COAP_OBS_10 and TD_COAP_OBS_12 against Coaptic with both clients.
Each client retains its transport and endpoint. An unrelated GET uses a fresh
token without Observe and leaves the original subscription delivering complete
CON notifications. Coaptic uses `deregister_call`. The coap-rs client sends
the explicit GET through its retained SDK client because its convenience
termination command discards the response. Both use the original token and
request identity. The complete ACK must omit Observe.
Three attempted updates across three one-second quiet intervals then produce no
traffic or application delivery, followed by fresh same-endpoint registration.

The strict twelve-/fourteen-datagram oracles bind paths, endpoints, tokens, MIDs,
Observe values, content format and complete bodies. Sixteen trace mutations per
scenario must fail. Separate live checks refuse wrong-path/wrong-peer cancellation
before I/O, preserve the original observation, then cancel and recover.
Against the coap-rs server, both cases run. For OBS_12 the stock library
processes Observe=1 before the application serves the GET. The UDP listener
records the observer and a separate stock publisher. The suite compares
the 14 observer datagrams with the client capture and checks all eight
PUTs and replies. For stock replay use `Catalog::grade_stock_cancel` to
require the publisher evidence. After cancellation it waits one second after each of
three PUTs and checks for server traffic and application delivery. Each
gap must also span at least 950 ms on the capture clock. A fresh token
on the same socket must receive two more changes. A working cancellation
cannot erase a registration or representation failure.
`COAPTIC_OBSERVE_CAPTURE_DIR` retains each scenario's PCAP. These plaintext
loopback tests do not qualify authenticated ownership or sustained availability.
Tracking: [#419](https://github.com/jeffglousher/coaptic/issues/419).

### Observed resource mutation and read-back

`cargo test --locked -p coaptic-plugtest --test interop observed_resource_updates_are_delivered_and_read_back`
executes literal TD_COAP_OBS_09 with either Coaptic or coap-rs as client and
Coaptic as server. Two accepted local
updates select one of two fixed representations before sending the corresponding
CON notification. The GET handler and retransmission snapshot read that same
state; same-owner GETs confirm both changed representations while notifications
retain their original token, content format and increasing Observe sequence.

The fixture uses a bounded atomic selector under the existing serialized harness
lock and resets it for each server. The strict fourteen-datagram oracle checks
complete notification and read-back bodies and ownership. Twenty-two mutated
traces must fail, including extra queries and GET payloads at all three requests. Live tests refuse invalid paths/payloads without traffic or state
changes, recover with valid updates, and verify the next fixture starts clean.
For a coap-rs server the suite follows the alternate PUT stimulus in
[CoAP#4 OBS_09](../../tests/plugtest/td-coap4/block.yml) with a second client.
The application handles PUT and plain GET. Native observation handles
registration and notifications. The observation capture excludes the publisher.
A separately checked trace can demonstrate successful updates and read-backs
even when the registration or notification format fails the Plugtest.
It receives no pass credit. See [RFC 7641 section 4.2](https://www.rfc-editor.org/rfc/rfc7641#section-4.2)
for notification semantics.

The coap-rs adapter retains the same UDP client for ordinary read-back GETs,
with finite non-reused tokens. Wrong endpoints, paths, altered refresh
options, invalid Observe values, non-GET requests and exhausted token space
are refused before I/O. Valid read-back
and notification delivery recover without replacing the subscription. A fresh
registration recovers after token exhaustion. The wrapper notification queue is
bounded; this does not qualify the dependency runtime memory usage.
`COAPTIC_OBSERVE_CAPTURE_DIR` retains `obs-09-coaptic.pcap` and `obs-09-coap-rs.pcap`. This is volatile
in-memory resource state and plaintext loopback evidence, not durable effects,
authenticated ownership or hardware qualification.
Tracking: [#423](https://github.com/jeffglousher/coaptic/issues/423) and
[#473](https://github.com/jeffglousher/coaptic/issues/473).

### Observed resource deletion and format change

`observed_resource_terminal_errors_and_recovery` executes literal TD_COAP_OBS_07
and TD_COAP_OBS_08 with either client and a Coaptic server. The server persists local resource deletion
or a changed content format before terminating the observation. A separate GET
reads back 4.04 or the complete changed representation with format 42. The
original relation receives CON 4.04 or 4.06 with its original token and no Observe
option; the client acknowledges it. Three one-second attempted-update intervals
remain quiet, then restoring the fixture and fresh registration recover complete
CON delivery on the same client endpoint.

The strict sixteen-datagram grader binds request paths, endpoints, tokens, MIDs,
terminal options, complete read-back bodies, and recovery. Eighteen trace
mutations per scenario must fail. A focused adapter test checks invalid path/state,
occupied command refusal without replacement, valid recovery, fixture reset, and
unsupported-backend refusal. Synthetic publisher packets exercise only the
grader and receive no endpoint credit.

In the scheduled group a separate publisher sends DELETE or PUT with format
42 to the stock coap 0.28.1 server. The resource handler stores the state.
Only native Observe can send notifications or remove the relation. The
observer reads back the actual state and the publisher tries three more
changes, even after a missing terminal. A pass needs nine publisher exchanges,
including the seed and recovery updates, and the same sixteen observer
datagrams as the other directions. The self-pair must agree at both taps.
See [RFC 7641 section 4.2](https://www.rfc-editor.org/rfc/rfc7641.html#section-4.2).
The exact error codes and message types are Plugtest requirements.

Set `COAPTIC_OBSERVE_CAPTURE_DIR` for the [terminal replay](../../cross-library/benchmark/README.md#replay-observe-resource-removal).
This covers unprotected loopback and volatile resource state. Tracked in [#425](https://github.com/jeffglousher/coaptic/issues/425).

### Observe reset socket qualification

`cargo test --locked -p coaptic-plugtest --test observe_reset` checks RFC 7641
section 4.5 against the Coaptic App server and a scripted UDP client on loopback.
Wrong message-ID and wrong-endpoint resets must leave notifications working.
A matching reset must stop notifications for a 3.5-second observation window
(longer than the 3-second NON hold), while an ordinary GET and fresh registration
must still succeed. The exact server-side packet trace rejects missing resets,
wrong reset ownership, late notifications, and corrupted recovered payloads.
Registration and health exchanges must use the expected endpoint directions,
resource paths and complete fixture bodies; 23 trace mutations exercise refusal.
Set `COAPTIC_OBSERVE_CAPTURE_DIR` to retain `rfc7641-non-reset.pcap`.

This plaintext fixture qualifies message/endpoint matching, not authenticated
peer identity or protected interoperability. It is not TD_COAP_OBS_06: that TD
requires CON notifications, while this fixture exercises NON notifications.
The separate literal restart scenario above supplies the CON evidence; finite
silence is not sustained availability qualification. Tracking: [#402](https://github.com/jeffglousher/coaptic/issues/402),
[#199](https://github.com/jeffglousher/coaptic/issues/199), and
[#202](https://github.com/jeffglousher/coaptic/issues/202).

### Cloud admission and protected progress

`cargo test --locked -p coaptic-plugtest --features edhoc --test cloud_admission_progress -- --nocapture`
qualifies a finite caller-scheduled workload using public admission and OSCORE
APIs. `CloudAdmission<3,1,3,4>` holds two authenticated owners while one abandoned
reachable handshake fills its sole pending slot. Thirty-two repeated admission
datagrams produce six cached replies and 26 budget refusals without fresh
entropy or deadline renewal. Both existing owners complete a protected exchange
per round, each with the entire 192-byte request and 256-byte response checked.

The test refuses new admission before the original expiry and restores it at
expiry. A full active pool refuses a fourth owner; explicit release denies the
old route and permits replacement while surviving owners continue. Seventy
protected exchanges complete across the full scenario with exact bodies, tokens,
codes and options. One separate cross-owner packet must fail both endpoint routing
and authentication under the other owner's context; later valid traffic succeeds.
`COAPTIC_CLOUD_PROGRESS_REPORT` optionally writes the result;
CI retains it alongside the exact source/preparation identity.

The host fixture allocates and uses deterministic test entropy, synthetic
monotonic timestamps and installed trust. The library admission structure and
cryptographic buffers remain bounded.
This uses low-level OSCORE owners and an explicit round-robin caller schedule,
not expanded App capacity or scheduler-independent fairness. It does not qualify
sockets, physical devices, sustained availability or throughput. Tracking:
[#409](https://github.com/jeffglousher/coaptic/issues/409),
[#340](https://github.com/jeffglousher/coaptic/issues/340), and
[#202](https://github.com/jeffglousher/coaptic/issues/202).

### Literal lossy CON Observe qualification

`observe_con_and_ack_loss_preserve_nstart_and_recover` executes TD_COAP_OBS_11
with Coaptic peers. One transport discards one received CON notification; the
other discards one exact empty ACK. Each control is owned by its transport,
bound to the registered endpoint/token, and consumed once. ACK loss additionally
binds the MID of that owner's outgoing notification. Real UDP and real retry
timers produce recovery; no clock acceleration is used.

A competing notification attempt while each CON is outstanding is refused by
NSTART; it does not commit a new resource representation. The client receives
complete values, suppresses duplicate delivery after ACK loss,
and receives two fresh updates after recovery. The seventeen-datagram grader
uses the server tap only, preserving retransmissions without duplicate capture
taps. It checks identical retransmitted bytes, ACK ownership, distinct new MIDs,
sequence progression, and complete bodies. The live runner separately verifies
both intended loss counters. For every direction, each retry must arrive at
the server send tap within five seconds of its original transmission.
The PCAP alone does not encode a receive-drop flag.

Sixteen trace mutations and three focused control/adapter tests cover refusal,
wrong peer/token/MID, occupied rules, one-shot consumption and recovery.
The default group runs OBS_11 in both mixed directions. With a stock
coap-rs server, a separate publisher sends seven PUTs to /obs. After two
ordinary changes the observer discards the third CON. The server transport
discards the fourth notification's ACK before handing it to the library.
The runner leaves each value unchanged for a retry window of five seconds.
It then delays polling while another PUT competes with the fifth CON.
Both taps must agree on the observer traffic, including the two drops.

The passing wire check requires 17 observer datagrams plus all 14 publisher
datagrams. The control also recognizes a specific failure with 13 observer
datagrams, NON registration, omitted Content-Format, no retries in either
window and a sixth CON before the fifth ACK. Only the passing path earns
credit. The five-second bound describes this loopback profile. It does
not establish behavior at longer intervals.

`COAPTIC_OBSERVE_CAPTURE_DIR` retains
`obs-11-coaptic.pcap`. This plaintext loopback qualification does not claim
OBS05's separate updated-Observe retransmission requirement, sustained hostile
traffic availability, or protected interoperability. See
[#429](https://github.com/jeffglousher/coaptic/issues/429).

### Stock server and blockwise Observe

For OBS_13 and OBS_14 the Coaptic client registers without a Block2
preference. A separate stock publisher writes each version over UDP before
registration or update. The coap 0.28.1 server owns observation, storage,
ETag generation and slicing. Both starting sizes in OBS_14 get a new server
and client even if the first run stops early. A missing delivery stops that
series. The grade requires the publisher exchange, matching client and server
taps, complete callback bodies, text/plain, ACK and CON ownership, sequence,
ETag consistency and a distinct token for each additional GET relative to
its observation. Requiring Size2, a stable ETag on a return to the same
bytes, and unchanged Max-Age within a transfer are fixture rules. The stock
site sets no custom Max-Age. Receipts count intermediate 2.31 replies with
the Block1 M bit set separately. Publication checks establish the setup
for Observe and give no Block1 conformance credit.

Run `stock_block_explicit_control_acquisition` to request a 1,024-byte
maximum at registration. Its test checks collection and body delivery.
Read the separate protocol verdict even when that test completes. This
control cannot replace an implicit-size run. With `COAPTIC_OBSERVE_CAPTURE_DIR`
each profile writes per-start counts under `stock-block-observe/`. To retain
the stock server tap locally, set `COAPTIC_OBSERVE_PRIVATE_DIR` to a fresh
private directory. GitHub Actions ignores this private setting.

### Complete large Observe representations

`observe_large_complete_block2_snapshots` executes literal TD_COAP_OBS_13 with
either client and a Coaptic server. The bounded `/obs-large` fixture selects three static 2000-byte
representations with distinct ETags. Initial registration and two subsequent CON
notifications each deliver block zero, request the final block, and expose the
complete expected body. GET and notification snapshots select the same version.

The twelve-datagram grader binds endpoint/path/token/MID ownership, Observe
progression, block number/size/M flag, content format, Max-Age, ETag and both body
slices. In both large Observe scenarios, [RFC 7959 §3.4](https://www.rfc-editor.org/rfc/rfc7959#section-3.4)
requires a different token on additional GETs. Mutations alias each continuation
GET and its matching response to the registration token. All three such mutations
and twenty other trace mutations must fail per OBS_13 run.

The coap-rs SDK reassembles the payload and returns the final packet header.
A transport tap holds one first block and links its observed sequence to the
callback only after matching the source, registration and continuation tokens,
ETag, format and payload prefix. The wire grader checks the complete exchange.
The tap sends no CoAP messages and performs no reassembly.

Two adapter tests check invalid path or
version, occupied command preservation, unchanged fixture state, full-delivery
recovery and reset. Set
`COAPTIC_OBSERVE_CAPTURE_DIR` to retain `obs-13-coaptic.pcap` and `obs-13-coap-rs.pcap`.

This is one-observer plaintext qualification with two subsequent notifications.
Additional rapid Block2 rounds or response owners can exhaust retained TX
datagram slots before duplicate-cache expiry; an exploratory extra round returned
`Saturated`. It does not establish sustained update cadence, multi-client
capacity, protected interoperability, or OBS14 variable-size behavior. Tracked in
[#432](https://github.com/jeffglousher/coaptic/issues/432).

### Variable-size Observe representations

`observe_pumping_covers_both_initial_sizes_and_complete_notifications` executes
literal TD_COAP_OBS_14 with both clients against Coaptic. The bounded `/obs-pumping` fixture uses
static 32-, 2000- and 64-byte representations with distinct ETags and one content
format. One run starts small and delivers large then small CON notifications;
a fresh server and registration start large and deliver small then large. Both
runs obtain and check every byte before scheduling the next update. A bounded
command completion confirms the selected initial state before registration.

The eighteen-datagram grader checks both initial forms, complete small and Block2
bodies, ETag consistency, Observe progression, endpoint/path/token/MID ownership
and exact empty ACKs. Thirty-three trace mutations must fail, including malformed
Block2 on small bodies and the three paired token mutations above. Two adapter tests
cover invalid path/version, missing server, occupied command preservation,
unchanged state/no traffic on refusal, valid delivery recovery and server reset.
`COAPTIC_OBSERVE_CAPTURE_DIR` retains
`obs-14-coaptic.pcap` and `obs-14-coap-rs.pcap`.

This is plaintext loopback qualification of one observer and two subsequent
notifications per fresh run. It does not establish sustained cadence, resource
capacity across additional owners, or protected interoperability. The original
TD requirements and RFC7959 section 2.6 are tracked in
[#435](https://github.com/jeffglousher/coaptic/issues/435).

### Observe recovery after server state loss

TD_COAP_OBS_04 with a Coaptic server rebuilds the server App while
retaining the UDP socket, then confirms completion. After two acknowledged CON
notifications, the server loses its observation state and cannot deliver another
update. Both clients remain active for 160 real seconds before refreshing
with the same token and request identity. Coaptic uses `reregister_call`.
The retained coap-rs client uses `observe_with` on the same socket. This is the existing
notification's default Max-Age (60 seconds) plus MAX_LATENCY (100 seconds), without
clock acceleration. It also exceeds RFC7641's 128-second ordering window so the
reset server sequence can be accepted. The core does not schedule refresh itself.

The stock coap 0.28.1 server runs on a disposable Tokio runtime. The adapter
keeps a bound UDP socket, drops all server tasks and starts a new observer.
A separate publisher alternates six PUTs to /obs. PUT 4 seeds the new server
with changed content before the 160-second quiet period. A controlled refresh
then requests that content. Each of the two changes after refresh requires
both a wire ACK and a matching application delivery. An application timeout
on PUT 5 does not cancel PUT 6. This tests explicit refresh on IPv4 loopback.
It gives no credit for an automatic refresh policy or a physical reboot.

[CoAP#4 OBS_04](../../tests/plugtest/td-coap4/block.yml#L440) supplies the wait.
[RFC 7641 section 3.3.1](https://www.rfc-editor.org/rfc/rfc7641#section-3.3.1)
allows a client to refresh. The suite uses the same token and request options.
The default [exchange lifetime](https://www.rfc-editor.org/rfc/rfc7252#section-4.8.2)
is 247 seconds. Check server CON Message IDs across the reset against this
interval, separately from client GET IDs and the ACKs that echo them.

The twelve-datagram grader requires unchanged endpoints/token/request options,
a distinct refresh MID, the elapsed capture interval, reset sequence zero, and
two complete acknowledged CON notifications both before and after reset. Fifteen
trace mutations refuse altered ownership, bodies, missing packets or early refresh.
Short adapter tests cover identity mismatch without traffic, occupied/missing
reset control, same-endpoint silence after reset and valid registration recovery.
`COAPTIC_OBSERVE_CAPTURE_DIR` retains `obs-04-coaptic.pcap` and
`obs-04-coap-rs.pcap` for the two focused controls. The group retains
`obs-04-coaptic-scheduled.pcap`, `obs-04-coap-rs-scheduled.pcap` and
`obs-04-coap-rs-server.pcap`. The last file includes all six PUTs and replies.
Each run uses one unprotected loopback observer. Tracked in
[#436](https://github.com/jeffglousher/coaptic/issues/436).

### Observe termination after the client stops processing

With a Coaptic server, TD_COAP_OBS_05 first delivers two acknowledged CON notifications, then
leaves the socket bound without processing any further datagrams. The Coaptic
fixture stops polling its App. The coap-rs fixture stops its runtime without
sending a cancel and keeps a dormant socket handle. The server sends five real
CON attempts without receiving ACKs. After each of the first four attempts, an
acknowledged bounded fixture command commits the next complete representation
and signals the route source. Each timeout supersedes the retained packet with
an updated Observe sequence and MID while keeping the finite retry/backoff budget.

An acknowledged fixture query checks that the exact endpoint and token
are absent. The final timeout must elapse before this check reports removal.
The recovery GET must also leave time for three subsequent quiet probes. Further signals select no observer, and attempted
notifications remain quiet for three one-second intervals. Each command
must complete and report zero sends. A fresh client then
registers and receives two complete notifications. The server tap retains exactly
seventeen packets; its grader checks full bodies, ownership, updated sequences,
distinct MIDs, exponential timer bounds and the final-timeout interval before
recovery. Later intervals retain the first captured randomized timeout, allowing
25 milliseconds of first-interval uncertainty scaled by backoff plus 100
milliseconds of capture/poll scheduling tolerance. Twenty-eight trace mutations cover malformed ownership/content,
missing or extra packets, an inserted ACK and premature retry/recovery timing.
Two short adapter tests cover invalid and occupied commands, unchanged state and
no traffic on refusal, wrong-owner inspection and valid signal recovery.

The run has a 120-second OFF-phase deadline and uses actual elapsed time, without
clock acceleration. The capture alone does not encode the internal owner query;
the runner separately requires its acknowledged result before recovery.
Set `COAPTIC_OBSERVE_CAPTURE_DIR` to retain the two focused controls in
`obs-05-coaptic.pcap` and `obs-05-coap-rs.pcap`. Scheduled captures use
`-scheduled` before the extension on this server.

With stock coap 0.28.1 as server, a separate PUT client supplies the seed
and subsequent changes. The Coaptic client stops polling after two ACKs.
The publisher changes the resource after each of the first four unanswered
sends. The source change must complete within a second of the previous send
on both servers. This leaves a margin before the earliest eligible retry
and keeps a late PUT from imitating the retained backoff.
Three more changes probe for continued sends starting 96 seconds after
the first unanswered notification. This exceeds the default 93-second
MAX_TRANSMIT_WAIT in [RFC 7252 section 4.8.2](https://www.rfc-editor.org/rfc/rfc7252.html#section-4.8.2).
A fresh client must register and receive two updates. The server trace
`obs-05-coap-rs-server.pcap` must have 13 publisher transactions and
the same 17 observer datagrams as the local case. Registration failures
and continued sends remain failures even when recovery works. The SDK
exposes no direct owner query here. This case checks external behavior.

These runs use unprotected loopback and two static representations. Protected
supersession, arbitrary source cardinality and sustained traffic are separate.
Tracked in
[#443](https://github.com/jeffglousher/coaptic/issues/443).

### DTLS handshake loss

TD_COAP_DTLS_03 exercises both roles of Coaptic and coap-rs through the shared
vendored webrtc-dtls 0.12.0 test adapter. The stock coap-rs client and server
use a transport tap on the authenticated connection. A successful coap-rs server
exchange requires its resource handler to receive one GET for `/secure` with
the observed source, message ID and token. The coap-rs self-pair runs as a
separate control outside the 177 positions.

A bounded loopback gateway inventories the six
normal PSK handshake datagrams, including coalesced records and cookie exchange,
then drops each exactly once in a fresh connection. Every targeted run requires
an observed retransmission, both completed handshakes and the exact CoAP response.
Permanent final-server-flight loss must time out without application delivery;
a fresh connection must then recover.

The original backend returned from its handshake driver after sending the server's
final CCS/Finished, leaving no active responder when that flight was lost. The
[owned dependency patch](../../vendor/README.md) retains those already generated
packets with a four-minute retry-acceptance window and at most a fixed sixty-second
drain allowance, responding through the original record writer. It changes neither cryptographic messages nor their verification.
The original failing diagnostic remains source-linked in
[PR41](https://github.com/jeffglousher/coaptic-validation/pull/41).

Run `cargo test -p coaptic-plugtest --features dtls --lib dtls03_ -- --nocapture`.
Use a fresh `COAPTIC_OBSERVE_CAPTURE_DIR` per run. The loss captures go under
`dtls03-unit/` for library tests and `dtls03-interop/` for integration runs.
Existing direction directories are refused before starting the campaign.
The Coaptic server runs use `dtls03-loss`
and `dtls03-coap-rs-loss`. The coap-rs server runs use `dtls03-coaptic-to-coap-rs-loss`
and `dtls03-coap-rs-self-loss`. Each directory retains nine wire captures and
a source-bound report covering baseline, six individual losses, permanent-loss
refusal and fresh recovery. Each case has a six-second deadline, 256-datagram
capture limit and 2048-byte receive scratch. Offline evidence mutations refuse
missing loss, wrong ownership, changed bytes, missing completion or retry,
repeated initial ClientHello bytes across connections and altered application results. These are finite loopback cases, not availability qualification.

The server binds UDP port5684. The fixture uses `/secure`, matching the TD's
resource precondition and stimulus; its later `/test` line is inconsistent with
those requirements. Both peers use the same test-only DTLS backend, so this is
neither independent-stack DTLS interoperability nor hardware qualification.
The core has no DTLS dependency; DTLS02 prescribed-alert and RPK gaps remain open.
Tracking: [#446](https://github.com/jeffglousher/coaptic/issues/446) and
[#480](https://github.com/jeffglousher/coaptic/issues/480).


The separate `dtls_record_policy_ordinary_wrong_key_refusal_and_fresh_recovery`
fixture qualifies the owned CCM/CCM8 record-error policy (#485), using ordinary
PSK handshakes and Rust CoAP codecs on owned IPv4 loopback sockets. It requires
valid exchange, same-known-identity wrong-key fatal `bad_record_mac(20)` before
application delivery, and fresh valid recovery. Captures and a bounded report
are retained under `target/pcaps/dtls-record-policy`. This is a backend diagnostic,
not literal DTLS02: that TD still requires alert51 and remains SKIP. No altered
Finished messages, independent DTLS backend, physical device or GCM qualification
is included. Hosted actual execution is required before a qualification claim.
