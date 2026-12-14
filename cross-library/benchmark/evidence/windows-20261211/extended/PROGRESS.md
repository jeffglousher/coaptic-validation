# Release coverage across five endpoint stacks

Suite **PARTIAL**. Coaptic qualification **NOT TESTED**. These are observations across pinned profiles and revisions. No single candidate has run all of them. See [all trial pointers and revisions](progress.json), [same builds](SAME-BUILDS.md), [fresh common run](COMMON-392.md), [five-server controls](SERVERS.md), [October 22](OCTOBER.md), [October 23](OCTOBER23.md), [current fixed profiles](FIXED-PROFILES.md), [withheld memory experiment](TABLE-PINS.md), [extended rotations](SUSTAINED.md), [protected CPU and timers](SECURE.md), [Block2 timing](TIMING.md), [Plugtest and original cells](../release-gaps.md), [reproduction and limits](../../../BATCH.md).

Of the 370 original obligations, 242 PASS, 27 FAIL, 9 PARTIAL, 90 NOT TESTED, 2 NOT IMPLEMENTED. A failure remains in view if any trial failed. Mixed incomplete and passing configurations stay partial. A dash means no trial for that configuration. Pair counts belong to the initiating client.

Observe client modes differ. The explicit App and Go clients both deregistered. The older Coaptic peer CLI exited without cancelling. The combined cell stays partial. aiocoap used passive cancellation and missed its immediate reset target. Go, coap-rs and aiocoap missed the extra two-reset control. This does not establish a general RFC violation.

The first five Go Block2 failures stopped before the drop. The same binaries reached all five losses on replay with a live relay. No retry arrived. Server soak rows use the archived 09e8357 core and its 1,800 s policy. Server samples are under /candidate_soak/epochs. Client rows link to separate runs.

## Original schedule

| Case | Role | coaptic 0.0.10 | libcoap 4.3.5 | go-coap 3.6.0 | coap-rs 0.29.0 | aiocoap 0.4.16 |
|---|---|---|---|---|---|---|
| P-GET | client | PASS | PASS | PASS | PASS | PASS |
| P-GET | server | PASS | PASS | PASS | PASS | PASS |
| P-MISSING | client | PASS | PASS | PASS | PASS | PASS |
| P-MISSING | server | PASS | PASS | PASS | PASS | PASS |
| P-PATH | client | PASS | PASS | PASS | PASS | PASS |
| P-PATH | server | PASS | PASS | PASS | PASS | PASS |
| P-NON | server | PASS | PASS | PASS | PASS | PASS |
| P-SEPARATE | client | PASS | PASS | PASS | PASS | PASS |
| R-FIRST-LOSS | client | PASS | PASS | PASS | PASS | PASS |
| R-DUPLICATE | server | PASS | PASS | PASS | PASS | PASS |
| I-GET | pair | 4 PASS | 4 PASS | 4 PASS | 4 PASS | 4 PASS |
| I-MISSING | pair | 4 PASS | 4 PASS | 4 PASS | 4 PASS | 4 PASS |
| I-PATH | pair | 4 PASS | 4 PASS | 4 PASS | 4 PASS | 4 PASS |
| I-FIRST-LOSS | pair | 4 PASS | 4 PASS | 4 PASS | 4 PASS | 4 PASS |
| I-BLOCK2 | pair | 4 PASS | 4 PASS | 4 FAIL | 4 PASS | 4 PASS |
| I-BLOCK2-LOSS | pair | 4 PASS | 4 PASS | 4 FAIL | 4 PASS | 4 PASS |
| P-DISCOVERY | server | PASS | PASS | PASS | PASS | PASS |
| P-OBSERVE | client | PARTIAL | FAIL | PASS | FAIL | FAIL |
| P-OBSERVE | server | PASS | PASS | FAIL | FAIL | PASS |
| P-BLOCK1 | client | PASS | PASS | PASS | PASS | PASS |
| P-BLOCK1 | server | PASS | PASS | PASS | FAIL | PASS |
| P-BLOCK2 | client | PASS | PASS | FAIL | PASS | PASS |
| P-BLOCK2 | server | PASS | PASS | PASS | PASS | PASS |
| P-EXT-TOKEN | client | PASS | PASS | NOT IMPLEMENTED | FAIL | NOT IMPLEMENTED |
| P-EXT-TOKEN | server | PARTIAL | PARTIAL | PARTIAL | PARTIAL | FAIL |
| P-REQUEST-TAG | client | PASS | PASS | FAIL | PASS | PASS |
| P-REQUEST-TAG | server | PASS | FAIL | PASS | FAIL | PASS |
| P-QBLOCK | client | PASS | PASS | — | — | — |
| P-QBLOCK | server | PASS | PASS | — | — | — |
| S-OSCORE-KAT | client | PASS | PASS | — | — | PASS |
| S-OSCORE-KAT | server | PASS | PASS | — | — | PASS |
| S-OSCORE-INTEROP | pair | 2 PASS · 2 — | 2 PASS · 2 — | 4 — | 4 — | 2 PASS · 2 — |
| S-EDHOC | pair | 1 PARTIAL · 3 — | 4 — | 4 — | 4 — | 1 PARTIAL · 3 — |
| S-EDHOC-COAP | pair | 1 FAIL · 3 — | 4 — | 4 — | 4 — | 1 FAIL · 3 — |
| S-EDHOC-COMBINED | pair | 4 — | 4 — | 4 — | 4 — | 4 — |
| S-PERSISTENCE | client | — | — | — | — | — |
| S-PERSISTENCE | server | — | — | — | — | — |
| R-CAPACITY | client | PASS | PASS | PASS | FAIL | PASS |
| R-CAPACITY | server | PASS | PARTIAL | PASS | FAIL | PARTIAL |
| R-BLOCK2-LOSS | client | PASS | PASS | FAIL | PASS | PASS |
| R-INTERRUPTION | client | PASS | PASS | FAIL | PASS | PASS |
| R-INTERRUPTION | server | PASS | PASS | PASS | PASS | PASS |
| R-SOAK | client | PASS | PASS | FAIL | PASS | PASS |
| R-SOAK | server | PASS | PASS | PASS | PASS | PASS |

Unicast discovery permits ignoring queries. Only filtered responses demonstrate filter support. Each client now has three queries against each of the four other servers. The second run repeated the Coaptic queries. C, Go and coap-rs used dedicated query clients at 20eb568. The observer parsed the directory. The earlier server timing campaign used different builds. See [discovery limits](../../../DISCOVERY.md).

## Additional directed trials and controls

| Case | Role | coaptic 0.0.10 | libcoap 4.3.5 | go-coap 3.6.0 | coap-rs 0.29.0 | aiocoap 0.4.16 |
|---|---|---|---|---|---|---|
| P-OBSERVE-RESET | client | PASS | — | FAIL | FAIL | FAIL |
| S-OSCORE-REPLAY | pair | 2 PASS | 2 PASS | — | — | 2 PASS |
| P-TOKEN-CONTROL | client | — | — | PASS | PASS | PASS |
| P-EXT-TOKEN-ADAPTED | client | — | — | — | — | FAIL |
| Q1-SERVER-512 | server | — | — | PARTIAL | FAIL | FAIL |
| Q1-SERVER-64 | server | — | — | NOT IMPLEMENTED | — | — |
| Q2-REQUEST-SERVER | server | PASS | PARTIAL | PASS | FAIL | FAIL |
| Q1-INCOMPLETE-EFFECT | server | — | — | PASS | FAIL | FAIL |
| Q2-UNSOLICITED-PREFIX | client | — | — | FAIL | FAIL | FAIL |
| I-BLOCK1 | pair | 3 PASS · 1 FAIL | 3 PASS · 1 FAIL | 3 PASS · 1 FAIL | 3 PASS · 1 FAIL | 3 PASS · 1 FAIL |
| P-EXT-TOKEN-SUFFIX | client | PASS | PARTIAL | — | — | — |
| I-EXT-TOKEN | pair | 1 PASS | 1 PASS | — | — | — |
| P-BLOCK1-FINAL-ECHO | client | PASS | PASS | PASS | FAIL | PASS |
| R-PUT-RETRY | server | PASS | FAIL | PASS | FAIL | PASS |
| R-BLOCK1-RETRY | server | PASS | FAIL | PASS | FAIL | PASS |
| P-DISCOVERY-FILTER | server | PASS (ignored) | PASS (filtered) | PASS (ignored) | PASS (ignored) | PASS (filtered) |
| I-DISCOVERY | pair | 4 PASS | 4 PASS | 4 PASS | 4 PASS | 4 PASS |
| I-DISCOVERY-QUERY | pair | 4 PASS | 4 PASS | 4 PASS | 4 PASS | 4 PASS |

## Supplemental Go security provider tests

Provider tests. No plgd or UDP claim. Key comparisons use test-side HKDF on checked info. The common IV, nonce, request and response paths also exercise production code. C.7/C.8 set the private freshness flag. EDHOC injects trace keys and the responder receives the published unsupported-suite first attempt. No first-attempt initiator comparison. No direct observation of cleared keys. No credentials or raw failure text kept.

| Case | Reference | Provider | Status | Events |
|---|---|---|---|---|
| [oscore/TestKeyDerivationVectors/C.1.1](providers-1.json#/cases/0) | RFC 8613#appendix-C.1.1 | aquilliam/oscore v1.0.2 | PASS | [events](providers-1.json#/jobs/oscore/events) |
| [oscore/TestKeyDerivationVectors/C.1.2](providers-1.json#/cases/1) | RFC 8613#appendix-C.1.2 | aquilliam/oscore v1.0.2 | PASS | [events](providers-1.json#/jobs/oscore/events) |
| [oscore/TestKeyDerivationVectors/C.2.1](providers-1.json#/cases/2) | RFC 8613#appendix-C.2.1 | aquilliam/oscore v1.0.2 | PASS | [events](providers-1.json#/jobs/oscore/events) |
| [oscore/TestKeyDerivationVectors/C.2.2](providers-1.json#/cases/3) | RFC 8613#appendix-C.2.2 | aquilliam/oscore v1.0.2 | PASS | [events](providers-1.json#/jobs/oscore/events) |
| [oscore/TestKeyDerivationVectors/C.3.1](providers-1.json#/cases/4) | RFC 8613#appendix-C.3.1 | aquilliam/oscore v1.0.2 | PASS | [events](providers-1.json#/jobs/oscore/events) |
| [oscore/TestKeyDerivationVectors/C.3.2](providers-1.json#/cases/5) | RFC 8613#appendix-C.3.2 | aquilliam/oscore v1.0.2 | PASS | [events](providers-1.json#/jobs/oscore/events) |
| [oscore/TestRequestVectors/C.4](providers-1.json#/cases/6) | RFC 8613#appendix-C.4 | aquilliam/oscore v1.0.2 | PASS | [events](providers-1.json#/jobs/oscore/events) |
| [oscore/TestRequestVectors/C.5](providers-1.json#/cases/7) | RFC 8613#appendix-C.5 | aquilliam/oscore v1.0.2 | PASS | [events](providers-1.json#/jobs/oscore/events) |
| [oscore/TestRequestVectors/C.6](providers-1.json#/cases/8) | RFC 8613#appendix-C.6 | aquilliam/oscore v1.0.2 | PASS | [events](providers-1.json#/jobs/oscore/events) |
| [oscore/TestResponseVectors/C.7](providers-1.json#/cases/9) | RFC 8613#appendix-C.7 | aquilliam/oscore v1.0.2 | PASS | [events](providers-1.json#/jobs/oscore/events) |
| [oscore/TestResponseVectors/C.8](providers-1.json#/cases/10) | RFC 8613#appendix-C.8 | aquilliam/oscore v1.0.2 | PASS | [events](providers-1.json#/jobs/oscore/events) |
| [edhoc/TestTrace1](providers-1.json#/cases/11) | RFC 9529#section-2 | aquilliam/edhoc v1.0.2 | PASS | [events](providers-1.json#/jobs/edhoc/events) |
| [edhoc/TestTrace2](providers-1.json#/cases/12) | RFC 9529#section-3 | aquilliam/edhoc v1.0.2 | PASS | [events](providers-1.json#/jobs/edhoc/events) |

## Supplemental protected exchanges and ACK controls

Windows IPv4 loopback or subprocess pipes. Aquilliam v1.0.2 supplies Go security. The adapters supply the resource and transport. The established Go OSCORE adapter uses the plgd v3.6.0 codec. The sequential C-Go exchange uses libedhoc with aiocoap and the Aquilliam fixture. Optional coap-rs uses Lakers and a pinned C peer. ACK trials separate delivery from authentication. Local refusal and delivery of a wire error are separate. Supplemental only. No native plgd, performance, persistence or combined EDHOC grade.

[Build, requirements and limitations](../../../PROVIDERS.md). The revision is the measured Coaptic source where present. Expand the same rows in [the offline matrix](index.html) for references and oracle scope.

| Case | Direction | Required observation | Actual | Result | Coaptic |
|---|---|---|---|---|---|
| [AQ/S-EDHOC/aquilliam/intact](handshake-1.json#/cases/0) | aquilliam to coaptic (stdio) | Both sessions complete and all five exports agree | 4 frames, 2 session receipts, 5 equal exports | PASS | e07fcaddd5ba |
| [AQ/S-EDHOC/coaptic/intact](handshake-1.json#/cases/1) | coaptic to aquilliam (stdio) | Both sessions complete and all five exports agree | 4 frames, 2 session receipts, 5 equal exports | PASS | e07fcaddd5ba |
| [AQ/S-EDHOC/aquilliam/M2](handshake-1.json#/cases/2) | aquilliam to coaptic (stdio) | Flip the final bit of M2 and require Go to reject M2 authentication | 2 frames, 0 session receipts, ERROR message_2 authentication | PASS | e07fcaddd5ba |
| [AQ/S-EDHOC/coaptic/M3](handshake-1.json#/cases/3) | coaptic to aquilliam (stdio) | Flip the final bit of M3 and require Go to reject M3 authentication | 3 frames, 0 session receipts, ERROR message_3 authentication | PASS | e07fcaddd5ba |
| [AQ/S-EDHOC/aquilliam/M4](handshake-1.json#/cases/4) | aquilliam to coaptic (stdio) | Flip the final bit of M4 and require Go to reject M4 authentication | 4 frames, 1 session receipts, ERROR message_4 authentication | PASS | e07fcaddd5ba |
| [AQ/S-EDHOC-COAP/aquilliam/intact](handshake-1.json#/cases/5) | aquilliam to coaptic (udp) | Both sessions complete and the protected PUT and response match | 6 frames, 2 session receipts, 2 application receipts | PASS | e07fcaddd5ba |
| [AQ/S-EDHOC-COAP/coaptic/intact](handshake-1.json#/cases/6) | coaptic to aquilliam (udp) | Both sessions complete and the protected PUT and response match | 6 frames, 2 session receipts, 2 application receipts | PASS | e07fcaddd5ba |
| [AQ/S-EDHOC-COAP/coaptic/PUT](handshake-1.json#/cases/7) | coaptic to aquilliam (udp) | Flip the final bit of PUT and require Go to reject the protected PUT | 5 frames, 2 session receipts, 0 application receipts, ERROR application decrypt | PASS | e07fcaddd5ba |
| [AQ/S-EDHOC-COAP/aquilliam/response](handshake-1.json#/cases/8) | aquilliam to coaptic (udp) | Flip the final bit of response and require Go to reject the protected response | 6 frames, 2 session receipts, 1 application receipts, ERROR application decrypt | PASS | e07fcaddd5ba |
| [AQ/S-OSCORE-INTEROP/aq-oscore→coaptic](provider-oscore-1.json#/rows/aq-oscore-%3Ecoaptic) | aq-oscore to coaptic (udp) | Verify a protected GET, PUT and readback after each of two refusals. Require the updated value to survive wrong-key and plaintext writes. | protected gets 3, protected puts 1, refusals 2, wrong key request timed out, datagrams 11 | PASS | da69b4973f02 |
| [AQ/S-OSCORE-INTEROP/coaptic→aq-oscore](provider-oscore-1.json#/rows/coaptic-%3Eaq-oscore) | coaptic to aq-oscore (udp) | Verify a protected GET, PUT and readback after each of two refusals. Require the updated value to survive wrong-key and plaintext writes. | protected gets 3, protected puts 1, refusals 2, wrong key request timed out, datagrams 12 | PASS | da69b4973f02 |
| [AQ/S-OSCORE-INTEROP/aq-oscore→libcoap](provider-oscore-1.json#/rows/aq-oscore-%3Elibcoap) | aq-oscore to libcoap (udp) | Verify a protected GET, PUT and readback after each of two refusals. Require the updated value to survive wrong-key and plaintext writes. | protected gets 3, protected puts 1, refusals 2, wrong key request timed out, datagrams 22 | PASS | — |
| [AQ/S-OSCORE-INTEROP/libcoap→aq-oscore](provider-oscore-1.json#/rows/libcoap-%3Eaq-oscore) | libcoap to aq-oscore (udp) | Verify a protected GET, PUT and readback after each of two refusals. Require the updated value to survive wrong-key and plaintext writes. | protected gets 3, protected puts 1, refusals 2, wrong key unprotected 4.00, datagrams 12 | PASS | — |
| [AQ/S-OSCORE-INTEROP/aq-oscore→aiocoap](provider-oscore-1.json#/rows/aq-oscore-%3Eaiocoap) | aq-oscore to aiocoap (udp) | Verify a protected GET, PUT and readback after each of two refusals. Require the updated value to survive wrong-key and plaintext writes. | protected gets 3, protected puts 1, refusals 2, wrong key request timed out, datagrams 12 | PASS | — |
| [AQ/S-OSCORE-INTEROP/aiocoap→aq-oscore](provider-oscore-1.json#/rows/aiocoap-%3Eaq-oscore) | aiocoap to aq-oscore (udp) | Verify a protected GET, PUT and readback after each of two refusals. Require the updated value to survive wrong-key and plaintext writes. | protected gets 3, protected puts 1, refusals 2, wrong key NotAProtectedMessage, datagrams 12 | PASS | — |
| [AQ/S-OSCORE-REPLAY/server_control](provider-oscore-1.json#/server_control) | aiocoap wire driver to Go server (udp) | Separate aiocoap wire driver. PUT alpha, replay under fresh MID/token, flip last tag bit on beta, read alpha, send intact delayed beta with same PIV, replay alpha, read beta. Require exactly two committed updates. | replays 2, bitflips 1, writes 2, readbacks 2 | PASS | — |
| [AQ/S-OSCORE-REPLAY/client_control](provider-oscore-1.json#/client_control) | Go client to aiocoap wire driver (udp) | Separate aiocoap wire driver. Flip response tag, then deliver the intact response to the same Go Call after 30 ms. Require one rejected reply, one receipt. | bitflips 1, rejected responses 1, readbacks 1 | PASS | — |
| [C-GO/stdio/aquilliam/trusted](cgo-stdio-1.json#/rows/0) | aquilliam to libedhoc (stdio) | Verify both CCS credentials, M4 and all five exporter values | 4 messages, 5/5 equal exports | PASS | — |
| [C-GO/stdio/libedhoc/trusted](cgo-stdio-1.json#/rows/1) | libedhoc to aquilliam (stdio) | Verify both CCS credentials, M4 and all five exporter values | 4 messages, 5/5 equal exports | PASS | — |
| [C-GO/stdio/aquilliam/wrong-identity](cgo-stdio-1.json#/rows/2) | aquilliam to libedhoc (stdio) | C sends a different key. Require Go refusal at M2 without session completion | ERROR message_2 authentication, no further Go output | PASS | — |
| [C-GO/stdio/libedhoc/wrong-identity](cgo-stdio-1.json#/rows/3) | libedhoc to aquilliam (stdio) | C sends a different key. Require Go refusal at M3 without session completion | ERROR message_3 authentication, no further Go output | PASS | — |
| [C-GO/stdio/aquilliam/--unknown-kid](cgo-stdio-1.json#/rows/4) | aquilliam to libedhoc (stdio) | C sends an unknown KID. Require Go refusal at M2 without session completion | ERROR message_2 credential, no further Go output | PASS | — |
| [C-GO/stdio/libedhoc/--unknown-kid](cgo-stdio-1.json#/rows/5) | libedhoc to aquilliam (stdio) | C sends an unknown KID. Require Go refusal at M3 without session completion | ERROR message_3 credential, no further Go output | PASS | — |
| [C-GO/udp/aquilliam/application](cgo-udp-1.json#/rows/0) | aquilliam to libedhoc (udp) | Complete M1–M4, then authenticate PUT /provisioned and its 2.04 response | 6 datagrams, 2 application receipts, 2 clean exits | PASS | — |
| [C-GO/udp/libedhoc/application](cgo-udp-1.json#/rows/1) | libedhoc to aquilliam (udp) | Complete M1–M4, then authenticate PUT /provisioned and its 2.04 response | 6 datagrams, 2 application receipts, 2 clean exits | PASS | — |
| [Reverse/coaptic/clean](reverse-abort-1.json#/rows/0) | coaptic to aquilliam (stdio) | Complete both roles and match all five custom exports | 2 sessions, 5/5 equal exports | PASS | e07fcaddd5ba |
| [Reverse/aquilliam/clean](reverse-abort-1.json#/rows/1) | aquilliam to coaptic (stdio) | Complete both roles and match all five custom exports | 2 sessions, 5/5 equal exports | PASS | e07fcaddd5ba |
| [Reverse/coaptic/M2](reverse-abort-1.json#/rows/2) | coaptic to aquilliam (stdio) | Alter M2 from Go. Require Coaptic Authentication and no next message or session | Authentication, exit 1, 0 further output bytes | PASS | e07fcaddd5ba |
| [Reverse/aquilliam/M3](reverse-abort-1.json#/rows/3) | aquilliam to coaptic (stdio) | Alter M3 from Go. Require Coaptic Authentication and no next message or session | Authentication, exit 1, 0 further output bytes | PASS | e07fcaddd5ba |
| [Reverse/coaptic/M4](reverse-abort-1.json#/rows/4) | coaptic to aquilliam (stdio) | Alter M4 from Go. Require Coaptic Authentication and no next message or session | Authentication, exit 1, 0 further output bytes | PASS | e07fcaddd5ba |
| [Rust-C/rs-edhoc/clean](rs-edhoc-1.json#/rows/0) | rs-edhoc to libedhoc (udp) | Verify all four messages, both native sessions, reversed IDs, secret and salt | 4 messages, 2 sessions, 2/2 exports equal | PASS | — |
| [Rust-C/libedhoc/clean](rs-edhoc-1.json#/rows/1) | libedhoc to rs-edhoc (udp) | Verify all four messages, both native sessions, reversed IDs, secret and salt | 4 messages, 2 sessions, 2/2 exports equal, hooks 1, pending 0 | PASS | — |
| [Rust-C/rs-edhoc/wrong-identity](rs-edhoc-1.json#/rows/2) | rs-edhoc to libedhoc (udp) | C wrong-identity. Require explicit Rust authentication refusal at M2 | authentication, 2 datagrams, no session | PASS | — |
| [Rust-C/libedhoc/wrong-identity](rs-edhoc-1.json#/rows/3) | libedhoc to rs-edhoc (udp) | C wrong-identity. Require explicit Rust authentication refusal at M3 | authentication, 4 datagrams, no session, hooks 0, pending 0 | PASS | — |
| [Rust-C/rs-edhoc/unknown-kid](rs-edhoc-1.json#/rows/4) | rs-edhoc to libedhoc (udp) | C unknown-kid. Require explicit Rust credential refusal at M2 | credential, 2 datagrams, no session | PASS | — |
| [Rust-C/libedhoc/unknown-kid](rs-edhoc-1.json#/rows/5) | libedhoc to rs-edhoc (udp) | C unknown-kid. Require explicit Rust credential refusal at M3 | credential, 4 datagrams, no session, hooks 0, pending 0 | PASS | — |
| [ACK/before/clean](ack-recheck-1.json#/rows/0) | Coaptic to Aquilliam 1.0.2 (udp) | Authenticate all four messages and a protected PUT and response | 6 datagrams, PASS | PASS | e07fcaddd5ba |
| [ACK/after/clean](ack-recheck-1.json#/rows/1) | Coaptic to Aquilliam 1.0.2 (udp) | Authenticate all four messages and a protected PUT and response | 6 datagrams, PASS | PASS | 25207ace119e |
| [ACK/after/held](ack-recheck-1.json#/rows/2) | Coaptic to aiocoap 0.4.16 (udp) | Withhold ACK through the first retry, then release once | 1 retries at 2093.1 ms, 4 probes, 0 deliveries | PASS | 25207ace119e |
| [ACK/before/held](ack-recheck-1.json#/rows/3) | Coaptic to aiocoap 0.4.16 (udp) | Withhold ACK through the first retry, then release once | 1 retries at 2241.5 ms, 4 probes, 0 deliveries | PASS | e07fcaddd5ba |
| [ACK/before/matched-1](ack-recheck-1.json#/rows/4) | Coaptic to aiocoap 0.4.16 (udp) | Deliver correlated 2.04 ACK without format, then observe 3.5 s with no retry or session | 1 retries at 2882.4 ms, 4 probes, 0 deliveries | FAIL | e07fcaddd5ba |
| [ACK/after/matched-1](ack-recheck-1.json#/rows/5) | Coaptic to aiocoap 0.4.16 (udp) | Deliver correlated 2.04 ACK without format, then observe 3.5 s with no retry or session | 0 retries, 4 probes, 0 deliveries | PASS | 25207ace119e |
| [ACK/after/matched-2](ack-recheck-1.json#/rows/6) | Coaptic to aiocoap 0.4.16 (udp) | Deliver correlated 2.04 ACK without format, then observe 3.5 s with no retry or session | 0 retries, 4 probes, 0 deliveries | PASS | 25207ace119e |
| [ACK/before/matched-2](ack-recheck-1.json#/rows/7) | Coaptic to aiocoap 0.4.16 (udp) | Deliver correlated 2.04 ACK without format, then observe 3.5 s with no retry or session | 1 retries at 2264.7 ms, 4 probes, 0 deliveries | FAIL | e07fcaddd5ba |
| [Agreement/coaptic→aiocoap](py-agreement-1.json#/rows/0) | coaptic to aiocoap (stdio) | All four messages, trusted credentials, reversed IDs, two matching nonzero 16-byte keys, matching nonzero 13-byte IV and clean completion in each direction. | 4 messages, reciprocal IDs, 3/3 key and IV comparisons matched. Exit 0. | PASS | e07fcaddd5ba |
| [Agreement/aiocoap→coaptic](py-agreement-1.json#/rows/1) | aiocoap to coaptic (stdio) | All four messages, trusted credentials, reversed IDs, two matching nonzero 16-byte keys, matching nonzero 13-byte IV and clean completion in each direction. | 4 messages, reciprocal IDs, 3/3 key and IV comparisons matched. Exit 0. | PASS | e07fcaddd5ba |
| [Agreement/libedhoc→aiocoap](py-agreement-c-1.json#/rows/0) | libedhoc to aiocoap (stdio) | All four messages, trusted credentials, reversed IDs, two matching nonzero 16-byte keys, matching nonzero 13-byte IV and clean completion in each direction. | 4 messages, reciprocal IDs, 3/3 key and IV comparisons matched. Exit 0. | PASS | — |
| [Agreement/aiocoap→libedhoc](py-agreement-c-1.json#/rows/1) | aiocoap to libedhoc (stdio) | All four messages, trusted credentials, reversed IDs, two matching nonzero 16-byte keys, matching nonzero 13-byte IV and clean completion in each direction. | 4 messages, reciprocal IDs, 3/3 key and IV comparisons matched. Exit 0. | PASS | — |

## Native plgd 3.9.2 on Windows loopback

Positive interoperability and stock unit tests only. These are separate from plgd 3.6.0, the Aquilliam composite and CPU timing. The same Go and C executables ran both times. The Coaptic comparison uses the same Rust fixture, lock, features and build flags.

Build columns identify Coaptic. The Go and C controls and unit tests ran independently in each campaign.

IPv4 UDP loopback, forwarding relay, one fresh client per operation. One server per flow. One attempt each. 12 s request budget (Go OSCORE 5 s), 16 s host cap. Unprotected CON POST /upload 2000 bytes i modulo 251, counters before and after. CON GET /large with the same pattern. Q-only transfers, ordinary counter reads. OSCORE C.1 volatile GET /test, PUT /methods alpha, GET /methods at sequences 0, 100, 300. Require a single authenticated Echo retry on the first GET to C. Go replay window 32.

Q1 two blocks 1024+976, one tag, Size1, 2.01 and counters 0:0 to 1:1. Q2 two blocks 1024+976, stable ETag, Size2, 2.05 and exact bytes at the client. OSCORE 2.05 core-test-payload, 2.01 empty, 2.05 alpha verified independently.

| Flow | Client to server | 25207ac | dc685f9 | Observed |
|---|---|---|---|---|
| Q-Block1 POST | plgd-3.9.2 -> coaptic | [FAIL](plgd-before.json#/runs/plgd-3.9.2->coaptic~1upload) | [PASS](plgd-after.json#/runs/plgd-3.9.2->coaptic~1upload) | Empty ACK for block 0. Block 1 retried. Server exited with MissingIdentity. No 2.01 or final counter. Upload effect unknown. Then 2.01 and 0:0 to 1:1. One accepted upload, one handler call. |
| Q-Block2 GET | plgd-3.9.2 -> coaptic | [PASS](plgd-before.json#/runs/plgd-3.9.2->coaptic~1large) | [PASS](plgd-after.json#/runs/plgd-3.9.2->coaptic~1large) | 2.05 and 2,000 verified bytes. Stable ETag, Size2 and final ACK where required. |
| OSCORE GET, PUT, GET | plgd-3.9.2 -> coaptic | [PASS](plgd-before.json#/runs/plgd-3.9.2->coaptic~1oscore) | [PASS](plgd-after.json#/runs/plgd-3.9.2->coaptic~1oscore) | Authenticated 2.05, 2.01, 2.05. Exact alpha readback. |
| Q-Block1 POST | coaptic -> plgd-3.9.2 | [PASS](plgd-before.json#/runs/coaptic->plgd-3.9.2~1upload) | [PASS](plgd-after.json#/runs/coaptic->plgd-3.9.2~1upload) | 2.01 and 0:0 to 1:1. One accepted upload, one handler call. |
| Q-Block2 GET | coaptic -> plgd-3.9.2 | [PASS](plgd-before.json#/runs/coaptic->plgd-3.9.2~1large) | [PASS](plgd-after.json#/runs/coaptic->plgd-3.9.2~1large) | 2.05 and 2,000 verified bytes. Stable ETag, Size2 and final ACK where required. |
| OSCORE GET, PUT, GET | coaptic -> plgd-3.9.2 | [PASS](plgd-before.json#/runs/coaptic->plgd-3.9.2~1oscore) | [PASS](plgd-after.json#/runs/coaptic->plgd-3.9.2~1oscore) | Authenticated 2.05, 2.01, 2.05. Exact alpha readback. |
| Q-Block1 POST | plgd-3.9.2 -> libcoap | [PASS](plgd-before.json#/runs/plgd-3.9.2->libcoap~1upload) | [PASS](plgd-after.json#/runs/plgd-3.9.2->libcoap~1upload) | 2.01 and 0:0 to 1:1. One accepted upload, one handler call. |
| Q-Block2 GET | plgd-3.9.2 -> libcoap | [PASS](plgd-before.json#/runs/plgd-3.9.2->libcoap~1large) | [PASS](plgd-after.json#/runs/plgd-3.9.2->libcoap~1large) | 2.05 and 2,000 verified bytes. Stable ETag, Size2 and final ACK where required. |
| OSCORE GET, PUT, GET | plgd-3.9.2 -> libcoap | [PASS](plgd-before.json#/runs/plgd-3.9.2->libcoap~1oscore) | [PASS](plgd-after.json#/runs/plgd-3.9.2->libcoap~1oscore) | Authenticated 2.05, 2.01, 2.05. Exact alpha readback. |
| Q-Block1 POST | libcoap -> plgd-3.9.2 | [PASS](plgd-before.json#/runs/libcoap->plgd-3.9.2~1upload) | [PASS](plgd-after.json#/runs/libcoap->plgd-3.9.2~1upload) | 2.01 and 0:0 to 1:1. One accepted upload, one handler call. |
| Q-Block2 GET | libcoap -> plgd-3.9.2 | [PASS](plgd-before.json#/runs/libcoap->plgd-3.9.2~1large) | [PASS](plgd-after.json#/runs/libcoap->plgd-3.9.2~1large) | 2.05 and 2,000 verified bytes. Stable ETag, Size2 and final ACK where required. |
| OSCORE GET, PUT, GET | libcoap -> plgd-3.9.2 | [PASS](plgd-before.json#/runs/libcoap->plgd-3.9.2~1oscore) | [PASS](plgd-after.json#/runs/libcoap->plgd-3.9.2~1oscore) | Authenticated 2.05, 2.01, 2.05. Exact alpha readback. |
| RFC 8613 C.1.1 | Go package test | [PASS](plgd-before.json#/vectors/events) | [PASS](plgd-after.json#/vectors/events) | Client with master salt. Sender and recipient key derivations and context common IV. |
| RFC 8613 C.2.1 | Go package test | [PASS](plgd-before.json#/vectors/events) | [PASS](plgd-after.json#/vectors/events) | Client without salt. Both key derivations, common IV and both nonces at Partial IV zero. |
| RFC 8613 C.3.1 | Go package test | [PASS](plgd-before.json#/vectors/events) | [PASS](plgd-after.json#/vectors/events) | Client with ID Context. Both key derivations and context common IV. |
| RFC 8613 C.4 | Go package test | [PASS](plgd-before.json#/vectors/events) | [PASS](plgd-after.json#/vectors/events) | Supplied plaintext and AAD. Client Seal checks Partial IV and ciphertext. Server Open checks plaintext. |
| RFC 8613 C.5 | Go package test | [PASS](plgd-before.json#/vectors/events) | [PASS](plgd-after.json#/vectors/events) | Client ProtectRequest without salt. Check envelope, OSCORE option, outer host, hidden path and ciphertext. |
| RFC 8613 C.6 | Go package test | [PASS](plgd-before.json#/vectors/events) | [PASS](plgd-after.json#/vectors/events) | Client ProtectRequest with ID Context. Check envelope, OSCORE option, outer host, hidden path and ciphertext. |
| RFC 8613 C.7 | Go package test | [PASS](plgd-before.json#/vectors/events) | [PASS](plgd-after.json#/vectors/events) | Server response envelope, empty OSCORE option and ciphertext. Client checks code, payload and replay refusal. |
| RFC 8613 C.8 | Go package test | [PASS](plgd-before.json#/vectors/events) | [PASS](plgd-after.json#/vectors/events) | Server OSCORE option with Partial IV, ciphertext and next Partial IV. Client checks response code and payload. |

## Native wire recheck after the Q-Block memory change

Coaptic 1e43e5129076c8dc650d0ac5868d9eacc092ea2b at validation 2796a90d4d1d6c899d7002680a3f9c8c35ad9d8b. Twelve wire operations only. No new upstream package or Python peer run. Use the same protocol criteria as the dc685f9 recheck. Only Coaptic changes. Keep failed and incomplete observations separate. No timing rank.

| Client → server / operation | Verdict | Datagrams | Observed |
|---|---|---:|---|
| [plgd-3.9.2->coaptic/upload](plgd-q-receipt.json#/runs/plgd-3.9.2->coaptic~1upload) | PASS | 8 | 2,000 bytes. Counter advanced once. |
| [plgd-3.9.2->coaptic/large](plgd-q-receipt.json#/runs/plgd-3.9.2->coaptic~1large) | PASS | 4 | Exact 2,000 bytes and stable ETag. |
| [plgd-3.9.2->coaptic/oscore](plgd-q-receipt.json#/runs/plgd-3.9.2->coaptic~1oscore) | PASS | 6 | Initial GET, PUT and authenticated alpha readback. |
| [coaptic->plgd-3.9.2/upload](plgd-q-receipt.json#/runs/coaptic->plgd-3.9.2~1upload) | PASS | 8 | 2,000 bytes. Counter advanced once. |
| [coaptic->plgd-3.9.2/large](plgd-q-receipt.json#/runs/coaptic->plgd-3.9.2~1large) | PASS | 4 | Exact 2,000 bytes and stable ETag. |
| [coaptic->plgd-3.9.2/oscore](plgd-q-receipt.json#/runs/coaptic->plgd-3.9.2~1oscore) | PASS | 6 | Initial GET, PUT and authenticated alpha readback. |
| [plgd-3.9.2->libcoap/upload](plgd-q-receipt.json#/runs/plgd-3.9.2->libcoap~1upload) | PASS | 8 | 2,000 bytes. Counter advanced once. |
| [plgd-3.9.2->libcoap/large](plgd-q-receipt.json#/runs/plgd-3.9.2->libcoap~1large) | PASS | 4 | Exact 2,000 bytes and stable ETag. |
| [plgd-3.9.2->libcoap/oscore](plgd-q-receipt.json#/runs/plgd-3.9.2->libcoap~1oscore) | FAIL | 13 | Initial GET lacks the final client ACK for the separate CON in the relay trace. The first application response, PUT and readback all verified. Cause unresolved. |
| [libcoap->plgd-3.9.2/upload](plgd-q-receipt.json#/runs/libcoap->plgd-3.9.2~1upload) | PASS | 10 | 2,000 bytes. Counter advanced once. |
| [libcoap->plgd-3.9.2/large](plgd-q-receipt.json#/runs/libcoap->plgd-3.9.2~1large) | PASS | 6 | Exact 2,000 bytes and stable ETag. |
| [libcoap->plgd-3.9.2/oscore](plgd-q-receipt.json#/runs/libcoap->plgd-3.9.2~1oscore) | PASS | 6 | Initial GET, PUT and authenticated alpha readback. |

[Observer control](plgd-ack.json) at b9627e831258453bc189431e8263f870402b64ba. One fresh server and client per initial GET. Observe the same exchange at client process return and after 100 ms with relay still active. No other operations, packet interventions or repetitions on any individual server.

0 of 24 acknowledgements appeared after process return. The two boundaries share one observation. Timestamps refer to relay receipt. Only a matching ACK after client process return shows a later observation here. A missing packet does not locate a cause. The control cannot repair or attribute the original loss. No retransmission window, speed or deployment claim.

* ACK before process return, median 10.081 ms [range 3.521–105.742].
* Held open, median 102.403 ms [range 100.261–139.727].
* Return to close, median 120.561 ms [range 103.977–153.679].

## Native wire recheck after the window change

Coaptic 18909fa73a92b9ee328a08359ddd6bb5708e8f4f at validation da77dbe129e6f6bd7f47d725c6ad4ab157dfd6dd. All twelve local operations in the same order. Change only the Rust process image. Grade every trace independently, including both C directions. Retain previous failures. No timing or package retest.

| Client → server / operation | Verdict | Datagrams | Observed |
|---|---|---:|---|
| [plgd-3.9.2->coaptic/upload](plgd-window.json.gz#/runs/plgd-3.9.2->coaptic~1upload) | PASS | 8 | 2,000 bytes. Counter advanced once. |
| [plgd-3.9.2->coaptic/large](plgd-window.json.gz#/runs/plgd-3.9.2->coaptic~1large) | PASS | 4 | Exact 2,000 bytes and stable ETag. |
| [plgd-3.9.2->coaptic/oscore](plgd-window.json.gz#/runs/plgd-3.9.2->coaptic~1oscore) | PASS | 6 | Initial GET, PUT and authenticated alpha readback. |
| [coaptic->plgd-3.9.2/upload](plgd-window.json.gz#/runs/coaptic->plgd-3.9.2~1upload) | PASS | 8 | 2,000 bytes. Counter advanced once. |
| [coaptic->plgd-3.9.2/large](plgd-window.json.gz#/runs/coaptic->plgd-3.9.2~1large) | PASS | 4 | Exact 2,000 bytes and stable ETag. |
| [coaptic->plgd-3.9.2/oscore](plgd-window.json.gz#/runs/coaptic->plgd-3.9.2~1oscore) | PASS | 6 | Initial GET, PUT and authenticated alpha readback. |
| [plgd-3.9.2->libcoap/upload](plgd-window.json.gz#/runs/plgd-3.9.2->libcoap~1upload) | PASS | 8 | 2,000 bytes. Counter advanced once. |
| [plgd-3.9.2->libcoap/large](plgd-window.json.gz#/runs/plgd-3.9.2->libcoap~1large) | PASS | 4 | Exact 2,000 bytes and stable ETag. |
| [plgd-3.9.2->libcoap/oscore](plgd-window.json.gz#/runs/plgd-3.9.2->libcoap~1oscore) | PASS | 14 | Initial GET, PUT and authenticated alpha readback. Final ACK present this time. Earlier missing ACK remains unexplained. |
| [libcoap->plgd-3.9.2/upload](plgd-window.json.gz#/runs/libcoap->plgd-3.9.2~1upload) | PASS | 10 | 2,000 bytes. Counter advanced once. |
| [libcoap->plgd-3.9.2/large](plgd-window.json.gz#/runs/libcoap->plgd-3.9.2~1large) | PASS | 6 | Exact 2,000 bytes and stable ETag. |
| [libcoap->plgd-3.9.2/oscore](plgd-window.json.gz#/runs/libcoap->plgd-3.9.2~1oscore) | PASS | 6 | Initial GET, PUT and authenticated alpha readback. |

## Native wire recheck with shared metadata

Coaptic 1efed8b86be1bf9380de3fc3862292826501db95 at validation 3c1fc9371d8c6fc4501b0a9acb22d7a356d43a5d. All twelve local operations in the same order. Change only the Rust process image. Grade every trace independently, including both C directions. Retain previous failures. No timing or package retest.

| Client → server / operation | Verdict | Datagrams | Observed |
|---|---|---:|---|
| [plgd-3.9.2->coaptic/upload](plgd-meta.json.gz#/runs/plgd-3.9.2->coaptic~1upload) | PASS | 8 | 2,000 bytes. One new effect. |
| [plgd-3.9.2->coaptic/large](plgd-meta.json.gz#/runs/plgd-3.9.2->coaptic~1large) | PASS | 4 | Exact 2,000 bytes and stable ETag. |
| [plgd-3.9.2->coaptic/oscore](plgd-meta.json.gz#/runs/plgd-3.9.2->coaptic~1oscore) | PASS | 6 | Authenticated GET, PUT and alpha readback. |
| [coaptic->plgd-3.9.2/upload](plgd-meta.json.gz#/runs/coaptic->plgd-3.9.2~1upload) | PASS | 8 | 2,000 bytes. One new effect. |
| [coaptic->plgd-3.9.2/large](plgd-meta.json.gz#/runs/coaptic->plgd-3.9.2~1large) | PASS | 4 | Exact 2,000 bytes and stable ETag. |
| [coaptic->plgd-3.9.2/oscore](plgd-meta.json.gz#/runs/coaptic->plgd-3.9.2~1oscore) | PASS | 6 | Authenticated GET, PUT and alpha readback. |
| [plgd-3.9.2->libcoap/upload](plgd-meta.json.gz#/runs/plgd-3.9.2->libcoap~1upload) | PASS | 8 | 2,000 bytes. One new effect. |
| [plgd-3.9.2->libcoap/large](plgd-meta.json.gz#/runs/plgd-3.9.2->libcoap~1large) | PASS | 4 | Exact 2,000 bytes and stable ETag. |
| [plgd-3.9.2->libcoap/oscore](plgd-meta.json.gz#/runs/plgd-3.9.2->libcoap~1oscore) | PASS | 14 | Authenticated GET, PUT and alpha readback. Final ACK observed. Earlier missing ACK remains unexplained. |
| [libcoap->plgd-3.9.2/upload](plgd-meta.json.gz#/runs/libcoap->plgd-3.9.2~1upload) | PASS | 10 | 2,000 bytes. One new effect. |
| [libcoap->plgd-3.9.2/large](plgd-meta.json.gz#/runs/libcoap->plgd-3.9.2~1large) | PASS | 6 | Exact 2,000 bytes and stable ETag. |
| [libcoap->plgd-3.9.2/oscore](plgd-meta.json.gz#/runs/libcoap->plgd-3.9.2~1oscore) | PASS | 6 | Authenticated GET, PUT and alpha readback. |

## Go 3.9.2 client across Q-Block1 boundaries

P-QBLOCK-GO392-CON-64 at validation 855782920b2cf28f4e754cfc14ef1f0d82373b92. Supplementary IPv4 UDP loopback, unprotected. One Go 3.9.2 client image, two Coaptic images and the same stock C control as the two-block campaign.

Only change the client SZX1024 to SZX64 in qmatch.go. GET, CON POST, GET on /upload. One server per arm and one fresh client per operation. Serial CON, one outstanding request. 12 s each plus 4 s process guard. No injection or reruns.

ACKs verified across NUM 9 to 10, 19 to 20 and 29 to 30. The option grew from fa at NUM 15 to 010a at 16 and ended at 01f2.

| Server | Verdict | Blocks | Datagrams including controls | Observed |
|---|---|---:|---:|---|
| [Coaptic 1e43e51](q64.json.gz#/runs/1e43e5129076c8dc650d0ac5868d9eacc092ea2b) | PASS | 32 | 68 | 2,000 bytes, 31 Empty ACKs, 2.01, 0:0 to 1:1 |
| [Coaptic 18909fa](q64.json.gz#/runs/18909fa73a92b9ee328a08359ddd6bb5708e8f4f) | PASS | 32 | 68 | 2,000 bytes, 31 Empty ACKs, 2.01, 0:0 to 1:1 |
| [libcoap 4.3.5](q64.json.gz#/runs/libcoap) | PASS | 32 | 68 | 2,000 bytes, 31 Empty ACKs, 2.01, 0:0 to 1:1 |

One native upload per arm. Grade the fixture path only. Other legal response forms need review. NUM 10, 20 and 30 are Coaptic implementation boundaries. No claim about NON pacing, fault recovery, throughput, allocation, Q-Block2 or Go 3.6.0.

## Go 3.9.2 client across Q-Block2 boundaries

P-QBLOCK-GO392-GET-64 at validation 0d0fc6f86d80717a6d645253caeb810101b21599. Independent Go 3.9.2 client, one process per unprotected GET /large, Windows IPv4 UDP loopback. Two Coaptic releases and stock libcoap. Same binaries as q64.

One fresh client and server per arm. CON GET with Q-Block2 NUM 0, M 1, SZX 2. No driver retry or intervention. Native 12 s timeout with 4 s process guard. Keep the relay active for at least 100 ms after exit, and require a live clean server.

32 ordered fragments, stable ETag, Size2 2000 and transfer token, exact M and NUM. Either Empty ACK then NON data, or piggyback then CON replies with matching Empty ACKs. Check every subsequent request and its token if the client solicits a new set. Require the exact 2.05 application receipt and the independent wire bytes.

Every block carried the token of its selecting GET. The Coaptic path kept one Request-Tag and changed token at NUM 10, 20 and 30. The C path used one token. Bytes count each CoAP datagram once, including ACKs in its direction. The two modes offer different delivery guarantees. Final ACKs observed after process return · 0.

| Server | Result | Response path | Blocks | Datagrams | Client bytes | Server bytes |
|---|---|---|---:|---:|---:|---:|
| [Coaptic 1e43e51](q64-get.json.gz#/runs/1e43e5129076c8dc650d0ac5868d9eacc092ea2b) | PASS | Empty ACK + 32 NON, 3 follow-up GETs | 32 | 37 | 126 | 2788 |
| [Coaptic 18909fa](q64-get.json.gz#/runs/18909fa73a92b9ee328a08359ddd6bb5708e8f4f) | PASS | Empty ACK + 32 NON, 3 follow-up GETs | 32 | 37 | 126 | 2788 |
| [libcoap 4.3.5](q64-get.json.gz#/runs/libcoap) | PASS | Piggyback + 31 CON, 31 client ACKs | 32 | 64 | 155 | 2816 |

One transfer per arm. Retain the two response modes separately. No ranking, general conformance, link loss, protection, congestion or Go 3.6.0 claim.

### Go 3.9.2 role fixture

Validation `186c4fd8c56aae63e7989c4dcc97a3cb7f4c4455`.

Supplementary public reference examples, conditional on OSCORE support. Compile the selected stock Go files in an isolated test package with a test-only observer. Create six contexts and check each role independently. Both deriveKey outputs, context IV and both nonces must match the published bytes. Check active sender Seal with independent cryptography AESCCM and recipient Open with separate reference ciphertext. Seal and Open are additional controls.

Package test on Windows x64. A dash in the record means absent. Volatile test contexts. No UDP, CPU, persistence or plgd 3.6.0 grade.

| Example | Role | Grade | Observed |
|---|---|---|---|
| RFC 8613#appendix-C.1.1 | client | [PASS](plgd-roles.json#/observations/0) | Both IDs, both keys, common IV, both nonces, Seal and Open agreed. |
| RFC 8613#appendix-C.1.2 | server | [PASS](plgd-roles.json#/observations/1) | Both IDs, both keys, common IV, both nonces, Seal and Open agreed. |
| RFC 8613#appendix-C.2.1 | client | [PASS](plgd-roles.json#/observations/2) | Both IDs, both keys, common IV, both nonces, Seal and Open agreed. |
| RFC 8613#appendix-C.2.2 | server | [PASS](plgd-roles.json#/observations/3) | Both IDs, both keys, common IV, both nonces, Seal and Open agreed. |
| RFC 8613#appendix-C.3.1 | client | [PASS](plgd-roles.json#/observations/4) | Both IDs, both keys, common IV, both nonces, Seal and Open agreed. |
| RFC 8613#appendix-C.3.2 | server | [PASS](plgd-roles.json#/observations/5) | Both IDs, both keys, common IV, both nonces, Seal and Open agreed. |

### Native Go and Python OSCORE

Windows IPv4 UDP loopback. Forwarding relay. One persistent server per direction. Fresh client per request, sequences 0, 100, 300. Five seconds per exchange. One attempt per role with a sixteen second host limit per operation.

Public volatile test contexts. The wire decoder shares aiocoap with one endpoint. No timing grade, negative controls, storage or setup claim.

| Direction | Status | Datagrams | Observed |
|---|---|---|---|
| plgd-3.9.2 -> aiocoap | [PASS](plgd-python.json#/runs/plgd-3.9.2->aiocoap) | 6 | 2.05 core-test-payload, empty 2.01, 2.05 alpha. Three authenticated exchanges. |
| aiocoap -> plgd-3.9.2 | [PASS](plgd-python.json#/runs/aiocoap->plgd-3.9.2) | 6 | 2.05 core-test-payload, empty 2.01, 2.05 alpha. Three authenticated exchanges. |

### Classic Block2 under a single lost request

Suppress the first request for Block2 NUM 1 on a 1,024-byte GET. Check the same request arrives within the fixture window of 1 to 6 seconds. This does not test timer randomization. Read the complete body at the client. The sender must clear M on every Block2 request. Receivers ignore this bit. Count the retransmission separately.

Five Go client checks per version. Origins are controls. The reference is a fixture. Go 3.6.0 received one 64-byte block and delivered no complete body. Same common-coap adapter source and four server binaries. Versions include dependency and toolchain differences. No throughput, CPU, independent server grade or causal attribution.

[RFC 7959 section 2.3](https://www.rfc-editor.org/rfc/rfc7959.html#section-2.3) defines the sender requirement. Coaptic server 09e8357.

| Origin | Go | Sender | Retry ms | Completed blocks | Complete body bytes | Requests with M / sent |
|---|---|---|---:|---:|---:|---:|
| reference | 3.6.0 | [FAIL](go-loss-1.json#/rows/reference) | None in 12.5 s | 1 | 0 | 1 / 2 |
| reference | 3.9.2 | [FAIL](go-loss-392.json#/rows/reference) | 3999.108 | 16 | 1024 | 16 / 17 |
| coaptic | 3.6.0 | [FAIL](go-loss-1.json#/rows/coaptic) | None in 12.5 s | 1 | 0 | 1 / 2 |
| coaptic | 3.9.2 | [FAIL](go-loss-392.json#/rows/coaptic) | 3999.978 | 16 | 1024 | 16 / 17 |
| libcoap | 3.6.0 | [FAIL](go-loss-1.json#/rows/libcoap) | None in 12.5 s | 1 | 0 | 1 / 2 |
| libcoap | 3.9.2 | [FAIL](go-loss-392.json#/rows/libcoap) | 3998.521 | 16 | 1024 | 16 / 17 |
| coap-rs | 3.6.0 | [FAIL](go-loss-1.json#/rows/coap-rs) | None in 12.5 s | 1 | 0 | 1 / 2 |
| coap-rs | 3.9.2 | [FAIL](go-loss-392.json#/rows/coap-rs) | 3999.825 | 16 | 1024 | 16 / 17 |
| aiocoap | 3.6.0 | [FAIL](go-loss-1.json#/rows/aiocoap) | None in 12.5 s | 1 | 0 | 1 / 2 |
| aiocoap | 3.9.2 | [FAIL](go-loss-392.json#/rows/aiocoap) | 3999.281 | 16 | 1024 | 16 / 17 |

## Original independent profile history

Historical fixture verdicts from seven original receipts. Includes earlier failures and diagnostic retries. The option tests use libedhoc cryptography and a custom aiocoap envelope. Their eleven selectors overlap later EDHOC campaigns. No current release, speed or stability credit.

[18 selectors](../../../../../tools/interop/independent-profiles.json) across 33 attempts. Queued run 39255898990 never executed. The 181 process cases are a separate inventory. Links identify receipt metadata. Use the original SHA and zero-based case index for a private audit. See the [fixture corrections and remaining server exit](../../../../../tools/qualification/evidence/independent-observe/README.md).

| Selector | Peer | RFC | Receipt | Core / suite | Result | Selected | Observed |
|---|---|---|---|---|---|---|---|
| observe-selected-query:coaptic->libcoap | libcoap 851533c3c on Linux | 7641 §§3.1, 3.6 | [original-profiles](../../../../../tools/interop/independent-profiles.json#/receipts/original-profiles) /cases/0 | 7bb32c946 / f6151265c | FAIL | No | Unexpected response code. |
| observe-selected-fetch:coaptic->libcoap | libcoap 851533c3c on Linux | 8132 §2.4, 7641 §§3.1, 3.6 | [original-profiles](../../../../../tools/interop/independent-profiles.json#/receipts/original-profiles) /cases/1 | 7bb32c946 / f6151265c | FAIL | No | Unexpected response code. |
| observe-con-q:coaptic->libcoap | libcoap 851533c3c on Linux | 9177 §4.5, 7641 §3.6 | [original-profiles](../../../../../tools/interop/independent-profiles.json#/receipts/original-profiles) /cases/2 | 7bb32c946 / f6151265c | FAIL | No | Initial representation incomplete. |
| observe-selected-query:libcoap->coaptic | libcoap 851533c3c on Linux | 7641 §§3.1, 3.6 | [original-profiles](../../../../../tools/interop/independent-profiles.json#/receipts/original-profiles) /cases/3 | 7bb32c946 / f6151265c | FAIL | No | Initial representation incomplete. |
| observe-selected-fetch:libcoap->coaptic | libcoap 851533c3c on Linux | 8132 §2.4, 7641 §§3.1, 3.6 | [original-profiles](../../../../../tools/interop/independent-profiles.json#/receipts/original-profiles) /cases/4 | 7bb32c946 / f6151265c | FAIL | No | Initial representation incomplete. |
| observe-con-q:libcoap->coaptic | libcoap 851533c3c on Linux | 9177 §4.5, 7641 §3.6 | [original-profiles](../../../../../tools/interop/independent-profiles.json#/receipts/original-profiles) /cases/5 | 7bb32c946 / f6151265c | FAIL | No | Initial representation incomplete. |
| protected-token-boundary:libcoap->coaptic | libcoap 851533c3c on Linux | 8974 §2.1, 8613 §§8.2, 8.4 | [original-profiles](../../../../../tools/interop/independent-profiles.json#/receipts/original-profiles) /cases/6 | 7bb32c946 / f6151265c | PASS | Yes | 32 B POST /counter returned 2.04 twice. Authenticated 4.00 on 64 B GET /, no application POST. Integrity control timed out. Counters 1, 1, 1, 2. |
| edhoc-options:elective-request:ACK | libedhoc 0363bd3af with custom aiocoap envelope | 7252 §5.4.1, 9528 §A.2 | [bootstrap-options](../../../../../tools/interop/independent-profiles.json#/receipts/bootstrap-options) /cases/0 | ce7e817db / 8f88d76e8 | PASS | Yes | Coaptic responder. 12 datagrams, one handled PUT and one 2.04 response. |
| edhoc-options:critical-initial:ACK | libedhoc 0363bd3af with custom aiocoap envelope | 7252 §5.4.1, 9528 §A.2 | [bootstrap-options](../../../../../tools/interop/independent-profiles.json#/receipts/bootstrap-options) /cases/1 | ce7e817db / 8f88d76e8 | PASS | Yes | Coaptic responder. 10 datagrams, one handled PUT and one 2.04 response. |
| edhoc-options:elective-response:ACK | libedhoc 0363bd3af with custom aiocoap envelope | 7252 §5.4.1, 9528 §A.2 | [bootstrap-options](../../../../../tools/interop/independent-profiles.json#/receipts/bootstrap-options) /cases/2 | ce7e817db / 8f88d76e8 | PASS | Yes | Coaptic initiator. 8 datagrams, one handled PUT and one 2.04 response. |
| edhoc-options:elective-response:CON | libedhoc 0363bd3af with custom aiocoap envelope | 7252 §5.4.1, 9528 §A.2 | [bootstrap-options](../../../../../tools/interop/independent-profiles.json#/receipts/bootstrap-options) /cases/3 | ce7e817db / 8f88d76e8 | PASS | Yes | Coaptic initiator. 10 datagrams, one handled PUT and one 2.04 response. |
| edhoc-options:elective-response:NON | libedhoc 0363bd3af with custom aiocoap envelope | 7252 §5.4.1, 9528 §A.2 | [bootstrap-options](../../../../../tools/interop/independent-profiles.json#/receipts/bootstrap-options) /cases/4 | ce7e817db / 8f88d76e8 | PASS | Yes | Coaptic initiator. 8 datagrams, one handled PUT and one 2.04 response. |
| edhoc-options:critical-response:ACK:2 | libedhoc 0363bd3af with custom aiocoap envelope | 7252 §5.4.1, 9528 §A.2 | [bootstrap-options](../../../../../tools/interop/independent-profiles.json#/receipts/bootstrap-options) /cases/5 | ce7e817db / 8f88d76e8 | PASS | Yes | Coaptic initiator. 9 datagrams, one handled PUT and one 2.04 response. |
| edhoc-options:critical-response:CON:2 | libedhoc 0363bd3af with custom aiocoap envelope | 7252 §5.4.1, 9528 §A.2 | [bootstrap-options](../../../../../tools/interop/independent-profiles.json#/receipts/bootstrap-options) /cases/6 | ce7e817db / 8f88d76e8 | PASS | Yes | Coaptic initiator. 12 datagrams, one handled PUT and one 2.04 response. |
| edhoc-options:critical-response:NON:2 | libedhoc 0363bd3af with custom aiocoap envelope | 7252 §5.4.1, 9528 §A.2 | [bootstrap-options](../../../../../tools/interop/independent-profiles.json#/receipts/bootstrap-options) /cases/7 | ce7e817db / 8f88d76e8 | PASS | Yes | Coaptic initiator. 9 datagrams, one handled PUT and one 2.04 response. |
| edhoc-options:critical-response:ACK:4 | libedhoc 0363bd3af with custom aiocoap envelope | 7252 §5.4.1, 9528 §A.2 | [bootstrap-options](../../../../../tools/interop/independent-profiles.json#/receipts/bootstrap-options) /cases/8 | ce7e817db / 8f88d76e8 | PASS | Yes | Coaptic initiator. 9 datagrams, one handled PUT and one 2.04 response. |
| edhoc-options:critical-response:CON:4 | libedhoc 0363bd3af with custom aiocoap envelope | 7252 §5.4.1, 9528 §A.2 | [bootstrap-options](../../../../../tools/interop/independent-profiles.json#/receipts/bootstrap-options) /cases/9 | ce7e817db / 8f88d76e8 | PASS | Yes | Coaptic initiator. 12 datagrams, one handled PUT and one 2.04 response. |
| edhoc-options:critical-response:NON:4 | libedhoc 0363bd3af with custom aiocoap envelope | 7252 §5.4.1, 9528 §A.2 | [bootstrap-options](../../../../../tools/interop/independent-profiles.json#/receipts/bootstrap-options) /cases/10 | ce7e817db / 8f88d76e8 | PASS | Yes | Coaptic initiator. 9 datagrams, one handled PUT and one 2.04 response. |
| observe-selected-query:coaptic->libcoap | libcoap 851533c3c on Windows | 7641 §§3.1, 3.6 | [windows-first](../../../../../tools/interop/independent-profiles.json#/receipts/windows-first) /cases/0 | 0bec95173 / 6de98bf63 | PASS | Yes | Three representations, each 96 B in 3 blocks. Fresh 2.05 and separate wire control. |
| observe-selected-fetch:coaptic->libcoap | libcoap 851533c3c on Windows | 8132 §2.4, 7641 §§3.1, 3.6 | [windows-first](../../../../../tools/interop/independent-profiles.json#/receipts/windows-first) /cases/1 | 0bec95173 / 6de98bf63 | PASS | Yes | Three representations, each 96 B in 3 blocks. Fresh 2.05 and separate wire control. |
| observe-con-q:coaptic->libcoap | libcoap 851533c3c on Windows | 9177 §4.5, 7641 §3.6 | [windows-first](../../../../../tools/interop/independent-profiles.json#/receipts/windows-first) /cases/2 | 0bec95173 / 6de98bf63 | FAIL | No | Second representation incomplete. |
| observe-selected-query:libcoap->coaptic | libcoap 851533c3c on Windows | 7641 §§3.1, 3.6 | [windows-first](../../../../../tools/interop/independent-profiles.json#/receipts/windows-first) /cases/3 | 0bec95173 / 6de98bf63 | FAIL | No | Timed out. |
| observe-selected-fetch:libcoap->coaptic | libcoap 851533c3c on Windows | 8132 §2.4, 7641 §§3.1, 3.6 | [windows-first](../../../../../tools/interop/independent-profiles.json#/receipts/windows-first) /cases/4 | 0bec95173 / 6de98bf63 | FAIL | No | Initial representation incomplete. |
| observe-con-q:libcoap->coaptic | libcoap 851533c3c on Windows | 9177 §4.5, 7641 §3.6 | [windows-first](../../../../../tools/interop/independent-profiles.json#/receipts/windows-first) /cases/5 | 0bec95173 / 6de98bf63 | FAIL | No | Second representation incomplete. |
| observe-con-q:coaptic->libcoap | libcoap 851533c3c on Windows | 9177 §4.5, 7641 §3.6 | [windows-four](../../../../../tools/interop/independent-profiles.json#/receipts/windows-four) /cases/0 | 389d5ab84 / ec8b26d28 | FAIL | No | Body or Size2 mismatch. |
| observe-selected-query:libcoap->coaptic | libcoap 851533c3c on Windows | 7641 §§3.1, 3.6 | [windows-four](../../../../../tools/interop/independent-profiles.json#/receipts/windows-four) /cases/1 | 389d5ab84 / ec8b26d28 | PASS | Yes | Three representations, each 96 B in 3 blocks. Fresh 2.05 and separate wire control. |
| observe-selected-fetch:libcoap->coaptic | libcoap 851533c3c on Windows | 8132 §2.4, 7641 §§3.1, 3.6 | [windows-four](../../../../../tools/interop/independent-profiles.json#/receipts/windows-four) /cases/2 | 389d5ab84 / ec8b26d28 | PASS | Yes | Three representations, each 96 B in 3 blocks. Fresh 2.05 and separate wire control. |
| observe-con-q:libcoap->coaptic | libcoap 851533c3c on Windows | 9177 §4.5, 7641 §3.6 | [windows-four](../../../../../tools/interop/independent-profiles.json#/receipts/windows-four) /cases/3 | 389d5ab84 / ec8b26d28 | FAIL | No | Second representation incomplete. |
| observe-con-q:coaptic->libcoap | libcoap 851533c3c on Windows | 9177 §4.5, 7641 §3.6 | [windows-q-first](../../../../../tools/interop/independent-profiles.json#/receipts/windows-q-first) /cases/0 | 389d5ab84 / da96572c4 | FAIL | No | Cancellation control failed in the original grader. |
| observe-con-q:libcoap->coaptic | libcoap 851533c3c on Windows | 9177 §4.5, 7641 §3.6 | [windows-q-first](../../../../../tools/interop/independent-profiles.json#/receipts/windows-q-first) /cases/1 | 389d5ab84 / da96572c4 | FAIL | No | Notification type control failed in the original grader. |
| observe-con-q:coaptic->libcoap | libcoap 851533c3c on Windows (reused build) | 9177 §4.5, 7641 §3.6 | [windows-q-controls](../../../../../tools/interop/independent-profiles.json#/receipts/windows-q-controls) /cases/0 | 389d5ab84 / 208cb149f | PASS | Yes | Three representations, each 704 B in 22 blocks. Fresh 2.05 and separate wire control. SZX 6 to 1. |
| observe-con-q:libcoap->coaptic | libcoap 851533c3c on Windows (reused build) | 9177 §4.5, 7641 §3.6 | [windows-q-controls](../../../../../tools/interop/independent-profiles.json#/receipts/windows-q-controls) /cases/1 | 389d5ab84 / 208cb149f | FAIL | No | Fresh request timed out. Server exit remains unexplained (issue 115). |
| observe-con-q:libcoap->coaptic | libcoap 851533c3c on Windows (reused build) | 9177 §4.5, 7641 §3.6 | [windows-q-reverse](../../../../../tools/interop/independent-profiles.json#/receipts/windows-q-reverse) /cases/0 | 389d5ab84 / 208cb149f | PASS | Yes | Three representations, each 704 B in 22 blocks. Fresh 2.05 and separate wire control. SZX 1 to 1. |

## Current two-client Block2 measurements

[All 36 windows and controls](CURRENT-BLOCK2.md) · [Earlier campaign](SUSTAINED.md). Different versions, separate results.

Diagnostic only. Existing executable and adapter costs. Storage and service guarantees differ. No client library, blockwise memory parity, protected, or CPU qualification. Private and peak working-set counts overlap. The driver includes Python wire verification.

| Server | Windows | Verified | Late in full windows | Prefix | Late in prefix | Server µs/body median [range] | Coaptic CPU | Reason |
|---|---:|---:|---:|---:|---:|---:|---|---|
| coaptic dc685f9 | 6/6 | 18288 | 2 | 0 | 0 | 351.15 [307.58, 451.12] | control | Same program or repeat control. |
| libcoap 4.3.5 | 6/6 | 18288 | 0 | 0 | 0 | 410.10 [322.96, 492.13] | unresolved | direction or repeat variation |
| go-coap 3.9.2 | 6/6 | 18288 | 3144 | 0 | 0 | 1904.43 [1778.83, 2081.28] | unresolved | offered schedule |
| coap-rs 0.29.0 | 6/6 | 18288 | 0 | 0 | 0 | 712.56 [661.29, 768.95] | lower | All six paired rounds cleared the diagnostic guards. |
| aiocoap 0.4.16 | 4/6 | 12192 | 12192 | 4124 | 4124 | 4682.89 [4480.40, 5213.46] | unresolved | interrupted window, offered schedule |
| repeat dc685f9 | 6/6 | 18288 | 0 | 0 | 0 | 356.28 [312.71, 507.50] | control | Same program or repeat control. |

## Client endurance across two overlapping runs

Each row is 30 minutes with one native UDP client, 60 single-request losses and 120 subsequent recovery reads. A retry must start at least 1.9 s after the dropped request and complete within 6 s of dispatch. Other reads have a 100 ms limit. Absolute p95 drift must be at most 5 ms and sampled private growth at most 8 MiB. Only the second run checks the socket owner every epoch. Run 1 measured the Python launcher, so its process counters are excluded. Timings include IPC and the test driver. The runs overlapped on this shared host. No CPU, memory or latency ranking. See [limits and reproduction](../../../CLIENT-SOAK.md).

| Client | Run | Result | Verified | Late retries | Max retry s | Max ordinary ms | First → last steady p95 ms | Peak private growth KiB |
|---|---|---|---:|---:|---:|---:|---:|---:|
| coaptic | [1](clients-1.json) | PASS | 1620 | 0 | 2.0131 | 0.690 | 0.289 → 0.310 | 28.0 |
| coaptic | [2](clients-2.json) | PASS | 1620 | 0 | 2.0129 | 0.625 | 0.307 → 0.315 | 36.0 |
| aiocoap | [1](clients-1.json) | NOT TESTED | 1620 | 0 | 2.9989 | 2.167 | 1.091 → 0.913 | Excluded |
| aiocoap | [2](clients-2.json) | PASS | 1620 | 0 | 3.0049 | 2.006 | 0.916 → 0.966 | 1,024.0 |
| coap-rs | [1](clients-1.json) | PASS | 1620 | 0 | 3.0072 | 0.719 | 0.353 → 0.304 | 40.0 |
| coap-rs | [2](clients-2.json) | PASS | 1620 | 0 | 2.9471 | 0.795 | 0.291 → 0.382 | 36.0 |
| go-coap | [1](clients-1.json) | FAIL | 1620 | 15 | 6.4502 | 59.825 | 21.682 → 12.822 | 3,964.0 |
| go-coap | [2](clients-2.json) | FAIL | 1620 | 14 | 6.2343 | 48.687 | 0.491 → 14.423 | 5,092.0 |
| libcoap | [1](clients-1.json) | PASS | 1620 | 0 | 3.0087 | 2.347 | 0.328 → 0.297 | 40.0 |
| libcoap | [2](clients-2.json) | PASS | 1620 | 0 | 2.9744 | 4.121 | 0.246 → 0.303 | 40.0 |

## Duplicate PUT and final Block1 ACK

Earlier upload servers. Compare each pair of observations with and without an intervening counter GET. Matched ACK bytes alone do not establish one effect. Repeated calls to the idempotent PUT handler fail this fixture. RFC 7252 section 4.5 permits relaxed duplicate handling. An Empty ACK is valid but does not deliver the required stored response. The final column counts intermediate M-bit observations separately from the retry verdict. See [policy](../../../BLOCK1-RETRY.md).

| Server | Profile | Result | Retry reply | Same ACK | Effect counts | Fresh write | Continue M=0 |
|---|---|---|---|---|---|---|---:|
| coaptic | Ordinary PUT / Intervening GET | PASS | ACK 2.04 | True | [0, 1, 1, 2] | True | 0 |
| coaptic | Ordinary PUT / No intervening GET | PASS | ACK 2.04 | True | [0, 1, 2] | True | 0 |
| coaptic | Block1 / Intervening GET | PASS | ACK 2.04 | True | [0, 0, 1, 1, 1, 2] | True | 0 |
| coaptic | Block1 / No intervening GET | PASS | ACK 2.04 | True | [0, 0, 1, 1, 2] | True | 0 |
| libcoap | Ordinary PUT / Intervening GET | FAIL | ACK 2.04 | True | [0, 1, 2, 3] | True | 0 |
| libcoap | Ordinary PUT / No intervening GET | FAIL | ACK 2.04 | True | [0, 2, 3] | True | 0 |
| libcoap | Block1 / Intervening GET | FAIL | Empty ACK | False | [0, 0, 1, 1, 1, 2] | True | 0 |
| libcoap | Block1 / No intervening GET | FAIL | Empty ACK | False | [0, 0, 1, 1, 2] | True | 0 |
| go-coap | Ordinary PUT / Intervening GET | PASS | ACK 2.04 | True | [0, 1, 1, 2] | True | 0 |
| go-coap | Ordinary PUT / No intervening GET | PASS | ACK 2.04 | True | [0, 1, 2] | True | 0 |
| go-coap | Block1 / Intervening GET | PASS | ACK 2.04 | True | [0, 0, 1, 1, 1, 2] | True | 0 |
| go-coap | Block1 / No intervening GET | PASS | ACK 2.04 | True | [0, 0, 1, 1, 2] | True | 0 |
| coap-rs | Ordinary PUT / Intervening GET | FAIL | ACK 2.04 | True | [0, 1, 2, 3] | True | 0 |
| coap-rs | Ordinary PUT / No intervening GET | FAIL | ACK 2.04 | True | [0, 2, 3] | True | 0 |
| coap-rs | Block1 / Intervening GET | FAIL | ACK 4.00 | False | [0, 0, 1, 1, 1, 2] | True | 30 |
| coap-rs | Block1 / No intervening GET | FAIL | ACK 4.00 | False | [0, 0, 1, 1, 2] | True | 30 |
| aiocoap | Ordinary PUT / Intervening GET | PASS | ACK 2.04 | True | [0, 1, 1, 2] | True | 0 |
| aiocoap | Ordinary PUT / No intervening GET | PASS | ACK 2.04 | True | [0, 1, 2] | True | 0 |
| aiocoap | Block1 / Intervening GET | PASS | ACK 2.04 | True | [0, 0, 1, 1, 1, 2] | True | 0 |
| aiocoap | Block1 / No intervening GET | PASS | ACK 2.04 | True | [0, 0, 1, 1, 2] | True | 0 |

## Unmeasured obligations in the original schedule

| Case | Cells | Remaining evidence or applicability decision |
|---|---:|---|
| P-QBLOCK | 6 | No native Q transfer in Go 3.6.0, coap-rs or Python here. The separate 3.9.2 supplement verifies both Go transfers. The six fragment controls and separate directed server tests include a matched Go refusal at 64 B. None completes both native 2,000-byte transfers for these peers. No approved exclusions. |
| S-OSCORE-KAT | 4 | The selected Go 3.6.0 and coap-rs profiles expose no C.1 derivation. The separate Go 3.9.2 package fixture verified both roles. The Aquilliam tests also stay separate. |
| S-OSCORE-INTEROP | 14 | These directions include Go 3.6.0 or coap-rs. Go 3.9.2 native positive checks do not cover the full refusal sequence. |
| S-EDHOC | 18 | The shared-Lakers Coaptic and aiocoap controls are partial. Other native directions need matched method, suite and credentials. Independent libedhoc and Aquilliam controls remain separate. |
| S-EDHOC-COAP | 18 | Aquilliam and Coaptic exchanged protected data in both directions. The original five-stack directions still require compatible native implementations. |
| S-EDHOC-COMBINED | 20 | Optional combined request. Confirm compatible endpoint builds and prove the combined operation separately. |
| S-PERSISTENCE | 10 | Actual power interruption and durable-state recovery for each applicable role. Host restart is insufficient. |

Additional work outside this schedule includes the partial trials above, all eligible workload comparisons, source parity and physical deployment. See [the audit](../../../BATCH.md).

## Capacity by role and measured boundary

These profiles exercise different resources. Queued work, refusal, datagram limits and application slots cannot be ranked together. Follow each trial for its limits.

| Stack | Role | Boundary | Trial | Reuse and observed behavior |
|---|---|---|---|---|
| coaptic | client | [Two Calls and two TX bodies](tagged-1.json#/row/result) | PASS | Two saturations, no leaks in monitored pools. Same run as tagged PUT. |
| coaptic | client | [Constrained RX 1,152 B with one guard byte](coaptic-limit-1.json#/row) | PASS | 7 verified. 3 refusals at 1,153, 1,154 and 1,501 B. 3 recovered on the same Call. Two more small GETs completed. Every sampled Call and datagram slot returned to idle. |
| aiocoap | client | [NSTART 1, two CON GETs per cycle](aiocoap-limit-1.json#/row) | PASS | ACK holds of 400.37 and 408.40 ms. 2 queued, 0 immediately refused. 4 verified, 2 in the second cycle. Queue depth unknown. |
| coap-rs | client | [TX 1,279 / 1,280 / 1,281 B](rs-limit-1.json#/result/tx) | PASS | exact, exact, encoder refusal, exact. One small control. |
| coap-rs | client | [RX 1,499 / 1,500 / 1,501 B](rs-limit-1.json#/result/rx) | FAIL | exact, exact, WSAEMSGSIZE, WSAEMSGSIZE, WSAEMSGSIZE. 0 of two small controls recovered. A stored socket error can recur. |
| go-coap | client | [Go native per-path and connection limits of two](queue-1.json#/row) | PASS | Two outstanding after Empty ACKs. Queued deadlines at 400519 and 400395 µs. No immediate refusal. Five verified, three after reuse. |
| libcoap | client | [NSTART 1, two CON GETs per cycle](libcoap-limit-1.json#/row) | PASS | ACK holds of 409.95 and 416.54 ms. 2 queued, 0 immediately refused. 4 verified, 2 in the second cycle. Queue depth unknown. |
| libcoap | client | [NSTART 1, fresh CMake archive](libcoap-source-1.json#/row) | PASS | 4 verified, 2 queued, 0 immediately refused, 2 reused. Stock source 851533c, serial event loop. Queue depth unknown. |
| coaptic | server | [Observe relations, two waves](capacity-1.json#/rows/coaptic) | PASS | Observed 2 subscribers in each wave. 4 removals and 2 no-op cancellations. Third GET declined Observe. Both slots reused. |
| aiocoap | server | [Observe relations, two waves](capacity-1.json#/rows/aiocoap) | PARTIAL | Observed 3 subscribers in each wave. 6 removals and 0 no-op cancellations. No declared ceiling. |
| coap-rs | server | [Observe relations, two waves](capacity-1.json#/rows/coap-rs) | FAIL | Observed 3 subscribers in each wave. 6 removals and 0 no-op cancellations. No declared ceiling. 6 missing ACKs. Capacity PARTIAL. |
| go-coap | server | [Go application, Go default writer](go-observe-1.json#/rows/default/capacity) | PASS | Two application slots, 2 notified in each wave. Third registration declined, both slots reused. No library capacity inference. |
| go-coap | server | [Go application, WithBlockwise(false)](go-observe-1.json#/rows/single/capacity) | PASS | Two application slots, 2 notified in each wave. Third registration declined, both slots reused. No library capacity inference. |
| libcoap | server | [Observe relations, two waves](capacity-1.json#/rows/libcoap) | PARTIAL | Observed 3 subscribers in each wave. 6 removals and 0 no-op cancellations. No declared ceiling. |

## Coaptic duplicate history on Windows x64

Source 72ef786a9 to da69b4973. These are whole App bytes from [replay_scale](../results.json). The 256-entry rows describe the same capacity with different occupancy. This does not measure transfer buffers, process memory or an ESP32.

| Capacity | Live | Baseline B | Candidate B | Saved B |
|---:|---:|---:|---:|---:|
| 4 | 4 | 24936 | 24904 | 32 |
| 32 | 32 | 33920 | 33664 | 256 |
| 256 | 1 | 105824 | 103776 | 2048 |
| 256 | 256 | 105824 | 103776 | 2048 |

## Independent EDHOC method 3 by source revision

Coaptic and libedhoc. These checks do not fill five-stack pair cells. The interactive view includes the pinned peer, inputs and pointers. See /edhoc_history in the base file for earlier failures.

| Fixture | Core | Passed | Total |
|---|---|---:|---:|
| Candidate profiles | e07fcaddd | 24 | 24 |
| Candidate udp | e07fcaddd | 17 | 17 |
| Candidate options | e07fcaddd | 11 | 11 |
| Candidate wire | e07fcaddd | 12 | 12 |
| Candidate recovery | e07fcaddd | 16 | 16 |
| Earlier profiles | 41ea693f0 | 24 | 24 |
| Earlier udp | 41ea693f0 | 17 | 17 |
| Earlier options | 41ea693f0 | 11 | 11 |
| Earlier wire | 41ea693f0 | 12 | 12 |
| Earlier recovery | 5da2509db | 16 | 16 |

## Physical LAN evidence

Unprotected Ethernet on one LAN. The Windows PC used two different client paths. Only proxy C hosted ESP32 libcoap. Report the 24 relayed identity reads separately. Direct reads exclude the bracketing identity checks. The direct large replies include ETag. The relayed replies omit it. No cross-run ranking.

| Client | Path | Reply | Body B | Verified | Median ms | p95 ms | Max ms |
|---|---|---|---:|---:|---:|---:|---:|
| Python socket + aiocoap codec | test | piggyback | 7 | 24 | 3.301 | 4.357 | 5.047 |
| Python socket + aiocoap codec | test | separate-con | 7 | 24 | 4.803 | 6.071 | 6.833 |
| Python socket + aiocoap codec | large | piggyback | 2000 | 24 | 5.907 | 8.414 | 9.752 |
| Python socket + aiocoap codec | large | separate-con | 2000 | 24 | 11.356 | 14.15 | 16.581 |
| Coaptic via UDP relay | identity | piggyback | 32 | 24 | 4.079 | 5.648 | 5.804 |
| Coaptic via UDP relay | test | piggyback | 7 | 24 | 3.068 | 5.607 | 6.113 |
| Coaptic via UDP relay | large | piggyback | 2000 | 24 | 8.634 | 10.635 | 10.702 |

Proxy management RTT uses a separate encrypted channel. Medians cover the monitoring full monitoring interval or probes wholly inside or outside the relayed bursts. The 30 s service window starts at readiness. Of 994 outside-burst probes, only 468 are wholly inside this window. The service-only analysis is descriptive. Direct sampling cannot isolate bursts. Spacing is the median gap between probe completions. Deploy and restore show timeouts per 40 separately sampled probes across each reboot. The separate deployment identity failure is excluded from those counts.

| Trial | Proxy | Service scanner snapshots / total | Max detection age s | Service probes / total | Crossing | Spacing ms | Full monitor RTT median ms | Burst n / ms | Service outside bursts n / ms | All outside bursts n / ms | Deploy | Restore |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| LAN-ESP32-GET-01 | A | 2 / 4 | 0.286 | 12 / 32 | 0 | 2506.341 | 3.386 | n/a | n/a | n/a | 0 | 0 |
| LAN-ESP32-GET-01 | B | 2 / 4 | 0.842 | 12 / 32 | 0 | 2506.269 | 3.34 | n/a | n/a | n/a | 0 | 0 |
| LAN-ESP32-GET-01 | C | 2 / 4 | 0.237 | 12 / 32 | 0 | 2506.176 | 3.304 | n/a | n/a | n/a | 4 | 4 |
| LAN-COAPTIC-GET-02 | A | 3 / 5 | 0.316 | 474 / 1000 | 0 | 63.834 | 3.355 | 6 / 3.44 | 468 / 3.363 | 994 / 3.354 | 0 | 0 |
| LAN-COAPTIC-GET-02 | B | 3 / 5 | 0.417 | 474 / 1000 | 0 | 63.809 | 3.272 | 6 / 3.218 | 468 / 3.274 | 994 / 3.273 | 0 | 0 |
| LAN-COAPTIC-GET-02 | C | 3 / 5 | 0.321 | 474 / 1000 | 1 | 63.835 | 3.159 | 6 / 7.135 | 468 / 3.185 | 994 / 3.155 | 4 | 4 |

No Bluetooth throughput, causal, routed, cloud or candidate qualification claim. Proxy C returned to proxy-only service after each test. Each reboot also interrupted monitoring. Reported free memory and stack figures are separate device readings. They cannot be summed or attributed to the CoAP library.

* LAN-ESP32-GET-01 PASS. Proxy burst performance NOT TESTED. Client elapsed includes encoding, socket calls, verification and final ACK send. Datagram timestamps are relative perf_counter_ns. Device log receipt, group and health times are host wall ns relative to readiness. No synchronized device clock. Device 8-bit heap free at readiness 90516 B, minimum reported at cleanup 88540 B. Task stack reserved 16384 B, minimum free 13952 B. Refusals 0. See ../results.json#/ethernet_trial.
* LAN-COAPTIC-GET-02 PASS. Proxy burst performance PARTIAL. Operation times include a requested 1 ms synchronous wait and relay. The 50 ms probe target is subject to host scheduling. Each burst spans its first and last relay packet. Only whole probe intervals inside count as overlapping. Device 8-bit heap free at readiness 90588 B, minimum reported at cleanup 87612 B. Task stack reserved 16384 B, minimum free 14028 B. Refusals 0. See ../results.json#/lan_client.

## Standards review

Checked 25 RFCs on 2026-12-13 UTC. See the [source metadata](errata-catalog-1.json) and [applicability notes](../../../standards.md). The status refers to the correction. It gives no implementation credit.

| Standard | Section | Erratum | Status | Effect in this suite |
|---|---|---|---|---|
| RFC6690 | 2 | [3751](https://www.rfc-editor.org/errata/eid3751) | Held for Document Update | No change to the test oracle. |
| RFC7252 | 6.4 | [4895](https://www.rfc-editor.org/errata/eid4895) | Held for Document Update | No change to the test oracle. |
| RFC7252 | 6.1 | [4946](https://www.rfc-editor.org/errata/eid4946) | Rejected | No change to the test oracle. |
| RFC7252 | 6.2 | [4947](https://www.rfc-editor.org/errata/eid4947) | Rejected | No change to the test oracle. |
| RFC7252 | 5.6 | [4948](https://www.rfc-editor.org/errata/eid4948) | Verified | Applies to caches. An origin-server result gives no cache credit. |
| RFC7252 | 5.10.7 | [4949](https://www.rfc-editor.org/errata/eid4949) | Verified | Reserved response options alongside Location-Path or Location-Query need a specific client test. |
| RFC7252 | 12.3 | [4954](https://www.rfc-editor.org/errata/eid4954) | Verified | Registry terminology only. No endpoint verdict changes. |
| RFC7252 | 7.2.1 | [5078](https://www.rfc-editor.org/errata/eid5078) | Verified | A produced link cannot repeat ct. Parser acceptance is a separate question. |
| RFC6690 | 2 | [5254](https://www.rfc-editor.org/errata/eid5254) | Rejected | No change to the test oracle. |
| RFC7252 | 5.3.1 | [5284](https://www.rfc-editor.org/errata/eid5284) | Rejected | No change to the test oracle. |
| RFC7252 | 4.4 | [5429](https://www.rfc-editor.org/errata/eid5429) | Rejected | No change to the test oracle. |
| RFC7959 | 2.1 | [6083](https://www.rfc-editor.org/errata/eid6083) | Held for Document Update | No change to the test oracle. |
| RFC7959 | 3 | [7523](https://www.rfc-editor.org/errata/eid7523) | Verified | Example labels show byte sizes. Decode SZX as an exponent. |
| RFC9147 | 8 | [8047](https://www.rfc-editor.org/errata/eid8047) | Reported | No change to the test oracle. |
| RFC9147 | 5.2 | [8048](https://www.rfc-editor.org/errata/eid8048) | Reported | No change to the test oracle. |
| RFC9147 | 8 | [8050](https://www.rfc-editor.org/errata/eid8050) | Reported | No change to the test oracle. |
| RFC9147 | 6.1 | [8051](https://www.rfc-editor.org/errata/eid8051) | Reported | No change to the test oracle. |
| RFC9147 | 5 | [8066](https://www.rfc-editor.org/errata/eid8066) | Reported | No change to the test oracle. |
| RFC9147 | 5.3 | [8067](https://www.rfc-editor.org/errata/eid8067) | Reported | No change to the test oracle. |
| RFC9147 | 4.1 | [8100](https://www.rfc-editor.org/errata/eid8100) | Verified | DTLS 1.3 plaintext ACK uses 26. A DTLS 1.2 result gives no DTLS 1.3 credit. |
| RFC9147 | 7 | [8107](https://www.rfc-editor.org/errata/eid8107) | Reported | No change to the test oracle. |
| RFC9147 | 7.2 | [8108](https://www.rfc-editor.org/errata/eid8108) | Reported | No change to the test oracle. |
| RFC9147 | 4 | [8141](https://www.rfc-editor.org/errata/eid8141) | Reported | No change to the test oracle. |
| RFC8613 | 7.3 | [8229](https://www.rfc-editor.org/errata/eid8229) | Verified | Request binding alone cannot establish that an OSCORE server is alive. |
| RFC8613 | 8.4 | [8230](https://www.rfc-editor.org/errata/eid8230) | Held for Document Update | The OSCORE fixture has no claim about context invalidation at key limits. |
| RFC9528 | C.2 | [8258](https://www.rfc-editor.org/errata/eid8258) | Reported | No EDHOC CDDL compliance claim from these exchanges. |
| RFC9528 | 5.4.2 | [8272](https://www.rfc-editor.org/errata/eid8272) | Reported | Volatile EDHOC testing gives no identifier persistence credit. |
| RFC8949 | 5.6.1 | [8589](https://www.rfc-editor.org/errata/eid8589) | Verified | NaN map-key equivalence matters only if the CBOR profile permits these keys. |
| RFC9175 | 2.4. | [9031](https://www.rfc-editor.org/errata/eid9031) | Reported | No change to the test oracle. |
| RFC7252 | 5.7.1 | [9245](https://www.rfc-editor.org/errata/eid9245) | Reported | No change to the test oracle. |

## SmallDevice Block2 on Windows x64

Client and server App sizes include the adapter and its scratch. The scoped sum adds each App, one 2,001-byte backing object and one 2,000-byte output. Both builds reserve one security context per App in both modes.

| Revision | Security | Client App B | Server App B | Scoped sum B | Verified bodies | Transmitted datagrams | CoAP bytes |
|---|---|---:|---:|---:|---:|---:|---:|
| [72ef786a9](body-layout-1.json) | unprotected | 25680 | 25680 | 55361 | 4 | 16 | 8296 |
| [72ef786a9](body-layout-1.json) | oscore | 25680 | 25680 | 55361 | 4 | 16 | 8496 |
| [25207ace1](body-layout-1.json) | unprotected | 25648 | 25648 | 55297 | 4 | 16 | 8296 |
| [25207ace1](body-layout-1.json) | oscore | 25648 | 25648 | 55297 | 4 | 16 | 8496 |

Self-pair, one retained response at a time. No injected duplicate. OSCORE counters and recovered bytes do not independently prove protected wire encoding. Totals exclude the observer, its copies, other locals, stack high-water, heap, code, runtime and kernel. No peak RAM, independent peer comparison, device, timing, persistent security or sustained load claim.

## Independent EDHOC and first protected PUT

Method 3, suite 2, message 4. Public test CCS by KID. Fresh ephemeral material. NSTART 1, 384 B bootstrap and 1280 B datagram, constrained App, no blockwise. IPv4 loopback. libedhoc handles EDHOC, Python supplies its envelope and aiocoap 0.4.16 processes OSCORE. No native aiocoap EDHOC credit.

Four rounds alternate first role. Two builds per role in ABBA order, then BAAB. Repeats use identical executables. No drops or retries. One protected PUT from the initiator to /provisioned, Content-Format 42. Keep every attempt. Stop on setup error. No second use of a context.

Only the two native children restarted on each attempt. A single Python
driver created fresh OSCORE contexts throughout. The observer recorded six
datagrams per attempt. Trailing traffic after the final observation was
outside the measurement. The initiator's PUT can queue during context
validation. The responder's observed PUT begins after request protection.
The retained record binds checks, roles, bytes, counts and timestamps.
Rechecking the application contents and exporter freshness requires a
fresh live run. No context or credential bytes are retained.

Four correlated messages. Independent credential, principal, role, derived key and IV checks. One exact authenticated binary PUT and Changed reply. Check application bytes on both sides, terminal counts and exits. No repeated export.

Observer spans from M1 to M4 and from the first protected request to its ACK. Stamp immediately before send or after receive. Also time from M1 until the final application receipt is checked. Durations include observer work. No subtraction.

Debug Rust builds differ in source and codegen units. No speed rank or CPU claim. M1–M4 excludes initiator preparation and final processing. The PUT interval can exclude queued time. The two observer roles see different work. No combined mode, endurance, fault, restart or physical persistence credit.

Observed milliseconds as median [min, max] and largest same-build repeat gap.

| Coaptic | Role | Verified | M1–M4 | PUT–ACK | M1–application verified |
|---|---|---:|---:|---:|---:|
| f90a27c73662 | initiator | 8 | 12.539 [10.926, 18.639] Δ 4.912 | 0.288 [0.251, 1.412] Δ 1.088 | 14.417 [12.804, 22.805] Δ 3.896 |
| f90a27c73662 | responder | 8 | 16.063 [13.272, 21.255] Δ 4.220 | 0.723 [0.588, 1.158] Δ 0.400 | 17.930 [14.859, 22.985] Δ 3.825 |
| e07fcaddd5ba | initiator | 8 | 11.792 [11.027, 14.462] Δ 3.373 | 0.266 [0.210, 0.283] Δ 0.062 | 13.984 [12.968, 17.741] Δ 4.773 |
| e07fcaddd5ba | responder | 8 | 20.086 [14.237, 28.122] Δ 7.978 | 0.812 [0.645, 1.129] Δ 0.321 | 22.007 [15.893, 30.732] Δ 8.517 |

[All 32 observations](first-put-1.json) at validation 758e75288f57c8dd7e4f63c9f96437b61f19a703 with libedhoc 0363bd3af02265e919e888b60ccffb4606b68f16.

## Direct EDHOC with optional coap-rs features

Method 3, suite 2, message 4, preconfigured public synthetic P-256 CCS by KID. Fresh native children and Python contexts, ephemeral keys and compact IDs. No combined operation.

CON POST /.well-known/edhoc, Content-Format 65, then piggybacked Changed with Content-Format 64. Require matched MIDs and tokens twice. Verify message shapes and compact noncolliding IDs. Record any missing mapping option even if accepted. Require both endpoint session receipts and clean stop for a paired completion.

Selected explicit formats. No general RFC violation inferred. The endpoints share Lakers ancestry. coap-rs reports master material digests, Coaptic reports derived context fields and aiocoap exposes no session receipt here. No direct comparison of exported bytes, independent crypto, application, persistence or CPU claim. Never promote the original non-EDHOC coap-rs executable. Best grade PARTIAL.

| Run | Initiator → responder | Verdict | Formats M1–M4 | Observation |
|---|---|---|---|---|
| [Original](rs-direct-1.json#/rows/0) | coap-rs 0.29.0 + edhoc → Coaptic | PARTIAL | 65 / 64 / 65 / 64 | Both receipts and four matching messages. Shared Lakers code. Exports untested. |
| [Original](rs-direct-1.json#/rows/1) | Coaptic → coap-rs 0.29.0 + edhoc | PARTIAL | 65 / 64 / 65 / 64 | Four messages. Incomplete endpoint receipts. Stop could race completion. |
| [Original](rs-direct-1.json#/rows/2) | coap-rs 0.29.0 + edhoc → aiocoap 0.4.16 | FAIL | 65 / missing / 65 / ACK | Missing Content-Format on M2. Empty ACK after M3. Receipt deadline expired. |
| [Original](rs-direct-1.json#/rows/3) | aiocoap 0.4.16 → coap-rs 0.29.0 + edhoc | BLOCKED | — | Observer stopped before confirming the Python client socket. No graded packet. |
| [Repeat](rs-direct-2.json#/rows/0) | coap-rs 0.29.0 + edhoc → Coaptic | PARTIAL | 65 / 64 / 65 / 64 | Both receipts and four matching messages. Shared Lakers code. Exports untested. |
| [Repeat](rs-direct-2.json#/rows/1) | Coaptic → coap-rs 0.29.0 + edhoc | PARTIAL | 65 / 64 / 65 / 64 | Both receipts and four matching messages. Shared Lakers code. Exports untested. |
| [Repeat](rs-direct-2.json#/rows/2) | aiocoap 0.4.16 → coap-rs 0.29.0 + edhoc | FAIL | missing / 64 / missing / 64 | Missing Content-Format on M1 and M3. Four messages. Only the Rust responder reported completion. |

## CoAP#4 after the Q-Block storage change

In-memory Engine groups and Windows loopback App directions. The App comparison uses coap-rs 0.28.1 and a shared DTLS bridge. A policy check cannot upgrade a skipped direction. No device, certification or performance grade. DTLS_03 uses the /secure stimulus over the inconsistent /test step. DTLS_02 stays skipped.

Core 1e43e5129076c8dc650d0ac5868d9eacc092ea2b. Fixture 893cde4e460d78a56877b32be5e095f3bea44602. Collector 12a673ad56f4f3e3773c285935676125b93a3900.
[Both full jobs and their build identities](plug-1e43e51.json).

Engine passed 21 functions. App passed 94 functions. 52 Engine scenarios passed. App directions include 138 passes, 39 skips and 0 failures. 0 TD rows changed relative to 472b188. The 29 6LoWPAN scenarios remain untested.

Outgoing transfer guard **PASS**. This is one Engine regression. It contributes no extra Plugtest scenario. The table covers 59 scenarios per role, excluding 6LoWPAN.

| Role | PASS | FAIL | NOT TESTED | NOT APPLICABLE | PARTIAL |
|---|---:|---:|---:|---:|---:|
| Engine | 52 | 0 | 0 | 7 | 0 |
| coap-rs→coaptic | 44 | 0 | 15 | 0 | 0 |
| coaptic→coap-rs | 40 | 0 | 19 | 0 | 0 |
| coaptic→coaptic | 54 | 0 | 5 | 0 | 0 |

## CoAP#4 on the window-relative candidate

In-memory Engine groups and Windows loopback App directions. The App comparison uses coap-rs 0.28.1 and a shared DTLS bridge. A policy check cannot upgrade a skipped direction. No device, certification or performance grade. DTLS_03 uses the /secure stimulus over the inconsistent /test step. DTLS_02 stays skipped.

Core 18909fa73a92b9ee328a08359ddd6bb5708e8f4f. Fixture 893cde4e460d78a56877b32be5e095f3bea44602. Collector da77dbe129e6f6bd7f47d725c6ad4ab157dfd6dd.
[Both full jobs and their build identities](plug-window.json.gz).

Engine passed 21 functions. App passed 94 functions. 52 Engine scenarios passed. App directions include 138 passes, 39 skips and 0 failures. 0 TD rows changed relative to 1e43e51. The 29 6LoWPAN scenarios remain untested.

Outgoing transfer guard **PASS**. This is one Engine regression. It contributes no extra Plugtest scenario. The table covers 59 scenarios per role, excluding 6LoWPAN.

| Role | PASS | FAIL | NOT TESTED | NOT APPLICABLE | PARTIAL |
|---|---:|---:|---:|---:|---:|
| Engine | 52 | 0 | 0 | 7 | 0 |
| coap-rs→coaptic | 44 | 0 | 15 | 0 | 0 |
| coaptic→coap-rs | 40 | 0 | 19 | 0 | 0 |
| coaptic→coaptic | 54 | 0 | 5 | 0 | 0 |

## CoAP#4 on the shared metadata candidate

In-memory Engine groups and Windows loopback App directions. The App comparison uses coap-rs 0.28.1 and a shared DTLS bridge. A policy check cannot upgrade a skipped direction. No device, certification or performance grade. DTLS_03 uses the /secure stimulus over the inconsistent /test step. DTLS_02 stays skipped.

Core 1efed8b86be1bf9380de3fc3862292826501db95. Fixture 893cde4e460d78a56877b32be5e095f3bea44602. Collector 4b144a7cf49fe677c9966a0da16df7b0ef15b166.
[Both full jobs and their build identities](plug-meta.json.gz).

Engine passed 21 functions. App passed 94 functions. 52 Engine scenarios passed. App directions include 138 passes, 39 skips and 0 failures. 0 TD rows changed relative to 18909fa. The 29 6LoWPAN scenarios remain untested.

Outgoing transfer guard **PASS**. This is one Engine regression. It contributes no extra Plugtest scenario. The table covers 59 scenarios per role, excluding 6LoWPAN.

| Role | PASS | FAIL | NOT TESTED | NOT APPLICABLE | PARTIAL |
|---|---:|---:|---:|---:|---:|
| Engine | 52 | 0 | 0 | 7 | 0 |
| coap-rs→coaptic | 44 | 0 | 15 | 0 | 0 |
| coaptic→coap-rs | 40 | 0 | 19 | 0 | 0 |
| coaptic→coaptic | 54 | 0 | 5 | 0 | 0 |

## Independent Observe check on Plugtest packet captures

Retrospective cross-check of Windows loopback Plugtest App captures. Coaptic server. Coaptic and coap-rs 0.28.1 clients. No reverse or device credit.

Validate the synthetic IPv4/UDP packet framing and roles. Compare both endpoint copies in self tests before counting one exchange. The coap-rs test records only the Coaptic side. Reconstruct the exact GET, Observe, 2.05, payload and ACK bytes.

Observe 0 then two notifications. OBS_01 requires CON and empty matching ACKs. OBS_02 uses NON. OBS_09 also requires Observe 3 and 4 with two fresh GETs reading back the updated bodies. The fixture sets these exact sequence values.

The server log alone cannot prove delivery to a coap-rs NON client. Recording times must fit the campaign after excluding the Engine duration. That interval includes setup and teardown. The archived job hashes, recording windows and file names link these later-collected copies to each run. The original harness did not record their hashes. These dedicated capture tests run separately from the grouped TD checks. The hashes are pinned at import. No CPU, retransmission, network latency or general RFC verdict follows.

RFC 7641#section-3.1, RFC 7641#section-3.2, RFC 7641#section-3.4, RFC 7641#section-4.2, RFC 7252#section-4.2, RFC 7252#section-4.3.

| Coaptic | TD | Client | Capture records | Datagrams | Notifications | Empty ACKs | Readbacks | Check |
|---|---|---|---:|---:|---:|---:|---:|---|
| 472b188 | TD_COAP_OBS_01 | coap-rs | 6 | 6 | 2 | 2 | 0 | [PASS](plug-observe.json.gz#/0/pcaps/obs-01-coap-rs.pcap) |
| 472b188 | TD_COAP_OBS_01 | coaptic | 12 | 6 | 2 | 2 | 0 | [PASS](plug-observe.json.gz#/0/pcaps/obs-01-coaptic.pcap) |
| 472b188 | TD_COAP_OBS_02 | coap-rs | 4 | 4 | 2 | 0 | 0 | [PASS](plug-observe.json.gz#/0/pcaps/obs-02-coap-rs.pcap) |
| 472b188 | TD_COAP_OBS_02 | coaptic | 8 | 4 | 2 | 0 | 0 | [PASS](plug-observe.json.gz#/0/pcaps/obs-02-coaptic.pcap) |
| 472b188 | TD_COAP_OBS_09 | coap-rs | 14 | 14 | 4 | 4 | 2 | [PASS](plug-observe.json.gz#/0/pcaps/obs-09-coap-rs.pcap) |
| 472b188 | TD_COAP_OBS_09 | coaptic | 28 | 14 | 4 | 4 | 2 | [PASS](plug-observe.json.gz#/0/pcaps/obs-09-coaptic.pcap) |
| 1e43e51 | TD_COAP_OBS_01 | coap-rs | 6 | 6 | 2 | 2 | 0 | [PASS](plug-observe.json.gz#/1/pcaps/obs-01-coap-rs.pcap) |
| 1e43e51 | TD_COAP_OBS_01 | coaptic | 12 | 6 | 2 | 2 | 0 | [PASS](plug-observe.json.gz#/1/pcaps/obs-01-coaptic.pcap) |
| 1e43e51 | TD_COAP_OBS_02 | coap-rs | 4 | 4 | 2 | 0 | 0 | [PASS](plug-observe.json.gz#/1/pcaps/obs-02-coap-rs.pcap) |
| 1e43e51 | TD_COAP_OBS_02 | coaptic | 8 | 4 | 2 | 0 | 0 | [PASS](plug-observe.json.gz#/1/pcaps/obs-02-coaptic.pcap) |
| 1e43e51 | TD_COAP_OBS_09 | coap-rs | 14 | 14 | 4 | 4 | 2 | [PASS](plug-observe.json.gz#/1/pcaps/obs-09-coap-rs.pcap) |
| 1e43e51 | TD_COAP_OBS_09 | coaptic | 28 | 14 | 4 | 4 | 2 | [PASS](plug-observe.json.gz#/1/pcaps/obs-09-coaptic.pcap) |
| 18909fa | TD_COAP_OBS_01 | coap-rs | 6 | 6 | 2 | 2 | 0 | [PASS](plug-observe.json.gz#/2/pcaps/obs-01-coap-rs.pcap) |
| 18909fa | TD_COAP_OBS_01 | coaptic | 12 | 6 | 2 | 2 | 0 | [PASS](plug-observe.json.gz#/2/pcaps/obs-01-coaptic.pcap) |
| 18909fa | TD_COAP_OBS_02 | coap-rs | 4 | 4 | 2 | 0 | 0 | [PASS](plug-observe.json.gz#/2/pcaps/obs-02-coap-rs.pcap) |
| 18909fa | TD_COAP_OBS_02 | coaptic | 8 | 4 | 2 | 0 | 0 | [PASS](plug-observe.json.gz#/2/pcaps/obs-02-coaptic.pcap) |
| 18909fa | TD_COAP_OBS_09 | coap-rs | 14 | 14 | 4 | 4 | 2 | [PASS](plug-observe.json.gz#/2/pcaps/obs-09-coap-rs.pcap) |
| 18909fa | TD_COAP_OBS_09 | coaptic | 28 | 14 | 4 | 4 | 2 | [PASS](plug-observe.json.gz#/2/pcaps/obs-09-coaptic.pcap) |

## CoAP#4 on the upload recovery candidate

In-memory Engine groups and Windows loopback App directions. The App comparison uses coap-rs 0.28.1 and a shared DTLS bridge. A policy check cannot upgrade a skipped direction. No device, certification or performance grade.

Core 472b188423d3aec5b510cfb6684d13092f706a49. Fixture 893cde4e460d78a56877b32be5e095f3bea44602. Collector caa788e39ab34fd3f7ba07ffffb8321fab5b562c.
[Both full jobs and their build identities](plug-472b188.json).

Engine passed 20 functions. App passed 94 functions. 52 Engine scenarios passed. App directions include 138 passes, 39 skips and 0 failures. 0 TD rows changed relative to dc685f9. The 29 6LoWPAN scenarios remain untested.

## Original CoAP#4 rerun with dc685f9

Grouped Engine tests use memory. The App uses loopback, coap-rs 0.28.1 and a shared DTLS bridge. Do not combine with coap-rs 0.29.0. Both full App attempts exited 101 at two provenance checks. Local logs identify missing Git in the first and the Windows python3 Store alias in the second. The separate retry uses the same executable and Python 3.14.4. It cannot upgrade a skipped TD.

Engine passed 20 tests covering 52 grouped scenarios. App passed 92 tests in the prepared job. Of the App directions, 138 passed, 0 failed and 39 were skipped. The 29 additional 6LoWPAN fixtures remain untested.

[Archive diagnostic](plug-archive-diagnostic.json), [prepared jobs](plug-current.json), [two focused tests](plug-dtls-recheck.json). The two focused tests cover record policy. TD_COAP_DTLS_02 stays skipped.

| Policy | Grade | Synthetic associations | Rejected altered observations |
|---|---|---|---:|
| TLS_PSK_WITH_AES_128_CCM_8 | PASS | Accepted, refused, fresh recovery | 46 |
| TLS_PSK_WITH_AES_128_GCM_SHA256 | PASS | Accepted, refused, fresh recovery | 46 |

## Candidate Plugtest and existing suites

[Host evidence](candidate-host-1.json) · Coaptic 25207ace1 · validation 893cde4e4. Grouped Engine scenarios passed 52. App directions passed 138, failed 0, skipped 39. The 29 6LoWPAN fixtures are untested. Earlier attempts remain in the original archive and the Existing jobs tab.

The in-memory admission test verified 70 protected responses and 26 budget refusals. Windows host functions overlap by configuration. The Engine groups use memory. The App uses loopback. Idle timings and two-iteration dogfood samples are diagnostics. Finite admission uses simulated time. No CPU ranking, memory parity or device evidence.

| Job | Exit | Passed | Failed | Skipped | Seconds |
|---|---:|---:|---:|---:|---:|
| engine | 0 | 20 | 0 | 0 | 8.79 |
| app | 0 | 94 | 0 | 0 | 720.68 |
| admission | 0 | 1 | 0 | 0 | 24.01 |
| peers | 0 | 33 | 0 | 0 | 14.89 |
| dogfood | 0 | 1 | 0 | 0 | 13.67 |
| dogfood-oscore | 0 | 1 | 0 | 0 | 15.81 |
| idle | 0 | 1 | 0 | 0 | 23.08 |
| final-flight | 0 | 9 | 0 | 0 | 11.04 |
| record-policy | 0 | 8 | 0 | 0 | 0.46 |
| durable | 0 | 19 | 0 | 0 | 31.93 |
| async-host | 0 | 6 | 0 | 0 | 11.78 |
| tokio | 0 | 13 | 0 | 0 | 13.55 |
| embassy | 0 | 3 | 0 | 0 | 6.93 |
| receipts | 0 | 3 | 0 | 0 | 8.52 |
| example-service | 0 | 2 | 0 | 0 | 1.58 |
| example-pair | 0 | 8 | 0 | 0 | 6.21 |
| example-alloc | 0 | 8 | 0 | 0 | 6.60 |
| core-all | 0 | 1772 | 0 | 1 | 148.60 |
| core-minimal | 0 | 1093 | 0 | 1 | 73.49 |
| core-oscore | 0 | 1320 | 0 | 1 | 95.08 |
| core-alloc | 0 | 1213 | 0 | 1 | 83.04 |
| core-alloc,oscore | 0 | 1460 | 0 | 1 | 150.23 |
| core-std | 0 | 1107 | 0 | 1 | 74.72 |
| fixed | 0 | 2 | 0 | 0 | 1.36 |
| python-preparation | 0 | 49 | 0 | 0 | 119.64 |
| python-interop | 0 | 265 | 0 | 0 | 22.18 |
| python-benchmark | 0 | 778 | 0 | 23 | 43.40 |
| python-esphome | 1 | 35 | 1 | 0 | 158.99 |
| python-qualification | 0 | 56 | 0 | 1 | 1.33 |
| python-security-profile | 0 | 1 | 0 | 0 | 0.28 |

[ESPHome recheck](esphome-recheck-1.json) · 42 passed, 0 failed, 0 skipped. The earlier import failed because the ESPHome environment lacked aiocoap. Only the recheck added an isolated copy of 0.4.16. No device was flashed.

## Additional Windows host tests

[Plan and raw outcomes](host-windows-84c28d8.json) at 84c28d8197fc1646e289447ee643e6b38f1a1e19. 470 passed and 24 skipped. Supplemental Windows harness tests. Skips remain open. No endpoint grades.

| Family | Modules | Passed | Skipped | Elapsed seconds |
|---|---:|---:|---:|---:|
| python-preparation | 3 | 49 | 0 | 191.28 |
| python-benchmark | 8 | 376 | 23 | 20.05 |
| python-esphome | 3 | 35 | 0 | 95.76 |
| python-qualification | 1 | 10 | 1 | 0.30 |

| Skipped check | Missing prerequisite |
|---|---|
| test_core_cost_probe.BatchNativeCustodyTests.test_kill_worker_after_child_registration_leaves_no_survivor | requires explicit existing Linux batch fixture and runtime grant |
| test_core_cost_probe.BatchNativeCustodyTests.test_kill_worker_before_child_registration_leaves_no_survivor | requires explicit existing Linux batch fixture and runtime grant |
| test_core_cost_probe.OriginalOwnershipTests.test_build_budget_abort_uses_actual_owner_cleanup_and_preserves_sentinel | original worker/build ownership proof requires Linux |
| test_core_cost_probe.OriginalOwnershipTests.test_original_clean_worker_inherits_reserved_wrapper_group | original worker/build ownership proof requires Linux |
| test_core_cost_probe.OriginalOwnershipTests.test_original_timeout_kills_native_and_never_signals_marker_replacement | original worker/build ownership proof requires Linux |
| test_core_cost_probe.PrivilegedCleanupTests.test_partial_unprivileged_group_success_still_kills_root_term_resistant_member | set COAPTIC_PRIVILEGED_CLEANUP_TESTS=1 on a Linux NOPASSWD sudo/perf runner |
| test_core_cost_probe.PrivilegedCleanupTests.test_real_production_sudo_prlimit_timeout_perf_setpriv_worker_forced_timeout | set COAPTIC_PRIVILEGED_CLEANUP_TESTS=1 on a Linux NOPASSWD sudo/perf runner |
| test_core_cost_probe.PrivilegedCleanupTests.test_real_production_sudo_prlimit_timeout_perf_setpriv_worker_success | set COAPTIC_PRIVILEGED_CLEANUP_TESTS=1 on a Linux NOPASSWD sudo/perf runner |
| test_core_cost_probe.ProductionMarkerCleanupTests.test_exited_marker_does_not_signal_or_acquire_recycled_numeric_identity | production marker/error cleanup requires Linux pidfds |
| test_core_cost_probe.ProductionMarkerCleanupTests.test_phase_timeout_runs_actual_registered_marker_cleanup_and_keeps_primary | production marker/error cleanup requires Linux pidfds |
| test_linux_cpu.LinuxProcessTests.test_real_child_file_output_cannot_exceed_its_quota | real session/file-limit checks require Linux |
| test_linux_cpu.LinuxProcessTests.test_real_normal_exit_keeps_leader_waitable_until_group_cleanup | real session/file-limit checks require Linux |
| test_linux_cpu.LinuxProcessTests.test_real_owned_group_kills_term_resistant_descendant_and_preserves_other_session | real session/file-limit checks require Linux |
| test_linux_cpu.LinuxProcessTests.test_real_run_owned_normal_exit_and_timeout | real session/file-limit checks require Linux |
| test_linux_cpu.ProcessCpuClockTests.test_linux_owned_child_process_clock_smoke | real process CPU binding requires Linux |
| test_linux_cpu.RecordFifoTests.test_fake_recorder_round_trip_permissions_lifetime_and_owned_cleanup | real private FIFO controller requires Linux |
| test_linux_cpu.RecordFifoTests.test_partial_setup_closes_owned_fifo_and_replacement_is_preserved | real private FIFO controller requires Linux |
| test_linux_cpu.SchedulerAccountingTests.test_real_self_snapshot_is_bounded_and_identity_matches | real proc snapshot requires Linux |
| test_linux_preflight.CommandBoundsTests.test_excessive_output_is_still_refused | requires Linux process groups and file limits |
| test_linux_preflight.CommandBoundsTests.test_identity_does_not_refresh_a_large_git_index | requires Linux process groups and file limits |
| test_linux_preflight.CommandBoundsTests.test_small_output_does_not_limit_other_child_files | requires Linux process groups and file limits |
| test_perf_sampling_probe.ControllerTests.test_pipe_eof_oversize_and_expired_deadline | Linux nonblocking pipe primitive; no helper launched |
| test_suite_process.ProcessTests.test_linux_uses_unreaped_owned_leader | Linux owned leader only |
| test_host.HostEvidenceTests.test_timeout_kills_descendants_holding_output_pipes | QEMU user-mode runner owns a POSIX process group |

## Directed Q-Block controls

A handling pass may be a refusal. Only a transfer pass credits a whole body.

| Server | Fixture | Ordinary | Handling | Transfer | Observation |
|---|---|---|---|---|---|
| aiocoap | [Q1 PUT /sink, 512 B blocks](q1-server-1.json) | PASS | FAIL | NOT TESTED | First Q1 reply 4.00. Effects [0, 0, 0, 1]. Classic offer 512 B. first block did not admit continuation. |
| coap-rs | [Q1 PUT /sink, 512 B blocks](q1-server-1.json) | FAIL | FAIL | NOT TESTED | First Q1 reply 4.00. Effects [0, 0, 0, 1]. Classic offer 512 B. first block did not admit continuation. The classic control reported non-atomic classic Continue signal. |
| go-coap | [Q1 PUT /sink, 512 B blocks](q1-server-1.json) | PARTIAL | PARTIAL | NOT TESTED | First Q1 reply 4.02. Effects [0, 0, 0, 1]. Classic offer 64 B. explicit 4.02 unknown option 19. The classic control reported smaller block size offered. |
| go-coap | [Q1 PUT /sink, 64 B blocks](q1-small-1.json) | PASS | NOT IMPLEMENTED | NOT TESTED | Q1 effects [0, 0, 0, 1]. Classic effects [0, 0, 1, 2]. explicit 4.02 unknown option 19 on the first 64-byte request. |
| coaptic | [Q2 GET /large, 64 B blocks](q2-server-1.json) | PASS | PASS | PASS | Q2 outcomes complete, complete. 2048 B verified. Ordinary bodies completed 2/2. |
| libcoap | [Q2 GET /large, 64 B blocks](q2-server-1.json) | PASS | PARTIAL | NOT TESTED | Q2 outcomes 4.02-echo-no-size2, 4.02-echo-no-size2. 0 B verified. Ordinary bodies completed 2/2. |
| go-coap | [Q2 GET /large, 64 B blocks](q2-server-1.json) | PASS | PASS | NOT IMPLEMENTED | Q2 outcomes 4.02, 4.02. 0 B verified. Ordinary bodies completed 2/2. |
| coap-rs | [Q2 GET /large, 64 B blocks](q2-server-1.json) | PASS | FAIL | FAIL | Q2 outcomes ignored-critical, ignored-critical. 0 B verified. Ordinary bodies completed 2/2. |
| aiocoap | [Q2 GET /large, 64 B blocks](q2-server-1.json) | PASS | FAIL | FAIL | Q2 outcomes ignored-critical, ignored-critical. 0 B verified. Ordinary bodies completed 2/2. |

## Release requirements outside the original schedule

A measured failure counts as evidence. A fault that never occurred stays open. 0 planned request drops remain unreached. NOT IMPLEMENTED stays open for applicability review. No exclusions have been approved.

The earlier 200 server windows include 27,000 verified completions and 2 late finishes. At least 20 CPU ticks were observed in 0 server windows and 0 driver windows. No CPU ranking is supported.

| Requirement | Coverage | What remains |
|---|---|---|
| Sources | PARTIAL | Build and rerun all applicable campaigns from one candidate. Resolve version, feature and errata changes, additional peers and clean dependency preparation. |
| Protocol | PARTIAL | Complete applicable Plugtest directions, native directory parsing, option/error boundaries, state-changing effects, Observe loss and re-registration. |
| Security | PARTIAL | Resolve independent peer support for OSCORE and EDHOC, including combined requests. Check setup, authenticated failures, replay and recovery for each applicable build. |
| Reliability | PARTIAL | Confirm capacity ceilings across comparable builds, reconnect, pool reuse and duplicate/reorder schedules across roles. |
| Performance | PARTIAL | Match control, Block1 and Block2 in both roles with one and concurrent peers. Separate setup from established protection. Measure idle through saturation and recovery. |
| Memory | PARTIAL | Match retained bodies, blocks, exchanges and security state. Attribute static, stack, heap, transport and total memory without overlap on each target. |
| Endurance | PARTIAL | Exercise sustained admission pressure, concurrent transfers, protected operation and longer outages. Single-flight 30-minute campaigns are limited screens. |
| Physical | PARTIAL | Local PC to ESP32 records include three proxy monitors. Reconfirm custody, test candidate firmware and obtain physical persistence evidence before claiming power recovery. |
| Routed and cloud | BLOCKED | PC on the same LAN was authorized. No routed or off-site cloud endpoint was provided. No public exposure or paid service. |

## Native transfer support from pinned source

These are source findings. The corresponding unmeasured transfer cells stay open. See [source paths, build features and limits](../../../BATCH.md).

Columns identify the original endpoint builds. CoAP#4 uses a separate coap-rs 0.28.1 App. See the Go 3.9.2 trials above for observed RFC 9177 and RFC 8613 exchanges.

| Profile | coaptic 0.0.10 | libcoap 4.3.5 | go-coap 3.6.0 | coap-rs 0.29.0 | aiocoap 0.4.16 |
|---|---|---|---|---|---|
| RFC 9177 | Enabled peer | Enabled peer | NOT IMPLEMENTED | NOT IMPLEMENTED | NOT IMPLEMENTED |
| RFC 8974 | Wide build | Context max 32 | NOT IMPLEMENTED | NOT IMPLEMENTED | Direct nibble only |
| RFC 9528 | Lakers fork | No matched build | No matched build | Optional Lakers | Optional Lakers |

## Supplementary trials by configuration

Paths after # are JSON Pointers. Read the configuration before comparing results. The separate suffix and final-option controls do not change a clean exchange grade.

| Case | Actor | Profile | Result | Observation | Evidence |
|---|---|---|---|---|---|
| I-BLOCK2-LOSS | go-coap → coaptic | Original binaries, continue through M error | FAIL | Dropped second request with M set. No retry in 12.5 s. Context deadline expired. Only block zero was served. | [/rows/coaptic](go-loss-1.json) |
| I-BLOCK2-LOSS | go-coap → aiocoap | Original binaries, continue through M error | FAIL | Dropped second request with M set. No retry in 12.5 s. Context deadline expired. Only block zero was served. | [/rows/aiocoap](go-loss-1.json) |
| I-BLOCK2-LOSS | go-coap → coap-rs | Original binaries, continue through M error | FAIL | Dropped second request with M set. No retry in 12.5 s. Context deadline expired. Only block zero was served. | [/rows/coap-rs](go-loss-1.json) |
| I-BLOCK2-LOSS | go-coap → libcoap | Original binaries, continue through M error | FAIL | Dropped second request with M set. No retry in 12.5 s. Context deadline expired. Only block zero was served. | [/rows/libcoap](go-loss-1.json) |
| P-OBSERVE | coaptic client | Prior delivery from libcoap | PARTIAL | 0, 1, 2. No replayable cancellation trace. | [/candidate_process/capture/cases/124](../results.json) |
| P-OBSERVE | coaptic client | Prior delivery from coap-rs | PARTIAL | 0, 1, 2. No replayable cancellation trace. | [/candidate_process/capture/cases/126](../results.json) |
| P-OBSERVE | coaptic client | Process client and callback, clean | PASS | Ordered wrap delivered. Delivered 0,1,2 | [/rows/0](observe-more-1.json) |
| P-OBSERVE | coaptic client | Process client and callback, stale | PASS | Ordered wrap delivered. Delivered 0,1,2 | [/rows/2](observe-more-1.json) |
| P-OBSERVE | coaptic client | Process client and callback, pair | PARTIAL | Client process exited without sending cancellation. Delivered 0,1,2. The retained CLI supports observe-cancel only with protection. See rows/6. | [/rows/4](observe-more-1.json) |
| P-OBSERVE | coaptic client | App explicit cancellation | PASS | Explicit cancellation confirmed, no further application deliveries | [/row](observe-watch-1.json) |
| P-OBSERVE | aiocoap client | Passive client cancellation | FAIL | Immediate passive cancellation objective missed. Received ACK, RST | [/rows/client](observe-python.json) |
| P-OBSERVE | coap-rs client | Native callback, clean | PASS | Callbacks 0, 1, 2. Wire deregistration, readback 4. | [/rows/clean](rs-watch-1.json) |
| P-OBSERVE | coap-rs client | Native callback, stale | FAIL | Callbacks 0, 1, 9. Older serial reached the callback before wrap. Wire deregistration, readback 4. | [/rows/stale](rs-watch-1.json) |
| P-OBSERVE | go-coap client | Explicit client cancellation | PASS | Explicit cancellation confirmed, no further application deliveries | [/rows/go-coap](observe-native.json) |
| P-OBSERVE | libcoap client | Prior delivery from coaptic | PARTIAL | 0, 1, 2. No replayable cancellation trace. | [/candidate_process/capture/cases/125](../results.json) |
| P-OBSERVE | libcoap client | Process client and callback, clean | PASS | Ordered wrap delivered. Delivered 0,1,2 | [/rows/1](observe-more-1.json) |
| P-OBSERVE | libcoap client | Process client and callback, stale | FAIL | Stale update delivered to callback. Delivered 0,1,9 | [/rows/3](observe-more-1.json) |
| P-OBSERVE | libcoap client | Process client and callback, pair | PASS | Server confirmed NON deregistration and was silent through POST 3. Delivered 0,1,2 | [/rows/5](observe-more-1.json) |
| P-OBSERVE | coaptic server | Explicit and RST | PASS | Counter lifecycle completed | [/rows/coaptic](observe-native.json) |
| P-OBSERVE | aiocoap server | Explicit and RST | PASS | Two quiet windows | [/rows/server](observe-python.json) |
| P-OBSERVE | coap-rs server | Explicit and RST | FAIL | No ACK for CON registration within budget | [/rows/coap-rs](observe-native.json) |
| P-OBSERVE | go-coap server | Go application, Go default writer | FAIL | Notification after cancellation, body 5. Explicit cancellation and Reset checked separately. | [/rows/default/server](go-observe-1.json) |
| P-OBSERVE | go-coap server | Go application, WithBlockwise(false) | PASS | Counter lifecycle completed. Explicit cancellation and Reset checked separately. | [/rows/single/server](go-observe-1.json) |
| P-OBSERVE | libcoap server | Explicit and RST | PASS | Counter lifecycle completed | [/rows/libcoap](observe-native.json) |
| P-BLOCK1 | coaptic client | Atomic PUT, 16 × 64 B | PASS | Exact body and all applicable wire, receipt and effect checks passed. | [/uploads/0](upload-1.json) |
| P-BLOCK1 | aiocoap client | Atomic PUT, 16 × 64 B | PASS | Exact body and all applicable wire, receipt and effect checks passed. | [/uploads/8](upload-1.json) |
| P-BLOCK1 | coap-rs client | Atomic PUT, 16 × 64 B | PASS | Exact body and all applicable wire, receipt and effect checks passed. | [/uploads/6](upload-1.json) |
| P-BLOCK1 | go-coap client | Atomic PUT, 16 × 64 B | PASS | Exact body and all applicable wire, receipt and effect checks passed. | [/uploads/4](upload-1.json) |
| P-BLOCK1 | libcoap client | Atomic PUT, 16 × 64 B | PASS | Exact body and all applicable wire, receipt and effect checks passed. | [/uploads/2](upload-1.json) |
| P-BLOCK1 | coaptic server | Atomic PUT, 16 × 64 B | PASS | Exact body and all applicable wire, receipt and effect checks passed. | [/uploads/1](upload-1.json) |
| P-BLOCK1 | aiocoap server | Atomic PUT, 16 × 64 B | PASS | Exact body and all applicable wire, receipt and effect checks passed. | [/uploads/9](upload-1.json) |
| P-BLOCK1 | coap-rs server | Atomic PUT, 16 × 64 B | FAIL | atomic Continue NUM/M/SZX mismatch | [/uploads/7](upload-1.json) |
| P-BLOCK1 | go-coap server | Atomic PUT, 16 × 64 B | PASS | Exact body and all applicable wire, receipt and effect checks passed. | [/uploads/5](upload-1.json) |
| P-BLOCK1 | libcoap server | Atomic PUT, 16 × 64 B | PASS | Exact body and all applicable wire, receipt and effect checks passed. | [/uploads/3](upload-1.json) |
| P-EXT-TOKEN | coaptic client | Wide, clean GET, 8 B | PASS | Matching response accepted with the exact requested token. | [/gets/0](vectors-1.json) |
| P-EXT-TOKEN | coaptic client | Wide, clean GET, 9 B | PASS | Matching response accepted with the exact requested token. | [/gets/1](vectors-1.json) |
| P-EXT-TOKEN | coaptic client | Wide, clean GET, 12 B | PASS | Matching response accepted with the exact requested token. | [/gets/2](vectors-1.json) |
| P-EXT-TOKEN | coaptic client | Wide, clean GET, 13 B | PASS | Matching response accepted with the exact requested token. | [/gets/3](vectors-1.json) |
| P-EXT-TOKEN | coaptic client | Wide, clean GET, 32 B | PASS | Matching response accepted with the exact requested token. | [/gets/4](vectors-1.json) |
| P-EXT-TOKEN | aiocoap client | Stock managed client, initialized 9 B | NOT IMPLEMENTED | Stock assignment limited to 64 bits. Initialized token replaced. Ordinary managed GET completed. Observed token 2 B. | [/rows/1](python-token-1.json) |
| P-EXT-TOKEN | aiocoap client | Stock managed client, initialized 12 B | NOT IMPLEMENTED | Stock assignment limited to 64 bits. Initialized token replaced. Ordinary managed GET completed. Observed token 2 B. | [/rows/2](python-token-1.json) |
| P-EXT-TOKEN | aiocoap client | Stock managed client, initialized 13 B | NOT IMPLEMENTED | Stock assignment limited to 64 bits. Initialized token replaced. Ordinary managed GET completed. Observed token 2 B. | [/rows/3](python-token-1.json) |
| P-EXT-TOKEN | aiocoap client | Stock managed client, initialized 32 B | NOT IMPLEMENTED | Stock assignment limited to 64 bits. Initialized token replaced. Ordinary managed GET completed. Observed token 2 B. | [/rows/4](python-token-1.json) |
| P-EXT-TOKEN | coap-rs client | Client token boundary, 9 B | FAIL | No timely exact application receipt after matching ACK. 2 requests observed. No discovery claim. | [/rows/1](token-1.json) |
| P-EXT-TOKEN | go-coap client | Client token boundary, 9 B | NOT IMPLEMENTED | Native UDP endpoint rejected this token length locally. 0 requests observed. No discovery claim. | [/rows/4](token-1.json) |
| P-EXT-TOKEN | go-coap client | Client token boundary, 12 B | NOT IMPLEMENTED | Native UDP endpoint rejected this token length locally. 0 requests observed. No discovery claim. | [/rows/5](token-1.json) |
| P-EXT-TOKEN | go-coap client | Client token boundary, 13 B | NOT IMPLEMENTED | Native UDP endpoint rejected this token length locally. 0 requests observed. No discovery claim. | [/rows/6](token-1.json) |
| P-EXT-TOKEN | go-coap client | Client token boundary, 32 B | NOT IMPLEMENTED | Native UDP endpoint rejected this token length locally. 0 requests observed. No discovery claim. | [/rows/7](token-1.json) |
| P-EXT-TOKEN | libcoap client | Wide, clean GET, 8 B | PASS | Matching response accepted with the exact requested token. | [/gets/5](vectors-1.json) |
| P-EXT-TOKEN | libcoap client | Wide, clean GET, 9 B | PASS | Matching response accepted with the exact requested token. | [/gets/6](vectors-1.json) |
| P-EXT-TOKEN | libcoap client | Wide, clean GET, 12 B | PASS | Matching response accepted with the exact requested token. | [/gets/7](vectors-1.json) |
| P-EXT-TOKEN | libcoap client | Wide, clean GET, 13 B | PASS | Matching response accepted with the exact requested token. | [/gets/8](vectors-1.json) |
| P-EXT-TOKEN | libcoap client | Wide, clean GET, 32 B | PASS | Matching response accepted with the exact requested token. | [/gets/9](vectors-1.json) |
| P-EXT-TOKEN | coaptic server | Default configuration | PARTIAL | echo, refused, refused, refused, refused, echo | [/tokens/coaptic](retained-gap-1.json) |
| P-EXT-TOKEN | coaptic server | 32-byte configuration | PASS | echo, echo, echo, echo, echo, echo | [/servers/coaptic](wide-1.json) |
| P-EXT-TOKEN | aiocoap server | Default configuration | FAIL | echo, echo, echo, unmatched, timeout, echo | [/tokens/aiocoap](retained-gap-1.json) |
| P-EXT-TOKEN | coap-rs server | Default configuration | PARTIAL | echo, timeout, timeout, timeout, timeout, echo | [/tokens/coap-rs](retained-gap-1.json) |
| P-EXT-TOKEN | go-coap server | Default configuration | PARTIAL | echo, reset, reset, reset, reset, echo | [/tokens/go-coap](retained-gap-1.json) |
| P-EXT-TOKEN | libcoap server | Default configuration | PARTIAL | echo, reset, reset, reset, reset, echo | [/tokens/libcoap](retained-gap-1.json) |
| P-EXT-TOKEN | libcoap server | 32-byte configuration | PASS | echo, echo, echo, echo, echo, echo | [/servers/libcoap](wide-1.json) |
| P-REQUEST-TAG | coaptic client | Two simultaneous tagged PUTs | PASS | 64 blocks, four receipts, duplicate A refused twice, both tags reused. | [/row/trace](tagged-1.json) |
| P-REQUEST-TAG | aiocoap client | Application tags, aiocoap | PASS | Two overlapping pairs, same socket, four verified final responses. 64 valid PUTs and 4 receipts. | [/rows/aiocoap](tag-pairs-1.json) |
| P-REQUEST-TAG | coap-rs client | Application tags, coap-rs | PASS | Two overlapping pairs, same socket, four verified final responses. 64 valid PUTs and 4 receipts. | [/rows/coap-rs](tag-pairs-1.json) |
| P-REQUEST-TAG | go-coap client | Application tags, Go, operation limits 1 | PARTIAL | No B datagram within two seconds after start command. 1 valid PUTs and 0 receipts. | [/rows/default](tag-pairs-1.json) |
| P-REQUEST-TAG | go-coap client | Application tags, Go, operation limits 2 | FAIL | ACK carried PUT A1 instead of Empty ACK and separate request. 17 valid PUTs and 1 receipts. Tag A intact. The separate-response exchange failed. | [/rows/pair](tag-pairs-1.json) |
| P-REQUEST-TAG | libcoap client | Application tags, libcoap | PASS | Two overlapping pairs, same socket, four verified final responses. 64 valid PUTs and 4 receipts. | [/rows/libcoap](tag-pairs-1.json) |
| P-REQUEST-TAG | coaptic server | Distinct tags, rotating tokens | PASS | Effects 0, 0, 1, 2 | [/isolation/coaptic/rotating](upload-1.json) |
| P-REQUEST-TAG | coaptic server | Distinct tags, stable tokens | PASS | Effects 0, 0, 1, 2 | [/isolation/coaptic/stable](upload-1.json) |
| P-REQUEST-TAG | aiocoap server | Distinct tags, rotating tokens | PASS | Effects 0, 0, 1, 2 | [/isolation/aiocoap/rotating](upload-1.json) |
| P-REQUEST-TAG | aiocoap server | Distinct tags, stable tokens | PASS | Effects 0, 0, 1, 2 | [/isolation/aiocoap/stable](upload-1.json) |
| P-REQUEST-TAG | coap-rs server | Distinct tags, rotating tokens | FAIL | Effects 0, 1, 1, 2. B response 68, expected 136. after B unexpected response payload or effect. A response 128, expected 68 | [/isolation/coap-rs/rotating](upload-1.json) |
| P-REQUEST-TAG | coap-rs server | Distinct tags, stable tokens | FAIL | Effects 0, 1, 1, 2. B response 68, expected 136. after B unexpected response payload or effect. A response 128, expected 68 | [/isolation/coap-rs/stable](upload-1.json) |
| P-REQUEST-TAG | go-coap server | Distinct tags, rotating tokens | PASS | Effects 0, 0, 1, 2 | [/isolation/go-coap/rotating](upload-1.json) |
| P-REQUEST-TAG | go-coap server | Distinct tags, stable tokens | PASS | Effects 0, 0, 1, 2 | [/isolation/go-coap/stable](upload-1.json) |
| P-REQUEST-TAG | libcoap server | Distinct tags, rotating tokens | FAIL | Effects 0, 0, 1, 2. B no final response to separate ACK | [/isolation/libcoap/rotating](upload-1.json) |
| P-REQUEST-TAG | libcoap server | Distinct tags, stable tokens | FAIL | Effects 0, 0, 1, 2. B no final response to separate ACK | [/isolation/libcoap/stable](upload-1.json) |
| P-QBLOCK | coaptic client | coaptic → libcoap | PASS | Shared exchange. Both Q1 and Q2, 1024 + 976 B, one effect. | [/rows/coaptic->libcoap](qblock-1.json) |
| P-QBLOCK | libcoap client | libcoap → coaptic | PASS | Shared exchange. Both Q1 and Q2, 1024 + 976 B, one effect. | [/rows/libcoap->coaptic](qblock-1.json) |
| P-QBLOCK | coaptic server | libcoap → coaptic | PASS | Shared exchange. Both Q1 and Q2, 1024 + 976 B, one effect. | [/details/libcoap->coaptic](qblock-1.json) |
| P-QBLOCK | libcoap server | coaptic → libcoap | PASS | Shared exchange. Both Q1 and Q2, 1024 + 976 B, one effect. | [/details/coaptic->libcoap](qblock-1.json) |
| S-OSCORE-KAT | coaptic client | RFC 8613 C.1 keys and IV | PASS | Sender key, recipient key and common IV matched Appendix C.1. | [/kat/0](vectors-1.json) |
| S-OSCORE-KAT | aiocoap client | RFC 8613 C.1 keys and IV | PASS | Sender key, recipient key and common IV matched Appendix C.1. | [/kat/4](vectors-1.json) |
| S-OSCORE-KAT | libcoap client | RFC 8613 C.1 keys and IV | PASS | Sender key, recipient key and common IV matched Appendix C.1. | [/kat/2](vectors-1.json) |
| S-OSCORE-KAT | coaptic server | RFC 8613 C.1 keys and IV | PASS | Sender key, recipient key and common IV matched Appendix C.1. | [/kat/1](vectors-1.json) |
| S-OSCORE-KAT | aiocoap server | RFC 8613 C.1 keys and IV | PASS | Sender key, recipient key and common IV matched Appendix C.1. | [/kat/5](vectors-1.json) |
| S-OSCORE-KAT | libcoap server | RFC 8613 C.1 keys and IV | PASS | Sender key, recipient key and common IV matched Appendix C.1. | [/kat/3](vectors-1.json) |
| S-OSCORE-INTEROP | coaptic → aiocoap | Established context, volatile protected PUT and GET | PASS | Authenticated readbacks after wrong-key and unprotected writes | [/rows/coaptic->aiocoap](protected-1.json) |
| S-OSCORE-INTEROP | coaptic → libcoap | Established context, volatile protected PUT and GET | PASS | Authenticated readbacks after wrong-key and unprotected writes | [/rows/coaptic->libcoap](protected-1.json) |
| S-OSCORE-INTEROP | aiocoap → coaptic | Established context, volatile protected PUT and GET | PASS | Authenticated readbacks after wrong-key and unprotected writes | [/rows/aiocoap->coaptic](protected-1.json) |
| S-OSCORE-INTEROP | aiocoap → libcoap | Established context, volatile protected PUT and GET | PASS | Authenticated readbacks after wrong-key and unprotected writes | [/rows/aiocoap->libcoap](protected-1.json) |
| S-OSCORE-INTEROP | libcoap → coaptic | Established context, volatile protected PUT and GET | PASS | Authenticated readbacks after wrong-key and unprotected writes | [/rows/libcoap->coaptic](protected-1.json) |
| S-OSCORE-INTEROP | libcoap → aiocoap | Established context, volatile protected PUT and GET | PASS | Authenticated readbacks after wrong-key and unprotected writes | [/rows/libcoap->aiocoap](protected-1.json) |
| S-EDHOC | coaptic → aiocoap | Bare messages, method 3 suite 2. Shared Lakers, pure Python cbor2 5.8.0. | PARTIAL | All four messages completed. Reciprocal IDs, both keys and the IV matched. Independent engine coverage remains open. | [/rows/0](py-agreement-1.json) |
| S-EDHOC | aiocoap → coaptic | Bare messages, method 3 suite 2. Shared Lakers, pure Python cbor2 5.8.0. | PARTIAL | All four messages completed. Reciprocal IDs, both keys and the IV matched. Independent engine coverage remains open. | [/rows/1](py-agreement-1.json) |
| S-EDHOC-COAP | coaptic → aiocoap | Sequential method 3, suite 2. Shared Lakers | FAIL | Changed lacks Content-Format 64, no message 3 before deadline. Mapping only. No independent handshake or protected delivery credit. | [/rows/coaptic->aiocoap](mapping-1.json) |
| S-EDHOC-COAP | aiocoap → coaptic | Sequential method 3, suite 2. Shared Lakers | FAIL | POST lacks Content-Format 65, no message 2 before deadline. Mapping only. No independent handshake or protected delivery credit. | [/rows/aiocoap->coaptic](mapping-1.json) |
| R-CAPACITY | coaptic client | Two Calls and two TX bodies | PASS | Two saturations, no leaks in monitored pools. Same run as tagged PUT. | [/row/result](tagged-1.json) |
| R-CAPACITY | coaptic client | Constrained RX 1,152 B with one guard byte | PASS | 7 verified. 3 refusals at 1,153, 1,154 and 1,501 B. 3 recovered on the same Call. Two more small GETs completed. Every sampled Call and datagram slot returned to idle. | [/row](coaptic-limit-1.json) |
| R-CAPACITY | aiocoap client | NSTART 1, two CON GETs per cycle | PASS | ACK holds of 400.37 and 408.40 ms. 2 queued, 0 immediately refused. 4 verified, 2 in the second cycle. Queue depth unknown. | [/row](aiocoap-limit-1.json) |
| R-CAPACITY | coap-rs client | TX 1,279 / 1,280 / 1,281 B | PASS | exact, exact, encoder refusal, exact. One small control. | [/result/tx](rs-limit-1.json) |
| R-CAPACITY | coap-rs client | RX 1,499 / 1,500 / 1,501 B | FAIL | exact, exact, WSAEMSGSIZE, WSAEMSGSIZE, WSAEMSGSIZE. 0 of two small controls recovered. A stored socket error can recur. | [/result/rx](rs-limit-1.json) |
| R-CAPACITY | go-coap client | Go native per-path and connection limits of two | PASS | Two outstanding after Empty ACKs. Queued deadlines at 400519 and 400395 µs. No immediate refusal. Five verified, three after reuse. | [/row](queue-1.json) |
| R-CAPACITY | libcoap client | NSTART 1, two CON GETs per cycle | PASS | ACK holds of 409.95 and 416.54 ms. 2 queued, 0 immediately refused. 4 verified, 2 in the second cycle. Queue depth unknown. | [/row](libcoap-limit-1.json) |
| R-CAPACITY | libcoap client | NSTART 1, fresh CMake archive | PASS | 4 verified, 2 queued, 0 immediately refused, 2 reused. Stock source 851533c, serial event loop. Queue depth unknown. | [/row](libcoap-source-1.json) |
| R-CAPACITY | coaptic server | Observe relations, two waves | PASS | Observed 2 subscribers in each wave. 4 removals and 2 no-op cancellations. Third GET declined Observe. Both slots reused. | [/rows/coaptic](capacity-1.json) |
| R-CAPACITY | aiocoap server | Observe relations, two waves | PARTIAL | Observed 3 subscribers in each wave. 6 removals and 0 no-op cancellations. No declared ceiling. | [/rows/aiocoap](capacity-1.json) |
| R-CAPACITY | coap-rs server | Observe relations, two waves | FAIL | Observed 3 subscribers in each wave. 6 removals and 0 no-op cancellations. No declared ceiling. 6 missing ACKs. Capacity PARTIAL. | [/rows/coap-rs](capacity-1.json) |
| R-CAPACITY | go-coap server | Go application, Go default writer | PASS | Two application slots, 2 notified in each wave. Third registration declined, both slots reused. No library capacity inference. | [/rows/default/capacity](go-observe-1.json) |
| R-CAPACITY | go-coap server | Go application, WithBlockwise(false) | PASS | Two application slots, 2 notified in each wave. Third registration declined, both slots reused. No library capacity inference. | [/rows/single/capacity](go-observe-1.json) |
| R-CAPACITY | libcoap server | Observe relations, two waves | PARTIAL | Observed 3 subscribers in each wave. 6 removals and 0 no-op cancellations. No declared ceiling. | [/rows/libcoap](capacity-1.json) |
| R-BLOCK2-LOSS | go-coap client | Original binaries, continue through M error | FAIL | Dropped second request with M set. No retry in 12.5 s. Context deadline expired. Only block zero was served. | [/rows/reference](go-loss-1.json) |
| R-INTERRUPTION | coaptic client | Fresh client process after outage | PASS | Body verified | [/interruption/rows/coaptic/client](retained-gap-1.json) |
| R-INTERRUPTION | aiocoap client | Fresh client process after outage | PASS | Body verified | [/interruption/rows/aiocoap/client](retained-gap-1.json) |
| R-INTERRUPTION | coap-rs client | Fresh client process after outage | PASS | Body verified | [/interruption/rows/coap-rs/client](retained-gap-1.json) |
| R-INTERRUPTION | go-coap client | Fresh client process after outage | FAIL | Block2 request must clear M | [/interruption/rows/go-coap/client](retained-gap-1.json) |
| R-INTERRUPTION | libcoap client | Fresh client process after outage | PASS | Body verified | [/interruption/rows/libcoap/client](retained-gap-1.json) |
| R-INTERRUPTION | coaptic server | 16 s gap, then continuation | PASS | Body verified | [/interruption/rows/coaptic/server](retained-gap-1.json) |
| R-INTERRUPTION | aiocoap server | 16 s gap, then continuation | PASS | Body verified | [/interruption/rows/aiocoap/server](retained-gap-1.json) |
| R-INTERRUPTION | coap-rs server | 16 s gap, then continuation | PASS | Body verified | [/interruption/rows/coap-rs/server](retained-gap-1.json) |
| R-INTERRUPTION | go-coap server | 16 s gap, then continuation | PASS | Body verified | [/interruption/rows/go-coap/server](retained-gap-1.json) |
| R-INTERRUPTION | libcoap server | 16 s gap, then continuation | PASS | Body verified | [/interruption/rows/libcoap/server](retained-gap-1.json) |
| R-SOAK | coaptic client | R-CLIENT-1800 / run 1 | PASS | 1620 GETs verified, 60 drops retried, 120 recovery reads. Peak sampled private increase 28,672 B. Steady p95 change +0.021 ms. No observed limit misses. | [/trial/clients/coaptic](clients-1.json) |
| R-SOAK | coaptic client | R-CLIENT-1800 / run 2 | PASS | 1620 GETs verified, 60 drops retried, 120 recovery reads. Peak sampled private increase 36,864 B. Steady p95 change +0.007 ms. No observed limit misses. | [/trial/clients/coaptic](clients-2.json) |
| R-SOAK | aiocoap client | R-CLIENT-1800 / run 1 | NOT TESTED | 1620 GETs verified, 60 drops retried, 120 recovery reads. Launcher did not own UDP socket. Python CPU and memory excluded. Steady p95 change -0.178 ms. No observed limit misses. | [/trial/clients/aiocoap](clients-1.json) |
| R-SOAK | aiocoap client | R-CLIENT-1800 / run 2 | PASS | 1620 GETs verified, 60 drops retried, 120 recovery reads. Peak sampled private increase 1,048,576 B. Steady p95 change +0.050 ms. No observed limit misses. | [/trial/clients/aiocoap](clients-2.json) |
| R-SOAK | coap-rs client | R-CLIENT-1800 / run 1 | PASS | 1620 GETs verified, 60 drops retried, 120 recovery reads. Peak sampled private increase 40,960 B. Steady p95 change -0.050 ms. No observed limit misses. | [/trial/clients/coap-rs](clients-1.json) |
| R-SOAK | coap-rs client | R-CLIENT-1800 / run 2 | PASS | 1620 GETs verified, 60 drops retried, 120 recovery reads. Peak sampled private increase 36,864 B. Steady p95 change +0.091 ms. No observed limit misses. | [/trial/clients/coap-rs](clients-2.json) |
| R-SOAK | go-coap client | R-CLIENT-1800 / run 1 | FAIL | 1620 GETs verified, 60 drops retried, 120 recovery reads. Peak sampled private increase 4,059,136 B. Steady p95 change -8.861 ms. Limits missed, 15 retry late, 1 drift. | [/trial/clients/go-coap](clients-1.json) |
| R-SOAK | go-coap client | R-CLIENT-1800 / run 2 | FAIL | 1620 GETs verified, 60 drops retried, 120 recovery reads. Peak sampled private increase 5,214,208 B. Steady p95 change +13.932 ms. Limits missed, 14 retry late, 1 drift. | [/trial/clients/go-coap](clients-2.json) |
| R-SOAK | libcoap client | R-CLIENT-1800 / run 1 | PASS | 1620 GETs verified, 60 drops retried, 120 recovery reads. Peak sampled private increase 40,960 B. Steady p95 change -0.031 ms. No observed limit misses. | [/trial/clients/libcoap](clients-1.json) |
| R-SOAK | libcoap client | R-CLIENT-1800 / run 2 | PASS | 1620 GETs verified, 60 drops retried, 120 recovery reads. Peak sampled private increase 40,960 B. Steady p95 change +0.058 ms. No observed limit misses. | [/trial/clients/libcoap](clients-2.json) |
| R-SOAK | coaptic server | R-SERVER-1800, 30 min. Older candidate | PASS | 1560 verified, 0 failed, peak private growth 0 B. No client or long-term guarantee. | [/candidate_soak/plan/hashes/coaptic](../results.json) |
| R-SOAK | aiocoap server | R-SERVER-1800, 30 min. Older candidate | PASS | 1560 verified, 0 failed, peak private growth 6418432 B. No client or long-term guarantee. | [/candidate_soak/plan/hashes/aiocoap](../results.json) |
| R-SOAK | coap-rs server | R-SERVER-1800, 30 min. Older candidate | PASS | 1560 verified, 0 failed, peak private growth 0 B. No client or long-term guarantee. | [/candidate_soak/plan/hashes/coap-rs](../results.json) |
| R-SOAK | go-coap server | R-SERVER-1800, 30 min. Older candidate | PASS | 1560 verified, 0 failed, peak private growth 5042176 B. No client or long-term guarantee. | [/candidate_soak/plan/hashes/go-coap](../results.json) |
| R-SOAK | libcoap server | R-SERVER-1800, 30 min. Older candidate | PASS | 1560 verified, 0 failed, peak private growth 0 B. No client or long-term guarantee. | [/candidate_soak/plan/hashes/libcoap](../results.json) |
| P-OBSERVE-RESET | coap-rs client | After explicit cancellation, clean | FAIL | ACK, ACK | [/rows/clean/verdict/post_cancel](rs-watch-1.json) |
| P-OBSERVE-RESET | coap-rs client | After explicit cancellation, stale | FAIL | ACK, ACK | [/rows/stale/verdict/post_cancel](rs-watch-1.json) |
| P-OBSERVE-RESET | coaptic client | After explicit cancellation | PASS | RST, RST | [/row/verdict/post_cancel](observe-watch-1.json) |
| S-OSCORE-REPLAY | coaptic → libcoap | Regraded original | PASS | Duplicate 4.01, replay 4.01. Counter [0, 1, 1, 1, 2]. | [/rows/coaptic->libcoap](effects-1.json) |
| S-OSCORE-REPLAY | coaptic → libcoap | Fresh run | PASS | Duplicate 4.01, replay 4.01. Counter [0, 1, 1, 1, 2]. | [/rows/coaptic->libcoap](effects-2.json) |
| S-OSCORE-REPLAY | coaptic → aiocoap | Regraded original | PASS | Duplicate identical protected response, replay 4.01. Counter [0, 1, 1, 1, 2]. | [/rows/coaptic->aiocoap](effects-1.json) |
| S-OSCORE-REPLAY | coaptic → aiocoap | Fresh run | PASS | Duplicate identical protected response, replay 4.01. Counter [0, 1, 1, 1, 2]. | [/rows/coaptic->aiocoap](effects-2.json) |
| S-OSCORE-REPLAY | libcoap → coaptic | Regraded original | PASS | Duplicate identical protected response, replay silent. Counter [0, 1, 1, 1, 2]. Original harness FAIL on a valid 3-byte tag. Corrected offline before rerun. | [/rows/libcoap->coaptic](effects-1.json) |
| S-OSCORE-REPLAY | libcoap → coaptic | Fresh run | PASS | Duplicate identical protected response, replay silent. Counter [0, 1, 1, 1, 2]. | [/rows/libcoap->coaptic](effects-2.json) |
| S-OSCORE-REPLAY | libcoap → aiocoap | Regraded original | PASS | Duplicate identical protected response, replay 4.01. Counter [0, 1, 1, 1, 2]. | [/rows/libcoap->aiocoap](effects-1.json) |
| S-OSCORE-REPLAY | libcoap → aiocoap | Fresh run | PASS | Duplicate identical protected response, replay 4.01. Counter [0, 1, 1, 1, 2]. | [/rows/libcoap->aiocoap](effects-2.json) |
| S-OSCORE-REPLAY | aiocoap → coaptic | Regraded original | PASS | Duplicate identical protected response, replay silent. Counter [0, 1, 1, 1, 2]. | [/rows/aiocoap->coaptic](effects-1.json) |
| S-OSCORE-REPLAY | aiocoap → coaptic | Fresh run | PASS | Duplicate identical protected response, replay silent. Counter [0, 1, 1, 1, 2]. | [/rows/aiocoap->coaptic](effects-2.json) |
| S-OSCORE-REPLAY | aiocoap → libcoap | Regraded original | PASS | Duplicate 4.01, replay 4.01. Counter [0, 1, 1, 1, 2]. | [/rows/aiocoap->libcoap](effects-1.json) |
| S-OSCORE-REPLAY | aiocoap → libcoap | Fresh run | PASS | Duplicate 4.01, replay 4.01. Counter [0, 1, 1, 1, 2]. | [/rows/aiocoap->libcoap](effects-2.json) |
| P-TOKEN-CONTROL | coap-rs client | Client token boundary, 8 B | PASS | Ordinary control only. 1 requests observed. No discovery claim. | [/rows/0](token-1.json) |
| P-TOKEN-CONTROL | coap-rs client | Client token boundary, 8 B | PASS | Ordinary control only. 1 requests observed. No discovery claim. | [/rows/2](token-1.json) |
| P-TOKEN-CONTROL | go-coap client | Client token boundary, 8 B | PASS | Ordinary control only. 1 requests observed. No discovery claim. | [/rows/3](token-1.json) |
| P-TOKEN-CONTROL | go-coap client | Client token boundary, 8 B | PASS | Ordinary control only. 1 requests observed. No discovery claim. | [/rows/8](token-1.json) |
| P-TOKEN-CONTROL | aiocoap client | Client token boundary, Context managed | PASS | Ordinary control only. 1 requests observed. No discovery claim. | [/rows/9](token-1.json) |
| P-TOKEN-CONTROL | aiocoap client | Ordinary managed GET, initialized 8 B | PASS | Ordinary managed GET only Observed token 2 B. | [/rows/0](python-token-1.json) |
| P-TOKEN-CONTROL | aiocoap client | Ordinary managed GET, initialized 8 B | PASS | Ordinary managed GET only Observed token 2 B. | [/rows/5](python-token-1.json) |
| P-EXT-TOKEN-ADAPTED | aiocoap client | Forced selector, initialized 8 B | PASS | Adapted selector only, full native echo and delivery Observed token 8 B. | [/rows/6](python-token-1.json) |
| P-EXT-TOKEN-ADAPTED | aiocoap client | Forced selector, initialized 9 B | PASS | Adapted selector only, full native echo and delivery Observed token 9 B. | [/rows/7](python-token-1.json) |
| P-EXT-TOKEN-ADAPTED | aiocoap client | Forced selector, initialized 12 B | PASS | Adapted selector only, full native echo and delivery Observed token 12 B. | [/rows/8](python-token-1.json) |
| P-EXT-TOKEN-ADAPTED | aiocoap client | Forced selector, initialized 13 B | FAIL | Adapted sender omitted the TKL extension at 13 bytes | [/rows/9](python-token-1.json) |
| P-EXT-TOKEN-ADAPTED | aiocoap client | Forced selector, initialized 32 B | FAIL | Adapted sender wrapped 32 bytes to TKL 0 | [/rows/10](python-token-1.json) |
| P-EXT-TOKEN-ADAPTED | aiocoap client | Forced selector, initialized 8 B | PASS | Adapted selector only, full native echo and delivery Observed token 8 B. | [/rows/11](python-token-1.json) |
| Q1-SERVER-512 | aiocoap server | Q1 PUT /sink, 512 B blocks | FAIL | First Q1 reply 4.00. Effects [0, 0, 0, 1]. Classic offer 512 B. first block did not admit continuation. Transfer NOT TESTED. Ordinary control PASS. | [/rows/aiocoap](q1-server-1.json) |
| Q1-SERVER-512 | coap-rs server | Q1 PUT /sink, 512 B blocks | FAIL | First Q1 reply 4.00. Effects [0, 0, 0, 1]. Classic offer 512 B. first block did not admit continuation. The classic control reported non-atomic classic Continue signal. Transfer NOT TESTED. Ordinary control FAIL. | [/rows/coap-rs](q1-server-1.json) |
| Q1-SERVER-512 | go-coap server | Q1 PUT /sink, 512 B blocks | PARTIAL | First Q1 reply 4.02. Effects [0, 0, 0, 1]. Classic offer 64 B. explicit 4.02 unknown option 19. The classic control reported smaller block size offered. Transfer NOT TESTED. Ordinary control PARTIAL. | [/rows/go-coap](q1-server-1.json) |
| Q1-SERVER-64 | go-coap server | Q1 PUT /sink, 64 B blocks | NOT IMPLEMENTED | Q1 effects [0, 0, 0, 1]. Classic effects [0, 0, 1, 2]. explicit 4.02 unknown option 19 on the first 64-byte request. Transfer NOT TESTED. Ordinary control PASS. | [/rows/go-coap](q1-small-1.json) |
| Q2-REQUEST-SERVER | coaptic server | Q2 GET /large, 64 B blocks | PASS | Q2 outcomes complete, complete. 2048 B verified. Ordinary bodies completed 2/2. Transfer PASS. Ordinary control PASS. | [/rows/0](q2-server-1.json) |
| Q2-REQUEST-SERVER | libcoap server | Q2 GET /large, 64 B blocks | PARTIAL | Q2 outcomes 4.02-echo-no-size2, 4.02-echo-no-size2. 0 B verified. Ordinary bodies completed 2/2. Transfer NOT TESTED. Ordinary control PASS. | [/rows/1](q2-server-1.json) |
| Q2-REQUEST-SERVER | go-coap server | Q2 GET /large, 64 B blocks | PASS | Q2 outcomes 4.02, 4.02. 0 B verified. Ordinary bodies completed 2/2. Transfer NOT IMPLEMENTED. Ordinary control PASS. | [/rows/2](q2-server-1.json) |
| Q2-REQUEST-SERVER | coap-rs server | Q2 GET /large, 64 B blocks | FAIL | Q2 outcomes ignored-critical, ignored-critical. 0 B verified. Ordinary bodies completed 2/2. Transfer FAIL. Ordinary control PASS. | [/rows/3](q2-server-1.json) |
| Q2-REQUEST-SERVER | aiocoap server | Q2 GET /large, 64 B blocks | FAIL | Q2 outcomes ignored-critical, ignored-critical. 0 B verified. Ordinary bodies completed 2/2. Transfer FAIL. Ordinary control PASS. | [/rows/4](q2-server-1.json) |
| Q1-INCOMPLETE-EFFECT | go-coap server | First 1024 of 2000 B, M=1 | PASS | Response 4.02. Effect counts before, after fragment and after ordinary complete PUT [0, 0, 1]. No complete Q transfer grade. | [/rows/go-coap~1server](q-critical-1.json) |
| Q2-UNSOLICITED-PREFIX | go-coap client | Unsolicited first 16 of 32 B, M=1 | FAIL | Full-body adapter delivered 2.05 with the exact incomplete prefix. No complete Q transfer grade. | [/rows/go-coap~1client](q-critical-1.json) |
| Q1-INCOMPLETE-EFFECT | coap-rs server | First 1024 of 2000 B, M=1 | FAIL | Response 2.04. Effect counts before, after fragment and after ordinary complete PUT [0, 1, 2]. No complete Q transfer grade. | [/rows/coap-rs~1server](q-critical-1.json) |
| Q2-UNSOLICITED-PREFIX | coap-rs client | Unsolicited first 16 of 32 B, M=1 | FAIL | Full-body adapter delivered 2.05 with the exact incomplete prefix. No complete Q transfer grade. | [/rows/coap-rs~1client](q-critical-1.json) |
| Q1-INCOMPLETE-EFFECT | aiocoap server | First 1024 of 2000 B, M=1 | FAIL | Response 2.04. Effect counts before, after fragment and after ordinary complete PUT [0, 1, 2]. No complete Q transfer grade. | [/rows/aiocoap~1server](q-critical-1.json) |
| Q2-UNSOLICITED-PREFIX | aiocoap client | Unsolicited first 16 of 32 B, M=1 | FAIL | Full-body adapter delivered 2.05 with the exact incomplete prefix. No complete Q transfer grade. | [/rows/aiocoap~1client](q-critical-1.json) |
| I-BLOCK1 | coaptic → libcoap | Atomic PUT, 16 × 64 B | PASS | Exact body and all applicable wire, receipt and effect checks passed. | [/uploads/10](upload-1.json) |
| I-BLOCK1 | coaptic → go-coap | Atomic PUT, 16 × 64 B | PASS | Exact body and all applicable wire, receipt and effect checks passed. | [/uploads/11](upload-1.json) |
| I-BLOCK1 | coaptic → coap-rs | Atomic PUT, 16 × 64 B | FAIL | atomic Continue NUM/M/SZX mismatch | [/uploads/12](upload-1.json) |
| I-BLOCK1 | coaptic → aiocoap | Atomic PUT, 16 × 64 B | PASS | Exact body and all applicable wire, receipt and effect checks passed. | [/uploads/13](upload-1.json) |
| I-BLOCK1 | libcoap → coaptic | Atomic PUT, 16 × 64 B | PASS | Exact body and all applicable wire, receipt and effect checks passed. | [/uploads/14](upload-1.json) |
| I-BLOCK1 | libcoap → go-coap | Atomic PUT, 16 × 64 B | PASS | Exact body and all applicable wire, receipt and effect checks passed. | [/uploads/15](upload-1.json) |
| I-BLOCK1 | libcoap → coap-rs | Atomic PUT, 16 × 64 B | FAIL | atomic Continue NUM/M/SZX mismatch | [/uploads/16](upload-1.json) |
| I-BLOCK1 | libcoap → aiocoap | Atomic PUT, 16 × 64 B | PASS | Exact body and all applicable wire, receipt and effect checks passed. | [/uploads/17](upload-1.json) |
| I-BLOCK1 | go-coap → coaptic | Atomic PUT, 16 × 64 B | PASS | Exact body and all applicable wire, receipt and effect checks passed. | [/uploads/18](upload-1.json) |
| I-BLOCK1 | go-coap → libcoap | Atomic PUT, 16 × 64 B | PASS | Exact body and all applicable wire, receipt and effect checks passed. | [/uploads/19](upload-1.json) |
| I-BLOCK1 | go-coap → coap-rs | Atomic PUT, 16 × 64 B | FAIL | atomic Continue NUM/M/SZX mismatch | [/uploads/20](upload-1.json) |
| I-BLOCK1 | go-coap → aiocoap | Atomic PUT, 16 × 64 B | PASS | Exact body and all applicable wire, receipt and effect checks passed. | [/uploads/21](upload-1.json) |
| I-BLOCK1 | coap-rs → coaptic | Atomic PUT, 16 × 64 B | PASS | Exact body and all applicable wire, receipt and effect checks passed. | [/uploads/22](upload-1.json) |
| I-BLOCK1 | coap-rs → libcoap | Atomic PUT, 16 × 64 B | FAIL | client completion | [/uploads/23](upload-1.json) |
| I-BLOCK1 | coap-rs → go-coap | Atomic PUT, 16 × 64 B | PASS | Exact body and all applicable wire, receipt and effect checks passed. | [/uploads/24](upload-1.json) |
| I-BLOCK1 | coap-rs → aiocoap | Atomic PUT, 16 × 64 B | PASS | Exact body and all applicable wire, receipt and effect checks passed. | [/uploads/25](upload-1.json) |
| I-BLOCK1 | aiocoap → coaptic | Atomic PUT, 16 × 64 B | PASS | Exact body and all applicable wire, receipt and effect checks passed. | [/uploads/26](upload-1.json) |
| I-BLOCK1 | aiocoap → libcoap | Atomic PUT, 16 × 64 B | PASS | Exact body and all applicable wire, receipt and effect checks passed. | [/uploads/27](upload-1.json) |
| I-BLOCK1 | aiocoap → go-coap | Atomic PUT, 16 × 64 B | PASS | Exact body and all applicable wire, receipt and effect checks passed. | [/uploads/28](upload-1.json) |
| I-BLOCK1 | aiocoap → coap-rs | Atomic PUT, 16 × 64 B | FAIL | atomic Continue NUM/M/SZX mismatch | [/uploads/29](upload-1.json) |
| P-OBSERVE-RESET | go-coap client | After explicit cancellation | FAIL | ACK, ACK | [/rows/go-coap/verdict/post_cancel](observe-native.json) |
| P-OBSERVE-RESET | aiocoap client | After passive cancellation | FAIL | ACK, RST | [/rows/client/verdict/post_cancel](observe-python.json) |
| P-EXT-TOKEN-SUFFIX | coaptic client | Wide, 8 B | PASS | Exact extended token and verified client completion | [/rows/0](wide-1.json) |
| P-EXT-TOKEN-SUFFIX | coaptic client | Wide, 9 B | PASS | Exact extended token and verified client completion | [/rows/1](wide-1.json) |
| P-EXT-TOKEN-SUFFIX | coaptic client | Wide, 12 B | PASS | Exact extended token and verified client completion | [/rows/2](wide-1.json) |
| P-EXT-TOKEN-SUFFIX | coaptic client | Wide, 13 B | PASS | Exact extended token and verified client completion | [/rows/3](wide-1.json) |
| P-EXT-TOKEN-SUFFIX | coaptic client | Wide, 32 B | PASS | Exact extended token and verified client completion | [/rows/4](wide-1.json) |
| I-EXT-TOKEN | coaptic → libcoap | Wide, 8 B | PASS | Exact extended token and verified client completion | [/rows/5](wide-1.json) |
| I-EXT-TOKEN | coaptic → libcoap | Wide, 9 B | PASS | Exact extended token and verified client completion | [/rows/6](wide-1.json) |
| I-EXT-TOKEN | coaptic → libcoap | Wide, 12 B | PASS | Exact extended token and verified client completion | [/rows/7](wide-1.json) |
| I-EXT-TOKEN | coaptic → libcoap | Wide, 13 B | PASS | Exact extended token and verified client completion | [/rows/8](wide-1.json) |
| I-EXT-TOKEN | coaptic → libcoap | Wide, 32 B | PASS | Exact extended token and verified client completion | [/rows/9](wide-1.json) |
| P-EXT-TOKEN-SUFFIX | libcoap client | Wide, 8 B | PARTIAL | incomplete exchange | [/rows/10](wide-1.json) |
| P-EXT-TOKEN-SUFFIX | libcoap client | Wide, 9 B | PARTIAL | incomplete exchange | [/rows/11](wide-1.json) |
| P-EXT-TOKEN-SUFFIX | libcoap client | Wide, 12 B | PARTIAL | incomplete exchange | [/rows/12](wide-1.json) |
| P-EXT-TOKEN-SUFFIX | libcoap client | Wide, 13 B | PARTIAL | incomplete exchange | [/rows/13](wide-1.json) |
| P-EXT-TOKEN-SUFFIX | libcoap client | Wide, 32 B | PARTIAL | incomplete exchange | [/rows/14](wide-1.json) |
| I-EXT-TOKEN | libcoap → coaptic | Wide, 8 B | PASS | Exact extended token and verified client completion | [/rows/15](wide-1.json) |
| I-EXT-TOKEN | libcoap → coaptic | Wide, 9 B | PASS | Exact extended token and verified client completion | [/rows/16](wide-1.json) |
| I-EXT-TOKEN | libcoap → coaptic | Wide, 12 B | PASS | Exact extended token and verified client completion | [/rows/17](wide-1.json) |
| I-EXT-TOKEN | libcoap → coaptic | Wide, 13 B | PASS | Exact extended token and verified client completion | [/rows/18](wide-1.json) |
| I-EXT-TOKEN | libcoap → coaptic | Wide, 32 B | PASS | Exact extended token and verified client completion | [/rows/19](wide-1.json) |
| P-BLOCK1-FINAL-ECHO | coaptic client | A, echoed with stored | PASS | Exact final receipt | [/rows/0](upload-closure.json) |
| P-BLOCK1-FINAL-ECHO | coaptic client | B, omitted with stored | PASS | Exact final receipt | [/rows/1](upload-closure.json) |
| P-BLOCK1-FINAL-ECHO | coaptic client | B, omitted with digest | PASS | Exact final receipt | [/rows/10](upload-closure.json) |
| P-BLOCK1-FINAL-ECHO | coaptic client | A, echoed with digest | PASS | Exact final receipt | [/rows/11](upload-closure.json) |
| P-BLOCK1-FINAL-ECHO | libcoap client | A, echoed with stored | PASS | Exact final receipt | [/rows/2](upload-closure.json) |
| P-BLOCK1-FINAL-ECHO | libcoap client | B, omitted with stored | PASS | Exact final receipt | [/rows/3](upload-closure.json) |
| P-BLOCK1-FINAL-ECHO | libcoap client | B, omitted with digest | PASS | Exact final receipt | [/rows/12](upload-closure.json) |
| P-BLOCK1-FINAL-ECHO | libcoap client | A, echoed with digest | PASS | Exact final receipt | [/rows/13](upload-closure.json) |
| P-BLOCK1-FINAL-ECHO | go-coap client | A, echoed with stored | PASS | Exact final receipt | [/rows/4](upload-closure.json) |
| P-BLOCK1-FINAL-ECHO | go-coap client | B, omitted with stored | PASS | Exact final receipt | [/rows/5](upload-closure.json) |
| P-BLOCK1-FINAL-ECHO | go-coap client | B, omitted with digest | PASS | Exact final receipt | [/rows/14](upload-closure.json) |
| P-BLOCK1-FINAL-ECHO | go-coap client | A, echoed with digest | PASS | Exact final receipt | [/rows/15](upload-closure.json) |
| P-BLOCK1-FINAL-ECHO | coap-rs client | A, echoed with stored | PASS | Exact final receipt | [/rows/6](upload-closure.json) |
| P-BLOCK1-FINAL-ECHO | coap-rs client | B, omitted with stored | FAIL | Client failed final receipt or exit Unsupported: endpoint does not support blockwise transfers. Try setting block1_size to a larger value | [/rows/7](upload-closure.json) |
| P-BLOCK1-FINAL-ECHO | coap-rs client | B, omitted with digest | FAIL | Client failed final receipt or exit Unsupported: endpoint does not support blockwise transfers. Try setting block1_size to a larger value | [/rows/16](upload-closure.json) |
| P-BLOCK1-FINAL-ECHO | coap-rs client | A, echoed with digest | PASS | Exact final receipt | [/rows/17](upload-closure.json) |
| P-BLOCK1-FINAL-ECHO | aiocoap client | A, echoed with stored | PASS | Exact final receipt | [/rows/8](upload-closure.json) |
| P-BLOCK1-FINAL-ECHO | aiocoap client | B, omitted with stored | PASS | Exact final receipt | [/rows/9](upload-closure.json) |
| P-BLOCK1-FINAL-ECHO | aiocoap client | B, omitted with digest | PASS | Exact final receipt | [/rows/18](upload-closure.json) |
| P-BLOCK1-FINAL-ECHO | aiocoap client | A, echoed with digest | PASS | Exact final receipt | [/rows/19](upload-closure.json) |
| R-PUT-RETRY | coaptic server | Ordinary PUT / Intervening GET | PASS | ACK 2.04. Effect readings [0, 1, 1, 2]. One fresh write. 0 Continue replies with M clear. Same final ACK. One effect, then fresh upload stored. | [/rows/0](block1-retry-1.json) |
| R-PUT-RETRY | coaptic server | Ordinary PUT / No intervening GET | PASS | ACK 2.04. Effect readings [0, 1, 2]. One fresh write. 0 Continue replies with M clear. Same final ACK. One effect, then fresh upload stored. | [/rows/2](block1-retry-1.json) |
| R-BLOCK1-RETRY | coaptic server | Block1 / Intervening GET | PASS | ACK 2.04. Effect readings [0, 0, 1, 1, 1, 2]. One fresh write. 0 Continue replies with M clear. Same final ACK. One effect, then fresh upload stored. | [/rows/1](block1-retry-1.json) |
| R-BLOCK1-RETRY | coaptic server | Block1 / No intervening GET | PASS | ACK 2.04. Effect readings [0, 0, 1, 1, 2]. One fresh write. 0 Continue replies with M clear. Same final ACK. One effect, then fresh upload stored. | [/rows/3](block1-retry-1.json) |
| R-PUT-RETRY | libcoap server | Ordinary PUT / Intervening GET | FAIL | ACK 2.04. Effect readings [0, 1, 2, 3]. One fresh write. 0 Continue replies with M clear. replayed count 2, expected 1, complete count 3, expected 2 | [/rows/4](block1-retry-1.json) |
| R-PUT-RETRY | libcoap server | Ordinary PUT / No intervening GET | FAIL | ACK 2.04. Effect readings [0, 2, 3]. One fresh write. 0 Continue replies with M clear. replayed count 2, expected 1, complete count 3, expected 2 | [/rows/6](block1-retry-1.json) |
| R-BLOCK1-RETRY | libcoap server | Block1 / Intervening GET | FAIL | Empty ACK. Effect readings [0, 0, 1, 1, 1, 2]. One fresh write. 0 Continue replies with M clear. duplicate Empty ACK without piggybacked receipt, different final ACK | [/rows/5](block1-retry-1.json) |
| R-BLOCK1-RETRY | libcoap server | Block1 / No intervening GET | FAIL | Empty ACK. Effect readings [0, 0, 1, 1, 2]. One fresh write. 0 Continue replies with M clear. duplicate Empty ACK without piggybacked receipt, different final ACK | [/rows/7](block1-retry-1.json) |
| R-PUT-RETRY | go-coap server | Ordinary PUT / Intervening GET | PASS | ACK 2.04. Effect readings [0, 1, 1, 2]. One fresh write. 0 Continue replies with M clear. Same final ACK. One effect, then fresh upload stored. | [/rows/8](block1-retry-1.json) |
| R-PUT-RETRY | go-coap server | Ordinary PUT / No intervening GET | PASS | ACK 2.04. Effect readings [0, 1, 2]. One fresh write. 0 Continue replies with M clear. Same final ACK. One effect, then fresh upload stored. | [/rows/10](block1-retry-1.json) |
| R-BLOCK1-RETRY | go-coap server | Block1 / Intervening GET | PASS | ACK 2.04. Effect readings [0, 0, 1, 1, 1, 2]. One fresh write. 0 Continue replies with M clear. Same final ACK. One effect, then fresh upload stored. | [/rows/9](block1-retry-1.json) |
| R-BLOCK1-RETRY | go-coap server | Block1 / No intervening GET | PASS | ACK 2.04. Effect readings [0, 0, 1, 1, 2]. One fresh write. 0 Continue replies with M clear. Same final ACK. One effect, then fresh upload stored. | [/rows/11](block1-retry-1.json) |
| R-PUT-RETRY | coap-rs server | Ordinary PUT / Intervening GET | FAIL | ACK 2.04. Effect readings [0, 1, 2, 3]. One fresh write. 0 Continue replies with M clear. replayed count 2, expected 1, complete count 3, expected 2 | [/rows/12](block1-retry-1.json) |
| R-PUT-RETRY | coap-rs server | Ordinary PUT / No intervening GET | FAIL | ACK 2.04. Effect readings [0, 2, 3]. One fresh write. 0 Continue replies with M clear. replayed count 2, expected 1, complete count 3, expected 2 | [/rows/14](block1-retry-1.json) |
| R-BLOCK1-RETRY | coap-rs server | Block1 / Intervening GET | FAIL | ACK 4.00. Effect readings [0, 0, 1, 1, 1, 2]. One fresh write. 30 Continue replies with M clear. duplicate expected 2.04 stored, different final ACK | [/rows/13](block1-retry-1.json) |
| R-BLOCK1-RETRY | coap-rs server | Block1 / No intervening GET | FAIL | ACK 4.00. Effect readings [0, 0, 1, 1, 2]. One fresh write. 30 Continue replies with M clear. duplicate expected 2.04 stored, different final ACK | [/rows/15](block1-retry-1.json) |
| R-PUT-RETRY | aiocoap server | Ordinary PUT / Intervening GET | PASS | ACK 2.04. Effect readings [0, 1, 1, 2]. One fresh write. 0 Continue replies with M clear. Same final ACK. One effect, then fresh upload stored. | [/rows/16](block1-retry-1.json) |
| R-PUT-RETRY | aiocoap server | Ordinary PUT / No intervening GET | PASS | ACK 2.04. Effect readings [0, 1, 2]. One fresh write. 0 Continue replies with M clear. Same final ACK. One effect, then fresh upload stored. | [/rows/18](block1-retry-1.json) |
| R-BLOCK1-RETRY | aiocoap server | Block1 / Intervening GET | PASS | ACK 2.04. Effect readings [0, 0, 1, 1, 1, 2]. One fresh write. 0 Continue replies with M clear. Same final ACK. One effect, then fresh upload stored. | [/rows/17](block1-retry-1.json) |
| R-BLOCK1-RETRY | aiocoap server | Block1 / No intervening GET | PASS | ACK 2.04. Effect readings [0, 0, 1, 1, 2]. One fresh write. 0 Continue replies with M clear. Same final ACK. One effect, then fresh upload stored. | [/rows/19](block1-retry-1.json) |
| P-DISCOVERY-FILTER | coaptic server | Baseline, exact href, wildcard, shorter non-match, baseline | PASS | Query ignored, complete directory. Body bytes [31, 31, 31, 31, 31]. | [/rows/0](discovery-roles-1.json) |
| P-DISCOVERY-FILTER | coaptic server | Baseline, exact href, wildcard, shorter non-match, baseline | PASS | Query ignored, complete directory. Body bytes [31, 31, 31, 31, 31]. | [/rows/0](discovery-queries-1.json) |
| P-DISCOVERY-FILTER | libcoap server | Baseline, exact href, wildcard, shorter non-match, baseline | PASS | Filter applied. Body bytes [31, 14, 14, 0, 31]. | [/rows/1](discovery-roles-1.json) |
| P-DISCOVERY-FILTER | libcoap server | Baseline, exact href, wildcard, shorter non-match, baseline | PASS | Filter applied. Body bytes [31, 14, 14, 0, 31]. | [/rows/1](discovery-queries-1.json) |
| P-DISCOVERY-FILTER | go-coap server | Baseline, exact href, wildcard, shorter non-match, baseline | PASS | Query ignored, complete directory. Body bytes [31, 31, 31, 31, 31]. | [/rows/2](discovery-roles-1.json) |
| P-DISCOVERY-FILTER | go-coap server | Baseline, exact href, wildcard, shorter non-match, baseline | PASS | Query ignored, complete directory. Body bytes [31, 31, 31, 31, 31]. | [/rows/2](discovery-queries-1.json) |
| P-DISCOVERY-FILTER | coap-rs server | Baseline, exact href, wildcard, shorter non-match, baseline | PASS | Query ignored, complete directory. Body bytes [31, 31, 31, 31, 31]. | [/rows/3](discovery-roles-1.json) |
| P-DISCOVERY-FILTER | coap-rs server | Baseline, exact href, wildcard, shorter non-match, baseline | PASS | Query ignored, complete directory. Body bytes [31, 31, 31, 31, 31]. | [/rows/3](discovery-queries-1.json) |
| P-DISCOVERY-FILTER | aiocoap server | Baseline, exact href, wildcard, shorter non-match, baseline | PASS | Filter applied. Body bytes [59, 14, 14, 0, 59]. | [/rows/4](discovery-roles-1.json) |
| P-DISCOVERY-FILTER | aiocoap server | Baseline, exact href, wildcard, shorter non-match, baseline | PASS | Filter applied. Body bytes [59, 14, 14, 0, 59]. | [/rows/4](discovery-queries-1.json) |
| I-DISCOVERY | coaptic → libcoap | Native GET /.well-known/core | PASS | Unfiltered directory. Body bytes 31. Client delivered the exact payload. | [/rows/5](discovery-roles-1.json) |
| I-DISCOVERY | coaptic → go-coap | Native GET /.well-known/core | PASS | Unfiltered directory. Body bytes 31. Client delivered the exact payload. | [/rows/6](discovery-roles-1.json) |
| I-DISCOVERY | coaptic → coap-rs | Native GET /.well-known/core | PASS | Unfiltered directory. Body bytes 31. Client delivered the exact payload. | [/rows/7](discovery-roles-1.json) |
| I-DISCOVERY | coaptic → aiocoap | Native GET /.well-known/core | PASS | Unfiltered directory. Body bytes 59. Client delivered the exact payload. | [/rows/8](discovery-roles-1.json) |
| I-DISCOVERY | libcoap → coaptic | Native GET /.well-known/core | PASS | Unfiltered directory. Body bytes 31. Client delivered the exact payload. | [/rows/9](discovery-roles-1.json) |
| I-DISCOVERY | libcoap → go-coap | Native GET /.well-known/core | PASS | Unfiltered directory. Body bytes 31. Client delivered the exact payload. | [/rows/10](discovery-roles-1.json) |
| I-DISCOVERY | libcoap → coap-rs | Native GET /.well-known/core | PASS | Unfiltered directory. Body bytes 31. Client delivered the exact payload. | [/rows/11](discovery-roles-1.json) |
| I-DISCOVERY | libcoap → aiocoap | Native GET /.well-known/core | PASS | Unfiltered directory. Body bytes 59. Client delivered the exact payload. | [/rows/12](discovery-roles-1.json) |
| I-DISCOVERY | go-coap → coaptic | Native GET /.well-known/core | PASS | Unfiltered directory. Body bytes 31. Client delivered the exact payload. | [/rows/13](discovery-roles-1.json) |
| I-DISCOVERY | go-coap → libcoap | Native GET /.well-known/core | PASS | Unfiltered directory. Body bytes 31. Client delivered the exact payload. | [/rows/14](discovery-roles-1.json) |
| I-DISCOVERY | go-coap → coap-rs | Native GET /.well-known/core | PASS | Unfiltered directory. Body bytes 31. Client delivered the exact payload. | [/rows/15](discovery-roles-1.json) |
| I-DISCOVERY | go-coap → aiocoap | Native GET /.well-known/core | PASS | Unfiltered directory. Body bytes 59. Client delivered the exact payload. | [/rows/16](discovery-roles-1.json) |
| I-DISCOVERY | coap-rs → coaptic | Native GET /.well-known/core | PASS | Unfiltered directory. Body bytes 31. Client delivered the exact payload. | [/rows/17](discovery-roles-1.json) |
| I-DISCOVERY | coap-rs → libcoap | Native GET /.well-known/core | PASS | Unfiltered directory. Body bytes 31. Client delivered the exact payload. | [/rows/18](discovery-roles-1.json) |
| I-DISCOVERY | coap-rs → go-coap | Native GET /.well-known/core | PASS | Unfiltered directory. Body bytes 31. Client delivered the exact payload. | [/rows/19](discovery-roles-1.json) |
| I-DISCOVERY | coap-rs → aiocoap | Native GET /.well-known/core | PASS | Unfiltered directory. Body bytes 59. Client delivered the exact payload. | [/rows/20](discovery-roles-1.json) |
| I-DISCOVERY | aiocoap → coaptic | Native GET /.well-known/core | PASS | Unfiltered directory. Body bytes 31. Client delivered the exact payload. | [/rows/21](discovery-roles-1.json) |
| I-DISCOVERY | aiocoap → libcoap | Native GET /.well-known/core | PASS | Unfiltered directory. Body bytes 31. Client delivered the exact payload. | [/rows/22](discovery-roles-1.json) |
| I-DISCOVERY | aiocoap → go-coap | Native GET /.well-known/core | PASS | Unfiltered directory. Body bytes 31. Client delivered the exact payload. | [/rows/23](discovery-roles-1.json) |
| I-DISCOVERY | aiocoap → coap-rs | Native GET /.well-known/core | PASS | Unfiltered directory. Body bytes 31. Client delivered the exact payload. | [/rows/24](discovery-roles-1.json) |
| I-DISCOVERY-QUERY | coaptic → libcoap | Native GET /.well-known/core?href=/nested/test | PASS | Filter applied. Body bytes 14. Client delivered the exact payload. | [/rows/25](discovery-roles-1.json) |
| I-DISCOVERY-QUERY | coaptic → libcoap | Native GET /.well-known/core?href=/nested* | PASS | Filter applied. Body bytes 14. Client delivered the exact payload. | [/rows/26](discovery-roles-1.json) |
| I-DISCOVERY-QUERY | coaptic → libcoap | Native GET /.well-known/core?href=/nested | PASS | Filter applied. Body bytes 0. Client delivered the exact payload. | [/rows/27](discovery-roles-1.json) |
| I-DISCOVERY-QUERY | coaptic → libcoap | Native GET /.well-known/core?href=/nested/test | PASS | Filter applied. Body bytes 14. Client delivered the exact payload. | [/rows/5](discovery-queries-1.json) |
| I-DISCOVERY-QUERY | coaptic → libcoap | Native GET /.well-known/core?href=/nested* | PASS | Filter applied. Body bytes 14. Client delivered the exact payload. | [/rows/6](discovery-queries-1.json) |
| I-DISCOVERY-QUERY | coaptic → libcoap | Native GET /.well-known/core?href=/nested | PASS | Filter applied. Body bytes 0. Client delivered the exact payload. | [/rows/7](discovery-queries-1.json) |
| I-DISCOVERY-QUERY | coaptic → go-coap | Native GET /.well-known/core?href=/nested/test | PASS | Query ignored, complete directory. Body bytes 31. Client delivered the exact payload. | [/rows/28](discovery-roles-1.json) |
| I-DISCOVERY-QUERY | coaptic → go-coap | Native GET /.well-known/core?href=/nested* | PASS | Query ignored, complete directory. Body bytes 31. Client delivered the exact payload. | [/rows/29](discovery-roles-1.json) |
| I-DISCOVERY-QUERY | coaptic → go-coap | Native GET /.well-known/core?href=/nested | PASS | Query ignored, complete directory. Body bytes 31. Client delivered the exact payload. | [/rows/30](discovery-roles-1.json) |
| I-DISCOVERY-QUERY | coaptic → go-coap | Native GET /.well-known/core?href=/nested/test | PASS | Query ignored, complete directory. Body bytes 31. Client delivered the exact payload. | [/rows/8](discovery-queries-1.json) |
| I-DISCOVERY-QUERY | coaptic → go-coap | Native GET /.well-known/core?href=/nested* | PASS | Query ignored, complete directory. Body bytes 31. Client delivered the exact payload. | [/rows/9](discovery-queries-1.json) |
| I-DISCOVERY-QUERY | coaptic → go-coap | Native GET /.well-known/core?href=/nested | PASS | Query ignored, complete directory. Body bytes 31. Client delivered the exact payload. | [/rows/10](discovery-queries-1.json) |
| I-DISCOVERY-QUERY | coaptic → coap-rs | Native GET /.well-known/core?href=/nested/test | PASS | Query ignored, complete directory. Body bytes 31. Client delivered the exact payload. | [/rows/31](discovery-roles-1.json) |
| I-DISCOVERY-QUERY | coaptic → coap-rs | Native GET /.well-known/core?href=/nested* | PASS | Query ignored, complete directory. Body bytes 31. Client delivered the exact payload. | [/rows/32](discovery-roles-1.json) |
| I-DISCOVERY-QUERY | coaptic → coap-rs | Native GET /.well-known/core?href=/nested | PASS | Query ignored, complete directory. Body bytes 31. Client delivered the exact payload. | [/rows/33](discovery-roles-1.json) |
| I-DISCOVERY-QUERY | coaptic → coap-rs | Native GET /.well-known/core?href=/nested/test | PASS | Query ignored, complete directory. Body bytes 31. Client delivered the exact payload. | [/rows/11](discovery-queries-1.json) |
| I-DISCOVERY-QUERY | coaptic → coap-rs | Native GET /.well-known/core?href=/nested* | PASS | Query ignored, complete directory. Body bytes 31. Client delivered the exact payload. | [/rows/12](discovery-queries-1.json) |
| I-DISCOVERY-QUERY | coaptic → coap-rs | Native GET /.well-known/core?href=/nested | PASS | Query ignored, complete directory. Body bytes 31. Client delivered the exact payload. | [/rows/13](discovery-queries-1.json) |
| I-DISCOVERY-QUERY | coaptic → aiocoap | Native GET /.well-known/core?href=/nested/test | PASS | Filter applied. Body bytes 14. Client delivered the exact payload. | [/rows/34](discovery-roles-1.json) |
| I-DISCOVERY-QUERY | coaptic → aiocoap | Native GET /.well-known/core?href=/nested* | PASS | Filter applied. Body bytes 14. Client delivered the exact payload. | [/rows/35](discovery-roles-1.json) |
| I-DISCOVERY-QUERY | coaptic → aiocoap | Native GET /.well-known/core?href=/nested | PASS | Filter applied. Body bytes 0. Client delivered the exact payload. | [/rows/36](discovery-roles-1.json) |
| I-DISCOVERY-QUERY | coaptic → aiocoap | Native GET /.well-known/core?href=/nested/test | PASS | Filter applied. Body bytes 14. Client delivered the exact payload. | [/rows/14](discovery-queries-1.json) |
| I-DISCOVERY-QUERY | coaptic → aiocoap | Native GET /.well-known/core?href=/nested* | PASS | Filter applied. Body bytes 14. Client delivered the exact payload. | [/rows/15](discovery-queries-1.json) |
| I-DISCOVERY-QUERY | coaptic → aiocoap | Native GET /.well-known/core?href=/nested | PASS | Filter applied. Body bytes 0. Client delivered the exact payload. | [/rows/16](discovery-queries-1.json) |
| I-DISCOVERY-QUERY | libcoap → coaptic | Native GET /.well-known/core?href=/nested/test | PASS | Query ignored, complete directory. Body bytes 31. Client delivered the exact payload. | [/rows/17](discovery-queries-1.json) |
| I-DISCOVERY-QUERY | libcoap → coaptic | Native GET /.well-known/core?href=/nested* | PASS | Query ignored, complete directory. Body bytes 31. Client delivered the exact payload. | [/rows/18](discovery-queries-1.json) |
| I-DISCOVERY-QUERY | libcoap → coaptic | Native GET /.well-known/core?href=/nested | PASS | Query ignored, complete directory. Body bytes 31. Client delivered the exact payload. | [/rows/19](discovery-queries-1.json) |
| I-DISCOVERY-QUERY | libcoap → go-coap | Native GET /.well-known/core?href=/nested/test | PASS | Query ignored, complete directory. Body bytes 31. Client delivered the exact payload. | [/rows/20](discovery-queries-1.json) |
| I-DISCOVERY-QUERY | libcoap → go-coap | Native GET /.well-known/core?href=/nested* | PASS | Query ignored, complete directory. Body bytes 31. Client delivered the exact payload. | [/rows/21](discovery-queries-1.json) |
| I-DISCOVERY-QUERY | libcoap → go-coap | Native GET /.well-known/core?href=/nested | PASS | Query ignored, complete directory. Body bytes 31. Client delivered the exact payload. | [/rows/22](discovery-queries-1.json) |
| I-DISCOVERY-QUERY | libcoap → coap-rs | Native GET /.well-known/core?href=/nested/test | PASS | Query ignored, complete directory. Body bytes 31. Client delivered the exact payload. | [/rows/23](discovery-queries-1.json) |
| I-DISCOVERY-QUERY | libcoap → coap-rs | Native GET /.well-known/core?href=/nested* | PASS | Query ignored, complete directory. Body bytes 31. Client delivered the exact payload. | [/rows/24](discovery-queries-1.json) |
| I-DISCOVERY-QUERY | libcoap → coap-rs | Native GET /.well-known/core?href=/nested | PASS | Query ignored, complete directory. Body bytes 31. Client delivered the exact payload. | [/rows/25](discovery-queries-1.json) |
| I-DISCOVERY-QUERY | libcoap → aiocoap | Native GET /.well-known/core?href=/nested/test | PASS | Filter applied. Body bytes 14. Client delivered the exact payload. | [/rows/26](discovery-queries-1.json) |
| I-DISCOVERY-QUERY | libcoap → aiocoap | Native GET /.well-known/core?href=/nested* | PASS | Filter applied. Body bytes 14. Client delivered the exact payload. | [/rows/27](discovery-queries-1.json) |
| I-DISCOVERY-QUERY | libcoap → aiocoap | Native GET /.well-known/core?href=/nested | PASS | Filter applied. Body bytes 0. Client delivered the exact payload. | [/rows/28](discovery-queries-1.json) |
| I-DISCOVERY-QUERY | go-coap → coaptic | Native GET /.well-known/core?href=/nested/test | PASS | Query ignored, complete directory. Body bytes 31. Client delivered the exact payload. | [/rows/29](discovery-queries-1.json) |
| I-DISCOVERY-QUERY | go-coap → coaptic | Native GET /.well-known/core?href=/nested* | PASS | Query ignored, complete directory. Body bytes 31. Client delivered the exact payload. | [/rows/30](discovery-queries-1.json) |
| I-DISCOVERY-QUERY | go-coap → coaptic | Native GET /.well-known/core?href=/nested | PASS | Query ignored, complete directory. Body bytes 31. Client delivered the exact payload. | [/rows/31](discovery-queries-1.json) |
| I-DISCOVERY-QUERY | go-coap → libcoap | Native GET /.well-known/core?href=/nested/test | PASS | Filter applied. Body bytes 14. Client delivered the exact payload. | [/rows/32](discovery-queries-1.json) |
| I-DISCOVERY-QUERY | go-coap → libcoap | Native GET /.well-known/core?href=/nested* | PASS | Filter applied. Body bytes 14. Client delivered the exact payload. | [/rows/33](discovery-queries-1.json) |
| I-DISCOVERY-QUERY | go-coap → libcoap | Native GET /.well-known/core?href=/nested | PASS | Filter applied. Body bytes 0. Client delivered the exact payload. | [/rows/34](discovery-queries-1.json) |
| I-DISCOVERY-QUERY | go-coap → coap-rs | Native GET /.well-known/core?href=/nested/test | PASS | Query ignored, complete directory. Body bytes 31. Client delivered the exact payload. | [/rows/35](discovery-queries-1.json) |
| I-DISCOVERY-QUERY | go-coap → coap-rs | Native GET /.well-known/core?href=/nested* | PASS | Query ignored, complete directory. Body bytes 31. Client delivered the exact payload. | [/rows/36](discovery-queries-1.json) |
| I-DISCOVERY-QUERY | go-coap → coap-rs | Native GET /.well-known/core?href=/nested | PASS | Query ignored, complete directory. Body bytes 31. Client delivered the exact payload. | [/rows/37](discovery-queries-1.json) |
| I-DISCOVERY-QUERY | go-coap → aiocoap | Native GET /.well-known/core?href=/nested/test | PASS | Filter applied. Body bytes 14. Client delivered the exact payload. | [/rows/38](discovery-queries-1.json) |
| I-DISCOVERY-QUERY | go-coap → aiocoap | Native GET /.well-known/core?href=/nested* | PASS | Filter applied. Body bytes 14. Client delivered the exact payload. | [/rows/39](discovery-queries-1.json) |
| I-DISCOVERY-QUERY | go-coap → aiocoap | Native GET /.well-known/core?href=/nested | PASS | Filter applied. Body bytes 0. Client delivered the exact payload. | [/rows/40](discovery-queries-1.json) |
| I-DISCOVERY-QUERY | coap-rs → coaptic | Native GET /.well-known/core?href=/nested/test | PASS | Query ignored, complete directory. Body bytes 31. Client delivered the exact payload. | [/rows/41](discovery-queries-1.json) |
| I-DISCOVERY-QUERY | coap-rs → coaptic | Native GET /.well-known/core?href=/nested* | PASS | Query ignored, complete directory. Body bytes 31. Client delivered the exact payload. | [/rows/42](discovery-queries-1.json) |
| I-DISCOVERY-QUERY | coap-rs → coaptic | Native GET /.well-known/core?href=/nested | PASS | Query ignored, complete directory. Body bytes 31. Client delivered the exact payload. | [/rows/43](discovery-queries-1.json) |
| I-DISCOVERY-QUERY | coap-rs → libcoap | Native GET /.well-known/core?href=/nested/test | PASS | Filter applied. Body bytes 14. Client delivered the exact payload. | [/rows/44](discovery-queries-1.json) |
| I-DISCOVERY-QUERY | coap-rs → libcoap | Native GET /.well-known/core?href=/nested* | PASS | Filter applied. Body bytes 14. Client delivered the exact payload. | [/rows/45](discovery-queries-1.json) |
| I-DISCOVERY-QUERY | coap-rs → libcoap | Native GET /.well-known/core?href=/nested | PASS | Filter applied. Body bytes 0. Client delivered the exact payload. | [/rows/46](discovery-queries-1.json) |
| I-DISCOVERY-QUERY | coap-rs → go-coap | Native GET /.well-known/core?href=/nested/test | PASS | Query ignored, complete directory. Body bytes 31. Client delivered the exact payload. | [/rows/47](discovery-queries-1.json) |
| I-DISCOVERY-QUERY | coap-rs → go-coap | Native GET /.well-known/core?href=/nested* | PASS | Query ignored, complete directory. Body bytes 31. Client delivered the exact payload. | [/rows/48](discovery-queries-1.json) |
| I-DISCOVERY-QUERY | coap-rs → go-coap | Native GET /.well-known/core?href=/nested | PASS | Query ignored, complete directory. Body bytes 31. Client delivered the exact payload. | [/rows/49](discovery-queries-1.json) |
| I-DISCOVERY-QUERY | coap-rs → aiocoap | Native GET /.well-known/core?href=/nested/test | PASS | Filter applied. Body bytes 14. Client delivered the exact payload. | [/rows/50](discovery-queries-1.json) |
| I-DISCOVERY-QUERY | coap-rs → aiocoap | Native GET /.well-known/core?href=/nested* | PASS | Filter applied. Body bytes 14. Client delivered the exact payload. | [/rows/51](discovery-queries-1.json) |
| I-DISCOVERY-QUERY | coap-rs → aiocoap | Native GET /.well-known/core?href=/nested | PASS | Filter applied. Body bytes 0. Client delivered the exact payload. | [/rows/52](discovery-queries-1.json) |
| I-DISCOVERY-QUERY | aiocoap → coaptic | Native GET /.well-known/core?href=/nested/test | PASS | Query ignored, complete directory. Body bytes 31. Client delivered the exact payload. | [/rows/53](discovery-queries-1.json) |
| I-DISCOVERY-QUERY | aiocoap → coaptic | Native GET /.well-known/core?href=/nested* | PASS | Query ignored, complete directory. Body bytes 31. Client delivered the exact payload. | [/rows/54](discovery-queries-1.json) |
| I-DISCOVERY-QUERY | aiocoap → coaptic | Native GET /.well-known/core?href=/nested | PASS | Query ignored, complete directory. Body bytes 31. Client delivered the exact payload. | [/rows/55](discovery-queries-1.json) |
| I-DISCOVERY-QUERY | aiocoap → libcoap | Native GET /.well-known/core?href=/nested/test | PASS | Filter applied. Body bytes 14. Client delivered the exact payload. | [/rows/56](discovery-queries-1.json) |
| I-DISCOVERY-QUERY | aiocoap → libcoap | Native GET /.well-known/core?href=/nested* | PASS | Filter applied. Body bytes 14. Client delivered the exact payload. | [/rows/57](discovery-queries-1.json) |
| I-DISCOVERY-QUERY | aiocoap → libcoap | Native GET /.well-known/core?href=/nested | PASS | Filter applied. Body bytes 0. Client delivered the exact payload. | [/rows/58](discovery-queries-1.json) |
| I-DISCOVERY-QUERY | aiocoap → go-coap | Native GET /.well-known/core?href=/nested/test | PASS | Query ignored, complete directory. Body bytes 31. Client delivered the exact payload. | [/rows/59](discovery-queries-1.json) |
| I-DISCOVERY-QUERY | aiocoap → go-coap | Native GET /.well-known/core?href=/nested* | PASS | Query ignored, complete directory. Body bytes 31. Client delivered the exact payload. | [/rows/60](discovery-queries-1.json) |
| I-DISCOVERY-QUERY | aiocoap → go-coap | Native GET /.well-known/core?href=/nested | PASS | Query ignored, complete directory. Body bytes 31. Client delivered the exact payload. | [/rows/61](discovery-queries-1.json) |
| I-DISCOVERY-QUERY | aiocoap → coap-rs | Native GET /.well-known/core?href=/nested/test | PASS | Query ignored, complete directory. Body bytes 31. Client delivered the exact payload. | [/rows/62](discovery-queries-1.json) |
| I-DISCOVERY-QUERY | aiocoap → coap-rs | Native GET /.well-known/core?href=/nested* | PASS | Query ignored, complete directory. Body bytes 31. Client delivered the exact payload. | [/rows/63](discovery-queries-1.json) |
| I-DISCOVERY-QUERY | aiocoap → coap-rs | Native GET /.well-known/core?href=/nested | PASS | Query ignored, complete directory. Body bytes 31. Client delivered the exact payload. | [/rows/64](discovery-queries-1.json) |
