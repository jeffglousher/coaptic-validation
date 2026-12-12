# CoAP cross-library benchmark

Run 2026-12-11T22:49:58Z · Profile `udp-ipv4-loopback`

The protocol and reliability matrices use the same wire criteria for each library and role. The interoperability matrix records directed exchanges between separate endpoint processes. [Machine-readable results](results.json) include observed datagrams where the wire oracle was used.

A PASS applies to the case, role, adapter and configuration shown. Optional capabilities and planned cases do not count toward a compliance percentage. Where an adapter supplies behavior, results apply to the combined endpoint.

## Implementations

| Library | Reference versions | Observed version | Adapter status | Configuration |
| --- | --- | --- | --- | --- |
| Coaptic | 0.0.10 | 0.0.10 | READY | Constrained profile, std + oscore build, deterministic host setup. UDP uses an unprotected server with Block2 enabled and the client enables it for /large. |
| coap-lite | 0.13.3 | 0.13.3 | READY | UDP, routing, ACK/NON framing and reply correlation are supplied by the codec adapter. |
| aiocoap | 0.4.16 | 0.4.16 | READY | simplesocketserver + simple6, unprotected UDP for core cases. |
| coap-rs | 0.29.0 | 0.29.0 | READY | coap without default features, Tokio current-thread, UDP client and listener, Block2. |
| plgd/go-coap | 3.6.0 | 3.6.0 | READY | plgd/go-coap v3, UDP with native blockwise exchanges. |
| libcoap | 4.3.5 | libcoap 4.3.5 | READY | Expected stock 851533c3cf63d16984d370ce39d586ecb3694971 profile, UDP, single body, maximum block 64, DTLS and OSCORE off. |
| Eclipse Californium | 3.14.0 | — | NOT TESTED · No benchmark adapter configured. | — |
| RIOT gcoap | unpinned candidate | — | NOT TESTED · No benchmark adapter configured. | — |
| Zephyr CoAP | unpinned candidate | — | NOT TESTED · No benchmark adapter configured. | — |

The Coaptic adapter used in this run was built with the lockfile from a clean source checkout at `41df7b75a38667ab0bb181267b3eb94d7104c0d2`.

## Existing CoAP tests

CoAP#4 fixture results. The Engine column uses grouped in-memory tests. App columns are loopback tests with Coaptic and coap-rs 0.28.1. Coaptic to itself is a control. DTLS uses the harness bridge. A skipped scenario stays open. Repeated CORE_01 checks are excluded. These results do not fill the common UDP matrix or grade other libraries.

Coaptic 72ef786 and validation d438814. Live host tests on Windows x64 with locked dependencies. Common, native and LAN results keep their own revisions.

First preparation at 29e163c selected Syn 3 but retained incompatible blake3 and uuid pins. The App and peer binaries could not run. The first Python environment also lacked blake3, YAML and ESPHome. See existing.initial_attempt.

The first App job failed its separate DTLS final-flight check during the intact control. Two of five focused repeats reported Windows UDP error 10054, one before loss and one in the loss trial.

At d61f223 the harness keeps both socket owners through relay shutdown. Five focused repeats passed and all 94 App tests passed. The 177 directed outcomes were unchanged. DTLS remains a test transport.

The first durable fixture export missed required example sources. The corrected export passed 19 host tests with the same lock. ESPHome lacked aiocoap for one module. The complete rerun used ESPHome 2026.9.1 and aiocoap 0.4.16.

The six library configurations intentionally repeat tests. The idle test skipped in each debug run ran separately in release mode. No comparison ranking uses these diagnostic timings.


| Family | IDs | Engine | coap-rs→coaptic | coaptic→coap-rs | coaptic→coaptic |
| --- | --- | --- | --- | --- | --- |
| CORE | 24 | 24 PASS | 24 PASS | 24 PASS | 24 PASS |
| BLOCK | 6 | 6 PASS | 6 PASS | 6 PASS | 6 PASS |
| OBS | 13 | 13 PASS | 3 PASS, 10 NOT TESTED | 13 NOT TESTED | 13 PASS |
| LINK | 9 | 9 PASS | 9 PASS | 9 PASS | 9 PASS |
| DTLS | 7 | 7 NOT APPLICABLE | 2 PASS, 5 NOT TESTED | 1 PASS, 6 NOT TESTED | 2 PASS, 5 NOT TESTED |
| 6LoWPAN | 29 | 29 NOT TESTED | 29 NOT TESTED | 29 NOT TESTED | 29 NOT TESTED |


| Job | Passed | Failed | Ignored / skipped | Process exit |
| --- | --- | --- | --- | --- |
| engine | 20 | 0 | 0 | 0 |
| app | 93 | 1 | 0 | 101 |
| admission | 1 | 0 | 0 | 0 |
| peers | 33 | 0 | 0 | 0 |
| dogfood | 1 | 0 | 0 | 0 |
| dogfood-oscore | 1 | 0 | 0 | 0 |
| idle | 1 | 0 | 0 | 0 |
| final-flight | 9 | 0 | 0 | 0 |
| record-policy | 8 | 0 | 0 | 0 |
| durable | 0 | 0 | 0 | 101 |
| async-host | 6 | 0 | 0 | 0 |
| tokio | 13 | 0 | 0 | 0 |
| embassy | 3 | 0 | 0 | 0 |
| receipts | 3 | 0 | 0 | 0 |
| example-service | 2 | 0 | 0 | 0 |
| example-pair | 8 | 0 | 0 | 0 |
| example-alloc | 8 | 0 | 0 | 0 |
| core-all | 1769 | 0 | 1 | 0 |
| core-minimal | 1092 | 0 | 1 | 0 |
| core-oscore | 1319 | 0 | 1 | 0 |
| core-alloc | 1212 | 0 | 1 | 0 |
| core-alloc,oscore | 1459 | 0 | 1 | 0 |
| core-std | 1106 | 0 | 1 | 0 |
| fixed | 2 | 0 | 0 | 0 |
| python-interop | 265 | 0 | 0 | 0 |
| python-benchmark | 770 | 0 | 23 | 0 |
| python-esphome | 35 | 1 | 0 | 1 |
| python-qualification | 56 | 0 | 1 | 0 |
| python-security-profile | 1 | 0 | 0 | 0 |
| durable-recheck | 19 | 0 | 0 | 0 |
| app-recheck | 94 | 0 | 0 | 0 |
| esphome-recheck | 42 | 0 | 0 | 0 |

- app failed · dtls::loss::dtls03_final_flight_loss_recovers_same_connection
- durable BLOCKED · Cargo failed before any test ran
- python-esphome failed · unittest.loader._FailedTest.test_read_ack_wire

Test counts include harness checks, feature repeats and controls. See existing.jobs in results.json for exact invocations, test names and log hashes. Fixture references are the original labels. Some reference older drafts.


| Fixture | Objective | Reference | Engine | coap-rs→coaptic | coaptic→coap-rs | coaptic→coaptic |
| --- | --- | --- | --- | --- | --- | --- |
| [TD_COAP_CORE_01](../../../../tests/plugtest/td-coap4/base.yml#L54) | Perform GET transaction (CON mode) | [COAP] 5.8.1, 1.2, 2.1, 2.2, 3.1 | PASS | PASS | PASS | PASS |
| [TD_COAP_CORE_02](../../../../tests/plugtest/td-coap4/base.yml#L78) | Perform DELETE transaction (CON mode) | [COAP] 5.8.4, 1.2, 2.1, 2.2, 3.1 | PASS | PASS | PASS | PASS |
| [TD_COAP_CORE_03](../../../../tests/plugtest/td-coap4/base.yml#L101) | Perform PUT transaction (CON mode) | [COAP] 5.8.3, 1.2, 2.1, 2.2, 3.1 | PASS | PASS | PASS | PASS |
| [TD_COAP_CORE_04](../../../../tests/plugtest/td-coap4/base.yml#L128) | Perform POST transaction (CON mode) | [COAP] 5.8.2, 1.2, 2.1, 2.2, 3.1 | PASS | PASS | PASS | PASS |
| [TD_COAP_CORE_05](../../../../tests/plugtest/td-coap4/base.yml#L155) | Perform GET transaction (NON mode) | [COAP] 5.8.1, 5.2.3 | PASS | PASS | PASS | PASS |
| [TD_COAP_CORE_06](../../../../tests/plugtest/td-coap4/base.yml#L179) | Perform DELETE transaction (NON mode) | [COAP] 5.8.4, 5.2.3 | PASS | PASS | PASS | PASS |
| [TD_COAP_CORE_07](../../../../tests/plugtest/td-coap4/base.yml#L204) | Perform PUT transaction (NON mode) | [COAP] 5.8.3, 5.2.3 | PASS | PASS | PASS | PASS |
| [TD_COAP_CORE_08](../../../../tests/plugtest/td-coap4/base.yml#L232) | Perform POST transaction (NON mode) | [COAP] 5.8.2, 5.2.3 | PASS | PASS | PASS | PASS |
| [TD_COAP_CORE_09](../../../../tests/plugtest/td-coap4/base.yml#L261) | Perform GET transaction with separate response (CON mode, no piggyback) | [COAP] 5.8.1, 5.2.2 | PASS | PASS | PASS | PASS |
| [TD_COAP_CORE_10](../../../../tests/plugtest/td-coap4/base.yml#L288) | Perform GET transaction containing non-empty Token (CON mode) | [COAP] 2.2, 5.8.1, 5.10.1 | PASS | PASS | PASS | PASS |
| [TD_COAP_CORE_11](../../../../tests/plugtest/td-coap4/base.yml#L307) | Perform GET transaction containing non-empty Token with a separate response (CON mode) | [COAP] 2.2, 5.2.2, 5.8.1 | PASS | PASS | PASS | PASS |
| [TD_COAP_CORE_12](../../../../tests/plugtest/td-coap4/base.yml#L335) | Perform GET transaction using empty Token (CON mode) | [COAP] 2.2, 5.8.1, 5.10.1 | PASS | PASS | PASS | PASS |
| [TD_COAP_CORE_13](../../../../tests/plugtest/td-coap4/base.yml#L352) | Perform GET transaction containing several URI-Path options (CON mode) | [COAP] 5.4.5, 5.10.2, 6.5 | PASS | PASS | PASS | PASS |
| [TD_COAP_CORE_14](../../../../tests/plugtest/td-coap4/base.yml#L372) | Perform GET transaction containing several URI-Query options (CON mode) | [COAP] 5.4.5, 5.10.2, 6.5 | PASS | PASS | PASS | PASS |
| [TD_COAP_CORE_15](../../../../tests/plugtest/td-coap4/base.yml#L392) | Perform GET transaction (CON mode, piggybacked response) in a lossy context | [COAP] 4.4.1, 5.2.1, 5.8.1 | PASS | PASS | PASS | PASS |
| [TD_COAP_CORE_16](../../../../tests/plugtest/td-coap4/base.yml#L418) | Perform GET transaction (CON mode, delayed response) in a lossy context | [COAP] 4.4.1, 5.2.2, 5.8.1 | PASS | PASS | PASS | PASS |
| [TD_COAP_CORE_17](../../../../tests/plugtest/td-coap4/base.yml#L455) | Perform GET transaction with a separate response (NON mode) | [COAP] 2.2, 5.2.2, 5.8.1 | PASS | PASS | PASS | PASS |
| [TD_COAP_CORE_18](../../../../tests/plugtest/td-coap4/base.yml#L482) | Perform POST transaction with responses containing several Location-Path options (CON mode) | [COAP] 5.8.1, 5.10.8, 5.9.1.1 | PASS | PASS | PASS | PASS |
| [TD_COAP_CORE_19](../../../../tests/plugtest/td-coap4/base.yml#L506) | Perform POST transaction with responses containing several Location-Query options (CON mode) | [COAP] 5.8.1, 5.10.8, 5.9.1.1 | PASS | PASS | PASS | PASS |
| [TD_COAP_CORE_20](../../../../tests/plugtest/td-coap4/base.yml#L535) | Perform GET transaction containing the Accept option (CON mode) | [COAP] 5.8.1, 5.10.5, 5.10.4 | PASS | PASS | PASS | PASS |
| [TD_COAP_CORE_21](../../../../tests/plugtest/td-coap4/base.yml#L577) | Perform GET transaction containing the ETag option (CON mode) | [COAP] 5.8.1, 5.10.7, 5.10.10, 12.1.12 | PASS | PASS | PASS | PASS |
| [TD_COAP_CORE_22](../../../../tests/plugtest/td-coap4/base.yml#L641) | Perform GET transaction with responses containing the ETag option and requests containing the If-Match option (CON mode) | [COAP] 5.8.1, 5.10.7, 5.10.9, 12.1.12 | PASS | PASS | PASS | PASS |
| [TD_COAP_CORE_23](../../../../tests/plugtest/td-coap4/base.yml#L740) | Perform PUT transaction containing the If-None-Match option (CON mode) | [COAP] 5.8.1, 5.10.7, 5.10.10, 12.1.12 | PASS | PASS | PASS | PASS |
| [TD_COAP_CORE_31](../../../../tests/plugtest/td-coap4/base.yml#L788) | Perform CoAP Ping (CON mode) | [COAP] 4.3 | PASS | PASS | PASS | PASS |
| [TD_COAP_BLOCK_01](../../../../tests/plugtest/td-coap4/block.yml#L2) | Handle GET blockwise transfer for large resource (early negotiation) | [BLOCK] 2.2–2.4 | PASS | PASS | PASS | PASS |
| [TD_COAP_BLOCK_02](../../../../tests/plugtest/td-coap4/block.yml#L52) | Handle GET blockwise transfer for large resource (late negotiation) | [BLOCK] 2.2–2.4 | PASS | PASS | PASS | PASS |
| [TD_COAP_BLOCK_03](../../../../tests/plugtest/td-coap4/block.yml#L109) | Handle PUT blockwise transfer for large resource | [BLOCK] 2.2, 2.3, 2.5 | PASS | PASS | PASS | PASS |
| [TD_COAP_BLOCK_04](../../../../tests/plugtest/td-coap4/block.yml#L160) | Handle POST blockwise transfer for creating large resource | [BLOCK] 2.2, 2.3, 2.5 | PASS | PASS | PASS | PASS |
| [TD_COAP_BLOCK_05](../../../../tests/plugtest/td-coap4/block.yml#L221) | Handle POST with two-way blockwise transfer | [BLOCK] 2.2, 2.3, 2.5 | PASS | PASS | PASS | PASS |
| [TD_COAP_BLOCK_06](../../../../tests/plugtest/td-coap4/block.yml#L316) | Handle GET blockwise transfer for large resource (early negotiation, 16 byte block size) | [BLOCK] 2.2–2.4 | PASS | PASS | PASS | PASS |
| [TD_COAP_OBS_01](../../../../tests/plugtest/td-coap4/block.yml#L367) | Handle resource observation with CON messages | [OBSERVE] 1.2, 3, 4 | PASS | PASS | NOT TESTED (SKIP: independent peer fixture gap #200: coap-rs server wrapper has no controlled CON notification source) | PASS |
| [TD_COAP_OBS_02](../../../../tests/plugtest/td-coap4/block.yml#L405) | Handle resource observation with NON messages | [OBSERVE] 1.2, 3, 4 | PASS | PASS | NOT TESTED (SKIP: independent peer fixture gap #200: coap-rs server wrapper does not emit NON notifications) | PASS |
| [TD_COAP_OBS_04](../../../../tests/plugtest/td-coap4/block.yml#L440) | Client detection of deregistration (Max-Age) | [OBSERVE] 3.3.1 §4 | PASS | NOT TESTED (SKIP: independent peer fixture gap #200: OBS04 requires same-endpoint reset and refresh controls) | NOT TESTED (SKIP: independent peer fixture gap #200: OBS04 requires same-endpoint reset and refresh controls) | PASS |
| [TD_COAP_OBS_05](../../../../tests/plugtest/td-coap4/block.yml#L510) | Server detection of deregistration (client OFF) | [OBSERVE] 4.5 item 2 (see also ticket #350) | PASS | NOT TESTED (SKIP: independent peer fixture gap #200: OBS05 requires controlled source and owner inspection) | NOT TESTED (SKIP: independent peer fixture gap #200: OBS05 requires controlled source and owner inspection) | PASS |
| [TD_COAP_OBS_06](../../../../tests/plugtest/td-coap4/block.yml#L536) | Server detection of deregistration (explicit RST) | [OBSERVE] 4.2 item 2 | PASS | NOT TESTED (SKIP: independent peer fixture gap #200: OBS_06 needs controlled same-endpoint client restart and CON server) | NOT TESTED (SKIP: independent peer fixture gap #200: OBS_06 needs controlled same-endpoint client restart and CON server) | PASS |
| [TD_COAP_OBS_07](../../../../tests/plugtest/td-coap4/block.yml#L563) | Server cleans the observers list on DELETE | [OBSERVE] 3.2 §2 | PASS | NOT TESTED (SKIP: independent peer fixture gap #200: terminal resource fixture requires Coaptic peers) | NOT TESTED (SKIP: independent peer fixture gap #200: terminal resource fixture requires Coaptic peers) | PASS |
| [TD_COAP_OBS_08](../../../../tests/plugtest/td-coap4/block.yml#L591) | Server cleans the observers list when observed resource content-format changes | [OBSERVE] 4.2 §3 | PASS | NOT TESTED (SKIP: independent peer fixture gap #200: terminal resource fixture requires Coaptic peers) | NOT TESTED (SKIP: independent peer fixture gap #200: terminal resource fixture requires Coaptic peers) | PASS |
| [TD_COAP_OBS_09](../../../../tests/plugtest/td-coap4/block.yml#L621) | Update of the observed resource | [OBSERVE] 4.2 §3 | PASS | PASS | NOT TESTED (SKIP: independent peer fixture gap #200: OBS_09 needs controlled server resource mutation) | PASS |
| [TD_COAP_OBS_10](../../../../tests/plugtest/td-coap4/block.yml#L655) | GET does not cancel resource observation | [OBSERVE] 1.2, 3, 4 | PASS | NOT TESTED (SKIP: independent peer fixture gap #200: same-owner Observe requests need the Coaptic client and controlled CON server) | NOT TESTED (SKIP: independent peer fixture gap #200: same-owner Observe requests need the Coaptic client and controlled CON server) | PASS |
| [TD_COAP_OBS_11](../../../../tests/plugtest/td-coap4/block.yml#L700) | Handle resource observation with CON messages (lossy case) | [OBSERVE] 1.2, 3, 4 | PASS | NOT TESTED (SKIP: independent peer fixture gap #200: controlled Observe loss requires Coaptic peers) | NOT TESTED (SKIP: independent peer fixture gap #200: controlled Observe loss requires Coaptic peers) | PASS |
| [TD_COAP_OBS_12](../../../../tests/plugtest/td-coap4/block.yml#L739) | GET with Observe=1 does cancel resource observation | - [OBSERVE] 1.2, 3, 4 - IETF 89 WG decision on observation cancellation | PASS | NOT TESTED (SKIP: independent peer fixture gap #200: same-owner Observe requests need the Coaptic client and controlled CON server) | NOT TESTED (SKIP: independent peer fixture gap #200: same-owner Observe requests need the Coaptic client and controlled CON server) | PASS |
| [TD_COAP_OBS_13](../../../../tests/plugtest/td-coap4/block.yml#L777) | Handle observation of large resources (with Block2) | - [OBSERVE] 1.2, 3, 4 - [BLOCK] 2.6 | PASS | NOT TESTED (SKIP: independent peer fixture gap #200: complete large Observe fixture requires Coaptic peers) | NOT TESTED (SKIP: independent peer fixture gap #200: complete large Observe fixture requires Coaptic peers) | PASS |
| [TD_COAP_OBS_14](../../../../tests/plugtest/td-coap4/block.yml#L825) | Handle observation of variable size large resources (with Block2) | - [OBSERVE] 1.2, 3, 4 - [BLOCK] 2.6 | PASS | NOT TESTED (SKIP: independent peer fixture gap #200: controlled pumping fixture requires Coaptic peers) | NOT TESTED (SKIP: independent peer fixture gap #200: controlled pumping fixture requires Coaptic peers) | PASS |
| [TD_COAP_LINK_01](../../../../tests/plugtest/td-coap4/link.yml#L1) | Access to well-known interface for resource discovery | [LINK] | PASS | PASS | PASS | PASS |
| [TD_COAP_LINK_02](../../../../tests/plugtest/td-coap4/link.yml#L17) | Use filtered requests for limiting discovery results | [LINK] 4.1 | PASS | PASS | PASS | PASS |
| [TD_COAP_LINK_03](../../../../tests/plugtest/td-coap4/link.yml#L37) | Handle empty prefix value strings | [LINK] 4.1 §2 | PASS | PASS | PASS | PASS |
| [TD_COAP_LINK_04](../../../../tests/plugtest/td-coap4/link.yml#L58) | Filter discovery results in presence of multiple rt attributes | [LINK] 3.1, 4.1 §2 | PASS | PASS | PASS | PASS |
| [TD_COAP_LINK_05](../../../../tests/plugtest/td-coap4/link.yml#L80) | Filter discovery results using if attribute and prefix value strings | [LINK] 3.2, 4.1 §5 | PASS | PASS | PASS | PASS |
| [TD_COAP_LINK_06](../../../../tests/plugtest/td-coap4/link.yml#L102) | Filter discovery results using sz attribute and prefix value strings | [LINK] 3.3, 4.1 §5 | PASS | PASS | PASS | PASS |
| [TD_COAP_LINK_07](../../../../tests/plugtest/td-coap4/link.yml#L120) | Filter discovery results using href attribute and complete value strings | [LINK] 4.1 | PASS | PASS | PASS | PASS |
| [TD_COAP_LINK_08](../../../../tests/plugtest/td-coap4/link.yml#L137) | Filter discovery results using href attribute and prefix value strings | [LINK] 4.1 | PASS | PASS | PASS | PASS |
| [TD_COAP_LINK_09](../../../../tests/plugtest/td-coap4/link.yml#L155) | Arrange link descriptions hierarchically | [LINK] 5 §4 | PASS | PASS | PASS | PASS |
| [TD_COAP_DTLS_01](../../../../tests/plugtest/td-coap4/dtls.yml#L1) | Basic DTLS PSK (success case) | [COAP] | NOT APPLICABLE | PASS | PASS | PASS |
| [TD_COAP_DTLS_02](../../../../tests/plugtest/td-coap4/dtls.yml#L24) | Basic DTLS PSK (failure case — wrong PSK) | [COAP] | NOT APPLICABLE | NOT TESTED (SKIP: reviewed literal conflict #199: RFC6347 4.1.2.1 record authentication failure uses fatal bad_record_mac(20), not the YAML decrypt_error(51); PR87 proves refusal/recovery separately) | NOT TESTED (SKIP: reviewed literal conflict #199: RFC6347 4.1.2.1 record authentication failure uses fatal bad_record_mac(20), not the YAML decrypt_error(51); PR87 proves refusal/recovery separately) | NOT TESTED (SKIP: reviewed literal conflict #199: RFC6347 4.1.2.1 record authentication failure uses fatal bad_record_mac(20), not the YAML decrypt_error(51); PR87 proves refusal/recovery separately) |
| [TD_COAP_DTLS_03](../../../../tests/plugtest/td-coap4/dtls.yml#L42) | Lossy DTLS PSK (success case) | [COAP] | NOT APPLICABLE | PASS | NOT TESTED (SKIP: DTLS03 intact-loss qualification requires a Coaptic server) | PASS |
| [TD_COAP_DTLS_04](../../../../tests/plugtest/td-coap4/dtls.yml#L71) | Basic DTLS RPK (success case) | [COAP] | NOT APPLICABLE | NOT TESTED (SKIP: unsupported role: RFC7250 raw public key is outside accepted direct-UDP/OSCORE scope; an X.509 run is a different test) | NOT TESTED (SKIP: unsupported role: RFC7250 raw public key is outside accepted direct-UDP/OSCORE scope; an X.509 run is a different test) | NOT TESTED (SKIP: unsupported role: RFC7250 raw public key is outside accepted direct-UDP/OSCORE scope; an X.509 run is a different test) |
| [TD_COAP_DTLS_05](../../../../tests/plugtest/td-coap4/dtls.yml#L96) | Basic DTLS RPK (client failure case) | [COAP] | NOT APPLICABLE | NOT TESTED (SKIP: unsupported role: RFC7250 raw public key is outside accepted direct-UDP/OSCORE scope; an X.509 run is a different test) | NOT TESTED (SKIP: unsupported role: RFC7250 raw public key is outside accepted direct-UDP/OSCORE scope; an X.509 run is a different test) | NOT TESTED (SKIP: unsupported role: RFC7250 raw public key is outside accepted direct-UDP/OSCORE scope; an X.509 run is a different test) |
| [TD_COAP_DTLS_06](../../../../tests/plugtest/td-coap4/dtls.yml#L116) | Basic DTLS RPK (server failure case) | [COAP] | NOT APPLICABLE | NOT TESTED (SKIP: unsupported role: RFC7250 raw public key is outside accepted direct-UDP/OSCORE scope; an X.509 run is a different test) | NOT TESTED (SKIP: unsupported role: RFC7250 raw public key is outside accepted direct-UDP/OSCORE scope; an X.509 run is a different test) | NOT TESTED (SKIP: unsupported role: RFC7250 raw public key is outside accepted direct-UDP/OSCORE scope; an X.509 run is a different test) |
| [TD_COAP_DTLS_07](../../../../tests/plugtest/td-coap4/dtls.yml#L136) | Lossy DTLS RPK (success case) | [COAP] | NOT APPLICABLE | NOT TESTED (SKIP: unsupported role: RFC7250 raw public key is outside accepted direct-UDP/OSCORE scope; an X.509 run is a different test) | NOT TESTED (SKIP: unsupported role: RFC7250 raw public key is outside accepted direct-UDP/OSCORE scope; an X.509 run is a different test) | NOT TESTED (SKIP: unsupported role: RFC7250 raw public key is outside accepted direct-UDP/OSCORE scope; an X.509 run is a different test) |
| [TD_6LoWPAN_FORMAT_01](../../../../tests/plugtest/td-coap4/6lowpan.yml#L24) | Check that EUTs correctly handle uncompressed 6LoWPAN packets (EUI-64 link-local) | RFC 4944 5.1, 8; RFC 6775 5.6 | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. |
| [TD_6LoWPAN_FORMAT_02](../../../../tests/plugtest/td-coap4/6lowpan.yml#L368) | Check that EUTs correctly handle uncompressed 6LoWPAN packets (16-bit link-local) | RFC 4944 5.1, 8; RFC 6775 5.6 | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. |
| [TD_6LoWPAN_FORMAT_03](../../../../tests/plugtest/td-coap4/6lowpan.yml#L714) | Check that EUTs correctly handle uncompressed 6LoWPAN fragmented packets | RFC 4944 5.1, 5.3; RFC 6775 5.6 | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. |
| [TD_6LoWPAN_FORMAT_04](../../../../tests/plugtest/td-coap4/6lowpan.yml#L745) | Check that EUTs correctly handle maximum size uncompressed 6LoWPAN fragmented packets | RFC 4944 5.1, 5.3; RFC 6775 5.6 | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. |
| [TD_6LoWPAN_FORMAT_05](../../../../tests/plugtest/td-coap4/6lowpan.yml#L416) | Check that EUTs correctly handle uncompressed 6LoWPAN multicast to all-nodes (16-bit link-local) | RFC 4944 5.1, 8; RFC 6775 5.6 | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. |
| [TD_6LoWPAN_FORMAT_06](../../../../tests/plugtest/td-coap4/6lowpan.yml#L72) | Check that EUTs correctly handle uncompressed 6LoWPAN multicast to all-nodes (EUI-64 link-local) | RFC 4944 5.1, 8; RFC 6775 5.6 | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. |
| [TD_6LoWPAN_FORMAT_07](../../../../tests/plugtest/td-coap4/6lowpan.yml#L47) | Check that EUTs correctly handle uncompressed 6LoWPAN packets (EUI-64 to 16-bit link-local) | RFC 4944 5.1, 8; RFC 6775 5.6 | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. |
| [TD_6LoWPAN_FORMAT_08](../../../../tests/plugtest/td-coap4/6lowpan.yml#L391) | Check that EUTs correctly handle uncompressed 6LoWPAN packets (16-bit to EUI-64 link-local) | RFC 4944 5.1, 8; RFC 6775 5.6 | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. |
| [TD_6LoWPAN_HC_01](../../../../tests/plugtest/td-coap4/6lowpan.yml#L169) | Check that EUTs correctly handle compressed 6LoWPAN packets (EUI-64 link-local, hop limit=64) | RFC 6282 section 3; RFC 6775 5.6 | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. |
| [TD_6LoWPAN_HC_02](../../../../tests/plugtest/td-coap4/6lowpan.yml#L513) | Check that EUTs correctly handle compressed 6LoWPAN packets (16-bit link-local, hop limit=64) | RFC 6282 section 3; RFC 6775 5.6 | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. |
| [TD_6LoWPAN_HC_03](../../../../tests/plugtest/td-coap4/6lowpan.yml#L200) | Check that EUTs correctly handle compressed 6LoWPAN packets (EUI-64 link-local, hop limit=63) | RFC 6282 section 3; RFC 6775 5.6 | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. |
| [TD_6LoWPAN_HC_04](../../../../tests/plugtest/td-coap4/6lowpan.yml#L544) | Check that EUTs correctly handle compressed 6LoWPAN packets (16-bit link-local, hop limit=63) | RFC 6282 section 3; RFC 6775 5.6 | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. |
| [TD_6LoWPAN_HC_05](../../../../tests/plugtest/td-coap4/6lowpan.yml#L263) | Check that EUTs correctly handle compressed UDP packets (EUI-64, server port 5683) | RFC 6282, 4.3 | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. |
| [TD_6LoWPAN_HC_06](../../../../tests/plugtest/td-coap4/6lowpan.yml#L607) | Check that EUTs correctly handle compressed UDP packets (16-bit, server port 5683) | RFC 6282, 4.3 | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. |
| [TD_6LoWPAN_HC_07](../../../../tests/plugtest/td-coap4/6lowpan.yml#L285) | Check that EUTs correctly handle compressed UDP packets (EUI-64, server port 61616) | RFC 6282, 4.3 | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. |
| [TD_6LoWPAN_HC_08](../../../../tests/plugtest/td-coap4/6lowpan.yml#L629) | Check that EUTs correctly handle compressed UDP packets (16-bit, server port 61616) | RFC 6282, 4.3 | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. |
| [TD_6LoWPAN_HC_09](../../../../tests/plugtest/td-coap4/6lowpan.yml#L232) | Check that EUTs correctly handle compressed 6LoWPAN packets (EUI-64 to 16-bit link-local, hop limit=64) | RFC 6282 section 3; RFC 6775 5.6 | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. |
| [TD_6LoWPAN_HC_10](../../../../tests/plugtest/td-coap4/6lowpan.yml#L576) | Check that EUTs correctly handle compressed 6LoWPAN packets (16-bit to EUI-64 link-local, hop limit=64) | RFC 6282 section 3; RFC 6775 5.6 | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. |
| [TD_6LoWPAN_ND_01](../../../../tests/plugtest/td-coap4/6lowpan.yml#L90) | Check that a host is able to register its global IPv6 address (EUI-64) | RFC 6775 10.2 | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. |
| [TD_6LoWPAN_ND_02](../../../../tests/plugtest/td-coap4/6lowpan.yml#L434) | Check that a host is able to register its global IPv6 address (16-bit) | RFC 6775 10.2 | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. |
| [TD_6LoWPAN_ND_03](../../../../tests/plugtest/td-coap4/6lowpan.yml#L777) | Check Host NUD behavior | RFC 6775 5.5 | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. |
| [TD_6LoWPAN_ND_04](../../../../tests/plugtest/td-coap4/6lowpan.yml#L789) | Check 6LR NUD behavior (ICMP version) | RFC 6775 5.5 | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. |
| [TD_6LoWPAN_ND_05](../../../../tests/plugtest/td-coap4/6lowpan.yml#L803) | Check 6LR NUD behavior (UDP version) | RFC 6775 5.5 | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. |
| [TD_6LoWPAN_ND_06](../../../../tests/plugtest/td-coap4/6lowpan.yml#L127) | Check host behavior under multiple prefixes (EUI-64) | RFC 4861 3.1 | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. |
| [TD_6LoWPAN_ND_07](../../../../tests/plugtest/td-coap4/6lowpan.yml#L471) | Check host behavior under multiple prefixes (16-bit) | RFC 4861 3.1 | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. |
| [TD_6LoWPAN_ND_HC_01](../../../../tests/plugtest/td-coap4/6lowpan.yml#L306) | Check that EUTs make use of context 0 (EUI-64) | RFC 6775 5.4, RFC 6282 3.1.1 | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. |
| [TD_6LoWPAN_ND_HC_02](../../../../tests/plugtest/td-coap4/6lowpan.yml#L650) | Check that EUTs make use of context 0 (16-bit) | RFC 6775 5.4, RFC 6282 3.1.1 | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. |
| [TD_6LoWPAN_ND_HC_03](../../../../tests/plugtest/td-coap4/6lowpan.yml#L336) | Check that EUTs make use of context ≠ 0 (EUI-64) | RFC 6775 5.4, RFC 6282 3.1.2 | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. |
| [TD_6LoWPAN_ND_HC_04](../../../../tests/plugtest/td-coap4/6lowpan.yml#L680) | Check that EUTs make use of context ≠ 0 (16-bit) | RFC 6775 5.4, RFC 6282 3.1.2 | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. | NOT TESTED 6LoWPAN transport is outside these harnesses. |

### Regression timing controls

Two iterations. Metric floors gate these runs. Wall times are diagnostics. Only the self-pair OSCORE rows are protected. Idle measurements use NullIo.


| Run | Pair | Operation | n | Min ms | Mean ms | Max ms |
| --- | --- | --- | --- | --- | --- | --- |
| dogfood | coap-rs → coaptic | GET /test | 2 | 0.228 | 0.5915 | 0.955 |
| dogfood | coap-rs → coaptic | PUT /test | 2 | 0.22 | 0.255 | 0.29 |
| dogfood | coap-rs → coaptic | POST /test | 2 | 0.251 | 0.29 | 0.329 |
| dogfood | coap-rs → coaptic | OBS GET /obs | 2 | 0.23 | 0.2515 | 0.273 |
| dogfood | coap-rs → coaptic | BLOCK2 GET /large | 2 | 0.386 | 0.419 | 0.452 |
| dogfood | coap-rs → coaptic | BLOCK1 PUT /large-update | 2 | 0.366 | 0.3705 | 0.375 |
| dogfood | coap-rs → coaptic | LOOP (all verbs) | 2 | 1.929 | 2.4375 | 2.946 |
| dogfood | coaptic → coap-rs | GET /test | 2 | 0.099 | 0.2155 | 0.332 |
| dogfood | coaptic → coap-rs | PUT /test | 2 | 0.099 | 0.1185 | 0.138 |
| dogfood | coaptic → coap-rs | POST /test | 2 | 0.109 | 0.1175 | 0.126 |
| dogfood | coaptic → coap-rs | OBS GET /obs | 2 | 0.106 | 0.1155 | 0.125 |
| dogfood | coaptic → coap-rs | BLOCK2 GET /large | 2 | 0.231 | 0.2405 | 0.25 |
| dogfood | coaptic → coap-rs | BLOCK1 PUT /large-update | 2 | 0.27 | 0.2745 | 0.279 |
| dogfood | coaptic → coap-rs | LOOP (all verbs) | 2 | 1.04 | 1.2105 | 1.381 |
| dogfood | coaptic ↔ coaptic observe notify | OBS register /obs | 2 | 0.068 | 0.106 | 0.144 |
| dogfood | coaptic ↔ coaptic observe notify | OBS notify /obs | 2 | 0.026 | 0.032 | 0.038 |
| dogfood | coaptic ↔ coaptic observe notify | OBS collect (reg+notify) | 2 | 0.166 | 0.2135 | 0.261 |
| dogfood-oscore | coap-rs → coaptic | GET /test | 2 | 0.216 | 0.507 | 0.798 |
| dogfood-oscore | coap-rs → coaptic | PUT /test | 2 | 0.219 | 0.233 | 0.247 |
| dogfood-oscore | coap-rs → coaptic | POST /test | 2 | 0.242 | 0.2615 | 0.281 |
| dogfood-oscore | coap-rs → coaptic | OBS GET /obs | 2 | 0.224 | 0.2845 | 0.345 |
| dogfood-oscore | coap-rs → coaptic | BLOCK2 GET /large | 2 | 0.441 | 0.444 | 0.447 |
| dogfood-oscore | coap-rs → coaptic | BLOCK1 PUT /large-update | 2 | 0.359 | 0.3715 | 0.384 |
| dogfood-oscore | coap-rs → coaptic | LOOP (all verbs) | 2 | 1.974 | 2.372 | 2.77 |
| dogfood-oscore | coaptic → coap-rs | GET /test | 2 | 0.216 | 0.3075 | 0.399 |
| dogfood-oscore | coaptic → coap-rs | PUT /test | 2 | 0.15 | 0.195 | 0.24 |
| dogfood-oscore | coaptic → coap-rs | POST /test | 2 | 0.13 | 0.1325 | 0.135 |
| dogfood-oscore | coaptic → coap-rs | OBS GET /obs | 2 | 0.122 | 0.1355 | 0.149 |
| dogfood-oscore | coaptic → coap-rs | BLOCK2 GET /large | 2 | 0.243 | 0.247 | 0.251 |
| dogfood-oscore | coaptic → coap-rs | BLOCK1 PUT /large-update | 2 | 0.363 | 0.4195 | 0.476 |
| dogfood-oscore | coaptic → coap-rs | LOOP (all verbs) | 2 | 1.58 | 1.591 | 1.602 |
| dogfood-oscore | coaptic ↔ coaptic observe notify | OBS register /obs | 2 | 0.067 | 0.1095 | 0.152 |
| dogfood-oscore | coaptic ↔ coaptic observe notify | OBS notify /obs | 2 | 0.025 | 0.0305 | 0.036 |
| dogfood-oscore | coaptic ↔ coaptic observe notify | OBS collect (reg+notify) | 2 | 0.164 | 0.2135 | 0.263 |
| dogfood-oscore | coaptic ↔ coaptic OSCORE | OSCORE GET /test | 2 | 0.152 | 0.195 | 0.238 |
| dogfood-oscore | coaptic ↔ coaptic OSCORE | OSCORE PUT /test | 2 | 0.149 | 0.15 | 0.151 |
| dogfood-oscore | coaptic ↔ coaptic OSCORE | OSCORE POST /test | 2 | 0.164 | 0.165 | 0.166 |
| dogfood-oscore | coaptic ↔ coaptic OSCORE | OSCORE OBS register /obs | 2 | 0.165 | 0.166 | 0.167 |
| dogfood-oscore | coaptic ↔ coaptic OSCORE | OSCORE OBS notify /obs | 2 | 0.078 | 0.081 | 0.084 |
| dogfood-oscore | coaptic ↔ coaptic OSCORE | OSCORE BLOCK2 GET /large | 2 | 0.934 | 1.0365 | 1.139 |
| dogfood-oscore | coaptic ↔ coaptic OSCORE | OSCORE BLOCK1 PUT /large-update | 2 | 0.948 | 0.9535 | 0.959 |
| dogfood-oscore | coaptic ↔ coaptic OSCORE | OSCORE LOOP (GET/PUT/POST/OBS/BLOCK) | 2 | 2.765 | 2.996 | 3.227 |


| Idle control | ns/op |
| --- | --- |
| idle Engine::progress | 18.4 |
| pending CON progress | 21.0 |
| idle App::poll | 33.4 |

### Candidate Plugtest rerun

Validation f5314ec, Coaptic da69b49. Initial App build BLOCKED by lockfile selection. Rerun in an isolated checkout with the existing macro-lock preparation. Engine Plugtests and block sweep use default features. App uses dtls,oscore. See `replay_plug.jobs` for test names, failures, hashes, scenarios and directions. Engine scenario grades come from group assertions. Smoke repetitions are excluded.


| Engine scenarios passed | App directions passed | Skipped | Failed | Same TD outcomes |
| --- | --- | --- | --- | --- |
| 52 | 138 | 39 | 0 | True |


| Harness | Test functions passed | Failed | Exceptions |
| --- | --- | --- | --- |
| engine | 20 | 0 | — |
| app | 94 | 0 | — |

### Duplicate-response windows · Matched compiler and dependency features · 555810d

R-DUPLICATE-CPU · RFC 7252 §4.5 · unprotected Windows UDP loopback. One pair per completion, including the repeated CON. Four fresh processes per arm. Service starts when sending the first GET and includes verification of the second ACK. Closed loop with a 200 ms pair timeout. No offered-load deadline, handler count or ranking. The 72ef786 baseline and control execute the same file. Candidate da69b49. The coap-rs 0.29.0 fixture returns identical bytes with different service guarantees. See `udp_features.rows` for every timing vector and both endpoints’ counters. Report median [min, max], paired by turn for changes.


| Arm | Verified/s | Pair p95 µs | Pair p99 µs | First p95 µs | Repeated p95 µs |
| --- | --- | --- | --- | --- | --- |
| Baseline | 16998.14 [16910.07, 17210.56] | 60.50 [59.00, 70.60] | 81.70 [81.00, 125.20] | 31.05 [30.20, 36.60] | 28.70 [28.00, 32.80] |
| Same EXE | 17116.66 [16708.53, 17986.26] | 63.95 [58.00, 83.40] | 89.55 [73.70, 114.10] | 32.85 [29.40, 43.30] | 30.00 [27.10, 40.10] |
| Candidate | 17036.60 [16863.17, 18074.40] | 61.30 [58.20, 66.20] | 82.95 [73.90, 100.90] | 31.40 [29.80, 34.40] | 28.95 [27.60, 30.70] |
| coap-rs | 12630.01 [12145.13, 12713.32] | 87.90 [87.50, 88.80] | 118.65 [113.90, 121.30] | 44.30 [43.90, 44.70] | 43.05 [42.60, 43.60] |


| Arm | Server cycles Δ vs baseline % | Pair p95 Δ vs baseline % | Pair jitter µs | Max pair µs | Clock residual ns |
| --- | --- | --- | --- | --- | --- |
| Baseline | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | 26.90 [26.10, 73.70] | 172.70 [155.10, 197.20] | 1650.00 [1600.00, 1900.00] |
| Same EXE | 0.07 [-5.05, 3.67] | 5.67 [-1.69, 18.13] | 36.30 [22.50, 62.50] | 204.05 [160.60, 719.00] | 1650.00 [1500.00, 2600.00] |
| Candidate | 0.77 [-4.41, 1.37] | -0.43 [-11.47, 8.17] | 27.90 [22.80, 47.50] | 153.75 [150.00, 178.60] | 1600.00 [1500.00, 1700.00] |
| coap-rs | 95.59 [94.02, 100.04] | 45.22 [24.08, 50.51] | 44.30 [40.80, 46.40] | 566.40 [447.70, 628.90] | 1650.00 [1600.00, 1700.00] |


| Arm | Server ticks | Server CPU µs/pair | Δ vs baseline % | Δ vs coap-rs % | Server cycles/pair | Driver CPU µs/pair | Driver cycles/pair |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Baseline | 58.00 [52.00, 62.00] | 27.66 [24.80, 29.56] | 0.00 [0.00, 0.00] | -46.50 [-53.98, -36.08] | 88370.04 [88203.32, 88729.66] | 37.67 [36.24, 43.39] | 136652.30 [135445.61, 139144.70] |
| Same EXE | 55.00 [51.00, 57.00] | 26.23 [24.32, 27.18] | -7.67 [-8.20, 3.85] | -49.94 [-53.64, -41.24] | 88429.50 [84244.58, 91443.68] | 41.72 [38.15, 44.35] | 137129.73 [132178.50, 141868.26] |
| Candidate | 58.50 [55.00, 59.00] | 27.89 [26.23, 28.13] | 0.41 [-9.84, 13.46] | -47.08 [-48.60, -40.21] | 89026.35 [84820.93, 89465.13] | 38.86 [37.19, 41.48] | 136851.01 [132268.27, 137663.00] |
| coap-rs | 108.50 [97.00, 113.00] | 51.74 [46.25, 53.88] | 87.70 [56.45, 117.31] | 0.00 [0.00, 0.00] | 173027.86 [171232.77, 177005.28] | 41.72 [38.62, 43.87] | 135816.70 [134869.18, 138891.04] |

### Duplicate-response windows · Matched Rust 1.99.0, two feature differences · 84c11a4

R-DUPLICATE-CPU · RFC 7252 §4.5 · unprotected Windows UDP loopback. One pair per completion, including the repeated CON. Four fresh processes per arm. Service starts when sending the first GET and includes verification of the second ACK. Closed loop with a 200 ms pair timeout. No offered-load deadline, handler count or ranking. The 72ef786 baseline and control execute the same file. Candidate da69b49. The coap-rs 0.29.0 fixture returns identical bytes with different service guarantees. See `udp_matched.rows` for every timing vector and both endpoints’ counters. Report median [min, max], paired by turn for changes.


| Arm | Verified/s | Pair p95 µs | Pair p99 µs | First p95 µs | Repeated p95 µs |
| --- | --- | --- | --- | --- | --- |
| Baseline | 16939.85 [16746.23, 17356.83] | 63.75 [61.10, 69.50] | 92.65 [84.90, 102.80] | 32.80 [31.30, 35.40] | 29.70 [29.20, 32.00] |
| Same EXE | 17496.12 [16835.56, 18058.20] | 62.55 [58.30, 63.10] | 89.50 [77.40, 95.80] | 32.05 [29.80, 32.30] | 29.65 [27.90, 29.70] |
| Candidate | 16669.43 [16428.55, 17276.70] | 68.95 [64.70, 77.70] | 98.90 [94.60, 104.90] | 35.55 [33.10, 39.90] | 31.65 [29.70, 36.80] |
| coap-rs | 12245.56 [11928.40, 12486.60] | 101.95 [93.10, 105.60] | 137.75 [130.00, 141.60] | 49.80 [46.20, 52.00] | 48.35 [45.10, 50.60] |


| Arm | Server cycles Δ vs baseline % | Pair p95 Δ vs baseline % | Pair jitter µs | Max pair µs | Clock residual ns |
| --- | --- | --- | --- | --- | --- |
| Baseline | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | 37.75 [30.10, 51.40] | 227.70 [182.60, 352.70] | 1700.00 [1600.00, 2000.00] |
| Same EXE | -1.67 [-6.04, -0.03] | -5.21 [-10.07, 3.27] | 36.40 [26.30, 44.00] | 177.20 [150.80, 198.20] | 1650.00 [1600.00, 2700.00] |
| Candidate | 2.28 [0.07, 3.42] | 4.33 [2.59, 23.92] | 44.25 [41.50, 51.80] | 179.15 [143.60, 245.90] | 1650.00 [1600.00, 1700.00] |
| coap-rs | 101.62 [94.05, 103.75] | 56.75 [43.67, 68.42] | 62.55 [56.90, 66.80] | 604.40 [405.50, 648.10] | 1650.00 [1500.00, 1700.00] |


| Arm | Server ticks | Server CPU µs/pair | Δ vs baseline % | Δ vs coap-rs % | Server cycles/pair | Driver CPU µs/pair | Driver cycles/pair |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Baseline | 52.00 [41.00, 58.00] | 24.80 [19.55, 27.66] | 0.00 [0.00, 0.00] | -46.13 [-58.59, -43.33] | 88388.45 [87251.87, 89024.73] | 41.72 [38.62, 47.21] | 137444.55 [136556.47, 138589.57] |
| Same EXE | 51.00 [47.00, 54.00] | 24.32 [22.41, 25.75] | -1.85 [-18.97, 31.71] | -47.47 [-56.07, -42.22] | 86087.43 [83560.18, 88994.97] | 41.01 [38.15, 42.44] | 136179.63 [132699.56, 137197.55] |
| Candidate | 54.00 [51.00, 63.00] | 25.75 [24.32, 30.04] | 9.43 [-6.90, 31.71] | -44.39 [-49.53, -36.36] | 90156.11 [87910.92, 91971.10] | 41.96 [38.15, 44.82] | 140110.48 [138906.05, 142885.57] |
| coap-rs | 99.00 [90.00, 107.00] | 47.21 [42.92, 51.02] | 85.64 [76.47, 141.46] | 0.00 [0.00, 0.00] | 177604.79 [172749.33, 178986.31] | 45.06 [41.01, 50.07] | 140725.54 [137973.12, 142793.99] |

### Duplicate-response windows · Mixed compiler diagnostic · candidate on Rust 1.99.1 · c57ba8f

R-DUPLICATE-CPU · RFC 7252 §4.5 · unprotected Windows UDP loopback. One pair per completion, including the repeated CON. Four fresh processes per arm. Service starts when sending the first GET and includes verification of the second ACK. Closed loop with a 200 ms pair timeout. No offered-load deadline, handler count or ranking. The 72ef786 baseline and control execute the same file. Candidate da69b49. The coap-rs 0.29.0 fixture returns identical bytes with different service guarantees. See `udp_replay.rows` for every timing vector and both endpoints’ counters. Report median [min, max], paired by turn for changes.


| Arm | Verified/s | Pair p95 µs | Pair p99 µs | First p95 µs | Repeated p95 µs |
| --- | --- | --- | --- | --- | --- |
| Baseline | 16927.38 [16834.43, 17988.99] | 60.10 [58.20, 61.30] | 80.85 [74.80, 84.70] | 30.70 [29.70, 31.40] | 28.45 [27.50, 29.10] |
| Same EXE | 17671.71 [16424.34, 18024.41] | 62.20 [58.30, 71.80] | 88.55 [75.60, 104.00] | 31.75 [29.80, 37.00] | 29.25 [27.80, 32.90] |
| Candidate | 17370.93 [16733.05, 17929.88] | 59.60 [59.20, 60.80] | 79.30 [78.90, 80.20] | 30.55 [30.30, 31.10] | 28.40 [28.10, 29.00] |
| coap-rs | 12410.76 [12134.52, 12731.31] | 88.75 [86.10, 109.50] | 118.35 [114.80, 165.90] | 44.45 [43.40, 54.30] | 43.30 [42.20, 52.70] |


| Arm | Server cycles Δ vs baseline % | Pair p95 Δ vs baseline % | Pair jitter µs | Max pair µs | Clock residual ns |
| --- | --- | --- | --- | --- | --- |
| Baseline | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | 25.95 [23.70, 29.70] | 189.85 [148.60, 233.20] | 1850.00 [1600.00, 2100.00] |
| Same EXE | -1.24 [-5.68, 3.02] | 3.92 [-2.18, 18.68] | 37.35 [24.60, 48.90] | 184.35 [153.70, 360.70] | 1700.00 [1700.00, 2600.00] |
| Candidate | -0.70 [-4.83, 3.04] | 0.16 [-2.77, 1.72] | 25.10 [24.60, 27.80] | 161.15 [147.80, 362.40] | 1650.00 [1600.00, 1700.00] |
| coap-rs | 95.65 [92.11, 110.82] | 46.71 [42.31, 88.14] | 43.25 [40.70, 92.90] | 595.85 [507.90, 741.80] | 1750.00 [1600.00, 1900.00] |


| Arm | Server ticks | Server CPU µs/pair | Δ vs baseline % | Δ vs coap-rs % | Server cycles/pair | Driver CPU µs/pair | Driver cycles/pair |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Baseline | 53.00 [49.00, 60.00] | 25.27 [23.37, 28.61] | 0.00 [0.00, 0.00] | -51.12 [-57.02, -43.93] | 88625.15 [83861.39, 89066.53] | 39.82 [39.10, 43.39] | 136244.95 [133085.60, 137173.91] |
| Same EXE | 50.00 [45.00, 58.00] | 23.84 [21.46, 27.66] | -5.75 [-10.91, 0.00] | -53.92 [-60.53, -45.79] | 85476.35 [83109.78, 91593.80] | 39.82 [38.15, 40.53] | 135108.64 [132736.96, 140963.86] |
| Candidate | 59.00 [44.00, 61.00] | 28.13 [20.98, 29.09] | 3.79 [-13.73, 22.45] | -46.58 [-60.00, -42.99] | 86644.75 [84076.62, 89860.63] | 36.24 [33.86, 41.96] | 135222.61 [133094.01, 137325.10] |
| coap-rs | 108.50 [107.00, 114.00] | 51.74 [51.02, 54.36] | 105.12 [78.33, 132.65] | 0.00 [0.00, 0.00] | 173554.99 [170809.32, 176794.77] | 38.86 [36.72, 40.53] | 137988.32 [135028.65, 141347.22] |

### Duplicate history at fixed capacity

HOST-REPLAY-SCALE · RFC 7252 §4.5 · 72ef786 to da69b49 · validation f5314ec. Unprotected memory transport with OSCORE compiled in. Each window verifies 1,048,576 warm duplicate ACKs after 2,048 warm-up requests. Only one peer is active at a time. Same request from every peer, response body derived from the remote port. Each peer triggers the handler exactly once during warm-up. The measured loop includes the wire oracle. Process counters also include start and finish signaling.

Six rotations per profile and all three arms. Median [min, max] of paired changes. Control reuses the baseline executable. One build per revision. CPU comparisons require 20 process ticks in every window. See `replay_scale.rows` for raw readings. These are inline App bytes including test I/O. No process, blockwise or network inference.


| Rows | Peers | Before B | After B | Saved B |
| --- | --- | --- | --- | --- |
| 4 | 4 | 24936 | 24904 | 32 |
| 32 | 32 | 33920 | 33664 | 256 |
| 256 | 1 | 105824 | 103776 | 2048 |
| 256 | 256 | 105824 | 103776 | 2048 |


| Rows | Peers | Before ns/ACK | After ns/ACK | Change % | Control % |
| --- | --- | --- | --- | --- | --- |
| 4 | 4 | 127.22 [127.12, 129.74] | 123.67 [122.91, 125.17] | -3.12 [-3.95, -2.43] | 0.74 [0.05, 1.78] |
| 32 | 32 | 163.55 [162.40, 168.31] | 160.52 [158.82, 164.00] | -2.13 [-3.10, -1.23] | 0.40 [-2.68, 1.02] |
| 256 | 1 | 236.57 [233.17, 264.71] | 231.45 [230.30, 250.21] | -1.82 [-5.48, -1.13] | -0.45 [-11.28, 3.65] |
| 256 | 256 | 443.54 [407.96, 463.91] | 412.63 [410.62, 431.33] | -5.27 [-11.37, 0.72] | -3.78 [-10.54, 9.69] |


| Rows | Peers | Before cycles/ACK | After cycles/ACK | Change % | Control % |
| --- | --- | --- | --- | --- | --- |
| 4 | 4 | 432.31 [431.84, 440.94] | 420.27 [417.65, 425.40] | -3.11 [-3.94, -2.43] | 0.75 [0.05, 1.76] |
| 32 | 32 | 555.87 [551.96, 571.89] | 545.56 [539.79, 557.39] | -2.12 [-3.10, -1.24] | 0.40 [-2.65, 1.02] |
| 256 | 1 | 803.99 [792.48, 898.47] | 786.51 [782.54, 850.15] | -1.83 [-5.38, -1.12] | -0.46 [-11.16, 3.63] |
| 256 | 256 | 1507.01 [1386.36, 1576.40] | 1402.18 [1395.35, 1465.44] | -5.27 [-11.37, 0.72] | -3.77 [-10.53, 9.70] |


| Rows | Peers | Before CPU ns/ACK | After CPU ns/ACK | Change % | Control % |
| --- | --- | --- | --- | --- | --- |
| 4 | 4 | Unresolved | Unresolved | Unresolved | Unresolved |
| 32 | 32 | Unresolved | Unresolved | Unresolved | Unresolved |
| 256 | 1 | Unresolved | Unresolved | Unresolved | Unresolved |
| 256 | 256 | 439.58 [402.33, 461.94] | 417.23 [402.33, 432.13] | -4.95 [-9.68, 0.00] | -5.12 [-12.90, 10.34] |

## Five-server comparison

[Open the interactive capability, endpoint, performance and audit matrices](comparison.html). Windows loopback, unprotected CON. Five separate one-second windows per server and workload. Times run from request submission through independent Python validation. Group barriers include time waiting for other replies. Width counts sockets. The rate is offered groups per second. Duplicate requests count once. Only verified completions enter cost calculations. No ranking or saturation inference.

Coaptic 72ef786, suite 6527df9. Optimized Rust, stock MSVC Release C, optimized Go and CPython. See `five_server.inputs`, `discovery_run.peer_builds` and `audit_five.load`. Different option bytes, runtime services and retention guarantees remain. Totals are summed across windows. Other values are medians [minimum, maximum].

Scheduled time starts at the intended send. Service time starts at submission. Dispatch delay is measured separately. Percentiles use nearest rank per window. Below 100 samples per window p99 equals the maximum, including 40 completions per Block2 window. These ranges are observations, not confidence intervals.

CPU is unresolved if any window has fewer than 20 ticks (one tick exceeds 5% of the counted time). Brackets on unresolved cells list raw ticks by turn. This retrospective reporting screen does not qualify any comparison.
### Scheduled p95 · µs

| Workload | Sockets | Groups/s | Coaptic | libcoap | Go | coap-rs | aiocoap |
| --- | --- | --- | --- | --- | --- | --- | --- |
| GET /test | 1 | 200 | 577.00 [560.30, 599.70] | 574.40 [562.20, 584.70] | 615.70 [604.30, 624.10] | 599.20 [585.20, 745.20] | 776.90 [759.10, 789.50] |
| Nested GET | 1 | 200 | 560.70 [548.90, 576.20] | 577.80 [576.40, 622.30] | 606.40 [604.60, 618.30] | 610.00 [593.60, 617.20] | 800.90 [788.50, 809.00] |
| 4.04 reply | 1 | 200 | 574.80 [568.80, 582.30] | 568.90 [551.80, 591.30] | 598.70 [596.10, 602.40] | 598.10 [578.60, 607.90] | 746.40 [710.20, 776.90] |
| Discovery | 1 | 100 | 848.90 [603.30, 933.70] | 843.90 [592.20, 995.10] | 634.20 [621.80, 694.10] | 918.30 [633.20, 937.70] | 964.80 [849.60, 1375.30] |
| Duplicate | 1 | 100 | 818.90 [626.20, 1087.60] | 662.70 [636.60, 1025.00] | 730.80 [697.50, 746.80] | 686.80 [670.50, 1069.80] | 1046.90 [878.80, 1381.50] |
| GET burst | 4 | 50 | 733.90 [664.40, 991.00] | 810.60 [594.40, 1063.70] | 998.70 [787.00, 1133.90] | 1033.10 [617.90, 1128.60] | 1728.60 [1335.80, 1833.90] |
| Block2 | 1 | 40 | 1849.10 [1604.10, 2091.30] | 1817.50 [1711.80, 2116.60] | 2585.50 [2359.10, 2940.90] | 1843.70 [1768.40, 2241.70] | 5214.10 [4891.30, 5377.40] |
| Block2 pair | 2 | 20 | 2086.10 [1699.20, 2178.30] | 2386.10 [2042.70, 2576.90] | 3386.80 [2976.40, 3486.40] | 2705.90 [2526.10, 2814.90] | 8576.30 [8147.60, 10365.30] |

### Dispatch delay p95 · µs

| Workload | Sockets | Groups/s | Coaptic | libcoap | Go | coap-rs | aiocoap |
| --- | --- | --- | --- | --- | --- | --- | --- |
| GET /test | 1 | 200 | 497.50 [494.40, 520.70] | 496.90 [481.60, 502.50] | 509.20 [490.80, 511.20] | 510.00 [494.90, 542.60] | 500.80 [494.10, 504.70] |
| Nested GET | 1 | 200 | 492.70 [477.80, 499.50] | 496.70 [494.40, 534.70] | 498.90 [484.10, 505.60] | 498.90 [489.60, 515.70] | 501.60 [489.00, 503.60] |
| 4.04 reply | 1 | 200 | 502.60 [497.20, 511.00] | 502.00 [481.80, 503.10] | 501.00 [492.00, 503.20] | 503.60 [494.30, 510.70] | 499.50 [492.80, 506.70] |
| Discovery | 1 | 100 | 657.20 [509.80, 745.20] | 648.90 [507.80, 802.40] | 507.70 [482.20, 526.00] | 676.40 [507.40, 708.00] | 524.60 [493.60, 790.80] |
| Duplicate | 1 | 100 | 560.00 [510.20, 826.50] | 510.20 [495.20, 755.50] | 517.30 [492.70, 528.90] | 513.80 [499.70, 777.60] | 519.30 [486.50, 679.50] |
| GET burst | 4 | 50 | 647.00 [593.60, 870.30] | 705.90 [516.30, 887.00] | 802.30 [562.90, 869.60] | 824.70 [498.90, 903.30] | 825.30 [536.70, 970.20] |
| Block2 | 1 | 40 | 549.00 [521.70, 825.40] | 690.00 [504.70, 799.60] | 533.70 [504.70, 851.10] | 523.10 [483.50, 849.70] | 507.90 [487.80, 553.40] |
| Block2 pair | 2 | 20 | 722.30 [541.20, 947.30] | 709.20 [563.80, 921.20] | 862.50 [675.30, 920.60] | 744.20 [525.80, 748.60] | 517.60 [445.60, 550.90] |

### Scheduled max · µs

| Workload | Sockets | Groups/s | Coaptic | libcoap | Go | coap-rs | aiocoap |
| --- | --- | --- | --- | --- | --- | --- | --- |
| GET /test | 1 | 200 | 644.70 [615.30, 1070.00] | 621.50 [610.70, 655.50] | 658.00 [638.20, 663.60] | 646.50 [640.40, 1805.60] | 1317.20 [896.60, 5455.50] |
| Nested GET | 1 | 200 | 745.80 [608.80, 2946.40] | 737.60 [623.20, 4166.50] | 663.50 [646.70, 3849.80] | 728.00 [625.00, 1521.50] | 1071.20 [1013.60, 1229.40] |
| 4.04 reply | 1 | 200 | 656.00 [624.60, 1003.20] | 622.60 [595.00, 636.00] | 969.80 [625.10, 3848.10] | 705.00 [645.70, 3388.30] | 1196.90 [968.20, 5053.30] |
| Discovery | 1 | 100 | 1065.90 [678.60, 1138.20] | 1080.00 [624.90, 1215.80] | 690.80 [649.10, 1004.10] | 1113.70 [673.40, 7274.80] | 1268.50 [1068.60, 1621.50] |
| Duplicate | 1 | 100 | 1096.90 [670.90, 1211.20] | 1149.80 [675.70, 8110.00] | 980.00 [738.90, 4700.40] | 889.00 [738.20, 2336.20] | 1552.90 [1145.70, 1687.90] |
| GET burst | 4 | 50 | 1083.10 [787.80, 7272.50] | 1083.30 [745.80, 1140.90] | 1264.00 [899.40, 1562.20] | 1173.60 [691.40, 1228.80] | 2025.20 [1676.80, 3060.60] |
| Block2 | 1 | 40 | 2174.70 [1649.50, 2361.10] | 2163.40 [2017.20, 2193.80] | 3030.50 [2737.00, 3206.50] | 2190.90 [1967.20, 2813.00] | 6512.80 [5915.20, 7231.80] |
| Block2 pair | 2 | 20 | 2100.70 [1718.50, 2206.50] | 2434.00 [2166.50, 2718.10] | 3427.30 [3408.10, 3805.30] | 3010.60 [2544.80, 3360.50] | 9771.80 [9514.80, 12277.20] |

### Service p95 · µs

| Workload | Sockets | Groups/s | Coaptic | libcoap | Go | coap-rs | aiocoap |
| --- | --- | --- | --- | --- | --- | --- | --- |
| GET /test | 1 | 200 | 91.60 [88.40, 94.80] | 94.70 [90.00, 98.30] | 126.90 [122.40, 129.00] | 113.50 [104.20, 217.70] | 301.20 [294.40, 437.40] |
| Nested GET | 1 | 200 | 87.10 [80.70, 90.00] | 97.90 [94.60, 107.30] | 129.80 [127.90, 132.80] | 124.40 [113.00, 180.00] | 318.60 [311.70, 356.80] |
| 4.04 reply | 1 | 200 | 91.80 [90.10, 95.90] | 88.80 [82.40, 92.80] | 116.00 [111.80, 121.20] | 109.30 [106.50, 113.70] | 277.60 [259.20, 449.90] |
| Discovery | 1 | 100 | 190.70 [105.70, 193.40] | 194.80 [105.40, 198.30] | 151.40 [138.90, 247.20] | 234.80 [132.70, 241.90] | 429.10 [348.30, 586.60] |
| Duplicate | 1 | 100 | 252.00 [152.50, 255.90] | 195.60 [164.20, 272.80] | 246.10 [236.60, 250.00] | 213.50 [207.00, 317.50] | 642.60 [429.90, 682.60] |
| GET burst | 4 | 50 | 135.60 [91.40, 170.70] | 157.00 [94.10, 177.10] | 329.60 [277.10, 423.10] | 265.30 [137.30, 277.80] | 1022.60 [849.90, 1037.60] |
| Block2 | 1 | 40 | 1265.90 [1060.20, 1372.50] | 1309.30 [1235.50, 1383.10] | 2191.10 [1955.10, 2266.00] | 1482.60 [1437.60, 1528.90] | 4763.60 [4575.60, 5081.40] |
| Block2 pair | 2 | 20 | 1328.20 [1290.00, 1350.40] | 1658.00 [1578.00, 1757.10] | 2619.40 [2553.80, 2972.00] | 2279.90 [1907.90, 2447.20] | 8080.90 [8005.60, 9884.30] |

### Service median · µs

| Workload | Sockets | Groups/s | Coaptic | libcoap | Go | coap-rs | aiocoap |
| --- | --- | --- | --- | --- | --- | --- | --- |
| GET /test | 1 | 200 | 70.30 [66.70, 73.90] | 74.50 [72.75, 80.10] | 106.25 [101.70, 111.50] | 94.50 [89.15, 107.75] | 260.05 [248.55, 284.15] |
| Nested GET | 1 | 200 | 70.60 [69.65, 71.45] | 78.60 [75.45, 81.10] | 106.70 [101.05, 114.30] | 100.95 [92.70, 105.75] | 291.75 [273.15, 296.85] |
| 4.04 reply | 1 | 200 | 74.35 [71.85, 78.05] | 71.40 [64.30, 75.50] | 93.15 [88.80, 98.90] | 87.45 [85.75, 94.90] | 233.30 [210.85, 243.00] |
| Discovery | 1 | 100 | 97.10 [88.55, 104.30] | 101.15 [89.60, 105.60] | 126.75 [121.00, 137.75] | 123.05 [115.25, 129.50] | 326.90 [309.25, 345.05] |
| Duplicate | 1 | 100 | 139.05 [127.10, 146.70] | 153.75 [136.40, 159.10] | 211.20 [205.55, 214.65] | 177.40 [167.20, 194.45] | 392.00 [377.05, 407.50] |
| GET burst | 4 | 50 | 75.95 [69.30, 108.30] | 84.00 [79.10, 96.50] | 167.20 [123.75, 194.90] | 172.50 [116.95, 199.10] | 670.10 [597.70, 725.80] |
| Block2 | 1 | 40 | 1007.65 [990.90, 1083.35] | 1075.75 [1032.45, 1128.30] | 1810.70 [1775.05, 1902.30] | 1290.15 [1226.35, 1368.40] | 4270.10 [4120.25, 4498.60] |
| Block2 pair | 2 | 20 | 1209.30 [1150.65, 1242.45] | 1389.10 [1359.35, 1495.90] | 2264.70 [2234.40, 2338.60] | 1713.90 [1668.15, 1907.15] | 7435.70 [7403.95, 7749.35] |

### Service p99 · µs

| Workload | Sockets | Groups/s | Coaptic | libcoap | Go | coap-rs | aiocoap |
| --- | --- | --- | --- | --- | --- | --- | --- |
| GET /test | 1 | 200 | 98.80 [92.70, 166.70] | 103.10 [95.10, 117.00] | 135.40 [134.50, 141.20] | 128.70 [118.10, 220.40] | 459.30 [420.30, 551.40] |
| Nested GET | 1 | 200 | 93.10 [87.20, 98.00] | 107.00 [101.60, 177.30] | 141.80 [140.60, 148.10] | 204.00 [133.30, 307.20] | 514.60 [408.50, 591.00] |
| 4.04 reply | 1 | 200 | 104.20 [96.60, 150.90] | 100.40 [89.20, 114.50] | 124.90 [120.80, 146.90] | 136.90 [115.00, 186.40] | 470.40 [437.00, 603.20] |
| Discovery | 1 | 100 | 193.20 [109.80, 197.10] | 199.10 [119.20, 203.10] | 159.10 [147.10, 265.00] | 304.30 [142.50, 340.80] | 603.90 [360.00, 871.90] |
| Duplicate | 1 | 100 | 254.60 [182.50, 266.60] | 256.40 [182.80, 296.40] | 258.00 [247.80, 288.20] | 245.80 [229.00, 341.20] | 725.20 [648.60, 856.50] |
| GET burst | 4 | 50 | 173.40 [156.10, 323.90] | 181.90 [101.30, 333.00] | 431.20 [307.00, 529.00] | 293.80 [157.60, 315.00] | 1276.60 [1055.70, 1360.40] |
| Block2 | 1 | 40 | 1345.30 [1123.70, 1527.30] | 1466.80 [1315.70, 1581.60] | 2455.00 [2274.20, 2591.00] | 1561.70 [1498.70, 2436.40] | 6154.00 [5623.70, 6913.00] |
| Block2 pair | 2 | 20 | 1467.20 [1335.90, 1553.30] | 1816.40 [1670.10, 1869.30] | 2895.50 [2644.60, 3073.40] | 2459.60 [2074.00, 2607.80] | 9454.50 [9158.70, 11993.50] |

### Scheduled p99 · µs

| Workload | Sockets | Groups/s | Coaptic | libcoap | Go | coap-rs | aiocoap |
| --- | --- | --- | --- | --- | --- | --- | --- |
| GET /test | 1 | 200 | 617.50 [596.60, 845.10] | 606.70 [605.20, 618.60] | 635.10 [630.10, 647.30] | 630.00 [611.90, 1047.20] | 897.20 [809.60, 995.20] |
| Nested GET | 1 | 200 | 589.40 [583.80, 629.10] | 620.90 [603.70, 1057.90] | 640.50 [637.50, 655.00] | 653.70 [617.90, 897.00] | 859.70 [831.30, 1047.10] |
| 4.04 reply | 1 | 200 | 621.50 [606.40, 634.30] | 598.80 [577.40, 618.30] | 625.20 [614.20, 652.00] | 629.60 [617.30, 726.00] | 842.50 [772.90, 1005.80] |
| Discovery | 1 | 100 | 1051.40 [621.00, 1127.60] | 1002.40 [618.20, 1081.40] | 664.10 [640.70, 969.10] | 1044.20 [654.60, 1105.70] | 1069.70 [972.50, 1478.90] |
| Duplicate | 1 | 100 | 1089.00 [649.50, 1150.80] | 758.40 [654.50, 1144.60] | 757.30 [733.10, 846.70] | 722.60 [705.00, 1161.10] | 1292.30 [934.00, 1530.20] |
| GET burst | 4 | 50 | 1071.60 [769.60, 7258.80] | 1064.70 [721.40, 1116.80] | 1236.40 [880.20, 1537.80] | 1160.20 [660.80, 1214.30] | 1905.70 [1546.80, 2793.20] |
| Block2 | 1 | 40 | 2174.70 [1649.50, 2361.10] | 2163.40 [2017.20, 2193.80] | 3030.50 [2737.00, 3206.50] | 2190.90 [1967.20, 2813.00] | 6512.80 [5915.20, 7231.80] |
| Block2 pair | 2 | 20 | 2100.70 [1718.50, 2206.50] | 2434.00 [2166.50, 2718.10] | 3427.30 [3408.10, 3805.30] | 3010.60 [2544.80, 3360.50] | 9771.80 [9514.80, 12277.20] |

### Group p99 · µs

| Workload | Sockets | Groups/s | Coaptic | libcoap | Go | coap-rs | aiocoap |
| --- | --- | --- | --- | --- | --- | --- | --- |
| GET /test | 1 | 200 | 617.50 [596.60, 845.10] | 606.70 [605.20, 618.60] | 635.10 [630.10, 647.30] | 630.00 [611.90, 1047.20] | 897.20 [809.60, 995.20] |
| Nested GET | 1 | 200 | 589.40 [583.80, 629.10] | 620.90 [603.70, 1057.90] | 640.50 [637.50, 655.00] | 653.70 [617.90, 897.00] | 859.70 [831.30, 1047.10] |
| 4.04 reply | 1 | 200 | 621.50 [606.40, 634.30] | 598.80 [577.40, 618.30] | 625.20 [614.20, 652.00] | 629.60 [617.30, 726.00] | 842.50 [772.90, 1005.80] |
| Discovery | 1 | 100 | 1051.40 [621.00, 1127.60] | 1002.40 [618.20, 1081.40] | 664.10 [640.70, 969.10] | 1044.20 [654.60, 1105.70] | 1069.70 [972.50, 1478.90] |
| Duplicate | 1 | 100 | 1089.00 [649.50, 1150.80] | 758.40 [654.50, 1144.60] | 757.30 [733.10, 846.70] | 722.60 [705.00, 1161.10] | 1292.30 [934.00, 1530.20] |
| GET burst | 4 | 50 | 1083.10 [787.80, 7272.50] | 1083.30 [745.80, 1140.90] | 1264.00 [899.40, 1562.20] | 1173.60 [691.40, 1228.80] | 2025.20 [1676.80, 3060.60] |
| Block2 | 1 | 40 | 2174.70 [1649.50, 2361.10] | 2163.40 [2017.20, 2193.80] | 3030.50 [2737.00, 3206.50] | 2190.90 [1967.20, 2813.00] | 6512.80 [5915.20, 7231.80] |
| Block2 pair | 2 | 20 | 2100.70 [1718.50, 2206.50] | 2434.00 [2166.50, 2718.10] | 3427.30 [3408.10, 3805.30] | 3010.60 [2544.80, 3360.50] | 9771.80 [9514.80, 12277.20] |

### Service p99 minus median · µs

| Workload | Sockets | Groups/s | Coaptic | libcoap | Go | coap-rs | aiocoap |
| --- | --- | --- | --- | --- | --- | --- | --- |
| GET /test | 1 | 200 | 29.35 [25.90, 93.15] | 30.35 [20.10, 36.90] | 29.15 [23.90, 38.35] | 35.20 [28.30, 112.65] | 208.45 [162.15, 272.90] |
| Nested GET | 1 | 200 | 22.50 [17.55, 27.35] | 28.20 [25.95, 96.20] | 35.05 [32.70, 40.75] | 98.25 [32.35, 206.20] | 217.75 [114.40, 299.25] |
| 4.04 reply | 1 | 200 | 30.15 [24.75, 72.85] | 24.90 [22.45, 43.10] | 31.65 [27.00, 53.75] | 43.85 [28.95, 91.50] | 249.45 [198.10, 369.90] |
| Discovery | 1 | 100 | 92.80 [19.80, 98.90] | 96.50 [29.60, 105.70] | 32.35 [17.95, 133.60] | 183.70 [27.25, 211.30] | 258.85 [46.40, 562.65] |
| Duplicate | 1 | 100 | 111.50 [55.40, 120.10] | 100.95 [46.40, 137.30] | 48.45 [42.25, 77.00] | 70.90 [56.55, 146.75] | 317.70 [266.05, 479.45] |
| GET burst | 4 | 50 | 84.65 [64.90, 254.60] | 90.05 [22.20, 249.50] | 264.00 [113.40, 393.90] | 105.55 [40.65, 168.60] | 633.80 [329.90, 690.30] |
| Block2 | 1 | 40 | 342.65 [132.80, 483.00] | 400.15 [239.95, 549.15] | 629.10 [486.50, 758.80] | 290.35 [130.30, 1141.85] | 2019.40 [1503.45, 2414.40] |
| Block2 pair | 2 | 20 | 269.90 [118.40, 378.15] | 416.60 [301.85, 457.05] | 636.15 [410.20, 796.90] | 751.40 [267.25, 882.90] | 2039.35 [1723.00, 4244.15] |

### Server cycles / completion

| Workload | Sockets | Groups/s | Coaptic | libcoap | Go | coap-rs | aiocoap |
| --- | --- | --- | --- | --- | --- | --- | --- |
| GET /test | 1 | 200 | 97170.30 [91035.00, 101071.80] | 100497.20 [96441.00, 108641.90] | 279466.40 [267104.00, 285647.60] | 181910.20 [178802.60, 223903.60] | 859203.80 [844442.70, 926153.20] |
| Nested GET | 1 | 200 | 94625.40 [92301.50, 116179.70] | 103725.50 [98744.50, 117539.70] | 277225.80 [272331.50, 288758.60] | 215043.20 [182335.20, 231971.80] | 933760.70 [900816.40, 960678.50] |
| 4.04 reply | 1 | 200 | 96546.40 [93517.00, 105126.30] | 96136.70 [94149.40, 99786.60] | 259076.60 [248808.60, 260032.00] | 175880.30 [171431.40, 205479.00] | 749837.70 [721559.90, 786897.70] |
| Discovery | 1 | 100 | 132124.00 [117456.40, 153078.20] | 146438.00 [120060.80, 162945.00] | 318668.40 [299628.40, 329715.00] | 275610.80 [254806.20, 300787.80] | 1025195.20 [1005896.80, 1194872.20] |
| Duplicate | 1 | 100 | 185201.40 [178792.40, 224859.00] | 197788.20 [190542.80, 221615.40] | 488209.40 [483979.80, 493989.40] | 346589.20 [329378.40, 451486.00] | 1267679.80 [1195929.60, 1365786.80] |
| GET burst | 4 | 50 | 66181.00 [58956.00, 83895.00] | 65720.30 [63593.60, 79985.00] | 205705.10 [181488.60, 241015.80] | 138521.10 [117245.60, 142274.70] | 755170.60 [705209.30, 798422.00] |
| Block2 | 1 | 40 | 1078743.50 [1050005.00, 1148409.50] | 1204229.00 [1172711.00, 1222563.50] | 3949907.50 [3836126.50, 4113889.50] | 2496110.00 [2098607.50, 2596274.00] | 13874779.50 [13398533.00, 14408707.00] |
| Block2 pair | 2 | 20 | 842316.00 [809880.00, 879699.00] | 1017144.00 [973709.00, 1067234.50] | 3232108.00 [3176220.50, 3274412.50] | 1834827.00 [1788774.00, 1904255.00] | 12275275.00 [12212851.00, 13259133.00] |

### Server CPU µs / completion

| Workload | Sockets | Groups/s | Coaptic | libcoap | Go | coap-rs | aiocoap |
| --- | --- | --- | --- | --- | --- | --- | --- |
| GET /test | 1 | 200 | Unresolved [1, 0, 1, 0, 0] | Unresolved [0, 0, 0, 0, 0] | Unresolved [0, 0, 1, 0, 1] | Unresolved [0, 0, 3, 1, 2] | Unresolved [2, 5, 2, 3, 5] |
| Nested GET | 1 | 200 | Unresolved [0, 0, 1, 0, 0] | Unresolved [0, 0, 1, 0, 1] | Unresolved [1, 1, 2, 3, 0] | Unresolved [0, 1, 0, 1, 0] | Unresolved [2, 3, 0, 2, 4] |
| 4.04 reply | 1 | 200 | Unresolved [1, 0, 0, 1, 0] | Unresolved [1, 0, 1, 1, 1] | Unresolved [0, 3, 0, 0, 1] | Unresolved [1, 0, 1, 1, 2] | Unresolved [2, 1, 2, 4, 2] |
| Discovery | 1 | 100 | Unresolved [1, 0, 1, 1, 0] | Unresolved [1, 1, 0, 0, 1] | Unresolved [0, 0, 0, 0, 0] | Unresolved [0, 2, 1, 2, 0] | Unresolved [2, 1, 2, 1, 2] |
| Duplicate | 1 | 100 | Unresolved [1, 1, 0, 0, 0] | Unresolved [0, 0, 1, 0, 2] | Unresolved [1, 1, 3, 1, 3] | Unresolved [1, 2, 1, 0, 1] | Unresolved [2, 2, 2, 1, 3] |
| GET burst | 4 | 50 | Unresolved [0, 1, 0, 0, 0] | Unresolved [0, 0, 1, 0, 1] | Unresolved [1, 2, 0, 0, 2] | Unresolved [0, 0, 0, 2, 1] | Unresolved [2, 2, 2, 3, 3] |
| Block2 | 1 | 40 | Unresolved [2, 1, 0, 0, 0] | Unresolved [0, 2, 0, 0, 0] | Unresolved [1, 7, 1, 5, 0] | Unresolved [1, 4, 1, 0, 4] | Unresolved [8, 10, 8, 12, 6] |
| Block2 pair | 2 | 20 | Unresolved [3, 0, 3, 2, 3] | Unresolved [0, 1, 1, 0, 0] | Unresolved [5, 4, 3, 2, 0] | Unresolved [2, 1, 1, 2, 1] | Unresolved [11, 8, 10, 8, 7] |

### Zero server CPU windows / 5

| Workload | Sockets | Groups/s | Coaptic | libcoap | Go | coap-rs | aiocoap |
| --- | --- | --- | --- | --- | --- | --- | --- |
| GET /test | 1 | 200 | 3 | 5 | 3 | 2 | 0 |
| Nested GET | 1 | 200 | 4 | 3 | 1 | 3 | 1 |
| 4.04 reply | 1 | 200 | 3 | 1 | 3 | 1 | 0 |
| Discovery | 1 | 100 | 2 | 2 | 5 | 2 | 0 |
| Duplicate | 1 | 100 | 3 | 3 | 0 | 1 | 0 |
| GET burst | 4 | 50 | 4 | 3 | 2 | 3 | 0 |
| Block2 | 1 | 40 | 3 | 4 | 1 | 1 | 0 |
| Block2 pair | 2 | 20 | 1 | 3 | 1 | 0 | 0 |

### Driver cycles / completion

| Workload | Sockets | Groups/s | Coaptic | libcoap | Go | coap-rs | aiocoap |
| --- | --- | --- | --- | --- | --- | --- | --- |
| GET /test | 1 | 200 | 243479.10 [235773.00, 263309.60] | 255054.40 [252784.90, 261786.40] | 266157.10 [260448.50, 273914.20] | 237564.80 [232532.80, 274257.60] | 237954.10 [232629.70, 252297.00] |
| Nested GET | 1 | 200 | 240905.30 [239288.60, 249786.10] | 260706.90 [255855.10, 280085.20] | 265026.60 [260110.20, 273603.10] | 236578.80 [233455.90, 241561.50] | 243118.70 [234243.00, 245638.10] |
| 4.04 reply | 1 | 200 | 255256.70 [252883.50, 259396.20] | 239679.60 [232602.50, 256881.90] | 241417.00 [236124.90, 244441.30] | 234603.40 [228434.10, 237354.00] | 236861.00 [230341.50, 248245.90] |
| Discovery | 1 | 100 | 382809.40 [304888.20, 427886.60] | 376509.20 [299733.80, 436101.00] | 320031.80 [305439.00, 351692.60] | 360903.20 [287378.20, 369022.40] | 302698.60 [299778.00, 400924.60] |
| Duplicate | 1 | 100 | 461271.20 [392247.80, 564780.80] | 470526.00 [432806.40, 554727.00] | 500636.40 [481423.00, 513787.60] | 409659.20 [405824.00, 523977.40] | 431065.60 [410152.20, 509942.20] |
| GET burst | 4 | 50 | 129446.50 [119219.30, 190668.60] | 139201.10 [127564.60, 176602.80] | 160140.00 [147009.20, 188188.30] | 171462.00 [128999.40, 188929.50] | 190930.40 [152250.30, 223429.30] |
| Block2 | 1 | 40 | 2869787.00 [2781446.50, 3242359.00] | 3083919.00 [2975246.50, 3338477.00] | 3543293.00 [3446673.50, 3650316.50] | 2862995.50 [2747310.50, 2920200.50] | 2851393.00 [2744607.50, 3041461.50] |
| Block2 pair | 2 | 20 | 2046757.50 [2027003.50, 2143368.50] | 2309501.00 [2259436.00, 2334372.00] | 2971744.50 [2929899.00, 3056234.50] | 2300244.50 [2250077.50, 2389171.50] | 2491341.50 [2454154.00, 2728075.00] |

### Driver CPU µs / completion

| Workload | Sockets | Groups/s | Coaptic | libcoap | Go | coap-rs | aiocoap |
| --- | --- | --- | --- | --- | --- | --- | --- |
| GET /test | 1 | 200 | Unresolved [2, 1, 2, 0, 1] | Unresolved [0, 0, 2, 1, 1] | Unresolved [0, 1, 3, 1, 0] | Unresolved [1, 0, 2, 2, 0] | Unresolved [2, 0, 2, 2, 0] |
| Nested GET | 1 | 200 | Unresolved [1, 0, 2, 1, 1] | Unresolved [0, 2, 0, 1, 0] | Unresolved [1, 2, 1, 1, 2] | Unresolved [2, 0, 0, 0, 1] | Unresolved [2, 0, 2, 1, 1] |
| 4.04 reply | 1 | 200 | Unresolved [2, 1, 0, 0, 0] | Unresolved [1, 2, 0, 0, 0] | Unresolved [0, 1, 0, 0, 1] | Unresolved [0, 3, 1, 1, 2] | Unresolved [1, 1, 1, 0, 0] |
| Discovery | 1 | 100 | Unresolved [0, 0, 0, 2, 1] | Unresolved [0, 0, 0, 1, 0] | Unresolved [0, 1, 0, 1, 0] | Unresolved [0, 1, 1, 1, 1] | Unresolved [1, 0, 3, 1, 2] |
| Duplicate | 1 | 100 | Unresolved [1, 2, 0, 0, 0] | Unresolved [0, 2, 1, 1, 2] | Unresolved [0, 1, 2, 2, 0] | Unresolved [1, 1, 0, 0, 3] | Unresolved [1, 0, 0, 1, 0] |
| GET burst | 4 | 50 | Unresolved [0, 1, 1, 0, 0] | Unresolved [0, 0, 1, 0, 1] | Unresolved [1, 1, 1, 1, 1] | Unresolved [0, 0, 0, 0, 3] | Unresolved [0, 1, 0, 2, 0] |
| Block2 | 1 | 40 | Unresolved [2, 7, 0, 0, 1] | Unresolved [0, 6, 0, 1, 0] | Unresolved [0, 3, 1, 4, 1] | Unresolved [5, 4, 2, 0, 6] | Unresolved [1, 0, 1, 4, 3] |
| Block2 pair | 2 | 20 | Unresolved [4, 0, 4, 3, 4] | Unresolved [0, 4, 4, 3, 0] | Unresolved [1, 3, 1, 2, 3] | Unresolved [1, 3, 2, 2, 2] | Unresolved [3, 4, 3, 0, 1] |

### Useful completions / s

| Workload | Sockets | Groups/s | Coaptic | libcoap | Go | coap-rs | aiocoap |
| --- | --- | --- | --- | --- | --- | --- | --- |
| GET /test | 1 | 200 | 199.95 [199.90, 199.99] | 199.96 [199.92, 199.99] | 199.97 [199.95, 199.98] | 199.94 [199.90, 199.96] | 199.96 [199.93, 199.97] |
| Nested GET | 1 | 200 | 199.95 [199.93, 199.96] | 199.95 [199.85, 199.97] | 199.97 [199.91, 199.99] | 199.95 [199.94, 199.98] | 199.95 [199.91, 199.99] |
| 4.04 reply | 1 | 200 | 199.92 [199.90, 199.97] | 199.92 [199.90, 199.98] | 199.96 [199.94, 199.98] | 199.95 [199.93, 199.99] | 199.94 [199.91, 199.97] |
| Discovery | 1 | 100 | 99.97 [99.93, 99.99] | 99.98 [99.94, 99.99] | 99.99 [99.96, 99.99] | 99.96 [99.95, 99.97] | 99.97 [99.96, 99.98] |
| Duplicate | 1 | 100 | 99.96 [99.95, 99.98] | 99.98 [99.96, 100.00] | 99.97 [99.95, 99.98] | 99.98 [99.96, 99.99] | 99.98 [99.96, 100.00] |
| GET burst | 4 | 50 | 199.93 [199.92, 199.99] | 199.95 [199.90, 199.99] | 199.97 [199.93, 199.98] | 199.91 [199.85, 199.99] | 199.94 [199.93, 199.99] |
| Block2 | 1 | 40 | 39.98 [39.97, 40.00] | 39.99 [39.98, 40.00] | 39.99 [39.98, 40.00] | 39.99 [39.99, 40.00] | 39.98 [39.97, 39.99] |
| Block2 pair | 2 | 20 | 39.99 [39.97, 40.00] | 39.99 [39.97, 39.99] | 39.99 [39.97, 39.99] | 39.99 [39.98, 40.00] | 39.99 [39.98, 40.00] |

### Verified completions

| Workload | Sockets | Groups/s | Coaptic | libcoap | Go | coap-rs | aiocoap |
| --- | --- | --- | --- | --- | --- | --- | --- |
| GET /test | 1 | 200 | 1000 | 1000 | 1000 | 1000 | 1000 |
| Nested GET | 1 | 200 | 1000 | 1000 | 1000 | 1000 | 1000 |
| 4.04 reply | 1 | 200 | 1000 | 1000 | 1000 | 1000 | 1000 |
| Discovery | 1 | 100 | 500 | 500 | 500 | 500 | 500 |
| Duplicate | 1 | 100 | 500 | 500 | 500 | 500 | 500 |
| GET burst | 4 | 50 | 1000 | 1000 | 1000 | 1000 | 1000 |
| Block2 | 1 | 40 | 200 | 200 | 200 | 200 | 200 |
| Block2 pair | 2 | 20 | 200 | 200 | 200 | 200 | 200 |

### Late finishes

| Workload | Sockets | Groups/s | Coaptic | libcoap | Go | coap-rs | aiocoap |
| --- | --- | --- | --- | --- | --- | --- | --- |
| GET /test | 1 | 200 | 0 | 0 | 0 | 0 | 1 |
| Nested GET | 1 | 200 | 0 | 0 | 0 | 0 | 0 |
| 4.04 reply | 1 | 200 | 0 | 0 | 0 | 0 | 1 |
| Discovery | 1 | 100 | 0 | 0 | 0 | 0 | 0 |
| Duplicate | 1 | 100 | 0 | 0 | 0 | 0 | 0 |
| GET burst | 4 | 50 | 0 | 0 | 0 | 0 | 0 |
| Block2 | 1 | 40 | 0 | 0 | 0 | 0 | 0 |
| Block2 pair | 2 | 20 | 0 | 0 | 0 | 0 | 0 |

### Late groups

| Workload | Sockets | Groups/s | Coaptic | libcoap | Go | coap-rs | aiocoap |
| --- | --- | --- | --- | --- | --- | --- | --- |
| GET /test | 1 | 200 | 0 | 0 | 0 | 0 | 1 |
| Nested GET | 1 | 200 | 0 | 0 | 0 | 0 | 0 |
| 4.04 reply | 1 | 200 | 0 | 0 | 0 | 0 | 1 |
| Discovery | 1 | 100 | 0 | 0 | 0 | 0 | 0 |
| Duplicate | 1 | 100 | 0 | 0 | 0 | 0 | 0 |
| GET burst | 4 | 50 | 0 | 0 | 0 | 0 | 0 |
| Block2 | 1 | 40 | 0 | 0 | 0 | 0 | 0 |
| Block2 pair | 2 | 20 | 0 | 0 | 0 | 0 | 0 |

### Late starts

| Workload | Sockets | Groups/s | Coaptic | libcoap | Go | coap-rs | aiocoap |
| --- | --- | --- | --- | --- | --- | --- | --- |
| GET /test | 1 | 200 | 0 | 0 | 0 | 0 | 1 |
| Nested GET | 1 | 200 | 0 | 0 | 0 | 0 | 0 |
| 4.04 reply | 1 | 200 | 0 | 0 | 0 | 0 | 0 |
| Discovery | 1 | 100 | 0 | 0 | 0 | 0 | 0 |
| Duplicate | 1 | 100 | 0 | 0 | 0 | 0 | 0 |
| GET burst | 4 | 50 | 0 | 0 | 0 | 0 | 0 |
| Block2 | 1 | 40 | 0 | 0 | 0 | 0 | 0 |
| Block2 pair | 2 | 20 | 0 | 0 | 0 | 0 | 0 |

### Reply bytes / completion

| Workload | Sockets | Groups/s | Coaptic | libcoap | Go | coap-rs | aiocoap |
| --- | --- | --- | --- | --- | --- | --- | --- |
| GET /test | 1 | 200 | 20.00 [20.00, 20.00] | 22.00 [22.00, 22.00] | 21.00 [21.00, 21.00] | 20.00 [20.00, 20.00] | 20.00 [20.00, 20.00] |
| Nested GET | 1 | 200 | 13.00 [13.00, 13.00] | 15.00 [15.00, 15.00] | 14.00 [14.00, 14.00] | 13.00 [13.00, 13.00] | 13.00 [13.00, 13.00] |
| 4.04 reply | 1 | 200 | 25.00 [25.00, 25.00] | 16.00 [16.00, 16.00] | 6.00 [6.00, 6.00] | 6.00 [6.00, 6.00] | 6.00 [6.00, 6.00] |
| Discovery | 1 | 100 | 45.00 [45.00, 45.00] | 40.00 [40.00, 40.00] | 40.00 [40.00, 40.00] | 40.00 [40.00, 40.00] | 68.00 [68.00, 68.00] |
| Duplicate | 1 | 100 | 40.00 [40.00, 40.00] | 44.00 [44.00, 44.00] | 42.00 [42.00, 42.00] | 40.00 [40.00, 40.00] | 40.00 [40.00, 40.00] |
| GET burst | 4 | 50 | 20.00 [20.00, 20.00] | 22.00 [22.00, 22.00] | 21.00 [21.00, 21.00] | 20.00 [20.00, 20.00] | 20.00 [20.00, 20.00] |
| Block2 | 1 | 40 | 1344.00 [1344.00, 1344.00] | 1280.00 [1280.00, 1280.00] | 1344.00 [1344.00, 1344.00] | 1344.00 [1344.00, 1344.00] | 1344.00 [1344.00, 1344.00] |
| Block2 pair | 2 | 20 | 1344.00 [1344.00, 1344.00] | 1280.00 [1280.00, 1280.00] | 1344.00 [1344.00, 1344.00] | 1344.00 [1344.00, 1344.00] | 1344.00 [1344.00, 1344.00] |

### Server private memory · MiB

| Workload | Sockets | Groups/s | Coaptic | libcoap | Go | coap-rs | aiocoap |
| --- | --- | --- | --- | --- | --- | --- | --- |
| GET /test | 1 | 200 | 0.83 [0.83, 0.87] | 0.88 [0.88, 0.88] | 45.86 [45.57, 45.90] | 0.92 [0.91, 0.92] | 19.93 [19.40, 20.02] |
| Nested GET | 1 | 200 | 0.83 [0.83, 0.84] | 0.88 [0.87, 0.89] | 45.88 [45.57, 45.95] | 0.92 [0.91, 0.92] | 20.03 [19.81, 20.07] |
| 4.04 reply | 1 | 200 | 0.83 [0.82, 0.83] | 0.88 [0.88, 0.89] | 45.25 [45.11, 45.50] | 0.92 [0.91, 0.92] | 19.77 [19.70, 19.93] |
| Discovery | 1 | 100 | 0.83 [0.82, 0.84] | 0.88 [0.88, 0.89] | 45.32 [45.24, 45.36] | 0.87 [0.86, 0.93] | 19.86 [19.73, 20.16] |
| Duplicate | 1 | 100 | 0.83 [0.82, 0.84] | 0.88 [0.87, 0.89] | 45.51 [45.42, 45.73] | 0.92 [0.90, 0.93] | 19.86 [19.77, 19.87] |
| GET burst | 4 | 50 | 0.83 [0.82, 0.84] | 0.89 [0.88, 0.89] | 46.59 [46.28, 47.07] | 0.88 [0.87, 0.89] | 19.89 [19.65, 20.14] |
| Block2 | 1 | 40 | 0.83 [0.82, 0.84] | 0.88 [0.88, 0.89] | 49.63 [49.11, 49.77] | 0.86 [0.86, 0.93] | 21.77 [21.40, 22.06] |
| Block2 pair | 2 | 20 | 0.83 [0.83, 0.84] | 0.89 [0.88, 0.89] | 50.00 [49.48, 50.41] | 0.93 [0.86, 1.06] | 22.87 [22.71, 23.10] |

### Server peak working set · MiB

| Workload | Sockets | Groups/s | Coaptic | libcoap | Go | coap-rs | aiocoap |
| --- | --- | --- | --- | --- | --- | --- | --- |
| GET /test | 1 | 200 | 4.81 [4.80, 5.30] | 5.21 [5.21, 5.21] | 9.12 [9.07, 9.18] | 5.05 [5.05, 5.97] | 28.26 [27.83, 28.38] |
| Nested GET | 1 | 200 | 4.81 [4.80, 4.82] | 5.21 [5.20, 5.21] | 9.15 [9.11, 9.18] | 5.05 [5.05, 5.06] | 28.39 [28.10, 28.44] |
| 4.04 reply | 1 | 200 | 4.82 [4.82, 4.83] | 5.20 [5.19, 5.20] | 8.68 [8.62, 8.73] | 5.05 [5.05, 5.06] | 28.16 [28.03, 28.28] |
| Discovery | 1 | 100 | 4.81 [4.80, 4.82] | 5.21 [5.21, 5.22] | 8.81 [8.74, 8.86] | 5.07 [5.06, 5.08] | 28.09 [28.05, 28.28] |
| Duplicate | 1 | 100 | 4.81 [4.80, 4.82] | 5.21 [5.21, 5.21] | 8.99 [8.95, 9.04] | 5.05 [5.04, 5.06] | 28.02 [27.91, 28.08] |
| GET burst | 4 | 50 | 4.81 [4.81, 4.82] | 5.21 [5.21, 5.22] | 9.52 [9.48, 9.74] | 5.09 [5.08, 5.09] | 28.25 [28.09, 28.41] |
| Block2 | 1 | 40 | 4.82 [4.82, 4.82] | 5.21 [5.21, 5.22] | 12.68 [12.52, 12.76] | 5.08 [5.08, 5.09] | 30.49 [30.16, 30.82] |
| Block2 pair | 2 | 20 | 4.82 [4.82, 4.83] | 5.22 [5.21, 5.23] | 13.03 [12.89, 13.13] | 5.11 [5.10, 5.11] | 30.75 [30.71, 31.11] |

### Idle server CPU · ms/s

| Workload | Sockets | Groups/s | Coaptic | libcoap | Go | coap-rs | aiocoap |
| --- | --- | --- | --- | --- | --- | --- | --- |
| GET /test | 1 | 200 | Unresolved [0, 0, 0, 0, 0] | Unresolved [0, 0, 0, 0, 0] | Unresolved [0, 0, 0, 0, 0] | Unresolved [0, 0, 0, 0, 0] | Unresolved [0, 0, 0, 0, 0] |
| Nested GET | 1 | 200 | Unresolved [0, 0, 0, 0, 0] | Unresolved [0, 0, 0, 0, 0] | Unresolved [0, 0, 0, 0, 0] | Unresolved [0, 0, 0, 0, 0] | Unresolved [0, 0, 0, 0, 0] |
| 4.04 reply | 1 | 200 | Unresolved [0, 0, 0, 0, 0] | Unresolved [0, 0, 0, 0, 0] | Unresolved [0, 0, 0, 0, 0] | Unresolved [0, 0, 0, 0, 0] | Unresolved [0, 0, 0, 0, 0] |
| Discovery | 1 | 100 | Unresolved [0, 0, 0, 0, 0] | Unresolved [0, 0, 0, 0, 0] | Unresolved [0, 0, 0, 0, 0] | Unresolved [0, 0, 0, 0, 0] | Unresolved [0, 0, 0, 0, 0] |
| Duplicate | 1 | 100 | Unresolved [0, 0, 0, 0, 0] | Unresolved [0, 0, 0, 0, 0] | Unresolved [0, 0, 0, 0, 0] | Unresolved [0, 0, 0, 0, 0] | Unresolved [0, 0, 0, 0, 0] |
| GET burst | 4 | 50 | Unresolved [0, 0, 0, 0, 0] | Unresolved [0, 0, 0, 0, 0] | Unresolved [0, 0, 0, 0, 0] | Unresolved [0, 0, 0, 0, 0] | Unresolved [0, 0, 0, 0, 0] |
| Block2 | 1 | 40 | Unresolved [0, 0, 0, 0, 0] | Unresolved [0, 0, 0, 0, 0] | Unresolved [0, 0, 0, 0, 0] | Unresolved [0, 0, 0, 0, 0] | Unresolved [0, 0, 0, 0, 0] |
| Block2 pair | 2 | 20 | Unresolved [0, 0, 0, 0, 0] | Unresolved [0, 0, 0, 0, 0] | Unresolved [0, 0, 0, 0, 0] | Unresolved [0, 0, 0, 0, 0] | Unresolved [0, 0, 0, 0, 0] |

The CPU tick is 15.625 ms. Zero ticks leave CPU cost unresolved. Process cycles are a separate diagnostic. Process memory includes runtime and allocator costs. See the interactive audit for the timing controls, evidence locations and excluded comparisons.

## Directed link faults on the candidate

Runner `8f8b49e469a53f369eb6fb8cbd7281b1f2f71000`. IPv4 UDP loopback, unprotected CON, one outstanding request, piggybacked ACK. User-space two-socket relay, no private subnet or physical routing claim.

Fixed zero-based datagram ordinals, no random fault selection. Peer-issued MIDs and tokens.

Fixture requires exact 2.05 and payload. Block2 request M must be zero. One verified application completion per transfer and a fresh GET against the same running server on a different relay socket with a new client process.

Single exchange per profile, no CPU, RTT, durable-state or persistent-client claim. Recorded send times attest relay submission only. Faults before invalid requests are distinct from faults not reached. An outage test alone cannot establish idempotence.

See `link_schedule.rows` for timed trial and fresh-client datagrams. A failed request can prevent injection. Fresh success never overrides a failure.

The first run at `75af47b` in `initial_link_schedule` recorded 52 PASS, four FAIL and four PARTIAL. Missing exit codes prevented grading four coap-rs clients. The complete rerun below captured exits before release of block 2. Go sent M=1 before injection. These outcomes apply to the tested client adapters.

| ID | Procedure | Requirements | PASS | FAIL | Injected | Fresh PASS | Useful |
| --- | --- | --- | --- | --- | --- | --- | --- |
| NET-PC-OUTAGE | Drop the first GET /test before forwarding. Require one identical retry. | [RFC 7252, section 4.2](https://www.rfc-editor.org/rfc/rfc7252.html#section-4.2), [RFC 7252, section 5.8.1](https://www.rfc-editor.org/rfc/rfc7252.html#section-5.8.1) | 20 | 0 | 20 | 20 | 40 |
| NET-PC-ACK-LOSS | Drop the first valid ACK. Relay the identical retry and verify both replies. | [RFC 7252, section 4.2](https://www.rfc-editor.org/rfc/rfc7252.html#section-4.2), [RFC 7252, section 4.5](https://www.rfc-editor.org/rfc/rfc7252.html#section-4.5) | 20 | 0 | 20 | 20 | 40 |
| NET-PC-STALE-BLOCK2 | Retain a copy of the first ACK of a 1024-byte download. After NUM 1 is delivered and NUM 2 ACK received upstream, inject the old NUM 0 ACK. Wait 25 ms without client traffic, release NUM 2, finish 16 x 64 bytes. | [RFC 7252, section 4.5](https://www.rfc-editor.org/rfc/rfc7252.html#section-4.5), [RFC 7959, section 2.2](https://www.rfc-editor.org/rfc/rfc7959.html#section-2.2), [RFC 7959, section 2.4](https://www.rfc-editor.org/rfc/rfc7959.html#section-2.4) | 12 | 8 | 16 | 20 | 32 |


| ID | Client | Server | Trial | Injected | Fresh | Useful |
| --- | --- | --- | --- | --- | --- | --- |
| NET-PC-OUTAGE | coaptic | libcoap | PASS | True | PASS | 2 |
| NET-PC-OUTAGE | coaptic | go-coap | PASS | True | PASS | 2 |
| NET-PC-OUTAGE | coaptic | coap-rs | PASS | True | PASS | 2 |
| NET-PC-OUTAGE | coaptic | aiocoap | PASS | True | PASS | 2 |
| NET-PC-OUTAGE | libcoap | coaptic | PASS | True | PASS | 2 |
| NET-PC-OUTAGE | libcoap | go-coap | PASS | True | PASS | 2 |
| NET-PC-OUTAGE | libcoap | coap-rs | PASS | True | PASS | 2 |
| NET-PC-OUTAGE | libcoap | aiocoap | PASS | True | PASS | 2 |
| NET-PC-OUTAGE | go-coap | coaptic | PASS | True | PASS | 2 |
| NET-PC-OUTAGE | go-coap | libcoap | PASS | True | PASS | 2 |
| NET-PC-OUTAGE | go-coap | coap-rs | PASS | True | PASS | 2 |
| NET-PC-OUTAGE | go-coap | aiocoap | PASS | True | PASS | 2 |
| NET-PC-OUTAGE | coap-rs | coaptic | PASS | True | PASS | 2 |
| NET-PC-OUTAGE | coap-rs | libcoap | PASS | True | PASS | 2 |
| NET-PC-OUTAGE | coap-rs | go-coap | PASS | True | PASS | 2 |
| NET-PC-OUTAGE | coap-rs | aiocoap | PASS | True | PASS | 2 |
| NET-PC-OUTAGE | aiocoap | coaptic | PASS | True | PASS | 2 |
| NET-PC-OUTAGE | aiocoap | libcoap | PASS | True | PASS | 2 |
| NET-PC-OUTAGE | aiocoap | go-coap | PASS | True | PASS | 2 |
| NET-PC-OUTAGE | aiocoap | coap-rs | PASS | True | PASS | 2 |
| NET-PC-ACK-LOSS | coaptic | libcoap | PASS | True | PASS | 2 |
| NET-PC-ACK-LOSS | coaptic | go-coap | PASS | True | PASS | 2 |
| NET-PC-ACK-LOSS | coaptic | coap-rs | PASS | True | PASS | 2 |
| NET-PC-ACK-LOSS | coaptic | aiocoap | PASS | True | PASS | 2 |
| NET-PC-ACK-LOSS | libcoap | coaptic | PASS | True | PASS | 2 |
| NET-PC-ACK-LOSS | libcoap | go-coap | PASS | True | PASS | 2 |
| NET-PC-ACK-LOSS | libcoap | coap-rs | PASS | True | PASS | 2 |
| NET-PC-ACK-LOSS | libcoap | aiocoap | PASS | True | PASS | 2 |
| NET-PC-ACK-LOSS | go-coap | coaptic | PASS | True | PASS | 2 |
| NET-PC-ACK-LOSS | go-coap | libcoap | PASS | True | PASS | 2 |
| NET-PC-ACK-LOSS | go-coap | coap-rs | PASS | True | PASS | 2 |
| NET-PC-ACK-LOSS | go-coap | aiocoap | PASS | True | PASS | 2 |
| NET-PC-ACK-LOSS | coap-rs | coaptic | PASS | True | PASS | 2 |
| NET-PC-ACK-LOSS | coap-rs | libcoap | PASS | True | PASS | 2 |
| NET-PC-ACK-LOSS | coap-rs | go-coap | PASS | True | PASS | 2 |
| NET-PC-ACK-LOSS | coap-rs | aiocoap | PASS | True | PASS | 2 |
| NET-PC-ACK-LOSS | aiocoap | coaptic | PASS | True | PASS | 2 |
| NET-PC-ACK-LOSS | aiocoap | libcoap | PASS | True | PASS | 2 |
| NET-PC-ACK-LOSS | aiocoap | go-coap | PASS | True | PASS | 2 |
| NET-PC-ACK-LOSS | aiocoap | coap-rs | PASS | True | PASS | 2 |
| NET-PC-STALE-BLOCK2 | coaptic | libcoap | PASS | True | PASS | 2 |
| NET-PC-STALE-BLOCK2 | coaptic | go-coap | PASS | True | PASS | 2 |
| NET-PC-STALE-BLOCK2 | coaptic | coap-rs | PASS | True | PASS | 2 |
| NET-PC-STALE-BLOCK2 | coaptic | aiocoap | PASS | True | PASS | 2 |
| NET-PC-STALE-BLOCK2 | libcoap | coaptic | PASS | True | PASS | 2 |
| NET-PC-STALE-BLOCK2 | libcoap | go-coap | PASS | True | PASS | 2 |
| NET-PC-STALE-BLOCK2 | libcoap | coap-rs | PASS | True | PASS | 2 |
| NET-PC-STALE-BLOCK2 | libcoap | aiocoap | PASS | True | PASS | 2 |
| NET-PC-STALE-BLOCK2 | go-coap | coaptic | FAIL | False | PASS | 1 |
| NET-PC-STALE-BLOCK2 | go-coap | libcoap | FAIL | False | PASS | 1 |
| NET-PC-STALE-BLOCK2 | go-coap | coap-rs | FAIL | False | PASS | 1 |
| NET-PC-STALE-BLOCK2 | go-coap | aiocoap | FAIL | False | PASS | 1 |
| NET-PC-STALE-BLOCK2 | coap-rs | coaptic | FAIL | True | PASS | 1 |
| NET-PC-STALE-BLOCK2 | coap-rs | libcoap | FAIL | True | PASS | 1 |
| NET-PC-STALE-BLOCK2 | coap-rs | go-coap | FAIL | True | PASS | 1 |
| NET-PC-STALE-BLOCK2 | coap-rs | aiocoap | FAIL | True | PASS | 1 |
| NET-PC-STALE-BLOCK2 | aiocoap | coaptic | PASS | True | PASS | 2 |
| NET-PC-STALE-BLOCK2 | aiocoap | libcoap | PASS | True | PASS | 2 |
| NET-PC-STALE-BLOCK2 | aiocoap | go-coap | PASS | True | PASS | 2 |
| NET-PC-STALE-BLOCK2 | aiocoap | coap-rs | PASS | True | PASS | 2 |

## Atomic Block1 server recovery

Windows IPv4 loopback, UDP CON, unprotected, NSTART 1, one client socket per case.

Atomic POST /upload, octet-stream, 2000 bytes i modulo 251. Read accepted:called via GET.

R-BLOCK1-GAP. Skip NUM 1..6, send final NUM 7. Require 4.08 and 0:0. Complete a new tagged upload from the same endpoint, ending 1:1.

P-BLOCK1-REDUCE. Send 256 bytes then 128-byte blocks from NUM 2. Require 2.31 with matching NUM, M and SZX before 2.01 and 1:1.

[RFC 7959, section 2.3](https://www.rfc-editor.org/rfc/rfc7959.html#section-2.3), [RFC 7959, section 2.5](https://www.rfc-editor.org/rfc/rfc7959.html#section-2.5), [RFC 7959, section 2.9.2](https://www.rfc-editor.org/rfc/rfc7959.html#section-2.9.2), [RFC 7252, section 5.2.2](https://www.rfc-editor.org/rfc/rfc7252.html#section-5.2.2)

Finite 2 s response budget including separate replies. An Empty ACK alone earns no completion. Only this atomic profile requires exact sizes and an M-set Continue. No client, long-term cleanup, persistence or throughput claim. Cases are isolated in new server processes.

See `atomic_server.rows` for all indexed issues and wire exchanges.

| Server | Case | Grade | Accepted:called | Exchanges | Timeouts | Issues |
| --- | --- | --- | --- | --- | --- | --- |
| coaptic | gap | PASS | 0:0, 0:0, 1:1 | 13 | 0 | - |
| coaptic | reduce | PASS | 0:0, 1:1 | 17 | 0 | - |
| coap-rs | gap | FAIL | 0:0, 0:1, 1:2 | 13 | 0 | atomic Continue NUM/M/SZX or payload, expected 136 got 128, expected 0:0 counters, expected 1:1 counters |
| coap-rs | reduce | FAIL | 0:0, 1:1 | 17 | 0 | atomic Continue NUM/M/SZX or payload |
| libcoap | gap | FAIL | 0:0, 0:0, 1:1 | 13 | 1 | no separate reply |
| libcoap | reduce | FAIL | 0:0, 0:0 | 17 | 1 | no separate reply, expected 1:1 counters |

## Candidate Windows timing and storage

**PARTIAL**. Core `09e83572a908938a4053e76baca90761962c8c9f`, runner `f601feb24ad80bc8f131ea407909b6f3ab40e376`.

IPv4 UDP loopback. One client and one outstanding CON, 400 reads/s, 32 warmups, 1600 reads per window. ABBA then BAAB for async Coaptic and stock C. Piggybacked unprotected or separate CON established OSCORE. Four-arm dispatch controls are unprotected. Timing excludes setup.

Verify every read within 1 s and finish before the next 2.5 ms dispatch. Signed median differences are 100 times (Coaptic / peer - 1). Positive means higher cost. Median [minimum, maximum] across windows. Counts are totals.

Windows process CPU ticks are 15.625 ms. Zero ticks can hide work. Overlap leaves direction unresolved. Cycles are diagnostic. ACK counters and aggregate packet counts do not prove every timed exchange. Async timing receipts lack a capacity profile. No ranking or memory parity claim.

Decode `current_performance.payload` with `check_performance.unpack` for per-request timings, verified rates, failures, idle cost and process memory.
Every paired workload includes at least one server window below 20 ticks. Treat all paired and dispatch CPU readings as unresolved raw diagnostics. Cycle differences are separate measurements.


| Workload | Server CPU difference | Server cycle difference |
| --- | --- | --- |
| HOST-CON-4096-oscore | Unresolved | -41.05% disjoint |
| HOST-CON-4096-unprotected | Unresolved | +11.49% disjoint |
| HOST-CON-64-oscore | Unresolved | -21.39% disjoint |
| HOST-CON-64-unprotected | Unresolved | +42.96% disjoint |


| Workload | Server | Windows | Late starts | Late finishes | Service p99 us | Scheduled p99 us | Service p99-p50 us | Client CPU us/read | Server CPU us/read | Server cycles/read | Zero CPU windows |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| HOST-CON-4096-oscore | coaptic-async | 4 | 1 | 2 | 364.95 [334.50, 387.70] | 1145.80 [1122.30, 1207.40] | 87.12 [47.80, 126.95] | 214.84 [166.02, 302.73] | 214.84 [166.02, 273.44] | 882754.11 [792896.79, 951788.78] | 0 |
| HOST-CON-4096-oscore | libcoap | 4 | 0 | 1 | 609.35 [590.40, 625.10] | 1137.05 [1097.70, 1162.70] | 70.28 [52.10, 207.80] | 537.11 [400.39, 585.94] | 415.04 [332.03, 498.05] | 1497560.60 [1241007.65, 1539362.96] | 0 |
| HOST-CON-4096-unprotected | coaptic-async | 4 | 0 | 0 | 233.40 [198.40, 301.70] | 969.75 [907.00, 978.90] | 83.83 [48.40, 150.30] | 175.78 [97.66, 214.84] | 141.60 [68.36, 156.25] | 450856.89 [436062.96, 467549.94] | 0 |
| HOST-CON-4096-unprotected | libcoap | 4 | 1 | 4 | 228.65 [226.10, 257.00] | 1058.05 [976.30, 1077.10] | 62.10 [61.10, 91.90] | 151.37 [39.06, 224.61] | 97.66 [29.30, 175.78] | 404398.12 [384073.78, 411283.34] | 0 |
| HOST-CON-64-oscore | coaptic-async | 4 | 1 | 1 | 121.65 [118.20, 134.80] | 799.85 [786.90, 852.90] | 42.20 [38.60, 53.75] | 78.12 [68.36, 136.72] | 83.01 [68.36, 97.66] | 264137.93 [250810.99, 264808.79] | 0 |
| HOST-CON-64-oscore | libcoap | 4 | 0 | 0 | 176.80 [170.70, 179.60] | 919.15 [859.00, 960.00] | 53.92 [40.05, 63.95] | 146.48 [117.19, 156.25] | 92.77 [78.12, 146.48] | 336022.42 [320518.42, 359983.29] | 0 |
| HOST-CON-64-unprotected | coaptic-async | 4 | 0 | 0 | 78.60 [78.40, 83.10] | 652.00 [645.90, 660.50] | 30.77 [29.20, 33.70] | 29.30 [9.77, 107.42] | 19.53 [9.77, 48.83] | 149891.44 [147917.21, 151913.70] | 0 |
| HOST-CON-64-unprotected | libcoap | 4 | 0 | 0 | 78.70 [72.50, 81.00] | 655.80 [639.60, 659.90] | 29.95 [29.40, 30.50] | 48.83 [39.06, 87.89] | 34.18 [19.53, 48.83] | 104848.88 [84671.26, 112310.07] | 0 |

### Unprotected dispatch controls

Four windows per arm and size, rotating order. C handler uses explicit block ranges. The stock path can retain transfer state.

| Bytes | Server | C peer | CPU difference | Cycle difference | Scheduled p99 difference |
| --- | --- | --- | --- | --- | --- |
| 64 | coaptic-mio | libcoap | Unresolved | -6.43% overlap | -0.77% overlap |
| 64 | coaptic-mio | libcoap-handler | Unresolved | -6.94% disjoint | -0.45% overlap |
| 64 | coaptic-async | libcoap | Unresolved | +42.06% disjoint | -1.27% overlap |
| 64 | coaptic-async | libcoap-handler | Unresolved | +41.29% disjoint | -0.94% overlap |
| 4096 | coaptic-mio | libcoap | Unresolved | -5.74% disjoint | -5.62% overlap |
| 4096 | coaptic-mio | libcoap-handler | Unresolved | -7.27% overlap | -4.28% overlap |
| 4096 | coaptic-async | libcoap | Unresolved | +23.73% disjoint | -2.33% overlap |
| 4096 | coaptic-async | libcoap-handler | Unresolved | +21.73% disjoint | -0.93% overlap |


| Bytes | Server | Windows | Late starts | Late finishes | Service p99 us | Scheduled p99 us | Client CPU us/read | Server CPU us/read | Client cycles/read | Server cycles/read |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 64 | coaptic-async | 4 | 1 | 1 | 80.80 [78.20, 85.80] | 651.50 [645.30, 657.40] | 34.18 [9.77, 48.83] | 24.41 [0.00, 48.83] | 205701.70 [202441.74, 207895.34] | 150073.24 [147356.64, 154787.98] |
| 64 | coaptic-mio | 4 | 2 | 2 | 73.40 [70.20, 78.50] | 654.75 [648.60, 665.50] | 58.59 [29.30, 126.95] | 43.95 [19.53, 78.12] | 181681.23 [179158.11, 197110.75] | 98847.56 [97582.12, 101811.30] |
| 64 | libcoap | 4 | 0 | 0 | 79.85 [78.40, 129.60] | 659.85 [652.60, 741.20] | 58.59 [9.77, 78.12] | 29.30 [9.77, 48.83] | 193474.77 [193100.88, 204631.98] | 105641.61 [97984.39, 109515.06] |
| 64 | libcoap-handler | 4 | 1 | 1 | 76.65 [76.30, 80.20] | 657.70 [650.00, 668.20] | 48.83 [29.30, 117.19] | 34.18 [9.77, 68.36] | 194012.29 [185722.66, 197961.17] | 106214.51 [101934.12, 108726.90] |
| 4096 | coaptic-async | 4 | 2 | 2 | 225.60 [216.90, 237.10] | 940.65 [901.20, 996.00] | 170.90 [156.25, 175.78] | 136.72 [107.42, 175.78] | 544038.78 [541722.43, 563544.90] | 464333.43 [449981.08, 503785.86] |
| 4096 | coaptic-mio | 4 | 0 | 1 | 213.80 [208.90, 234.70] | 908.90 [901.90, 984.80] | 161.13 [146.48, 224.61] | 107.42 [68.36, 166.02] | 545390.71 [488148.84, 556233.41] | 353719.00 [291164.10, 366433.09] |
| 4096 | libcoap | 4 | 0 | 0 | 230.40 [219.30, 242.60] | 963.05 [929.70, 997.10] | 185.55 [126.95, 205.08] | 126.95 [68.36, 126.95] | 577365.69 [567713.72, 594236.70] | 375270.22 [368356.00, 394154.35] |
| 4096 | libcoap-handler | 4 | 1 | 3 | 221.80 [217.00, 238.60] | 949.50 [908.20, 1021.50] | 219.73 [195.31, 224.61] | 122.07 [117.19, 146.48] | 595602.76 [569644.71, 601559.03] | 381452.16 [355948.97, 403540.47] |

### Development controls

Separate 32-read runs. The app includes its adapter. Heap is requested storage. The loop future borrows the app. Neither compiler stack peaks nor allocator overhead can be inferred by adding these columns.

| Profile | Security | Mode | Concurrency | Peak pending | Verified | Median us | p95 us | App B | Requested heap B | Borrowing future B |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| small-device | unprotected | coaptic-mio | 1 | 1 | 32 | 33.4 | 43.8 | 12856 | 0 | - |
| small-device | unprotected | coaptic-async | 1 | 1 | 32 | 17.45 | 53.0 | 12880 | 0 | 12592 |
| small-device | oscore | coaptic-mio | 1 | 1 | 32 | 39.4 | 60.4 | 12856 | 0 | - |
| small-device | oscore | coaptic-async | 1 | 1 | 32 | 25.45 | 60.7 | 12880 | 0 | 12592 |
| small-blockwise | unprotected | coaptic-mio | 1 | 1 | 32 | 112.85 | 124.1 | 26584 | 0 | - |
| small-blockwise | unprotected | coaptic-async | 1 | 1 | 32 | 106.2 | 162.7 | 26608 | 0 | 11496 |
| small-blockwise | oscore | coaptic-mio | 1 | 1 | 32 | 138.6 | 190.9 | 26584 | 0 | - |
| small-blockwise | oscore | coaptic-async | 1 | 1 | 32 | 157.25 | 208.2 | 26608 | 0 | 11496 |
| small-observe | unprotected | coaptic-mio | 1 | 1 | 32 | 113.55 | 146.7 | 25936 | 0 | - |
| small-observe | unprotected | coaptic-async | 1 | 1 | 32 | 67.75 | 135.7 | 25960 | 0 | 11496 |
| small-observe | oscore | coaptic-mio | 1 | 1 | 32 | 137.4 | 180.5 | 25936 | 0 | - |
| small-observe | oscore | coaptic-async | 1 | 1 | 32 | 167.05 | 221.2 | 25960 | 0 | 11496 |
| device-fixed | unprotected | coaptic-mio | 2 | 2 | 32 | 85.6 | 151.4 | 54192 | 0 | - |
| device-fixed | unprotected | coaptic-async | 2 | 2 | 32 | 67.25 | 150.9 | 54216 | 0 | 11560 |
| device-fixed | oscore | coaptic-mio | 2 | 2 | 32 | 118.7 | 179.6 | 54192 | 0 | - |
| device-fixed | oscore | coaptic-async | 2 | 2 | 32 | 84.95 | 188.3 | 54216 | 0 | 11560 |
| gateway-fixed | unprotected | coaptic-mio | 2 | 2 | 32 | 106.7 | 198.1 | 92936 | 0 | - |
| gateway-fixed | unprotected | coaptic-async | 2 | 2 | 32 | 134.0 | 249.6 | 92960 | 0 | 11752 |
| gateway-fixed | oscore | coaptic-mio | 2 | 2 | 32 | 162.55 | 274.3 | 92936 | 0 | - |
| gateway-fixed | oscore | coaptic-async | 2 | 2 | 32 | 165.15 | 256.7 | 92960 | 0 | 11752 |
| service-datagram | unprotected | coaptic-mio | 4 | 4 | 32 | 34.1 | 83.0 | 169912 | 0 | - |
| service-datagram | unprotected | coaptic-async | 4 | 4 | 32 | 52.55 | 73.2 | 169936 | 0 | 13552 |
| service-datagram | oscore | coaptic-mio | 4 | 4 | 32 | 61.6 | 66.1 | 169912 | 0 | - |
| service-datagram | oscore | coaptic-async | 4 | 4 | 32 | 73.95 | 98.7 | 169936 | 0 | 13552 |
| service-fixed | unprotected | coaptic-mio | 4 | 4 | 32 | 718.25 | 741.7 | 310696 | 0 | - |
| service-fixed | unprotected | coaptic-async | 4 | 4 | 32 | 1025.25 | 1049.5 | 310720 | 0 | 12136 |
| service-fixed | oscore | coaptic-mio | 4 | 4 | 32 | 939.65 | 949.9 | 310696 | 0 | - |
| service-fixed | oscore | coaptic-async | 4 | 4 | 32 | 696.3 | 860.3 | 310720 | 0 | 12136 |
| service-allocated | unprotected | coaptic-mio | 4 | 4 | 32 | 436.0 | 518.0 | 30712 | 282512 | - |
| service-allocated | unprotected | coaptic-async | 4 | 4 | 32 | 594.4 | 683.8 | 30736 | 282512 | 12136 |
| service-allocated | oscore | coaptic-mio | 4 | 4 | 32 | 895.5 | 923.4 | 30712 | 282512 | - |
| service-allocated | oscore | coaptic-async | 4 | 4 | 32 | 720.25 | 822.5 | 30736 | 282512 | 12136 |

## Empty Observe table experiment

**FAIL** for adopting the shortcut. 64 unprotected cycle improvement not established

Original 09e8357 and experiment 6fa4521. Reuse the original client and libcoap executable. Run 32 independent ACK checks per distinct binary and workload before timing, then rotate ABDC, BCAD, CDBA, DACB. The same 400 Hz workload and 1600 verified reads per window apply. Base and experimental build receipts bind the executable hashes. The checked-out source is the experiment for all windows.

Require strictly lower disjoint server cycles at 64 bytes unprotected, unchanged measured storage and no disjoint increase in server cycles or scheduled p99 for either size or security profile.

Local adoption experiment. Inline sizes exclude runtime, allocator and stack peaks. A concurrent five-server soak ran throughout. CPU time is quantized. Same-binary variation and all individual observations are retained. A failure rejects the optimization for this batch.

Median [min, max] across windows. Positive differences mean higher cost for the first arm. A and D use the exact same original executable, B the experimental executable, C stock libcoap. The original band pools A and D. Differences between D and A show repeat variability.

| Case | Metric | Original | B | C | B vs original | B vs C | D vs A |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 64 unprotected | cycles | 148142.99 [139256.35, 150169.71] | 151181.64 [146086.95, 152591.36] | 108763.77 [106938.50, 110777.74] | +2.05% overlap | +39.00% disjoint | -0.93% overlap |
| 64 unprotected | scheduled_p99_ns | 650450.00 [640900.00, 678900.00] | 664400.00 [648300.00, 679100.00] | 656850.00 [654700.00, 659600.00] | +2.14% overlap | +1.15% overlap | +0.59% overlap |
| 64 unprotected | server_cpu_ns | 34179.69 [9765.62, 48828.12] | 29296.88 [9765.62, 39062.50] | 19531.25 [9765.62, 48828.12] | -14.29% overlap | +50.00% overlap | +16.67% overlap |
| 64 oscore | cycles | 253120.76 [225191.56, 267176.46] | 257780.56 [254073.08, 270560.31] | 378460.91 [344552.60, 403815.24] | +1.84% overlap | -31.89% disjoint | +10.14% disjoint |
| 64 oscore | scheduled_p99_ns | 783100.00 [752600.00, 889200.00] | 806500.00 [767400.00, 906100.00] | 904400.00 [853300.00, 941400.00] | +2.99% overlap | -10.82% overlap | +10.07% overlap |
| 64 oscore | server_cpu_ns | 78125.00 [19531.25, 126953.12] | 73242.19 [39062.50, 97656.25] | 141601.56 [39062.50, 185546.88] | -6.25% overlap | -48.28% overlap | +61.54% overlap |
| 4096 unprotected | cycles | 498767.57 [438879.44, 506781.47] | 492605.60 [463910.88, 507901.35] | 414366.50 [399896.31, 420892.38] | -1.24% overlap | +18.88% disjoint | -2.03% overlap |
| 4096 unprotected | scheduled_p99_ns | 973600.00 [915900.00, 1008100.00] | 962400.00 [960500.00, 974600.00] | 1003650.00 [956700.00, 1035100.00] | -1.15% overlap | -4.11% overlap | +5.98% overlap |
| 4096 unprotected | server_cpu_ns | 151367.19 [87890.62, 224609.38] | 112304.69 [107421.88, 156250.00] | 102539.06 [29296.88, 156250.00] | -25.81% overlap | +9.52% overlap | +27.59% overlap |
| 4096 oscore | cycles | 894079.83 [785434.85, 951981.30] | 920751.56 [880193.49, 955127.36] | 1464512.92 [1230134.66, 1496004.46] | +2.98% overlap | -37.13% disjoint | +1.19% overlap |
| 4096 oscore | scheduled_p99_ns | 1123300.00 [1092000.00, 1172400.00] | 1108900.00 [1101200.00, 1120800.00] | 1127100.00 [1111400.00, 1150500.00] | -1.28% overlap | -1.61% overlap | +2.08% overlap |
| 4096 oscore | server_cpu_ns | 273437.50 [205078.12, 322265.62] | 258789.06 [146484.38, 273437.50] | 415039.06 [371093.75, 478515.62] | -5.36% overlap | -37.65% disjoint | -3.57% overlap |


| Bytes | Security | Arm | Verified | Late finishes | Service p99 ns | Client CPU ns/read | Client cycles/read | Useful reads/s |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 64 | unprotected | A | 6400 | 0 | 80450.00 [76600.00, 81900.00] | 39062.50 [39062.50, 58593.75] | 199555.35 [198279.08, 205488.56] | 400.19 [400.19, 400.20] |
| 64 | unprotected | B | 6400 | 0 | 79800.00 [77600.00, 94500.00] | 63476.56 [19531.25, 68359.38] | 204801.34 [202197.15, 206469.04] | 400.21 [400.19, 400.24] |
| 64 | unprotected | C | 6400 | 2 | 76850.00 [75800.00, 78300.00] | 24414.06 [19531.25, 87890.62] | 195548.56 [192481.23, 199002.21] | 400.22 [400.19, 400.23] |
| 64 | unprotected | D | 6400 | 0 | 78650.00 [76900.00, 79400.00] | 48828.12 [19531.25, 68359.38] | 202228.49 [199709.84, 204306.21] | 400.21 [400.19, 400.24] |
| 64 | oscore | A | 6400 | 0 | 119900.00 [115500.00, 124300.00] | 73242.19 [29296.88, 87890.62] | 301891.53 [294893.05, 305874.62] | 400.22 [400.18, 400.23] |
| 64 | oscore | B | 6400 | 2 | 120750.00 [117600.00, 178700.00] | 83007.81 [29296.88, 87890.62] | 313794.08 [311419.60, 318020.28] | 400.21 [400.20, 400.22] |
| 64 | oscore | C | 6400 | 0 | 173650.00 [169500.00, 179000.00] | 156250.00 [78125.00, 205078.12] | 488726.41 [461060.83, 511484.10] | 400.21 [400.20, 400.21] |
| 64 | oscore | D | 6400 | 1 | 122000.00 [116500.00, 344200.00] | 97656.25 [78125.00, 126953.12] | 313412.42 [311277.65, 316232.09] | 400.21 [400.20, 400.24] |
| 4096 | unprotected | A | 6400 | 0 | 220350.00 [204700.00, 226900.00] | 136718.75 [136718.75, 195312.50] | 562762.58 [537042.54, 566208.38] | 400.18 [400.17, 400.23] |
| 4096 | unprotected | B | 6400 | 0 | 217450.00 [213300.00, 262800.00] | 126953.12 [107421.88, 166015.62] | 563326.66 [537081.00, 573371.32] | 400.19 [400.17, 400.20] |
| 4096 | unprotected | C | 6400 | 0 | 233350.00 [225600.00, 250400.00] | 151367.19 [78125.00, 205078.12] | 617472.30 [612041.22, 620636.85] | 400.20 [400.17, 400.21] |
| 4096 | unprotected | D | 6400 | 2 | 232750.00 [217100.00, 244300.00] | 195312.50 [126953.12, 244140.62] | 557100.62 [545456.47, 569506.80] | 400.19 [400.17, 400.23] |
| 4096 | oscore | A | 6400 | 0 | 361950.00 [345300.00, 392500.00] | 288085.94 [234375.00, 341796.88] | 962928.66 [922032.19, 1000869.26] | 400.18 [400.18, 400.20] |
| 4096 | oscore | B | 6400 | 0 | 354550.00 [340400.00, 383800.00] | 263671.88 [185546.88, 273437.50] | 982028.27 [946812.88, 1012255.86] | 400.18 [400.15, 400.19] |
| 4096 | oscore | C | 6400 | 0 | 582100.00 [570100.00, 611200.00] | 512695.31 [458984.38, 537109.38] | 1770680.90 [1508888.98, 1794611.38] | 400.19 [400.18, 400.20] |
| 4096 | oscore | D | 6400 | 1 | 364350.00 [345400.00, 386300.00] | 312500.00 [234375.00, 341796.88] | 972522.82 [879108.04, 1002734.59] | 400.18 [400.14, 400.18] |

## Reverse protected writes and recovery

Runner `8a99c0ef2600e4180d3879461b2b2ef1658a575e`. IPv4 loopback, volatile public C.1 fixture, CON. Coaptic client, unpatched libcoap OSCORE server. One server process, fresh clients.

Full token and request binding, authenticated POST and compact GET of counter. Alter one authentication tag on the fifth POST. Require no increment and fresh success.

Token correlation is separate from OSCORE authentication. No reboot or throughput claim.

[RFC 8974, section 2.1](https://www.rfc-editor.org/rfc/rfc8974.html#section-2.1), [RFC 8974, section 2.2.2](https://www.rfc-editor.org/rfc/rfc8974.html#section-2.2.2), [RFC 8613, section 8.2](https://www.rfc-editor.org/rfc/rfc8613.html#section-8.2), [RFC 8613, section 8.4](https://www.rfc-editor.org/rfc/rfc8613.html#section-8.4)

See `reverse_tokens.cases` for the authenticated Echo retry, separate replies, tag change and independent counter reads. The authenticated counter read establishes the observed effect after the unprotected 4.00.

| Token B | Initial sequence | Echo retries | Write | Reply | Counter | Grade |
| --- | --- | --- | --- | --- | --- | --- |
| 9 | 0 | 1 | intact | 2.04 protected | 1 | PASS |
| 12 | 100 | 0 | intact | 2.04 protected | 2 | PASS |
| 13 | 200 | 0 | intact | 2.04 protected | 3 | PASS |
| 32 | 300 | 0 | intact | 2.04 protected | 4 | PASS |
| 32 | 400 | 0 | tag changed | 4.00 unprotected, timeout | 4 | PASS |
| 32 | 500 | 0 | intact | 2.04 protected | 5 | PASS |

## Candidate R-SERVER-1800

Core `09e83572a908938a4053e76baca90761962c8c9f`, runner `51d74b30f9d97229b51622523e9fd1c60c2ab935`. Five long-lived Windows loopback servers. One abandoned Block2 per 30 s interval, 26 useful reads per server including two recovery reads. Debug Rust adapters. Concurrent local validation activity. No CPU ranking or persistence claim. See `candidate_soak.plan.policy` for thresholds and `candidate_soak.epochs` for packet and process observations. The previous run at 75af47b stopped at 43 intervals during a restart. Its observations remain PARTIAL in `candidate_soak.interrupted` and contribute no samples to the complete run.

20 steady reads/singletons 1 Hz, four back-to-back downloads at +20 s, abandon a new download after block zero at +21 s, close client socket, download at +28 s then control at +29 s on replacement socket. Rotate first server by epoch plus slot modulo five.

All useful reads and abandoned first blocks verified, no server exits, last 10 epochs steady p95 within 5 ms of first 10. At least 6 s quiet before recovery. Private growth above first end sample <=8 MiB at every sample. Service <=100 ms, dispatch slip <=1 s. No compensation across servers.

| Server | Status | Verified | Abandoned | Recovered | Late | Slow | Short gaps | Failures | Private growth B | Peak RSS B | Block p95 ns | First p95 ns | Last p95 ns | Drift ns | Max ns | Process CPU s |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| coaptic | PASS | 1560 | 60 | 120 | 0 | 0 | 0 | 0 | 0 | 5980160 | 1615000 | 254000 | 261400 | 7400 | 1979500 | 0.234375 |
| coap-rs | PASS | 1560 | 60 | 120 | 0 | 0 | 0 | 0 | 0 | 6758400 | 2633500 | 369500 | 372000 | 2500 | 3070400 | 0.6875 |
| go-coap | PASS | 1560 | 60 | 120 | 0 | 0 | 0 | 0 | 5042176 | 51732480 | 1842400 | 261400 | 273000 | 11600 | 2132800 | 0.375 |
| libcoap | PASS | 1560 | 60 | 120 | 0 | 0 | 0 | 0 | 0 | 5533696 | 1192500 | 191000 | 188700 | -2300 | 1507500 | 0.046875 |
| aiocoap | PASS | 1560 | 60 | 120 | 0 | 0 | 0 | 0 | 6418432 | 36151296 | 5007700 | 546300 | 541600 | -4700 | 14037500 | 1.140625 |

## Current candidate common UDP run

Suite e074b504b86b, Coaptic 09e83572a908. 10 FAIL, 13 NOT APPLICABLE, 776 NOT TESTED, 227 PASS.

All case, role and pair verdicts match the discovery run cell by cell. The required subset table also applies to this repeat. Rust adapters rebuilt. C and Go executable digests match the build receipts in discovery_run. Strict exit 1 preserves ten failed Go client Block2 follow-ups. See `candidate_common.results` for independent observations and reasons. Earlier process, physical and soak results retain their own revisions.

## Required UDP endpoint subset

Suite **PARTIAL**. Coaptic qualification **NOT TESTED**. Reference catalog run `4d5703754612` against `5da2509db031`. These counts cover coaptic, libcoap, go-coap, coap-rs, aiocoap. Each directed pair row requires both directions for each distinct pair. No exclusions were applied to these endpoints. Unresolved conditional requirements stay open. All ten failures were go-coap client requests with M set on Block2 (RFC 7959 sections 2.2 and 2.3). The relay never forwarded the offending request. Five cases stopped before the planned loss, leaving recovery unmeasured. No server failure follows.

This inventory was derived after the run. It does not establish a preregistered release plan. See `discovery_run.results` for the underlying verdicts and reasons. The broader historical tables below also include the codec and additional candidates. Separate process and device observations do not fill these cells. LAN, physical-to-cloud, timing, memory and soak qualification remain open.

| case | role | required | PASS | FAIL | PARTIAL | NOT TESTED | NOT IMPLEMENTED | BLOCKED |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| P-GET | client | 5 | 5 | 0 | 0 | 0 | 0 | 0 |
| P-GET | server | 5 | 5 | 0 | 0 | 0 | 0 | 0 |
| P-MISSING | client | 5 | 5 | 0 | 0 | 0 | 0 | 0 |
| P-MISSING | server | 5 | 5 | 0 | 0 | 0 | 0 | 0 |
| P-PATH | client | 5 | 5 | 0 | 0 | 0 | 0 | 0 |
| P-PATH | server | 5 | 5 | 0 | 0 | 0 | 0 | 0 |
| P-NON | server | 5 | 5 | 0 | 0 | 0 | 0 | 0 |
| P-SEPARATE | client | 5 | 5 | 0 | 0 | 0 | 0 | 0 |
| R-FIRST-LOSS | client | 5 | 5 | 0 | 0 | 0 | 0 | 0 |
| R-DUPLICATE | server | 5 | 5 | 0 | 0 | 0 | 0 | 0 |
| I-GET | pair | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| I-MISSING | pair | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| I-PATH | pair | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| I-FIRST-LOSS | pair | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| I-BLOCK2 | pair | 20 | 16 | 4 | 0 | 0 | 0 | 0 |
| I-BLOCK2-LOSS | pair | 20 | 16 | 4 | 0 | 0 | 0 | 0 |
| P-DISCOVERY | server | 5 | 5 | 0 | 0 | 0 | 0 | 0 |
| P-OBSERVE | client | 5 | 0 | 0 | 0 | 5 | 0 | 0 |
| P-OBSERVE | server | 5 | 0 | 0 | 0 | 5 | 0 | 0 |
| P-BLOCK1 | client | 5 | 0 | 0 | 0 | 5 | 0 | 0 |
| P-BLOCK1 | server | 5 | 0 | 0 | 0 | 5 | 0 | 0 |
| P-BLOCK2 | client | 5 | 4 | 1 | 0 | 0 | 0 | 0 |
| P-BLOCK2 | server | 5 | 5 | 0 | 0 | 0 | 0 | 0 |
| P-EXT-TOKEN | client | 5 | 0 | 0 | 0 | 5 | 0 | 0 |
| P-EXT-TOKEN | server | 5 | 0 | 0 | 0 | 5 | 0 | 0 |
| P-REQUEST-TAG | client | 5 | 0 | 0 | 0 | 5 | 0 | 0 |
| P-REQUEST-TAG | server | 5 | 0 | 0 | 0 | 5 | 0 | 0 |
| P-QBLOCK | client | 5 | 0 | 0 | 0 | 5 | 0 | 0 |
| P-QBLOCK | server | 5 | 0 | 0 | 0 | 5 | 0 | 0 |
| S-OSCORE-KAT | client | 5 | 2 | 0 | 0 | 3 | 0 | 0 |
| S-OSCORE-KAT | server | 5 | 2 | 0 | 0 | 3 | 0 | 0 |
| S-OSCORE-INTEROP | pair | 20 | 0 | 0 | 0 | 20 | 0 | 0 |
| S-EDHOC | pair | 20 | 0 | 0 | 0 | 20 | 0 | 0 |
| S-EDHOC-COAP | pair | 20 | 0 | 0 | 0 | 20 | 0 | 0 |
| S-EDHOC-COMBINED | pair | 20 | 0 | 0 | 0 | 20 | 0 | 0 |
| S-PERSISTENCE | client | 5 | 0 | 0 | 0 | 5 | 0 | 0 |
| S-PERSISTENCE | server | 5 | 0 | 0 | 0 | 5 | 0 | 0 |
| R-CAPACITY | client | 5 | 0 | 0 | 0 | 5 | 0 | 0 |
| R-CAPACITY | server | 5 | 0 | 0 | 0 | 5 | 0 | 0 |
| R-BLOCK2-LOSS | client | 5 | 4 | 1 | 0 | 0 | 0 | 0 |
| R-INTERRUPTION | client | 5 | 0 | 0 | 0 | 5 | 0 | 0 |
| R-INTERRUPTION | server | 5 | 0 | 0 | 0 | 5 | 0 | 0 |
| R-SOAK | client | 5 | 0 | 0 | 0 | 5 | 0 | 0 |
| R-SOAK | server | 5 | 0 | 0 | 0 | 5 | 0 | 0 |
| Total | all | 370 | 184 | 10 | 0 | 176 | 0 | 0 |

## Protocol outcomes against the common reference

### Client

| Case | Coaptic | coap-lite | aiocoap | coap-rs | plgd/go-coap | libcoap | Eclipse Californium | RIOT gcoap | Zephyr CoAP |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| P-GET | PASS | PASS | PASS | PASS | PASS | PASS | NOT TESTED | NOT TESTED | NOT TESTED |
| P-MISSING | PASS | PASS | PASS | PASS | PASS | PASS | NOT TESTED | NOT TESTED | NOT TESTED |
| P-PATH | PASS | PASS | PASS | PASS | PASS | PASS | NOT TESTED | NOT TESTED | NOT TESTED |
| P-SEPARATE | PASS | NOT APPLICABLE | PASS | PASS | PASS | PASS | NOT TESTED | NOT TESTED | NOT TESTED |
| P-OBSERVE | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED |
| P-BLOCK1 | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED |
| P-BLOCK2 | PASS | NOT TESTED | PASS | PASS | FAIL | PASS | NOT TESTED | NOT TESTED | NOT TESTED |
| P-EXT-TOKEN | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED |
| P-REQUEST-TAG | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED |
| P-QBLOCK | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED |


### Server

| Case | Coaptic | coap-lite | aiocoap | coap-rs | plgd/go-coap | libcoap | Eclipse Californium | RIOT gcoap | Zephyr CoAP |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| P-GET | PASS | PASS | PASS | PASS | PASS | PASS | NOT TESTED | NOT TESTED | NOT TESTED |
| P-MISSING | PASS | PASS | PASS | PASS | PASS | PASS | NOT TESTED | NOT TESTED | NOT TESTED |
| P-PATH | PASS | PASS | PASS | PASS | PASS | PASS | NOT TESTED | NOT TESTED | NOT TESTED |
| P-NON | PASS | PASS | PASS | PASS | PASS | PASS | NOT TESTED | NOT TESTED | NOT TESTED |
| P-DISCOVERY | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED |
| P-OBSERVE | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED |
| P-BLOCK1 | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED |
| P-BLOCK2 | PASS | NOT TESTED | PASS | PASS | PASS | PASS | NOT TESTED | NOT TESTED | NOT TESTED |
| P-EXT-TOKEN | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED |
| P-REQUEST-TAG | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED |
| P-QBLOCK | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED |

## Reliability outcomes against the common reference

### Client

| Case | Coaptic | coap-lite | aiocoap | coap-rs | plgd/go-coap | libcoap | Eclipse Californium | RIOT gcoap | Zephyr CoAP |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| R-FIRST-LOSS | PASS | NOT APPLICABLE | PASS | PASS | PASS | PASS | NOT TESTED | NOT TESTED | NOT TESTED |
| R-CAPACITY | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED |
| R-BLOCK2-LOSS | PASS | NOT TESTED | PASS | PASS | FAIL | PASS | NOT TESTED | NOT TESTED | NOT TESTED |
| R-INTERRUPTION | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED |
| R-SOAK | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED |


### Server

| Case | Coaptic | coap-lite | aiocoap | coap-rs | plgd/go-coap | libcoap | Eclipse Californium | RIOT gcoap | Zephyr CoAP |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| R-DUPLICATE | PASS | PASS | PASS | PASS | PASS | PASS | NOT TESTED | NOT TESTED | NOT TESTED |
| R-CAPACITY | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED |
| R-INTERRUPTION | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED |
| R-SOAK | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED |

## Security outcomes against the common reference

### Client

| Case | Coaptic | coap-lite | aiocoap | coap-rs | plgd/go-coap | libcoap | Eclipse Californium | RIOT gcoap | Zephyr CoAP |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| S-OSCORE-KAT | PASS | NOT APPLICABLE | PASS | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED |
| S-PERSISTENCE | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED |


### Server

| Case | Coaptic | coap-lite | aiocoap | coap-rs | plgd/go-coap | libcoap | Eclipse Californium | RIOT gcoap | Zephyr CoAP |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| S-OSCORE-KAT | PASS | NOT APPLICABLE | PASS | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED |
| S-PERSISTENCE | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED |

## Directed interoperability

### I-GET — Client receives 2.05 with the same exact fixture bytes from each other implementation.

| Client ↓ / Server → | Coaptic | coap-lite | aiocoap | coap-rs | plgd/go-coap | libcoap | Eclipse Californium | RIOT gcoap | Zephyr CoAP |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Coaptic | — | PASS | PASS | PASS | PASS | PASS | NOT TESTED | NOT TESTED | NOT TESTED |
| coap-lite | PASS | — | PASS | PASS | PASS | PASS | NOT TESTED | NOT TESTED | NOT TESTED |
| aiocoap | PASS | PASS | — | PASS | PASS | PASS | NOT TESTED | NOT TESTED | NOT TESTED |
| coap-rs | PASS | PASS | PASS | — | PASS | PASS | NOT TESTED | NOT TESTED | NOT TESTED |
| plgd/go-coap | PASS | PASS | PASS | PASS | — | PASS | NOT TESTED | NOT TESTED | NOT TESTED |
| libcoap | PASS | PASS | PASS | PASS | PASS | — | NOT TESTED | NOT TESTED | NOT TESTED |
| Eclipse Californium | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | — | NOT TESTED | NOT TESTED |
| RIOT gcoap | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | — | NOT TESTED |
| Zephyr CoAP | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | — |


### I-MISSING — Client receives 4.04 from each other implementation. A diagnostic payload is allowed.

| Client ↓ / Server → | Coaptic | coap-lite | aiocoap | coap-rs | plgd/go-coap | libcoap | Eclipse Californium | RIOT gcoap | Zephyr CoAP |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Coaptic | — | PASS | PASS | PASS | PASS | PASS | NOT TESTED | NOT TESTED | NOT TESTED |
| coap-lite | PASS | — | PASS | PASS | PASS | PASS | NOT TESTED | NOT TESTED | NOT TESTED |
| aiocoap | PASS | PASS | — | PASS | PASS | PASS | NOT TESTED | NOT TESTED | NOT TESTED |
| coap-rs | PASS | PASS | PASS | — | PASS | PASS | NOT TESTED | NOT TESTED | NOT TESTED |
| plgd/go-coap | PASS | PASS | PASS | PASS | — | PASS | NOT TESTED | NOT TESTED | NOT TESTED |
| libcoap | PASS | PASS | PASS | PASS | PASS | — | NOT TESTED | NOT TESTED | NOT TESTED |
| Eclipse Californium | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | — | NOT TESTED | NOT TESTED |
| RIOT gcoap | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | — | NOT TESTED |
| Zephyr CoAP | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | — |


### I-PATH — The two-segment request reaches the right resource on each other implementation.

| Client ↓ / Server → | Coaptic | coap-lite | aiocoap | coap-rs | plgd/go-coap | libcoap | Eclipse Californium | RIOT gcoap | Zephyr CoAP |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Coaptic | — | PASS | PASS | PASS | PASS | PASS | NOT TESTED | NOT TESTED | NOT TESTED |
| coap-lite | PASS | — | PASS | PASS | PASS | PASS | NOT TESTED | NOT TESTED | NOT TESTED |
| aiocoap | PASS | PASS | — | PASS | PASS | PASS | NOT TESTED | NOT TESTED | NOT TESTED |
| coap-rs | PASS | PASS | PASS | — | PASS | PASS | NOT TESTED | NOT TESTED | NOT TESTED |
| plgd/go-coap | PASS | PASS | PASS | PASS | — | PASS | NOT TESTED | NOT TESTED | NOT TESTED |
| libcoap | PASS | PASS | PASS | PASS | PASS | — | NOT TESTED | NOT TESTED | NOT TESTED |
| Eclipse Californium | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | — | NOT TESTED | NOT TESTED |
| RIOT gcoap | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | — | NOT TESTED |
| Zephyr CoAP | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | — |


### I-FIRST-LOSS — Drop the first CON at the relay. The peer accepts the same request after one to six seconds and the original client receives the expected response.

| Client ↓ / Server → | Coaptic | coap-lite | aiocoap | coap-rs | plgd/go-coap | libcoap | Eclipse Californium | RIOT gcoap | Zephyr CoAP |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Coaptic | — | PASS | PASS | PASS | PASS | PASS | NOT TESTED | NOT TESTED | NOT TESTED |
| coap-lite | NOT APPLICABLE | — | NOT APPLICABLE | NOT APPLICABLE | NOT APPLICABLE | NOT APPLICABLE | NOT APPLICABLE | NOT APPLICABLE | NOT APPLICABLE |
| aiocoap | PASS | PASS | — | PASS | PASS | PASS | NOT TESTED | NOT TESTED | NOT TESTED |
| coap-rs | PASS | PASS | PASS | — | PASS | PASS | NOT TESTED | NOT TESTED | NOT TESTED |
| plgd/go-coap | PASS | PASS | PASS | PASS | — | PASS | NOT TESTED | NOT TESTED | NOT TESTED |
| libcoap | PASS | PASS | PASS | PASS | PASS | — | NOT TESTED | NOT TESTED | NOT TESTED |
| Eclipse Californium | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | — | NOT TESTED | NOT TESTED |
| RIOT gcoap | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | — | NOT TESTED |
| Zephyr CoAP | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | — |


### I-BLOCK2 — Verify the negotiated size, exact on-wire assembly and exact final client body in a directed transfer of the 1024-byte fixture.

| Client ↓ / Server → | Coaptic | coap-lite | aiocoap | coap-rs | plgd/go-coap | libcoap | Eclipse Californium | RIOT gcoap | Zephyr CoAP |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Coaptic | — | NOT TESTED | PASS | PASS | PASS | PASS | NOT TESTED | NOT TESTED | NOT TESTED |
| coap-lite | NOT TESTED | — | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED |
| aiocoap | PASS | NOT TESTED | — | PASS | PASS | PASS | NOT TESTED | NOT TESTED | NOT TESTED |
| coap-rs | PASS | NOT TESTED | PASS | — | PASS | PASS | NOT TESTED | NOT TESTED | NOT TESTED |
| plgd/go-coap | FAIL | NOT TESTED | FAIL | FAIL | — | FAIL | NOT TESTED | NOT TESTED | NOT TESTED |
| libcoap | PASS | NOT TESTED | PASS | PASS | PASS | — | NOT TESTED | NOT TESTED | NOT TESTED |
| Eclipse Californium | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | — | NOT TESTED | NOT TESTED |
| RIOT gcoap | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | — | NOT TESTED |
| Zephyr CoAP | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | — |


### I-BLOCK2-LOSS — Relay discards the second CON GET. Require identical bytes and client endpoint after one to six seconds, consistent representation and exact assembled result.

| Client ↓ / Server → | Coaptic | coap-lite | aiocoap | coap-rs | plgd/go-coap | libcoap | Eclipse Californium | RIOT gcoap | Zephyr CoAP |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Coaptic | — | NOT TESTED | PASS | PASS | PASS | PASS | NOT TESTED | NOT TESTED | NOT TESTED |
| coap-lite | NOT TESTED | — | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED |
| aiocoap | PASS | NOT TESTED | — | PASS | PASS | PASS | NOT TESTED | NOT TESTED | NOT TESTED |
| coap-rs | PASS | NOT TESTED | PASS | — | PASS | PASS | NOT TESTED | NOT TESTED | NOT TESTED |
| plgd/go-coap | FAIL | NOT TESTED | FAIL | FAIL | — | FAIL | NOT TESTED | NOT TESTED | NOT TESTED |
| libcoap | PASS | NOT TESTED | PASS | PASS | PASS | — | NOT TESTED | NOT TESTED | NOT TESTED |
| Eclipse Californium | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | — | NOT TESTED | NOT TESTED |
| RIOT gcoap | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | — | NOT TESTED |
| Zephyr CoAP | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED | — |

Planned pair campaigns are **NOT TESTED** for every distinct pair. S-OSCORE-INTEROP, S-EDHOC, S-EDHOC-COAP, S-EDHOC-COMBINED.

## Failures and applicability

| Case | Endpoint | Outcome | Observation |
| --- | --- | --- | --- |
| P-SEPARATE (coap-lite client) | 10 cell(s). See JSON for all affected endpoints. | NOT APPLICABLE | The bundled codec adapter does not implement an exchange engine. |
| I-BLOCK2 (plgd/go-coap → Coaptic) | 10 cell(s). See JSON for all affected endpoints. | FAIL | Block2 request must clear M |
| S-OSCORE-KAT (coap-lite client) | 2 cell(s). See JSON for all affected endpoints. | NOT APPLICABLE | The selected coap-lite codec profile excludes OSCORE. |

## Measured evidence
Indices refer to the zero-based results array in [results.json](results.json).

| Index | Case | Endpoint | Verdict | Datagrams | Observation |
| --- | --- | --- | --- | --- | --- |
| 0 | P-GET | coaptic client | PASS | 2 | Observed the declared acceptance criteria. |
| 1 | P-GET | coap-lite client | PASS | 2 | Observed the declared acceptance criteria. |
| 2 | P-GET | aiocoap client | PASS | 2 | Observed the declared acceptance criteria. |
| 3 | P-GET | coap-rs client | PASS | 2 | Observed the declared acceptance criteria. |
| 4 | P-GET | go-coap client | PASS | 2 | Observed the declared acceptance criteria. |
| 5 | P-GET | libcoap client | PASS | 2 | Observed the declared acceptance criteria. |
| 9 | P-GET | coaptic server | PASS | 2 | Observed the declared acceptance criteria. |
| 10 | P-GET | coap-lite server | PASS | 2 | Observed the declared acceptance criteria. |
| 11 | P-GET | aiocoap server | PASS | 2 | Observed the declared acceptance criteria. |
| 12 | P-GET | coap-rs server | PASS | 2 | Observed the declared acceptance criteria. |
| 13 | P-GET | go-coap server | PASS | 2 | Observed the declared acceptance criteria. |
| 14 | P-GET | libcoap server | PASS | 2 | Observed the declared acceptance criteria. |
| 18 | P-MISSING | coaptic client | PASS | 2 | Observed the declared acceptance criteria. |
| 19 | P-MISSING | coap-lite client | PASS | 2 | Observed the declared acceptance criteria. |
| 20 | P-MISSING | aiocoap client | PASS | 2 | Observed the declared acceptance criteria. |
| 21 | P-MISSING | coap-rs client | PASS | 2 | Observed the declared acceptance criteria. |
| 22 | P-MISSING | go-coap client | PASS | 2 | Observed the declared acceptance criteria. |
| 23 | P-MISSING | libcoap client | PASS | 2 | Observed the declared acceptance criteria. |
| 27 | P-MISSING | coaptic server | PASS | 2 | Observed the declared acceptance criteria. |
| 28 | P-MISSING | coap-lite server | PASS | 2 | Observed the declared acceptance criteria. |
| 29 | P-MISSING | aiocoap server | PASS | 2 | Observed the declared acceptance criteria. |
| 30 | P-MISSING | coap-rs server | PASS | 2 | Observed the declared acceptance criteria. |
| 31 | P-MISSING | go-coap server | PASS | 2 | Observed the declared acceptance criteria. |
| 32 | P-MISSING | libcoap server | PASS | 2 | Observed the declared acceptance criteria. |
| 36 | P-PATH | coaptic client | PASS | 2 | Observed the declared acceptance criteria. |
| 37 | P-PATH | coap-lite client | PASS | 2 | Observed the declared acceptance criteria. |
| 38 | P-PATH | aiocoap client | PASS | 2 | Observed the declared acceptance criteria. |
| 39 | P-PATH | coap-rs client | PASS | 2 | Observed the declared acceptance criteria. |
| 40 | P-PATH | go-coap client | PASS | 2 | Observed the declared acceptance criteria. |
| 41 | P-PATH | libcoap client | PASS | 2 | Observed the declared acceptance criteria. |
| 45 | P-PATH | coaptic server | PASS | 2 | Observed the declared acceptance criteria. |
| 46 | P-PATH | coap-lite server | PASS | 2 | Observed the declared acceptance criteria. |
| 47 | P-PATH | aiocoap server | PASS | 2 | Observed the declared acceptance criteria. |
| 48 | P-PATH | coap-rs server | PASS | 2 | Observed the declared acceptance criteria. |
| 49 | P-PATH | go-coap server | PASS | 2 | Observed the declared acceptance criteria. |
| 50 | P-PATH | libcoap server | PASS | 2 | Observed the declared acceptance criteria. |
| 54 | P-NON | coaptic server | PASS | 2 | Observed the declared acceptance criteria. |
| 55 | P-NON | coap-lite server | PASS | 2 | Observed the declared acceptance criteria. |
| 56 | P-NON | aiocoap server | PASS | 2 | Observed the declared acceptance criteria. |
| 57 | P-NON | coap-rs server | PASS | 2 | Observed the declared acceptance criteria. |
| 58 | P-NON | go-coap server | PASS | 3 | Observed the declared acceptance criteria. |
| 59 | P-NON | libcoap server | PASS | 2 | Observed the declared acceptance criteria. |
| 63 | P-SEPARATE | coaptic client | PASS | 4 | Observed the declared acceptance criteria. |
| 65 | P-SEPARATE | aiocoap client | PASS | 4 | Observed the declared acceptance criteria. |
| 66 | P-SEPARATE | coap-rs client | PASS | 4 | Observed the declared acceptance criteria. |
| 67 | P-SEPARATE | go-coap client | PASS | 4 | Observed the declared acceptance criteria. |
| 68 | P-SEPARATE | libcoap client | PASS | 4 | Observed the declared acceptance criteria. |
| 72 | R-FIRST-LOSS | coaptic client | PASS | 3 | Observed the declared acceptance criteria. |
| 74 | R-FIRST-LOSS | aiocoap client | PASS | 3 | Observed the declared acceptance criteria. |
| 75 | R-FIRST-LOSS | coap-rs client | PASS | 3 | Observed the declared acceptance criteria. |
| 76 | R-FIRST-LOSS | go-coap client | PASS | 3 | Observed the declared acceptance criteria. |
| 77 | R-FIRST-LOSS | libcoap client | PASS | 3 | Observed the declared acceptance criteria. |
| 81 | R-DUPLICATE | coaptic server | PASS | 4 | Observed the declared acceptance criteria. |
| 82 | R-DUPLICATE | coap-lite server | PASS | 4 | Observed the declared acceptance criteria. |
| 83 | R-DUPLICATE | aiocoap server | PASS | 4 | Observed the declared acceptance criteria. |
| 84 | R-DUPLICATE | coap-rs server | PASS | 4 | Observed the declared acceptance criteria. |
| 85 | R-DUPLICATE | go-coap server | PASS | 4 | Observed the declared acceptance criteria. |
| 86 | R-DUPLICATE | libcoap server | PASS | 4 | Observed the declared acceptance criteria. |
| 90 | I-GET | coaptic -> coap-lite | PASS | 4 | Observed the declared acceptance criteria. |
| 91 | I-GET | coaptic -> aiocoap | PASS | 4 | Observed the declared acceptance criteria. |
| 92 | I-GET | coaptic -> coap-rs | PASS | 4 | Observed the declared acceptance criteria. |
| 93 | I-GET | coaptic -> go-coap | PASS | 4 | Observed the declared acceptance criteria. |
| 94 | I-GET | coaptic -> libcoap | PASS | 4 | Observed the declared acceptance criteria. |
| 98 | I-GET | coap-lite -> coaptic | PASS | 4 | Observed the declared acceptance criteria. |
| 99 | I-GET | coap-lite -> aiocoap | PASS | 4 | Observed the declared acceptance criteria. |
| 100 | I-GET | coap-lite -> coap-rs | PASS | 4 | Observed the declared acceptance criteria. |
| 101 | I-GET | coap-lite -> go-coap | PASS | 4 | Observed the declared acceptance criteria. |
| 102 | I-GET | coap-lite -> libcoap | PASS | 4 | Observed the declared acceptance criteria. |
| 106 | I-GET | aiocoap -> coaptic | PASS | 4 | Observed the declared acceptance criteria. |
| 107 | I-GET | aiocoap -> coap-lite | PASS | 4 | Observed the declared acceptance criteria. |
| 108 | I-GET | aiocoap -> coap-rs | PASS | 4 | Observed the declared acceptance criteria. |
| 109 | I-GET | aiocoap -> go-coap | PASS | 4 | Observed the declared acceptance criteria. |
| 110 | I-GET | aiocoap -> libcoap | PASS | 4 | Observed the declared acceptance criteria. |
| 114 | I-GET | coap-rs -> coaptic | PASS | 4 | Observed the declared acceptance criteria. |
| 115 | I-GET | coap-rs -> coap-lite | PASS | 4 | Observed the declared acceptance criteria. |
| 116 | I-GET | coap-rs -> aiocoap | PASS | 4 | Observed the declared acceptance criteria. |
| 117 | I-GET | coap-rs -> go-coap | PASS | 4 | Observed the declared acceptance criteria. |
| 118 | I-GET | coap-rs -> libcoap | PASS | 4 | Observed the declared acceptance criteria. |
| 122 | I-GET | go-coap -> coaptic | PASS | 4 | Observed the declared acceptance criteria. |
| 123 | I-GET | go-coap -> coap-lite | PASS | 4 | Observed the declared acceptance criteria. |
| 124 | I-GET | go-coap -> aiocoap | PASS | 4 | Observed the declared acceptance criteria. |
| 125 | I-GET | go-coap -> coap-rs | PASS | 4 | Observed the declared acceptance criteria. |
| 126 | I-GET | go-coap -> libcoap | PASS | 4 | Observed the declared acceptance criteria. |
| 130 | I-GET | libcoap -> coaptic | PASS | 4 | Observed the declared acceptance criteria. |
| 131 | I-GET | libcoap -> coap-lite | PASS | 4 | Observed the declared acceptance criteria. |
| 132 | I-GET | libcoap -> aiocoap | PASS | 4 | Observed the declared acceptance criteria. |
| 133 | I-GET | libcoap -> coap-rs | PASS | 4 | Observed the declared acceptance criteria. |
| 134 | I-GET | libcoap -> go-coap | PASS | 4 | Observed the declared acceptance criteria. |
| 162 | I-MISSING | coaptic -> coap-lite | PASS | 4 | Observed the declared acceptance criteria. |
| 163 | I-MISSING | coaptic -> aiocoap | PASS | 4 | Observed the declared acceptance criteria. |
| 164 | I-MISSING | coaptic -> coap-rs | PASS | 4 | Observed the declared acceptance criteria. |
| 165 | I-MISSING | coaptic -> go-coap | PASS | 4 | Observed the declared acceptance criteria. |
| 166 | I-MISSING | coaptic -> libcoap | PASS | 4 | Observed the declared acceptance criteria. |
| 170 | I-MISSING | coap-lite -> coaptic | PASS | 4 | Observed the declared acceptance criteria. |
| 171 | I-MISSING | coap-lite -> aiocoap | PASS | 4 | Observed the declared acceptance criteria. |
| 172 | I-MISSING | coap-lite -> coap-rs | PASS | 4 | Observed the declared acceptance criteria. |
| 173 | I-MISSING | coap-lite -> go-coap | PASS | 4 | Observed the declared acceptance criteria. |
| 174 | I-MISSING | coap-lite -> libcoap | PASS | 4 | Observed the declared acceptance criteria. |
| 178 | I-MISSING | aiocoap -> coaptic | PASS | 4 | Observed the declared acceptance criteria. |
| 179 | I-MISSING | aiocoap -> coap-lite | PASS | 4 | Observed the declared acceptance criteria. |
| 180 | I-MISSING | aiocoap -> coap-rs | PASS | 4 | Observed the declared acceptance criteria. |
| 181 | I-MISSING | aiocoap -> go-coap | PASS | 4 | Observed the declared acceptance criteria. |
| 182 | I-MISSING | aiocoap -> libcoap | PASS | 4 | Observed the declared acceptance criteria. |
| 186 | I-MISSING | coap-rs -> coaptic | PASS | 4 | Observed the declared acceptance criteria. |
| 187 | I-MISSING | coap-rs -> coap-lite | PASS | 4 | Observed the declared acceptance criteria. |
| 188 | I-MISSING | coap-rs -> aiocoap | PASS | 4 | Observed the declared acceptance criteria. |
| 189 | I-MISSING | coap-rs -> go-coap | PASS | 4 | Observed the declared acceptance criteria. |
| 190 | I-MISSING | coap-rs -> libcoap | PASS | 4 | Observed the declared acceptance criteria. |
| 194 | I-MISSING | go-coap -> coaptic | PASS | 4 | Observed the declared acceptance criteria. |
| 195 | I-MISSING | go-coap -> coap-lite | PASS | 4 | Observed the declared acceptance criteria. |
| 196 | I-MISSING | go-coap -> aiocoap | PASS | 4 | Observed the declared acceptance criteria. |
| 197 | I-MISSING | go-coap -> coap-rs | PASS | 4 | Observed the declared acceptance criteria. |
| 198 | I-MISSING | go-coap -> libcoap | PASS | 4 | Observed the declared acceptance criteria. |
| 202 | I-MISSING | libcoap -> coaptic | PASS | 4 | Observed the declared acceptance criteria. |
| 203 | I-MISSING | libcoap -> coap-lite | PASS | 4 | Observed the declared acceptance criteria. |
| 204 | I-MISSING | libcoap -> aiocoap | PASS | 4 | Observed the declared acceptance criteria. |
| 205 | I-MISSING | libcoap -> coap-rs | PASS | 4 | Observed the declared acceptance criteria. |
| 206 | I-MISSING | libcoap -> go-coap | PASS | 4 | Observed the declared acceptance criteria. |
| 234 | I-PATH | coaptic -> coap-lite | PASS | 4 | Observed the declared acceptance criteria. |
| 235 | I-PATH | coaptic -> aiocoap | PASS | 4 | Observed the declared acceptance criteria. |
| 236 | I-PATH | coaptic -> coap-rs | PASS | 4 | Observed the declared acceptance criteria. |
| 237 | I-PATH | coaptic -> go-coap | PASS | 4 | Observed the declared acceptance criteria. |
| 238 | I-PATH | coaptic -> libcoap | PASS | 4 | Observed the declared acceptance criteria. |
| 242 | I-PATH | coap-lite -> coaptic | PASS | 4 | Observed the declared acceptance criteria. |
| 243 | I-PATH | coap-lite -> aiocoap | PASS | 4 | Observed the declared acceptance criteria. |
| 244 | I-PATH | coap-lite -> coap-rs | PASS | 4 | Observed the declared acceptance criteria. |
| 245 | I-PATH | coap-lite -> go-coap | PASS | 4 | Observed the declared acceptance criteria. |
| 246 | I-PATH | coap-lite -> libcoap | PASS | 4 | Observed the declared acceptance criteria. |
| 250 | I-PATH | aiocoap -> coaptic | PASS | 4 | Observed the declared acceptance criteria. |
| 251 | I-PATH | aiocoap -> coap-lite | PASS | 4 | Observed the declared acceptance criteria. |
| 252 | I-PATH | aiocoap -> coap-rs | PASS | 4 | Observed the declared acceptance criteria. |
| 253 | I-PATH | aiocoap -> go-coap | PASS | 4 | Observed the declared acceptance criteria. |
| 254 | I-PATH | aiocoap -> libcoap | PASS | 4 | Observed the declared acceptance criteria. |
| 258 | I-PATH | coap-rs -> coaptic | PASS | 4 | Observed the declared acceptance criteria. |
| 259 | I-PATH | coap-rs -> coap-lite | PASS | 4 | Observed the declared acceptance criteria. |
| 260 | I-PATH | coap-rs -> aiocoap | PASS | 4 | Observed the declared acceptance criteria. |
| 261 | I-PATH | coap-rs -> go-coap | PASS | 4 | Observed the declared acceptance criteria. |
| 262 | I-PATH | coap-rs -> libcoap | PASS | 4 | Observed the declared acceptance criteria. |
| 266 | I-PATH | go-coap -> coaptic | PASS | 4 | Observed the declared acceptance criteria. |
| 267 | I-PATH | go-coap -> coap-lite | PASS | 4 | Observed the declared acceptance criteria. |
| 268 | I-PATH | go-coap -> aiocoap | PASS | 4 | Observed the declared acceptance criteria. |
| 269 | I-PATH | go-coap -> coap-rs | PASS | 4 | Observed the declared acceptance criteria. |
| 270 | I-PATH | go-coap -> libcoap | PASS | 4 | Observed the declared acceptance criteria. |
| 274 | I-PATH | libcoap -> coaptic | PASS | 4 | Observed the declared acceptance criteria. |
| 275 | I-PATH | libcoap -> coap-lite | PASS | 4 | Observed the declared acceptance criteria. |
| 276 | I-PATH | libcoap -> aiocoap | PASS | 4 | Observed the declared acceptance criteria. |
| 277 | I-PATH | libcoap -> coap-rs | PASS | 4 | Observed the declared acceptance criteria. |
| 278 | I-PATH | libcoap -> go-coap | PASS | 4 | Observed the declared acceptance criteria. |
| 306 | I-FIRST-LOSS | coaptic -> coap-lite | PASS | 5 | Observed the declared acceptance criteria. |
| 307 | I-FIRST-LOSS | coaptic -> aiocoap | PASS | 5 | Observed the declared acceptance criteria. |
| 308 | I-FIRST-LOSS | coaptic -> coap-rs | PASS | 5 | Observed the declared acceptance criteria. |
| 309 | I-FIRST-LOSS | coaptic -> go-coap | PASS | 5 | Observed the declared acceptance criteria. |
| 310 | I-FIRST-LOSS | coaptic -> libcoap | PASS | 5 | Observed the declared acceptance criteria. |
| 322 | I-FIRST-LOSS | aiocoap -> coaptic | PASS | 5 | Observed the declared acceptance criteria. |
| 323 | I-FIRST-LOSS | aiocoap -> coap-lite | PASS | 5 | Observed the declared acceptance criteria. |
| 324 | I-FIRST-LOSS | aiocoap -> coap-rs | PASS | 5 | Observed the declared acceptance criteria. |
| 325 | I-FIRST-LOSS | aiocoap -> go-coap | PASS | 5 | Observed the declared acceptance criteria. |
| 326 | I-FIRST-LOSS | aiocoap -> libcoap | PASS | 5 | Observed the declared acceptance criteria. |
| 330 | I-FIRST-LOSS | coap-rs -> coaptic | PASS | 5 | Observed the declared acceptance criteria. |
| 331 | I-FIRST-LOSS | coap-rs -> coap-lite | PASS | 5 | Observed the declared acceptance criteria. |
| 332 | I-FIRST-LOSS | coap-rs -> aiocoap | PASS | 5 | Observed the declared acceptance criteria. |
| 333 | I-FIRST-LOSS | coap-rs -> go-coap | PASS | 5 | Observed the declared acceptance criteria. |
| 334 | I-FIRST-LOSS | coap-rs -> libcoap | PASS | 5 | Observed the declared acceptance criteria. |
| 338 | I-FIRST-LOSS | go-coap -> coaptic | PASS | 5 | Observed the declared acceptance criteria. |
| 339 | I-FIRST-LOSS | go-coap -> coap-lite | PASS | 5 | Observed the declared acceptance criteria. |
| 340 | I-FIRST-LOSS | go-coap -> aiocoap | PASS | 5 | Observed the declared acceptance criteria. |
| 341 | I-FIRST-LOSS | go-coap -> coap-rs | PASS | 5 | Observed the declared acceptance criteria. |
| 342 | I-FIRST-LOSS | go-coap -> libcoap | PASS | 5 | Observed the declared acceptance criteria. |
| 346 | I-FIRST-LOSS | libcoap -> coaptic | PASS | 5 | Observed the declared acceptance criteria. |
| 347 | I-FIRST-LOSS | libcoap -> coap-lite | PASS | 5 | Observed the declared acceptance criteria. |
| 348 | I-FIRST-LOSS | libcoap -> aiocoap | PASS | 5 | Observed the declared acceptance criteria. |
| 349 | I-FIRST-LOSS | libcoap -> coap-rs | PASS | 5 | Observed the declared acceptance criteria. |
| 350 | I-FIRST-LOSS | libcoap -> go-coap | PASS | 5 | Observed the declared acceptance criteria. |
| 379 | I-BLOCK2 | coaptic -> aiocoap | PASS | 64 | Observed the declared acceptance criteria. |
| 380 | I-BLOCK2 | coaptic -> coap-rs | PASS | 64 | Observed the declared acceptance criteria. |
| 381 | I-BLOCK2 | coaptic -> go-coap | PASS | 64 | Observed the declared acceptance criteria. |
| 382 | I-BLOCK2 | coaptic -> libcoap | PASS | 64 | Observed the declared acceptance criteria. |
| 394 | I-BLOCK2 | aiocoap -> coaptic | PASS | 64 | Observed the declared acceptance criteria. |
| 396 | I-BLOCK2 | aiocoap -> coap-rs | PASS | 64 | Observed the declared acceptance criteria. |
| 397 | I-BLOCK2 | aiocoap -> go-coap | PASS | 64 | Observed the declared acceptance criteria. |
| 398 | I-BLOCK2 | aiocoap -> libcoap | PASS | 64 | Observed the declared acceptance criteria. |
| 402 | I-BLOCK2 | coap-rs -> coaptic | PASS | 64 | Observed the declared acceptance criteria. |
| 404 | I-BLOCK2 | coap-rs -> aiocoap | PASS | 64 | Observed the declared acceptance criteria. |
| 405 | I-BLOCK2 | coap-rs -> go-coap | PASS | 64 | Observed the declared acceptance criteria. |
| 406 | I-BLOCK2 | coap-rs -> libcoap | PASS | 64 | Observed the declared acceptance criteria. |
| 410 | I-BLOCK2 | go-coap -> coaptic | FAIL | 5 | Block2 request must clear M |
| 412 | I-BLOCK2 | go-coap -> aiocoap | FAIL | 5 | Block2 request must clear M |
| 413 | I-BLOCK2 | go-coap -> coap-rs | FAIL | 5 | Block2 request must clear M |
| 414 | I-BLOCK2 | go-coap -> libcoap | FAIL | 5 | Block2 request must clear M |
| 418 | I-BLOCK2 | libcoap -> coaptic | PASS | 64 | Observed the declared acceptance criteria. |
| 420 | I-BLOCK2 | libcoap -> aiocoap | PASS | 64 | Observed the declared acceptance criteria. |
| 421 | I-BLOCK2 | libcoap -> coap-rs | PASS | 64 | Observed the declared acceptance criteria. |
| 422 | I-BLOCK2 | libcoap -> go-coap | PASS | 64 | Observed the declared acceptance criteria. |
| 451 | I-BLOCK2-LOSS | coaptic -> aiocoap | PASS | 65 | Observed the declared acceptance criteria. |
| 452 | I-BLOCK2-LOSS | coaptic -> coap-rs | PASS | 65 | Observed the declared acceptance criteria. |
| 453 | I-BLOCK2-LOSS | coaptic -> go-coap | PASS | 65 | Observed the declared acceptance criteria. |
| 454 | I-BLOCK2-LOSS | coaptic -> libcoap | PASS | 65 | Observed the declared acceptance criteria. |
| 466 | I-BLOCK2-LOSS | aiocoap -> coaptic | PASS | 65 | Observed the declared acceptance criteria. |
| 468 | I-BLOCK2-LOSS | aiocoap -> coap-rs | PASS | 65 | Observed the declared acceptance criteria. |
| 469 | I-BLOCK2-LOSS | aiocoap -> go-coap | PASS | 65 | Observed the declared acceptance criteria. |
| 470 | I-BLOCK2-LOSS | aiocoap -> libcoap | PASS | 65 | Observed the declared acceptance criteria. |
| 474 | I-BLOCK2-LOSS | coap-rs -> coaptic | PASS | 65 | Observed the declared acceptance criteria. |
| 476 | I-BLOCK2-LOSS | coap-rs -> aiocoap | PASS | 65 | Observed the declared acceptance criteria. |
| 477 | I-BLOCK2-LOSS | coap-rs -> go-coap | PASS | 65 | Observed the declared acceptance criteria. |
| 478 | I-BLOCK2-LOSS | coap-rs -> libcoap | PASS | 65 | Observed the declared acceptance criteria. |
| 482 | I-BLOCK2-LOSS | go-coap -> coaptic | FAIL | 5 | Block2 request must clear M |
| 484 | I-BLOCK2-LOSS | go-coap -> aiocoap | FAIL | 5 | Block2 request must clear M |
| 485 | I-BLOCK2-LOSS | go-coap -> coap-rs | FAIL | 5 | Block2 request must clear M |
| 486 | I-BLOCK2-LOSS | go-coap -> libcoap | FAIL | 5 | Block2 request must clear M |
| 490 | I-BLOCK2-LOSS | libcoap -> coaptic | PASS | 65 | Observed the declared acceptance criteria. |
| 492 | I-BLOCK2-LOSS | libcoap -> aiocoap | PASS | 65 | Observed the declared acceptance criteria. |
| 493 | I-BLOCK2-LOSS | libcoap -> coap-rs | PASS | 65 | Observed the declared acceptance criteria. |
| 494 | I-BLOCK2-LOSS | libcoap -> go-coap | PASS | 65 | Observed the declared acceptance criteria. |
| 567 | P-BLOCK2 | coaptic client | PASS | 32 | Observed the declared acceptance criteria. |
| 569 | P-BLOCK2 | aiocoap client | PASS | 32 | Observed the declared acceptance criteria. |
| 570 | P-BLOCK2 | coap-rs client | PASS | 32 | Observed the declared acceptance criteria. |
| 571 | P-BLOCK2 | go-coap client | FAIL | 3 | Block2 request must clear M |
| 572 | P-BLOCK2 | libcoap client | PASS | 32 | Observed the declared acceptance criteria. |
| 576 | P-BLOCK2 | coaptic server | PASS | 32 | Observed the declared acceptance criteria. |
| 578 | P-BLOCK2 | aiocoap server | PASS | 32 | Observed the declared acceptance criteria. |
| 579 | P-BLOCK2 | coap-rs server | PASS | 32 | Observed the declared acceptance criteria. |
| 580 | P-BLOCK2 | go-coap server | PASS | 32 | Observed the declared acceptance criteria. |
| 581 | P-BLOCK2 | libcoap server | PASS | 32 | Observed the declared acceptance criteria. |
| 639 | S-OSCORE-KAT | coaptic client | PASS | 0 | Observed the declared acceptance criteria. |
| 641 | S-OSCORE-KAT | aiocoap client | PASS | 0 | Observed the declared acceptance criteria. |
| 648 | S-OSCORE-KAT | coaptic server | PASS | 0 | Observed the declared acceptance criteria. |
| 650 | S-OSCORE-KAT | aiocoap server | PASS | 0 | Observed the declared acceptance criteria. |
| 981 | R-BLOCK2-LOSS | coaptic client | PASS | 33 | Observed the declared acceptance criteria. |
| 983 | R-BLOCK2-LOSS | aiocoap client | PASS | 33 | Observed the declared acceptance criteria. |
| 984 | R-BLOCK2-LOSS | coap-rs client | PASS | 33 | Observed the declared acceptance criteria. |
| 985 | R-BLOCK2-LOSS | go-coap client | FAIL | 3 | Block2 request must clear M |
| 986 | R-BLOCK2-LOSS | libcoap client | PASS | 33 | Observed the declared acceptance criteria. |

## Common matrix after the adapter change

Validation `ec173dd6d39c8a850f7b07efe7476821f24ca3d8`, Coaptic `41ea693f0537f17447a6643aa45134d352d60d64`. See `common_recheck.results` for all repeated observations. The original common rows and host controls above retain their source identities.

10 FAIL, 12 NOT APPLICABLE, 782 NOT TESTED, 222 PASS.
0 verdicts changed across the same 1026 cells.

## Full run with discovery

Suite `4d57037546129332e0893217a3bcb2862dea4325`, Coaptic `5da2509db03142edbeb86e5794e8c32964163935`. See `discovery_run.results` for all cells including failures. The earlier tables retain their original pending case.

10 FAIL, 13 NOT APPLICABLE, 776 NOT TESTED, 227 PASS.

RFC 6690 Sections 2 and 4, GET /.well-known/core on ephemeral IPv4 loopback ports. Require 2.05, Content-Format 40, bare /test, /nested/test and /large links in any order and optionally the discovery link with ct=40. Default port support, filtering, arbitrary link attributes and multicast remain untested.


| Endpoint | Directory | Status | Packets | Reason |
| --- | --- | --- | --- | --- |
| coaptic | native | PASS | 2 | Observed the declared acceptance criteria. |
| coap-lite | - | NOT APPLICABLE | 0 | Codec fixture has no server resource directory. |
| aiocoap | native | PASS | 2 | Observed the declared acceptance criteria. |
| coap-rs | static application | PASS | 2 | Observed the declared acceptance criteria. |
| go-coap | static application | PASS | 2 | Observed the declared acceptance criteria. |
| libcoap | native | PASS | 2 | Observed the declared acceptance criteria. |
| californium | - | NOT TESTED | 0 | Eclipse Californium: No benchmark adapter configured. |
| riot | - | NOT TESTED | 0 | RIOT gcoap: No benchmark adapter configured. |
| zephyr | - | NOT TESTED | 0 | Zephyr CoAP: No benchmark adapter configured. |


| Case | Role | Endpoint | Server | Previous | Discovery run |
| --- | --- | --- | --- | --- | --- |
| P-DISCOVERY | server | coaptic | None | NOT TESTED | PASS |
| P-DISCOVERY | server | coap-lite | None | NOT TESTED | NOT APPLICABLE |
| P-DISCOVERY | server | aiocoap | None | NOT TESTED | PASS |
| P-DISCOVERY | server | coap-rs | None | NOT TESTED | PASS |
| P-DISCOVERY | server | go-coap | None | NOT TESTED | PASS |
| P-DISCOVERY | server | libcoap | None | NOT TESTED | PASS |

## OSCORE readbacks with the native aiocoap client

OSCORE-STATE-AIO-02 / runner `d272ccb8663a` / process suite `03403bb63f8d` / core `41ea693f0537`. [RFC 8613, section 8.2](https://www.rfc-editor.org/rfc/rfc8613.html#section-8.2), [RFC 8613, section 8.4](https://www.rfc-editor.org/rfc/rfc8613.html#section-8.4), [RFC 8613, appendix B.1.2](https://www.rfc-editor.org/rfc/rfc8613.html#appendix-B.1.2), [RFC 8613, appendix C.1](https://www.rfc-editor.org/rfc/rfc8613.html#appendix-C.1).

Reject failed decryption. Verify the protected readbacks. Answer the authenticated Echo challenge only where present. Windows IPv4 loopback, UDP CON, aiocoap 0.4.16 oscore and simple6 transports. Fresh volatile context per request, replay window 64.

GET test, PUT alpha, wrong-key PUT poison, GET, unprotected PUT poison, GET. Sequence starts 0, 100, 200, 300 and 400. Budgets 5 s per success, 1.5 s for the negative request with up to 0.5 s timeout scheduling tolerance. Read alpha after each refusal. Match ciphertext, request binding, inner options, status and body. C challenges once. Coaptic silently drops the wrong-key request.

aiocoap also decodes the trace. Readbacks cannot rule out transient writes. No restart, replay or persistence grade. See `aiocoap_client_state.rows` for datagrams and client events.

| Server | Readbacks | Echo retries | Wrong-key client result | Elapsed ms |
| --- | --- | --- | --- | --- |
| coaptic | PASS | 0 | TimeoutError | 1508.958 |
| libcoap | PASS | 1 | NotAProtectedMessage | 1.169 |

Cancelling the outer future on timeout produced a shutdown callback error. Shielding still logged LibraryShutdown. The recorded run leaves the future attached, then consumes LibraryShutdown after the deadline.

## OSCORE state preservation on aiocoap

OSCORE-STATE-AIO-01 / runner `b1f6176e821c` / process suite `03403bb63f8d` / core `41ea693f0537`. [RFC 8613, section 8.2](https://www.rfc-editor.org/rfc/rfc8613.html#section-8.2), [RFC 8613, section 8.3](https://www.rfc-editor.org/rfc/rfc8613.html#section-8.3), [RFC 8613, appendix C.1](https://www.rfc-editor.org/rfc/rfc8613.html#appendix-C.1).

Stop processing when decryption fails (MUST). Require OSCORE for writes by fixture policy. Windows IPv4 loopback, UDP CON, public fixed context, aiocoap 0.4.16 simplesocketserver. Fresh volatile context per client, replay window 64.

GET test, PUT alpha, wrong-key PUT poison, GET, unprotected PUT poison, GET. Request sequences 0, 100, 200, 300 and 400. Wrong-key client budget 1500 ms. One application update. Both protected readbacks return alpha. The fixture returns 4.00 on decryption failure and 4.01 on unprotected PUT.

aiocoap also decodes the trace. The client result for unprotected 4.00 is descriptive. No client security, restart, replay or persistence grade. See `aiocoap_state.rows` for datagrams and process events.

| Client | Server state | Writes | Protected readbacks | Client saw after 4.00 |
| --- | --- | --- | --- | --- |
| coaptic | PASS | 1 | alpha, alpha | request timed out |
| libcoap | PASS | 1 | alpha, alpha | 4.00 response |

## Observe cancellation on process servers

P-PROCESS-OBSERVE-COUNTER / runner `994349c47636` / process suite `03403bb63f8d` / core `41ea693f0537`. Unprotected loopback. [RFC 7641, section 3.4](https://www.rfc-editor.org/rfc/rfc7641.html#section-3.4), [RFC 7641, section 3.6](https://www.rfc-editor.org/rfc/rfc7641.html#section-3.6), [RFC 7641, section 4.2](https://www.rfc-editor.org/rfc/rfc7641.html#section-4.2), [RFC 7641, section 4.4](https://www.rfc-editor.org/rfc/rfc7641.html#section-4.4), [RFC 7641, section 4.5.1](https://www.rfc-editor.org/rfc/rfc7641.html#section-4.5.1).

Register, increment twice, explicit cancel, increment, wait five seconds, register again, increment, reset, increment, wait five seconds and read. Values 0, 1, 2 then 3, 4. No post-cancel updates during either window. Final GET returns 5.

Both live runs used NON notifications. Quiet windows bound observed silence only. They cannot prove internal state removal. Confirmable receipts were checked synthetically. See `process_observe.rows` for socket identities and packet timing. The coap-rs PUT fixture needs a separate procedure.

| Server | Status | Initial serials | Quiet windows (ms) | Final GET |
| --- | --- | --- | --- | --- |
| coaptic UDP | PASS | [0, 1, 2] | [5008.8, 5002.97] | 5 |
| libcoap 4.3.5b | PASS | [2, 3, 4] | [5013.11, 5010.56] | 5 |

## Atomic Block1 POST on process servers

P-PROCESS-ATOMIC-BLOCK1 / runner `2398e3562086` / process suite `03403bb63f8d` / core `41ea693f0537`. Unprotected loopback. [RFC 7959, section 2.3](https://www.rfc-editor.org/rfc/rfc7959.html#section-2.3), [RFC 7959, section 2.5](https://www.rfc-editor.org/rfc/rfc7959.html#section-2.5), [RFC 7959, section 2.9.1](https://www.rfc-editor.org/rfc/rfc7959.html#section-2.9.1).

Procedure. corrupt byte 1023, then valid i % 251, two 2000-byte POSTs, read counters before, before final and after each, same UDP socket, two seconds per exchange. 2.31 M=1 no payload, then 4.00 and 2.01 respectively. Accepted:calls 0:0 to 0:1 to 1:2.

M clear on a non-final response signals per-block enactment. This fails the atomic profile even when the application counters show deferred processing. A smaller block preference can be valid outside this fixed-size fixture. The counter check tolerates M clear to observe recovery. See `process_upload.initial` for the stop-on-first-mismatch run and `process_upload.rows` for complete traces. No common client or pair grades change.

| Server | Exchanges | Atomic profile | Application | Observation |
| --- | --- | --- | --- | --- |
| coaptic UDP | 22 | PASS | PASS | corrupt rejected, valid accepted, counts 1:2 |
| coap 0.28.1 / webrtc-dtls 0.12.0 | 22 | FAIL | PASS | Block1 echo [4], expected 12 |
| libcoap 4.3.5b | 22 | PASS | PASS | corrupt rejected, valid accepted, counts 1:2 |

## Extended tokens with native clients

P-TOKEN-NATIVE **PASS** / runner `adcce9109f16` / peer suite `03403bb63f8d` / core `41ea693f0537`. [RFC 8974, section 2.1](https://www.rfc-editor.org/rfc/rfc8974.html#section-2.1), [RFC 8974, section 2.2.2](https://www.rfc-editor.org/rfc/rfc8974.html#section-2.2.2), [RFC 8613, section 8.2](https://www.rfc-editor.org/rfc/rfc8613.html#section-8.2), [RFC 8613, section 8.4](https://www.rfc-editor.org/rfc/rfc8613.html#section-8.4).

Windows loopback UDP CON, stock libcoap 4.3.5b and Coaptic process peers. Conditional on extended token support. C probes with If-None-Match. Coaptic sends directly.

Echo the complete token and MID in each piggybacked response. Each accepted protected POST increments the counter once. Preserve state across refusal and authentication failure.

Send GET /test with 9, 12, 13 and 32 bytes in both directions. Follow each with a compact GET. Separately run C to Coaptic with the public OSCORE fixture, authenticating each counter readback.

Eight exact payloads and eight compact recoveries. Protected sequence of accepted 32, refused 64 probe, altered tag at 32 and accepted 32 yields 1, 1, 1, 2.


| Client | Server | Token bytes | GETs | Compact recoveries |
| --- | --- | --- | --- | --- |
| libcoap | Coaptic | 9, 12, 13, 32 | 4 | 4 |
| Coaptic | libcoap | 9, 12, 13, 32 | 4 | 4 |

Authenticated readbacks were 1, 1, 1, 2. The 64-byte probe received authenticated 4.00 with the full token. The C process stopped before a write. This demonstrates fixture refusal only. No general token ceiling, reverse OSCORE, persistence, timing or current-candidate claim.

Inspect `process_tokens.rows` and `check_tokens.verify_record`.

## Independent selected Observe cancellation

R-SELECT-CANCEL **PASS** / pacing **PARTIAL** / suite 24e0c97. [RFC 7641, section 3.6](https://www.rfc-editor.org/rfc/rfc7641.html#section-3.6), [RFC 7641, section 4.2](https://www.rfc-editor.org/rfc/rfc7641.html#section-4.2), [RFC 7641, section 4.5.1](https://www.rfc-editor.org/rfc/rfc7641.html#section-4.5.1), [RFC 8132, section 2.4](https://www.rfc-editor.org/rfc/rfc8132.html#section-2.4), [RFC 7959, section 2.4](https://www.rfc-editor.org/rfc/rfc7959.html#section-2.4).

One Python UDP client, two selectors at one IPv4 loopback socket, unprotected. Keep the right representation active when cancelling left. Verify exact bytes, serial advance and fresh registration.

Register left and right, reject an invalid selector and re-register left. A changed Block2 read may return independent right data or 4.00 on either server. Mutate, cancel left, mutate, request 300 ms quiet, register fresh. Check actual quiet gap 250 to 500 ms.

21 packets per trial. Three distinct NON notifications, both selections followed by right alone. Re-registration returns current left data.

All eight lifecycles passed. Windows receipt gaps are diagnostic. Coaptic uses a 3000 ms NON hold. On 293fbcd the deterministic cancellation test woke at 12 ms instead of 3010 ms (FAIL). On 09e8357 the same test passed at the deadline, including a late reset.


| Arm | Server | Selector | Changed read | First gap ms | After cancel ms |
| --- | --- | --- | --- | --- | --- |
| base | libcoap | query | 2.05 | 0.0243 | 0.2032 |
| base | libcoap | fetch | 2.05 | 0.0274 | 0.2123 |
| base | coaptic | query | 4.00 | 2999.2536 | 4.6314 |
| base | coaptic | fetch | 4.00 | 3000.7964 | 4.6352 |
| fixed | libcoap | query | 2.05 | 0.0193 | 0.1621 |
| fixed | libcoap | fetch | 2.05 | 0.0191 | 0.1605 |
| fixed | coaptic | query | 4.00 | 3000.8508 | 3000.0858 |
| fixed | coaptic | fetch | 4.00 | 3000.3320 | 3000.0366 |

Windows x86_64 MSVC, rustc 1.99.1. Locked release peer-coaptic. Each archive rebuilt both library and peer. C executable identical to process_campaign.build. See artifacts, prepared, sources and binary_hashes in each arm.

One sample per combination. Clock and scheduling noise can move observed arrivals. No comparative congestion grade without server RTT and NSTART information. Scope excludes a fresh relation after all rows disappear and custom stores refusing updates. No claim about native client cancellation.

Inspect `selected_observe.{base,fixed}.rows` with `check_selected.verify`.

## Thirty-minute server stability

R-SERVER-1800 / suite c9ebb5b17ac4 / Coaptic 5da2509db031. [RFC 7252, section 5.8.1](https://www.rfc-editor.org/rfc/rfc7252.html#section-5.8.1), [RFC 7959, section 2.4](https://www.rfc-editor.org/rfc/rfc7959.html#section-2.4).

Release diagnostic for unprotected UDP servers with 64-byte Block2 and a deterministic serial client.

Windows IPv4 loopback, UDP CON, one outstanding read, unprotected. 20 steady reads/singletons 1 Hz, four back-to-back downloads at +20 s, abandon a new download after block zero at +21 s, close client socket, download at +28 s then control at +29 s on replacement socket. Rotate first server by epoch plus slot modulo five.

All useful reads and abandoned first blocks verified, no server exits, last 10 epochs steady p95 within 5 ms of first 10. At least 6 s quiet before recovery. Private growth above first end sample <=8 MiB at every sample. Service <=100 ms, dispatch slip <=1 s. No compensation across servers.

Interrupted attempt **PARTIAL**. psutil.NoSuchProcess at about 360 seconds. No final sample, separate Python adapter hash or exit attribution. Both Rust adapters had a 360 s lifetime. Extended to 1860 s for the repeat.

Repeat duration 1800.000 s. Recovery reads are included in useful reads. Abandoned downloads earn no useful credit.


| Server | Grade | Useful | Downloads | Abandoned | Recovery | Errors | Over 100 ms | Late | Short gaps |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| coaptic | PASS | 1560 | 300 | 60 | 120 | 0 | 0 | 0 | 0 |
| coap-rs | PASS | 1560 | 300 | 60 | 120 | 0 | 0 | 0 | 0 |
| go-coap | PASS | 1560 | 300 | 60 | 120 | 0 | 0 | 0 | 0 |
| libcoap | PASS | 1560 | 300 | 60 | 120 | 0 | 0 | 0 | 0 |
| aiocoap | PASS | 1560 | 300 | 60 | 120 | 0 | 0 | 0 | 0 |


| Server | First p95 ms | Last p95 ms | Drift ms | Block p95 ms | Max ms | Peak private growth B | Peak working set B | CPU delta s |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| coaptic | 0.2439 | 0.2211 | -0.0228 | 2.1118 | 2.3472 | 0 | 5849088 | 2.4844 |
| coap-rs | 0.3729 | 0.3478 | -0.0251 | 3.3382 | 3.7234 | 4096 | 5914624 | 4.0938 |
| go-coap | 0.2855 | 0.2548 | -0.0307 | 2.234 | 6.8628 | 4820992 | 14127104 | 3.0312 |
| libcoap | 0.1857 | 0.1694 | -0.0163 | 1.5661 | 1.865 | 0 | 5312512 | 1.0781 |
| aiocoap | 0.5237 | 0.5447 | 0.021 | 6.3631 | 18.555 | 6447104 | 35811328 | 9.0156 |

Windows x86_64, shared host with concurrent development, including Rust tests, compiles, two-client token and selector checks. Co-resident processes, debug Rust adapters. Memory is process scope. CPU samples have coarse resolution. No cross-library cost ranking.

The suite checkout at the earlier rebuild was dirty. The subsequent clean preflight reused both matching Rust artifacts. All ten server preflights passed. The separate Go client M-bit failure remains visible. Captured relative monotonic intervals and process observations cannot independently attest wall time.

No impairment injection, client library grading, Observe cancellation, capacity parity, OSCORE, CPU ranking or long-term qualification.
See `server_soak`, including the original compressed epoch files under `interrupted.epochs` and the repeat in `epochs`. Replay with `check_soak.py`.

## Coaptic client to physical libcoap server

LAN-COAPTIC-GET-02 **PASS** / suite `1b6df8ef4e5c` / core `5da2509db031` / relay `ee5d7ae9113a`. [RFC 7252, section 5.2.1](https://www.rfc-editor.org/rfc/rfc7252.html#section-5.2.1), [RFC 7252, section 5.3.2](https://www.rfc-editor.org/rfc/rfc7252.html#section-5.3.2), [RFC 7959, section 2.4](https://www.rfc-editor.org/rfc/rfc7959.html#section-2.4).

Match each client completion to the independent relay, including both Block2 payloads and the matching token, ACK and MID. Coaptic synchronous host client via a Python loopback UDP relay to the same physical libcoap server image as LAN-ESP32-GET-01. Same Ethernet LAN. Unprotected, one outstanding read.

rustc 1.99.1 x86_64-pc-windows-msvc. Locked release waveshare-peer with network,host,oscore. Opt 3, thin LTO, one codegen unit, abort. 4096 B output and 1153 B socket scratch. No protected state.

Three fresh client launches 8 s apart. Each requests identity, test and large eight times. Piggybacked replies without ETag, SZX 6 for large. Each operation has 5 s and the relay caps each group at 6 s and 128 datagrams. 72 exact reads, including 24 identity checks. No retransmission or refusal. Maintain scanner activity and encrypted API access during the sample.

Operation times include a requested 1 ms synchronous wait and relay. The 50 ms probe target is subject to host scheduling. Each burst spans its first and last relay packet. Only whole probe intervals inside count as overlapping.

| Path | Verified | Median ms | p95 ms | Max ms |
| --- | --- | --- | --- | --- |
| identity | 24 | 4.079 | 5.648 | 5.804 |
| test | 24 | 3.068 | 5.607 | 6.113 |
| large | 24 | 8.634 | 10.635 | 10.702 |

Proxy performance **PARTIAL**. Encrypted management RTT over 1,000 replies per device. Median probe spacing was 63.8 ms. Only C served CoAP. The slower C probes during the three bursts merit a larger controlled comparison.

| Proxy | Inside n | Inside median ms | Outside n | Outside median ms | Overall max ms |
| --- | --- | --- | --- | --- | --- |
| A | 6 | 3.44 | 994 | 3.354 | 5.646 |
| B | 6 | 3.218 | 994 | 3.273 | 5.374 |
| C | 6 | 7.135 | 994 | 3.155 | 30.434 |

C missed four of 40 probes on each reboot. A and B missed none. A separate deployment identity check failed during reboot. Proxy-only 2026.9.1 build and absence of the trial action verified after restoration.

Six overlapping probes per device. No causal attribution, BLE throughput, acceptance threshold for RTT, CPU or cloud qualification. The two LAN trials use different clients, metadata, ACK schedules and sampling rates. See `lan_client.capture` for all traces.

## Physical Ethernet GETs on one ESP32

LAN-ESP32-GET-01 **PASS** / libcoap server `612d07920802` / socket client `a61dbdfb064f`. [RFC 7252, section 4.2](https://www.rfc-editor.org/rfc/rfc7252.html#section-4.2), [RFC 7252, section 5.2.1](https://www.rfc-editor.org/rfc/rfc7252.html#section-5.2.1), [RFC 7252, section 5.2.2](https://www.rfc-editor.org/rfc/rfc7252.html#section-5.2.2), [RFC 7959, section 2.4](https://www.rfc-editor.org/rfc/rfc7959.html#section-2.4).

Correlate each CON GET and ACK by MID and token as applicable. Verify every 2.05 body, Block2 offset, M bit, SZX and fixture ETag. Windows 11 build 26300, CPython 3.14.4, aiocoap 0.4.16 codec and synchronous UDP socket to one Olimex ESP32-POE-ISO on the same IPv4 Ethernet LAN. No injected loss. Unprotected.

ESPHome 2026.9.1, ESP-IDF 5.5.5, xtensa ESP GCC 14.2.0_20260121 -Os, espressif/coap 4.3.5~8, four active Bluetooth slots. Static borrowed representation per block. Four idle sessions, no total session or heap cap.

One 30 s service window. Three groups spaced 8 s apart. Eight alternating rounds per group, each with both response modes and both body sizes. One outstanding read, 2 s receive timeout, no client retry. Identity GETs bracket each group. 96 verified reads of 7 or 2000 bytes, 1024-byte blocks. Identity checks excluded. Device terminal success and no refused peer.

Client elapsed includes encoding, socket calls, verification and final ACK send. Datagram timestamps are relative perf_counter_ns. Device log receipt, group and health times are host wall ns relative to readiness. No synchronized device clock.

| Path | Reply | Verified | Median ms | p95 ms | Max ms |
| --- | --- | --- | --- | --- | --- |
| test | piggyback | 24 | 3.301 | 4.357 | 5.047 |
| test | separate-con | 24 | 4.803 | 6.071 | 6.833 |
| large | piggyback | 24 | 5.907 | 8.414 | 9.752 |
| large | separate-con | 24 | 11.356 | 14.15 | 16.581 |

96 verified reads, 6 identity checks, 444 datagrams and 222 handler calls including async reentry. Platform minimum free heap 88540 B. Task stack low watermark 13952 B free of 16384 B. The stack is allocated from heap.

Encrypted device-info RTT every 2.5 s. Scanner status every 20 s in A/B/C order records scanning, mode, last detection age in seconds, failure delta and unchanged scanner start. Limit 10 s age with no restart or failure increase per stable interval.

| Proxy | Before ms | Trial idle ms | Service ms | After ms | OTA misses per 40 probes |
| --- | --- | --- | --- | --- | --- |
| A | 3.631 | 3.272 | 3.407 | 3.483 | 0 / 0 |
| B | 3.686 | 3.317 | 3.379 | 3.478 | 0 / 0 |
| C | 3.534 | 3.134 | 3.359 | 3.384 | 4 / 4 |

Median management RTT, 24 / 16 / 12 / 40 samples per proxy. All scanner checks passed. Only C ran CoAP. No management sample overlapped a GET burst. Probe misses include timeouts during reboots.

Encrypted app-only OTA. C changed from 2026.9.0 to a rebuilt 2026.9.1 proxy-only image after the trial. Trial action absent. A/B unchanged. Separate identity probe during first reboot failed. Three post-window GET timeouts provide bounded silence evidence.

Single physical server and local host. No cloud, persistence, protected traffic, BLE throughput, Coaptic comparison or sustained qualification. Management samples do not isolate brief bursts. See `ethernet_trial.capture` for receipts, datagrams and pseudonymous samples.

## Classic ESP32 compile checks

Windows x86_64 / classic ESP32. Physical exchanges for these compile-only images **NOT TESTED**. Only the independent client was linked with Bluetooth forwarding. Artifact sizes cannot be compared as runtime memory.


| Case | Suite / core | Build | Artifact | Bytes | Tools |
| --- | --- | --- | --- | --- | --- |
| B-ETH-LIBCOAP | 9d7d8e287437 | PASS | firmware.ota.bin | 1050640 | ESPHome 2026.9.1 / IDF 5.5.5 / esp-14.2.0_20260121 / espressif/coap 4.3.5~8 |
| B-XTENSA-COAPTIC | c4b55f0f60b1 / 5da2509db031 | PASS | libcoaptic_esphome_probe.a | 2027886 | rustc 1.97.0-nightly 8ea53bcd7 / xtensa-esp32-none-elf / release network,standalone |

Client linker image 1,050,527 of 1,835,008 bytes. Static RAM 64,184 of 124,580 bytes. Heap, task headroom and live scanner performance remain unverified. See `esp32_builds` for procedures, build inputs and output digests.

## Same-binary grouped CON screen

Driver `0ad0f1cd59e4c2dc4a73891ffb5cb8be8b37c00b`, suite build `f151f4079c41d4e2130b24fe928be875f6b90e51`, Coaptic `5da2509db03142edbeb86e5794e8c32964163935`. Windows IPv4 loopback, async server, one client App, independent UDP sockets, NSTART 1 per endpoint and one shared association for established OSCORE. Each window has 32 warmups, a one-second idle sample, then 800 complete reads at 400/s nominal with a 1 s operation timeout. The same release binaries run ABBA then BAAB. A starts one request per period and B starts two or four together at the same total rate. The client validates each body. The driver checks completion, overlap and packet counts. It has no external packet capture. Passing windows establish execution only. Service time excludes initial pacing delay. Missed starts are separate from failed operations. CPU time is quantized. Zero readings are unresolved. Client slot counts and start spacing vary with width. No cross-library ranking, stability or qualification follows.

Scheduled completion counts are bounds over passing windows. A read is late here when dispatch delay plus verified service reaches the group period (width / 400 s). A missed start guarantees a late finish. Service samples and start delays are unpaired. The upper bound spends available delay on the longest services first. These are pacing diagnostics, distinct from the one-second operation timeout.

Rate, latency, jitter and costs show median and [min, max] across passing windows. Start misses and verified operations are totals. See `group_control.rows` for both processes, idle and active CPU, cycle counters, latency samples, jitter, memory and phase durations.


| Profile | Bytes | Security | Width | Pass | Fail | Verified | Missed starts | Finished at or after next dispatch | Reads/s | P99 us | P99-P50 us | Server CPU us/read | Client CPU us/read | Server cycles/read |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| device-fixed | 64 | unprotected | 1 | 4 | 0 | 3200 | 0 | 0 to 1 | 400.4 [400.4, 400.5] | 81.0 [79.7, 85.5] | 28.3 [25.1, 33.0] | 68.4 [0.0, 78.1] | 39.1 [39.1, 78.1] | 142547.3 [137010.6, 155817.8] |
| device-fixed | 64 | unprotected | 2 | 4 | 0 | 3200 | 0 | 0 to 0 | 400.9 [400.9, 401.0] | 82.7 [76.0, 84.9] | 32.4 [24.2, 33.8] | 9.8 [0.0, 19.5] | 9.8 [0.0, 39.1] | 105967.2 [105583.6, 109146.4] |
| device-fixed | 64 | oscore | 1 | 4 | 0 | 3200 | 0 | 0 to 0 | 400.4 [400.4, 400.5] | 84.3 [81.7, 96.8] | 22.0 [19.2, 38.4] | 48.8 [19.5, 78.1] | 58.6 [39.1, 117.2] | 168226.7 [152316.6, 168997.4] |
| device-fixed | 64 | oscore | 2 | 4 | 0 | 3200 | 0 | 0 to 0 | 400.9 [400.9, 400.9] | 89.3 [82.6, 100.8] | 31.6 [26.4, 44.0] | 29.3 [0.0, 97.7] | 58.6 [0.0, 78.1] | 112478.4 [110148.1, 120323.9] |
| device-fixed | 4096 | unprotected | 1 | 4 | 0 | 3200 | 0 | 0 to 0 | 400.4 [400.3, 400.4] | 247.4 [215.8, 326.3] | 93.2 [60.1, 177.1] | 156.2 [58.6, 234.4] | 205.1 [39.1, 273.4] | 446637.0 [424617.9, 455943.0] |
| device-fixed | 4096 | unprotected | 2 | 4 | 0 | 3200 | 0 | 0 to 0 | 400.9 [400.9, 400.9] | 250.2 [224.2, 352.0] | 111.3 [88.5, 219.4] | 19.5 [0.0, 39.1] | 39.1 [0.0, 78.1] | 241335.8 [233011.8, 269291.0] |
| device-fixed | 4096 | oscore | 1 | 4 | 0 | 3200 | 1 | 1 to 161 | 400.4 [400.4, 400.4] | 269.3 [264.0, 283.3] | 75.0 [54.3, 90.2] | 175.8 [117.2, 253.9] | 234.4 [136.7, 273.4] | 528959.9 [502989.6, 606823.1] |
| device-fixed | 4096 | oscore | 2 | 4 | 0 | 3200 | 0 | 0 to 0 | 400.9 [400.9, 400.9] | 240.4 [232.4, 399.2] | 81.5 [47.9, 222.8] | 87.9 [0.0, 136.7] | 87.9 [0.0, 156.2] | 310757.9 [259957.2, 324453.1] |
| service-fixed | 64 | unprotected | 1 | 4 | 0 | 3200 | 0 | 0 to 0 | 400.4 [400.4, 400.4] | 84.7 [78.4, 105.3] | 32.7 [21.4, 54.4] | 39.1 [0.0, 97.7] | 39.1 [19.5, 78.1] | 151576.7 [144476.2, 155677.1] |
| service-fixed | 64 | unprotected | 4 | 4 | 0 | 3200 | 0 | 0 to 0 | 401.9 [401.9, 402.0] | 145.8 [121.9, 226.4] | 89.7 [67.9, 169.4] | 19.5 [0.0, 39.1] | 19.5 [0.0, 39.1] | 81031.4 [76587.6, 83806.6] |
| service-fixed | 64 | oscore | 1 | 4 | 0 | 3200 | 0 | 0 to 1 | 400.4 [400.4, 400.5] | 95.1 [88.6, 100.9] | 38.6 [28.9, 47.8] | 29.3 [0.0, 78.1] | 58.6 [19.5, 117.2] | 170517.2 [137769.3, 171912.1] |
| service-fixed | 64 | oscore | 4 | 4 | 0 | 3200 | 0 | 0 to 0 | 401.9 [401.9, 402.0] | 108.3 [105.0, 160.4] | 45.4 [39.8, 93.6] | 29.3 [0.0, 39.1] | 29.3 [19.5, 39.1] | 92998.5 [82135.9, 103889.6] |
| service-fixed | 16384 | unprotected | 1 | 4 | 0 | 3200 | 0 | 0 to 1 | 400.4 [400.4, 400.4] | 704.2 [701.7, 706.7] | 157.2 [109.5, 216.8] | 537.1 [488.3, 546.9] | 546.9 [468.8, 605.5] | 1641298.8 [1573160.4, 1865259.1] |
| service-fixed | 16384 | unprotected | 4 | 4 | 0 | 3200 | 0 | 0 to 0 | 401.8 [401.8, 401.8] | 1298.7 [1192.0, 1339.6] | 315.1 [120.2, 497.2] | 244.1 [156.2, 332.0] | 234.4 [175.8, 312.5] | 866076.3 [802126.7, 931852.9] |
| service-fixed | 16384 | oscore | 1 | 4 | 0 | 3200 | 0 | 0 to 1 | 400.3 [400.3, 400.3] | 862.8 [812.6, 934.9] | 325.4 [233.1, 336.1] | 419.9 [390.6, 527.3] | 498.0 [429.7, 566.4] | 1761909.1 [1662951.5, 1856171.8] |
| service-fixed | 16384 | oscore | 4 | 4 | 0 | 3200 | 0 | 0 to 0 | 401.7 [401.7, 401.8] | 1501.8 [1487.1, 1744.5] | 437.5 [162.7, 563.8] | 273.4 [195.3, 332.0] | 273.4 [234.4, 332.0] | 995188.1 [932871.2, 1158094.8] |

The App includes its adapter and fixed pools. The borrowing loop future is separate. Do not add these values to process memory. Heap overhead, initialization stack, runtime and kernel storage remain incomplete.


| Profile | Bytes | Security | Routes | Calls | Deferred | Security requests | RX bodies | TX bodies | RX bytes/body | TX bytes/body | App bytes | Future bytes |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| device-fixed | 64 | oscore | 8 | 4 | 2 | 4 | 2 | 2 | 4096 | 4096 | 54216 | 11560 |
| device-fixed | 64 | unprotected | 8 | 4 | 2 | 4 | 2 | 2 | 4096 | 4096 | 54216 | 11560 |
| device-fixed | 4096 | oscore | 8 | 4 | 2 | 4 | 2 | 2 | 4096 | 4096 | 54216 | 11560 |
| device-fixed | 4096 | unprotected | 8 | 4 | 2 | 4 | 2 | 2 | 4096 | 4096 | 54216 | 11560 |
| service-fixed | 64 | oscore | 32 | 4 | 8 | 4 | 4 | 4 | 16384 | 16384 | 310720 | 12136 |
| service-fixed | 64 | unprotected | 32 | 4 | 8 | 4 | 4 | 4 | 16384 | 16384 | 310720 | 12136 |
| service-fixed | 16384 | oscore | 32 | 4 | 8 | 4 | 4 | 4 | 16384 | 16384 | 310720 | 12136 |
| service-fixed | 16384 | unprotected | 32 | 4 | 8 | 4 | 4 | 4 | 16384 | 16384 | 310720 | 12136 |

## Paired scheduled completions

Runner and release client `ff4ca7b3941ef7bb01c4da429f1f16a18f47f835`. Same server binary, core, rotated plan and loopback topology as the preceding grouped diagnostic. The client now pairs service time and dispatch delay by Call. Timing storage rises from 6,400 to 19,200 bytes per window. No paired timing is imputed to older runs.

Each p99 is the median [min, max] of the nearest-rank window p99 values. Late counts individual verified reads at or beyond the next nominal dispatch. The period is width / 400 seconds. Start and finish misses may overlap. See `paired_control.rows` for per-Call timings, CPU, cycles, idle and memory. This measures the instrumented driver. No peer ranking follows.


| Profile | Bytes | Security | Width | Failed windows | Verified | Late starts | Late finishes | Service p99 us | Scheduled p99 us |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| device-fixed | 64 | unprotected | 1 | 0 | 3200 | 0 | 0 | 80.2 [79.5, 84.2] | 663.6 [655.3, 678.4] |
| device-fixed | 64 | unprotected | 2 | 0 | 3200 | 0 | 0 | 80.2 [74.7, 86.3] | 723.5 [677.3, 787.5] |
| device-fixed | 64 | oscore | 1 | 0 | 3200 | 0 | 0 | 90.8 [86.0, 95.1] | 669.3 [654.7, 688.1] |
| device-fixed | 64 | oscore | 2 | 0 | 3200 | 0 | 0 | 93.8 [88.0, 157.9] | 694.0 [632.6, 961.1] |
| device-fixed | 4096 | unprotected | 1 | 0 | 3200 | 0 | 0 | 265.4 [240.0, 279.8] | 984.7 [952.1, 1046.0] |
| device-fixed | 4096 | unprotected | 2 | 0 | 3200 | 0 | 0 | 220.2 [188.6, 296.6] | 754.6 [707.3, 801.7] |
| device-fixed | 4096 | oscore | 1 | 0 | 3200 | 0 | 0 | 279.0 [271.6, 332.2] | 1060.2 [1016.1, 1112.6] |
| device-fixed | 4096 | oscore | 2 | 0 | 3200 | 1 | 2 | 280.5 [229.1, 287.4] | 900.4 [833.3, 1095.6] |
| service-fixed | 64 | unprotected | 1 | 0 | 3200 | 0 | 0 | 81.1 [76.7, 92.8] | 658.5 [649.6, 667.1] |
| service-fixed | 64 | unprotected | 4 | 0 | 3200 | 0 | 0 | 164.7 [101.8, 214.3] | 914.6 [734.0, 1004.5] |
| service-fixed | 64 | oscore | 1 | 0 | 3200 | 0 | 0 | 92.2 [90.0, 103.1] | 666.6 [654.9, 700.6] |
| service-fixed | 64 | oscore | 4 | 0 | 3200 | 0 | 1 | 214.6 [154.1, 355.7] | 1092.9 [883.3, 1112.3] |
| service-fixed | 16384 | unprotected | 1 | 0 | 3200 | 0 | 0 | 664.2 [638.3, 738.1] | 1213.4 [1151.5, 1278.7] |
| service-fixed | 16384 | unprotected | 4 | 0 | 3200 | 0 | 0 | 1205.2 [1171.6, 1226.9] | 1718.2 [1657.1, 1993.5] |
| service-fixed | 16384 | oscore | 1 | 0 | 3200 | 0 | 0 | 894.9 [875.0, 903.8] | 1365.2 [1347.9, 1393.0] |
| service-fixed | 16384 | oscore | 4 | 0 | 3200 | 0 | 0 | 1476.1 [1392.6, 1528.9] | 2025.8 [1936.2, 2146.2] |


| Profile | Bytes | Security | Width | Order | Slot | Index | Start delay ns | Service ns | Over boundary ns |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| device-fixed | 4096 | oscore | 2 | BAAB | 0 | 706 | 4998200 | 210200 | 208400 |
| device-fixed | 4096 | oscore | 2 | BAAB | 0 | 707 | 5035700 | 193400 | 229100 |
| service-fixed | 64 | oscore | 4 | BAAB | 3 | 271 | 9913600 | 99500 | 13100 |

## Paired Windows server comparison

Suite `330e5f25dd834a05a0808b5e2d32d1c285c9cb76`, core `5da2509db03142edbeb86e5794e8c32964163935`, libcoap `851533c3cf63d16984d370ce39d586ecb3694971`. **PARTIAL**. One Coaptic client, one outstanding CON, 400 reads/s, 1,600 verified reads per window after 32 warmups. IPv4 loopback. ABBA then BAAB with A the async Coaptic server and B stock libcoap. Expected piggybacked unprotected and separate CON established volatile OSCORE. Only aggregate packet counts check exchange shape. A late read reaches the next nominal 2.5 ms dispatch. The timeout is 1 second.

Signed median differences are (Coaptic / libcoap - 1) times 100. Positive means more cost for Coaptic. Overlapping ranges leave direction unresolved. Process CPU is quantized in 15.625 ms increments. Cycles are a separate diagnostic. No ranking follows without matched resource ceilings, independent traffic verification and strongest-peer selection.
Historical CPU margins below are raw diagnostics. Sub-20-tick windows leave the CPU comparisons unresolved.


| Workload | Raw CPU difference (unresolved) | Server cycle difference |
| --- | --- | --- |
| HOST-CON-4096-oscore | -43.96% disjoint | -37.57% disjoint |
| HOST-CON-4096-unprotected | +25.00% overlap | +23.02% disjoint |
| HOST-CON-64-oscore | -55.56% overlap | -26.93% disjoint |
| HOST-CON-64-unprotected | +40.00% overlap | +32.21% disjoint |

Each timing and cost shows median [min, max] across windows. Counts are totals. See `paired_host.rows` for per-request timing, verified rates, idle and active endpoint counters, memory and packet budgets. Idle client readings include a wait for the start command. Zero server ticks do not establish zero cost.

| Workload | Server | Windows | Late starts | Late finishes | Service p99 us | Scheduled p99 us | Service p99-p50 us | Client CPU us/read | Server CPU us/read | Server cycles/read | Zero CPU windows |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| HOST-CON-4096-oscore | coaptic-async | 4 | 0 | 0 | 372.75 [339.80, 393.80] | 1138.35 [1114.80, 1188.00] | 84.90 [48.20, 110.40] | 268.55 [244.14, 341.80] | 249.02 [234.38, 322.27] | 958701.08 [858280.49, 969449.22] | 0 |
| HOST-CON-4096-oscore | libcoap | 4 | 0 | 1 | 598.50 [595.60, 610.10] | 1180.25 [1133.60, 1236.00] | 59.88 [57.35, 64.00] | 517.58 [478.52, 576.17] | 444.34 [410.16, 488.28] | 1535710.30 [1486212.25, 1588182.29] | 0 |
| HOST-CON-4096-unprotected | coaptic-async | 4 | 1 | 1 | 290.10 [225.90, 315.80] | 1003.55 [933.70, 1014.80] | 137.68 [73.50, 165.05] | 170.90 [126.95, 234.38] | 146.48 [126.95, 244.14] | 500968.01 [447583.01, 503956.29] | 0 |
| HOST-CON-4096-unprotected | libcoap | 4 | 3 | 3 | 241.45 [235.00, 253.00] | 1023.30 [1016.10, 1067.70] | 71.30 [68.60, 84.20] | 175.78 [156.25, 185.55] | 117.19 [78.12, 146.48] | 407211.20 [389335.06, 424449.62] | 0 |
| HOST-CON-64-oscore | coaptic-async | 4 | 3 | 6 | 124.20 [116.00, 275.30] | 841.30 [802.90, 1544.80] | 45.20 [36.45, 195.75] | 68.36 [9.77, 126.95] | 58.59 [0.00, 107.42] | 263557.69 [256558.05, 263992.58] | 1 |
| HOST-CON-64-oscore | libcoap | 4 | 0 | 0 | 173.75 [167.20, 180.20] | 908.05 [861.60, 931.60] | 42.45 [41.60, 45.60] | 195.31 [146.48, 214.84] | 131.84 [107.42, 166.02] | 360672.64 [323747.79, 383213.58] | 0 |
| HOST-CON-64-unprotected | coaptic-async | 4 | 0 | 0 | 82.00 [78.10, 84.20] | 657.05 [645.90, 679.10] | 34.48 [29.20, 36.40] | 53.71 [29.30, 87.89] | 34.18 [19.53, 58.59] | 146065.91 [140526.67, 152134.06] | 0 |
| HOST-CON-64-unprotected | libcoap | 4 | 0 | 0 | 78.20 [77.00, 78.90] | 644.95 [642.20, 649.60] | 32.10 [30.25, 33.40] | 48.83 [9.77, 87.89] | 24.41 [9.77, 58.59] | 110476.84 [109828.29, 111712.10] | 0 |


| Window | Case | Server | Dispatch | Delay ns | Service ns | Over boundary ns |
| --- | --- | --- | --- | --- | --- | --- |
| 4 | HOST-CON-64-oscore | coaptic-async | 608 | 2082900 | 472700 | 55600 |
| 4 | HOST-CON-64-oscore | coaptic-async | 614 | 3681500 | 94400 | 1275900 |
| 4 | HOST-CON-64-oscore | coaptic-async | 616 | 2807200 | 112300 | 419500 |
| 4 | HOST-CON-64-oscore | coaptic-async | 618 | 2133800 | 393000 | 26800 |
| 4 | HOST-CON-64-oscore | coaptic-async | 633 | 1937400 | 687300 | 124700 |
| 4 | HOST-CON-64-oscore | coaptic-async | 678 | 3679300 | 83800 | 1263100 |
| 8 | HOST-CON-4096-unprotected | coaptic-async | 525 | 2501800 | 186400 | 188200 |
| 9 | HOST-CON-4096-unprotected | libcoap | 760 | 2500200 | 175500 | 175700 |
| 10 | HOST-CON-4096-unprotected | libcoap | 1474 | 2572800 | 183400 | 256200 |
| 13 | HOST-CON-4096-oscore | libcoap | 291 | 2109000 | 560500 | 169500 |
| 24 | HOST-CON-4096-unprotected | libcoap | 1255 | 2628900 | 211200 | 340100 |

## Independent exchange checks

Suite `45d0796734ab071ccabdd93cb5a29917438ef2a0`. Independent aiocoap 0.4.16 on the paired host binaries after timing. 32 verified reads per case plus four warmups. The driver authenticates protected responses and checks status, representation, format, validator and ACK pattern. These are live counters, not replayable packet captures. See `ack_control` for setup challenges and dependencies.


| Case | Verified reads | Requests | Piggyback | Empty ACK | Separate CON | Response ACK |
| --- | --- | --- | --- | --- | --- | --- |
| coaptic-unprotected-64-piggyback | 32 | 32 | 32 | 0 | 0 | 0 |
| libcoap-unprotected-64-piggyback | 32 | 32 | 32 | 0 | 0 | 0 |
| coaptic-unprotected-64-separate-con | 32 | 32 | 0 | 32 | 32 | 32 |
| libcoap-handler-unprotected-64-piggyback | 32 | 32 | 32 | 0 | 0 | 0 |
| libcoap-handler-unprotected-64-separate-con | 32 | 32 | 0 | 32 | 32 | 32 |
| coaptic-OSCORE-AES-CCM-16-64-128-64-separate-con | 32 | 32 | 0 | 32 | 32 | 32 |
| libcoap-OSCORE-AES-CCM-16-64-128-64-separate-con | 32 | 32 | 0 | 32 | 32 | 32 |
| coaptic-OSCORE-AES-CCM-16-64-128-64-piggyback | 32 | 32 | 32 | 0 | 0 | 0 |
| coaptic-unprotected-4096-piggyback | 32 | 128 | 128 | 0 | 0 | 0 |
| libcoap-unprotected-4096-piggyback | 32 | 128 | 128 | 0 | 0 | 0 |
| coaptic-unprotected-4096-separate-con | 32 | 128 | 0 | 128 | 128 | 128 |
| libcoap-handler-unprotected-4096-piggyback | 32 | 128 | 128 | 0 | 0 | 0 |
| libcoap-handler-unprotected-4096-separate-con | 32 | 128 | 0 | 128 | 128 | 128 |
| coaptic-OSCORE-AES-CCM-16-64-128-4096-separate-con | 32 | 128 | 0 | 128 | 128 | 128 |
| libcoap-OSCORE-AES-CCM-16-64-128-4096-separate-con | 32 | 128 | 0 | 128 | 128 | 128 |
| coaptic-OSCORE-AES-CCM-16-64-128-4096-piggyback | 32 | 128 | 128 | 0 | 0 | 0 |

On a withheld final ACK, the unprotected C handler repeated the same 1,049-byte block 3 response, refused block 4 and then served blocks 0 through 3.

## Runtime and handler control

Runner `3c668e7af0b0015a7f45b59df5d6db2f668479b7`. Same paired host executable hashes. Unprotected piggyback CON, one outstanding GET, 400/s, 1,600 reads per window. Four orders balance positions and predecessors within each size. Independent 32-read checks on each arm and size preceded timing. See `dispatch_control.wire` and `dispatch_control.rows` for counts and per-window timing. Rust startup ledgers identify the runtime. C mode follows the launch arguments and lacks an independent startup receipt. The handler uses direct data at 64 bytes and explicit range selection for blockwise reads. The stock handler can retain large-transfer state. Neither C path matches bounded pool guarantees.

Median [min, max] over four windows. Miss counts are totals. Compare cycle medians only for disjoint ranges. This is a diagnostic control.

| Bytes | Server | Windows | Late starts | Late finishes | Service p99 us | Scheduled p99 us | Client CPU us/read | Server CPU us/read | Client cycles/read | Server cycles/read |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 64 | coaptic-async | 4 | 0 | 0 | 87.75 [81.70, 105.10] | 669.95 [657.30, 701.60] | 68.36 [9.77, 136.72] | 58.59 [9.77, 78.12] | 204524.88 [202804.69, 208392.38] | 150502.28 [149646.33, 152761.15] |
| 64 | coaptic-mio | 4 | 0 | 0 | 72.95 [71.70, 75.10] | 645.45 [638.10, 654.00] | 92.77 [78.12, 146.48] | 53.71 [39.06, 107.42] | 178700.49 [177891.83, 181766.55] | 96871.63 [93607.31, 98104.66] |
| 64 | libcoap | 4 | 1 | 2 | 77.30 [75.40, 84.40] | 653.70 [651.60, 659.80] | 34.18 [19.53, 78.12] | 19.53 [9.77, 39.06] | 197078.77 [193513.34, 197941.62] | 107357.12 [104479.66, 111204.86] |
| 64 | libcoap-handler | 4 | 1 | 1 | 80.50 [76.60, 103.60] | 657.65 [650.60, 831.60] | 58.59 [19.53, 87.89] | 29.30 [9.77, 39.06] | 192133.15 [185992.11, 203915.00] | 106871.77 [101575.43, 107865.85] |
| 4096 | coaptic-async | 4 | 0 | 1 | 236.90 [223.10, 335.60] | 973.75 [944.60, 981.10] | 190.43 [87.89, 205.08] | 161.13 [48.83, 195.31] | 567095.03 [554814.55, 572998.60] | 502370.93 [477067.81, 508239.86] |
| 4096 | coaptic-mio | 4 | 0 | 1 | 212.70 [203.90, 224.00] | 937.35 [894.90, 971.60] | 190.43 [136.72, 224.61] | 107.42 [78.12, 166.02] | 529506.01 [510096.47, 542465.75] | 332534.88 [300830.51, 354571.12] |
| 4096 | libcoap | 4 | 1 | 1 | 234.80 [229.60, 244.60] | 1047.60 [1003.10, 1061.20] | 136.72 [126.95, 263.67] | 97.66 [78.12, 195.31] | 613297.42 [583316.11, 622554.24] | 413033.81 [373720.78, 421193.06] |
| 4096 | libcoap-handler | 4 | 0 | 1 | 232.90 [225.40, 247.60] | 1015.95 [977.90, 1043.40] | 161.13 [117.19, 166.02] | 102.54 [87.89, 146.48] | 599315.13 [583548.59, 608634.00] | 389809.89 [375291.36, 407122.59] |

## C handler startup check

New fixture `3bede4cdc40d337283825df0f2a71bf46526eaab`, separate from all prior comparisons. The registered callback determines the startup record before CPU sampling. Each run checks 32 complete reads after four warmups. This tests mode selection only. The allocation is the application body alone. See `c_mode_control` for build identity, selected modes and verified samples.

| Handler | Representation bytes | Security | Expected shape | Reads | Sent | Received |
| --- | --- | --- | --- | --- | --- | --- |
| stock | 4096 | oscore | separate-con | 32 | 256 | 256 |
| stock | 4096 | unprotected | piggyback | 32 | 128 | 128 |
| stock | 64 | oscore | separate-con | 32 | 64 | 64 |
| stock | 64 | unprotected | piggyback | 32 | 32 | 32 |
| handler-piggyback | 4096 | unprotected | piggyback | 32 | 128 | 128 |
| handler-separate | 4096 | unprotected | separate-con | 32 | 256 | 256 |
| handler-piggyback | 64 | unprotected | piggyback | 32 | 32 | 32 |
| handler-separate | 64 | unprotected | separate-con | 32 | 64 | 64 |

## Paced host CPU and timing

These server observations are **PARTIAL**. The common Coaptic client verifies content, status and packet totals. Individual exchange shape, capacity parity, the leading peer, device costs and stability remain unverified. Use the rows array under host_control in results.json for raw counters and latency samples.

Suite `e8392ef7154c2c634fa1c39678d598d9ff5f2e5a`, core `41df7b75a38667ab0bb181267b3eb94d7104c0d2`, stock C binary `159e6a13e387896f32556429dba9beb8a3eb67d373b064d1789d8c7ad67a083f`. 1600 complete CON reads per window at 400/s. ABBA then BAAB per workload. A is Coaptic async and B is libcoap. CPU includes user and kernel process time. Windows clock ticks can obscure small differences.


| Case | Server | Median CPU ns/read | Min to max | Service over period | Missed starts | Comparison |
| --- | --- | --- | --- | --- | --- | --- |
| HOST-CON-4096-oscore | coaptic-async | 249023 | 224609 to 292969 | 0 | 1 | PARTIAL |
| HOST-CON-4096-oscore | libcoap | 395508 | 332031 to 458984 | 0 | 0 | PARTIAL |
| HOST-CON-4096-unprotected | coaptic-async | 136719 | 107422 to 156250 | 0 | 0 | PARTIAL |
| HOST-CON-4096-unprotected | libcoap | 97656 | 78125 to 185547 | 0 | 0 | PARTIAL |
| HOST-CON-64-oscore | coaptic-async | 73242 | 58594 to 87891 | 0 | 0 | PARTIAL |
| HOST-CON-64-oscore | libcoap | 97656 | 48828 to 146484 | 0 | 0 | PARTIAL |
| HOST-CON-64-unprotected | coaptic-async | 43945 | 19531 to 68359 | 0 | 0 | PARTIAL |
| HOST-CON-64-unprotected | libcoap | 39062 | 29297 to 48828 | 0 | 1 | PARTIAL |

The client is gated on stdin during idle. Service time excludes pacing delay. Missed starts and long service times cannot establish scheduled completion lateness.

| Index | Case | Server | Window | Client CPU ns/read | Server CPU ns/read | Server cycles/read | Idle server CPU % | Reads/s | p99 us | p99 minus p50 us |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 0 | HOST-CON-64-unprotected | coaptic-async | PASS | 29297 | 19531 | 146575 | 0.0 | 400.2 | 79.3 | 32.0 |
| 1 | HOST-CON-64-unprotected | libcoap | PASS | 48828 | 29297 | 111973 | 0.0 | 400.2 | 78.9 | 31.2 |
| 2 | HOST-CON-64-unprotected | libcoap | PASS | 58594 | 48828 | 110903 | 0.0 | 400.2 | 78.6 | 32.7 |
| 3 | HOST-CON-64-unprotected | coaptic-async | PASS | 97656 | 68359 | 138741 | 0.0 | 400.2 | 87.2 | 37.2 |
| 4 | HOST-CON-64-oscore | coaptic-async | PASS | 87891 | 58594 | 266439 | 0.0 | 400.2 | 178.1 | 99.8 |
| 5 | HOST-CON-64-oscore | libcoap | PASS | 68359 | 48828 | 337386 | 0.0 | 400.2 | 172.7 | 43.1 |
| 6 | HOST-CON-64-oscore | libcoap | PASS | 126953 | 107422 | 388247 | 0.0 | 400.2 | 176.8 | 42.1 |
| 7 | HOST-CON-64-oscore | coaptic-async | PASS | 107422 | 68359 | 265684 | 0.0 | 400.2 | 124.8 | 46.4 |
| 8 | HOST-CON-4096-unprotected | coaptic-async | PASS | 156250 | 117188 | 495857 | 0.0 | 400.2 | 240.8 | 88.7 |
| 9 | HOST-CON-4096-unprotected | libcoap | PASS | 273438 | 185547 | 417378 | 0.0 | 400.2 | 243.9 | 74.85 |
| 10 | HOST-CON-4096-unprotected | libcoap | PASS | 146484 | 97656 | 346651 | 0.0 | 400.2 | 235.6 | 78.0 |
| 11 | HOST-CON-4096-unprotected | coaptic-async | PASS | 146484 | 156250 | 501024 | 0.0 | 400.2 | 259.8 | 108.6 |
| 12 | HOST-CON-4096-oscore | coaptic-async | PASS | 312500 | 292969 | 945268 | 0.0 | 400.2 | 361.3 | 74.55 |
| 13 | HOST-CON-4096-oscore | libcoap | PASS | 576172 | 458984 | 1512388 | 0.0 | 400.2 | 600.3 | 63.7 |
| 14 | HOST-CON-4096-oscore | libcoap | PASS | 458984 | 371094 | 1318644 | 0.0 | 400.2 | 589.4 | 88.4 |
| 15 | HOST-CON-4096-oscore | coaptic-async | PASS | 283203 | 253906 | 949896 | 0.0 | 400.2 | 340.9 | 53.9 |
| 16 | HOST-CON-64-unprotected | libcoap | PASS | 87891 | 48828 | 111444 | 0.0 | 400.2 | 77.7 | 32.0 |
| 17 | HOST-CON-64-unprotected | coaptic-async | PASS | 39062 | 48828 | 150311 | 0.0 | 400.2 | 78.0 | 31.2 |
| 18 | HOST-CON-64-unprotected | coaptic-async | PASS | 39062 | 39062 | 150493 | 0.0 | 400.2 | 80.0 | 32.5 |
| 19 | HOST-CON-64-unprotected | libcoap | PASS | 48828 | 29297 | 103183 | 0.0 | 400.2 | 82.2 | 31.8 |
| 20 | HOST-CON-64-oscore | libcoap | PASS | 126953 | 87891 | 387232 | 0.0 | 400.2 | 176.9 | 40.0 |
| 21 | HOST-CON-64-oscore | coaptic-async | PASS | 58594 | 87891 | 264641 | 0.0 | 400.2 | 121.2 | 42.5 |
| 22 | HOST-CON-64-oscore | coaptic-async | PASS | 87891 | 78125 | 262995 | 0.0 | 400.2 | 118.6 | 40.35 |
| 23 | HOST-CON-64-oscore | libcoap | PASS | 185547 | 146484 | 345931 | 0.0 | 400.2 | 177.9 | 45.4 |
| 24 | HOST-CON-4096-unprotected | libcoap | PASS | 126953 | 97656 | 417836 | 0.0 | 400.2 | 230.7 | 61.75 |
| 25 | HOST-CON-4096-unprotected | coaptic-async | PASS | 126953 | 107422 | 475511 | 0.0 | 400.2 | 225.6 | 75.6 |
| 26 | HOST-CON-4096-unprotected | coaptic-async | PASS | 166016 | 156250 | 500224 | 0.0 | 400.2 | 205.3 | 53.2 |
| 27 | HOST-CON-4096-unprotected | libcoap | PASS | 146484 | 78125 | 363731 | 0.0 | 400.2 | 233.1 | 71.7 |
| 28 | HOST-CON-4096-oscore | libcoap | PASS | 439453 | 332031 | 1462227 | 0.0 | 400.2 | 576.2 | 64.1 |
| 29 | HOST-CON-4096-oscore | coaptic-async | PASS | 292969 | 244141 | 928635 | 0.0 | 400.2 | 393.5 | 107.0 |
| 30 | HOST-CON-4096-oscore | coaptic-async | PASS | 273438 | 224609 | 908850 | 0.0 | 400.2 | 378.9 | 92.5 |
| 31 | HOST-CON-4096-oscore | libcoap | PASS | 498047 | 419922 | 1256468 | 0.0 | 400.2 | 571.4 | 94.7 |

## Paced host process memory

Private bytes at the CPU gates bracket the loaded interval after warmup. Peak working set covers process lifetime through the last sample. Columns overlap and must not be added. All values are bytes. The server label names the pairing even on client rows. Matched retained body and replay capacities, stack depth and heap attribution remain open.


| Case | Server | Measured endpoint | Repeats | Start median | End min | End median | End max | Max peak working set |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| HOST-CON-64-unprotected | coaptic-async | client | 4 | 843776 | 835584 | 843776 | 892928 | 5943296 |
| HOST-CON-64-unprotected | coaptic-async | server | 4 | 1210368 | 1196032 | 1210368 | 1257472 | 15077376 |
| HOST-CON-64-unprotected | libcoap | client | 4 | 843776 | 843776 | 843776 | 860160 | 5017600 |
| HOST-CON-64-unprotected | libcoap | server | 4 | 968704 | 958464 | 968704 | 974848 | 5472256 |
| HOST-CON-64-oscore | coaptic-async | client | 4 | 837632 | 831488 | 843776 | 856064 | 5115904 |
| HOST-CON-64-oscore | coaptic-async | server | 4 | 1202176 | 1200128 | 1214464 | 1236992 | 6344704 |
| HOST-CON-64-oscore | libcoap | client | 4 | 854016 | 843776 | 854016 | 868352 | 5120000 |
| HOST-CON-64-oscore | libcoap | server | 4 | 962560 | 966656 | 974848 | 983040 | 5632000 |
| HOST-CON-4096-unprotected | coaptic-async | client | 4 | 856064 | 851968 | 856064 | 860160 | 5046272 |
| HOST-CON-4096-unprotected | coaptic-async | server | 4 | 1218560 | 1216512 | 1218560 | 1224704 | 6213632 |
| HOST-CON-4096-unprotected | libcoap | client | 4 | 856064 | 856064 | 856064 | 860160 | 5042176 |
| HOST-CON-4096-unprotected | libcoap | server | 4 | 964608 | 991232 | 995328 | 1007616 | 5509120 |
| HOST-CON-4096-oscore | coaptic-async | client | 4 | 860160 | 856064 | 860160 | 864256 | 5152768 |
| HOST-CON-4096-oscore | coaptic-async | server | 4 | 1224704 | 1232896 | 1236992 | 1245184 | 6389760 |
| HOST-CON-4096-oscore | libcoap | client | 4 | 860160 | 860160 | 860160 | 864256 | 5148672 |
| HOST-CON-4096-oscore | libcoap | server | 4 | 970752 | 1015808 | 1017856 | 1032192 | 5677056 |

Coaptic server inline sizes in `host_control.rows[].raw.server_resources` include UDP scratch inside the adapter inside the App. The loop future borrows the App. These sizes do not describe the complete runtime. No equivalent C ledger was collected.

## Five-minute unprotected server reuse

Runner `34fc04e3dacb12c257195455615bb27422ea20ac`, Coaptic `41ea693f0537f17447a6643aa45134d352d60d64`. Ten 30-second epochs. One client serially rotates among five co-resident servers, using fresh sockets, 20 small reads, a burst of four 1024-byte reads in 64-byte blocks, an idle gap and two recovery reads per epoch. Results cover this short screen only. No link outage, CPU ranking, matched-memory or sustained qualification is inferred.

See `reuse.policy` for frozen limits and `reuse.observations` for packets, clock samples, process CPU and private memory. Growth is the maximum sampled increase over the end of the first epoch. Drift compares steady p95 in the final two epochs with the first two. Times in ns and memory in bytes.


| Server | Screen | Verified | Block2 | Errors | Over 100 ms | Late starts | Short gaps | Block2 p95 | Steady p95 drift | Private start | Peak growth | Peak working set |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| coaptic | PASS | 260 | 50 | 0 | 0 | 0 | 0 | 40862500 | -24300 | 1007616 | 0 | 5779456 |
| coap-rs | PASS | 260 | 50 | 0 | 0 | 0 | 0 | 3533800 | 11800 | 937984 | 45056 | 5857280 |
| go-coap | PASS | 260 | 50 | 0 | 0 | 0 | 0 | 2179100 | -40500 | 47804416 | 3710976 | 13352960 |
| libcoap | PASS | 260 | 50 | 0 | 0 | 0 | 0 | 1346100 | -3200 | 921600 | 0 | 5275648 |
| aiocoap | PASS | 260 | 50 | 0 | 0 | 0 | 0 | 5711200 | 8200 | 21073920 | 3026944 | 32448512 |

## Coaptic adapter wait control

Windows loopback at validation `23d2105aebdd1df17f9e5eb0169478ff0f74e49d`, Coaptic `41ea693f0537f17447a6643aa45134d352d60d64`. One debug executable, two wait strategies. Each window contains two warmups, an idle interval and twelve verified 1024-byte reads of sixteen 64-byte blocks. Nearest-rank p95 is the maximum of twelve. It includes Python request construction, UDP, logging and response validation. Each measured interval covers a complete read. The idle counter is quantized. This comparison establishes no library CPU advantage.

The frozen adapter criterion passed. See `wait_control.policy`, `wait_control.preflight` and `wait_control.windows`.

| Window | Strategy | Worst read (ns) | Idle (ns) | Idle CPU (seconds) |
| --- | --- | --- | --- | --- |
| 0 | benchmark-serve-sleep | 41522300 | 1000428200 | 0.015625 |
| 1 | benchmark-serve | 2000800 | 1000176000 | 0.0 |
| 2 | benchmark-serve | 1934100 | 1000308500 | 0.0 |
| 3 | benchmark-serve-sleep | 41402300 | 1000443900 | 0.0 |
| 4 | benchmark-serve | 2036600 | 1000745100 | 0.0 |
| 5 | benchmark-serve-sleep | 41379900 | 1000141500 | 0.0 |
| 6 | benchmark-serve-sleep | 41453600 | 1000123400 | 0.0 |
| 7 | benchmark-serve | 1965200 | 1000496200 | 0.0 |

## Independent EDHOC method 3

Windows host, Coaptic debug fixtures and libedhoc 0363bd3. Suites 2 and 3 are raw API profiles with ordered EAD and exporter comparisons. Suite 3 uses the fixture backend. UDP is IPv4 loopback suite 2 with aiocoap OSCORE. See RFC 9528 Sections 3.8, 5, 6 and Appendix A.2, RFC 8613 Section 8.2, and RFC 7252 Sections 4.2 and 5.4.1. These are selected probes. The report validates the case inventory and summary integrity. Rechecking authentication requires new live runs because the public summaries omit keys, credentials and plaintext. Times include startup and negative waits. See `edhoc.<group>.rows` for packet digests, elapsed times, checks and counters.

### profiles / core `41ea693f0537` / suite `d3d9aa7a3973`


| ID | Inputs | Packets | Wall ns | Result |
| --- | --- | --- | --- | --- |
| EDHOC-profiles-01 | role=initiator, suite=2, ead=False, critical_stage=0 | 0 | - | PASS |
| EDHOC-profiles-02 | role=initiator, suite=2, ead=True, critical_stage=0 | 0 | - | PASS |
| EDHOC-profiles-03 | role=responder, suite=2, ead=False, critical_stage=0 | 0 | - | PASS |
| EDHOC-profiles-04 | role=responder, suite=2, ead=True, critical_stage=0 | 0 | - | PASS |
| EDHOC-profiles-05 | role=responder, suite=2, ead=True, critical_stage=1 | 0 | - | PASS |
| EDHOC-profiles-06 | role=responder, suite=2, ead=True, critical_stage=0 | 0 | - | PASS |
| EDHOC-profiles-07 | role=initiator, suite=2, ead=True, critical_stage=2 | 0 | - | PASS |
| EDHOC-profiles-08 | role=initiator, suite=2, ead=True, critical_stage=0 | 0 | - | PASS |
| EDHOC-profiles-09 | role=responder, suite=2, ead=True, critical_stage=3 | 0 | - | PASS |
| EDHOC-profiles-10 | role=responder, suite=2, ead=True, critical_stage=0 | 0 | - | PASS |
| EDHOC-profiles-11 | role=initiator, suite=2, ead=True, critical_stage=4 | 0 | - | PASS |
| EDHOC-profiles-12 | role=initiator, suite=2, ead=True, critical_stage=0 | 0 | - | PASS |
| EDHOC-profiles-13 | role=initiator, suite=3, ead=False, critical_stage=0 | 0 | - | PASS |
| EDHOC-profiles-14 | role=initiator, suite=3, ead=True, critical_stage=0 | 0 | - | PASS |
| EDHOC-profiles-15 | role=responder, suite=3, ead=False, critical_stage=0 | 0 | - | PASS |
| EDHOC-profiles-16 | role=responder, suite=3, ead=True, critical_stage=0 | 0 | - | PASS |
| EDHOC-profiles-17 | role=responder, suite=3, ead=True, critical_stage=1 | 0 | - | PASS |
| EDHOC-profiles-18 | role=responder, suite=3, ead=True, critical_stage=0 | 0 | - | PASS |
| EDHOC-profiles-19 | role=initiator, suite=3, ead=True, critical_stage=2 | 0 | - | PASS |
| EDHOC-profiles-20 | role=initiator, suite=3, ead=True, critical_stage=0 | 0 | - | PASS |
| EDHOC-profiles-21 | role=responder, suite=3, ead=True, critical_stage=3 | 0 | - | PASS |
| EDHOC-profiles-22 | role=responder, suite=3, ead=True, critical_stage=0 | 0 | - | PASS |
| EDHOC-profiles-23 | role=initiator, suite=3, ead=True, critical_stage=4 | 0 | - | PASS |
| EDHOC-profiles-24 | role=initiator, suite=3, ead=True, critical_stage=0 | 0 | - | PASS |

### udp / core `41ea693f0537` / suite `f593015a9720`


| ID | Inputs | Packets | Wall ns | Result |
| --- | --- | --- | --- | --- |
| EDHOC-udp-01 | name=complete-UDP-provisioning-and-protected-App, coaptic_role=initiator, repetition=1 | 28 | 2379322500 | PASS |
| EDHOC-udp-02 | name=complete-UDP-provisioning-and-protected-App, coaptic_role=responder, repetition=1 | 28 | 2380152400 | PASS |
| EDHOC-udp-03 | name=complete-UDP-provisioning-and-protected-App, coaptic_role=responder, repetition=2 | 28 | 2388559300 | PASS |
| EDHOC-udp-04 | name=complete-UDP-provisioning-and-protected-App, coaptic_role=initiator, repetition=2 | 28 | 2384185500 | PASS |
| EDHOC-udp-05 | name=complete-UDP-provisioning-and-protected-App, coaptic_role=initiator, repetition=3 | 28 | 2367715600 | PASS |
| EDHOC-udp-06 | name=complete-UDP-provisioning-and-protected-App, coaptic_role=responder, repetition=3 | 28 | 2361322400 | PASS |
| EDHOC-udp-07 | name=complete-UDP-provisioning-and-protected-App, coaptic_role=responder, repetition=4 | 28 | 2371726600 | PASS |
| EDHOC-udp-08 | name=complete-UDP-provisioning-and-protected-App, coaptic_role=initiator, repetition=4 | 28 | 2364518200 | PASS |
| EDHOC-udp-09 | name=complete-UDP-provisioning-and-protected-App, coaptic_role=initiator, repetition=5 | 28 | 2379828100 | PASS |
| EDHOC-udp-10 | name=complete-UDP-provisioning-and-protected-App, coaptic_role=responder, repetition=5 | 28 | 2355811500 | PASS |
| EDHOC-udp-11 | name=lost-M4, coaptic_role=initiator | 29 | 4994900400 | PASS |
| EDHOC-udp-12 | name=lost-M4, coaptic_role=responder | 30 | 5077586100 | PASS |
| EDHOC-udp-13 | name=duplicate-M3, coaptic_role=responder | 30 | 2391619100 | PASS |
| EDHOC-udp-14 | name=restart, coaptic_role=initiator | 58 | 5069981200 | PASS |
| EDHOC-udp-15 | name=restart, coaptic_role=responder | 58 | 5088181600 | PASS |
| EDHOC-udp-16 | name=wrong-static-pin-same-kid, coaptic_role=initiator | 3 | 239875200 | PASS |
| EDHOC-udp-17 | name=wrong-static-pin-same-kid, coaptic_role=responder | 4 | 226195100 | PASS |

### options / core `41ea693f0537` / suite `efd9a6102974`


| ID | Inputs | Packets | Wall ns | Result |
| --- | --- | --- | --- | --- |
| EDHOC-options-01 | coaptic_role=responder, group=elective-request, response_type=2 | 12 | - | PASS |
| EDHOC-options-02 | coaptic_role=responder, group=critical-initial, response_type=2 | 10 | - | PASS |
| EDHOC-options-03 | coaptic_role=initiator, group=elective-response, response_type=2 | 8 | - | PASS |
| EDHOC-options-04 | coaptic_role=initiator, group=elective-response, response_type=0 | 10 | - | PASS |
| EDHOC-options-05 | coaptic_role=initiator, group=elective-response, response_type=1 | 8 | - | PASS |
| EDHOC-options-06 | coaptic_role=initiator, group=critical-response, critical_stage=2, response_type=2 | 9 | - | PASS |
| EDHOC-options-07 | coaptic_role=initiator, group=critical-response, critical_stage=2, response_type=0 | 12 | - | PASS |
| EDHOC-options-08 | coaptic_role=initiator, group=critical-response, critical_stage=2, response_type=1 | 9 | - | PASS |
| EDHOC-options-09 | coaptic_role=initiator, group=critical-response, critical_stage=4, response_type=2 | 9 | - | PASS |
| EDHOC-options-10 | coaptic_role=initiator, group=critical-response, critical_stage=4, response_type=0 | 12 | - | PASS |
| EDHOC-options-11 | coaptic_role=initiator, group=critical-response, critical_stage=4, response_type=1 | 9 | - | PASS |

### wire / core `41ea693f0537` / suite `efd9a6102974`


| ID | Inputs | Packets | Wall ns | Result |
| --- | --- | --- | --- | --- |
| EDHOC-wire-01 | direction=to-coaptic, code=1 | 2 | - | PASS |
| EDHOC-wire-02 | name=complete-UDP-provisioning-and-protected-App, coaptic_role=initiator | 28 | 2358748200 | PASS |
| EDHOC-wire-03 | direction=to-coaptic, code=2 | 2 | - | PASS |
| EDHOC-wire-04 | name=complete-UDP-provisioning-and-protected-App, coaptic_role=initiator | 28 | 2364499600 | PASS |
| EDHOC-wire-05 | direction=to-coaptic, code=3 | 4 | - | PASS |
| EDHOC-wire-06 | name=complete-UDP-provisioning-and-protected-App, coaptic_role=initiator | 28 | 2386554600 | PASS |
| EDHOC-wire-07 | direction=from-coaptic, code=1 | 2 | - | PASS |
| EDHOC-wire-08 | name=complete-UDP-provisioning-and-protected-App, coaptic_role=responder | 28 | 2388165600 | PASS |
| EDHOC-wire-09 | direction=from-coaptic, code=2 | 2 | - | PASS |
| EDHOC-wire-10 | name=complete-UDP-provisioning-and-protected-App, coaptic_role=responder | 28 | 2399344000 | PASS |
| EDHOC-wire-11 | direction=from-coaptic, code=3 | 4 | - | PASS |
| EDHOC-wire-12 | name=complete-UDP-provisioning-and-protected-App, coaptic_role=responder | 28 | 2369806300 | PASS |

### recovery / core `5da2509db031` / suite `23e6ff02e92d`


| ID | Inputs | Packets | Wall ns | Result |
| --- | --- | --- | --- | --- |
| EDHOC-recovery-01 | name=one-sided-independent-peer-restart, coaptic_role=initiator, repetition=0 | 29 | 1771506900 | PASS |
| EDHOC-recovery-02 | name=one-sided-independent-peer-restart, coaptic_role=responder, repetition=0 | 27 | 1343379800 | PASS |
| EDHOC-recovery-03 | name=one-sided-independent-peer-restart, coaptic_role=responder, repetition=1 | 27 | 1350517800 | PASS |
| EDHOC-recovery-04 | name=one-sided-independent-peer-restart, coaptic_role=initiator, repetition=1 | 29 | 1638854000 | PASS |
| EDHOC-recovery-05 | name=one-sided-independent-peer-restart, coaptic_role=initiator, repetition=2 | 29 | 1668897700 | PASS |
| EDHOC-recovery-06 | name=one-sided-independent-peer-restart, coaptic_role=responder, repetition=2 | 27 | 1344527500 | PASS |
| EDHOC-recovery-07 | name=one-sided-independent-peer-restart, coaptic_role=responder, repetition=3 | 27 | 1346374000 | PASS |
| EDHOC-recovery-08 | name=one-sided-independent-peer-restart, coaptic_role=initiator, repetition=3 | 29 | 1674297500 | PASS |
| EDHOC-recovery-09 | name=one-sided-independent-peer-restart, coaptic_role=initiator, repetition=4 | 29 | 1684395400 | PASS |
| EDHOC-recovery-10 | name=one-sided-independent-peer-restart, coaptic_role=responder, repetition=4 | 27 | 1356830600 | PASS |
| EDHOC-recovery-11 | name=one-sided-independent-peer-restart, coaptic_role=initiator, fault=lost-M4 | 30 | 4530832400 | PASS |
| EDHOC-recovery-12 | name=one-sided-independent-peer-restart, coaptic_role=initiator, fault=wrong-pin | 40 | 4860894900 | PASS |
| EDHOC-recovery-13 | name=one-sided-Coaptic-process-restart, coaptic_role=initiator | 23 | 919388000 | PASS |
| EDHOC-recovery-14 | name=one-sided-independent-peer-restart, coaptic_role=responder, fault=lost-M4 | 29 | 3398445500 | PASS |
| EDHOC-recovery-15 | name=one-sided-independent-peer-restart, coaptic_role=responder, fault=wrong-pin | 37 | 1874437000 | PASS |
| EDHOC-recovery-16 | name=one-sided-Coaptic-process-restart, coaptic_role=responder | 19 | 894797700 | PASS |

### Retained earlier attempts


| Capture | Core | Suite | Passed | Failed | Observation |
| --- | --- | --- | --- | --- | --- |
| udp | 41ea693f0537 | efd9a6102974 | 16 | 1 | Harness rejected the initiator error POST. |
| recovery | 41ea693f0537 | efd9a6102974 | 15 | 1 | Harness rejected the initiator error POST. |
| udp-2 | 41ea693f0537 | a9813b83588b | 17 | 0 | Checked initiator error. Responder oracle still allowed silence. |
| recovery-2 | 41ea693f0537 | a9813b83588b | 15 | 1 | Harness omitted receipt. Outstanding CON prevented fresh recovery. |
| recovery-3 | 41ea693f0537 | f593015a9720 | 15 | 1 | Receipt misrouted by example. One handler admission, candidate still pending. |
| recovery-4 | 7ac9bf5c0438 | f593015a9720 | 16 | 0 | Same harness after routing fix, before wrong-token control. |

## Block2 interruption

Runner `d3d9aa7a3973406e65e1a9dc41caa6e03f29458e`, binaries from the common recheck. The reference paused for at least 16 seconds after block zero before fetching the other fifteen immutable ranges from the same server socket. The separate client probe discarded requests for block one, checked the first retry and required bounded unsuccessful exit followed by a new process reading all bytes. Exit status alone does not identify a timeout. This tests neither resumption by the original client nor server retention of partial state. See `interruption.rows` and `interruption.policy`.


| Endpoint | Server | Resume ns | Client | Discarded | Restart ns | Observation |
| --- | --- | --- | --- | --- | --- | --- |
| coaptic | PASS | 2112600 | PASS | 3 | 95231900 |  |
| coap-rs | PASS | 2912100 | PASS | 2 | 13047200 |  |
| aiocoap | PASS | 4821900 | PASS | 2 | 225586900 |  |
| libcoap | PASS | 1423300 | PASS | 3 | 13976400 |  |
| go-coap | PASS | 2006200 | FAIL | 1 | 12919600 | Block2 request must clear M |

## Candidate process replay

181/181 live passes at 09e8357. Build suite 24e0c97, run suite fd13ceb.

Repeat the Windows native process campaign after the Observe pacing change. Apply the same live oracles, roles, security profiles, applicability and coverage requirements in process_campaign.manifest.

Run tools/interop/run.py with retained coap-rs and stock libcoap controls, the rebuilt selected_observe.fixed binary and three iterations. Check hashes before and after. Match git ls-tree -rz over prepared suite inputs at build and execution.

Windows IPv4 and applicable IPv6 loopback. Self-pairs remain controls. Two independent OSCORE state traces are authenticated offline. The Coaptic counter Observe trace is also replayed. Other observations retain live grades. No cloud, device, memory, CPU or sustained timing grade.

The candidate and historical columns below share case IDs and row indices. Inspect `candidate_process.capture.cases` for candidate evidence.

## Independent process fixtures

Windows loopback at suite `03403bb63f8d9ba563e955c634c0b77ecec79781` and Coaptic `41ea693f0537f17447a6643aa45134d352d60d64`. These endpoints use coap-rs 0.28.1 and stock libcoap 4.3.5b with mbedTLS 3.6.7. The common adapter grades above retain their original versions and coverage.

Indices select `process_campaign.capture.cases` in [results.json](results.json). Find procedures, expected outcomes and gaps in `process_campaign.manifest`. Each row uses the process runner's live verdict. Only the two independent oscore-state rows also have offline authentication by aiocoap 0.4.16 under [RFC 8613 section 8](https://www.rfc-editor.org/rfc/rfc8613#section-8) and [Appendix C.1](https://www.rfc-editor.org/rfc/rfc8613#appendix-C.1). The unprotected refusal is process evidence only. No physical restart or CPU ranking follows.


| Index | Case | Client | Server | Link | Security | Original | Candidate |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 0 | oscore-state:coaptic->coaptic | coaptic | coaptic | ipv4-loopback | oscore | PASS | PASS |
| 1 | oscore-state:coaptic->libcoap | coaptic | libcoap | ipv4-loopback | oscore | PASS | PASS |
| 2 | oscore-state:libcoap->coaptic | libcoap | coaptic | ipv4-loopback | oscore | PASS | PASS |
| 3 | oscore-faults:coaptic->coaptic | coaptic | coaptic | ipv4-loopback | oscore | PASS | PASS |
| 4 | oscore-block2:coaptic->coaptic | coaptic | coaptic | ipv4-loopback | oscore | PASS | PASS |
| 5 | oscore-faults:coaptic->libcoap | coaptic | libcoap | ipv4-loopback | oscore | PASS | PASS |
| 6 | oscore-block2:coaptic->libcoap | coaptic | libcoap | ipv4-loopback | oscore | PASS | PASS |
| 7 | oscore-faults:libcoap->coaptic | libcoap | coaptic | ipv4-loopback | oscore | PASS | PASS |
| 8 | oscore-block2:libcoap->coaptic | libcoap | coaptic | ipv4-loopback | oscore | PASS | PASS |
| 9 | udp:coaptic->coaptic | coaptic | coaptic | ipv4-loopback | none | PASS | PASS |
| 10 | udp:coaptic->coap-rs | coaptic | coap-rs | ipv4-loopback | none | PASS | PASS |
| 11 | udp:coap-rs->coaptic | coap-rs | coaptic | ipv4-loopback | none | PASS | PASS |
| 12 | udp:coaptic->libcoap | coaptic | libcoap | ipv4-loopback | none | PASS | PASS |
| 13 | udp:libcoap->coaptic | libcoap | coaptic | ipv4-loopback | none | PASS | PASS |
| 14 | dtls:coaptic->coaptic | coaptic | coaptic | ipv4-loopback | psk-dtls | PASS | PASS |
| 15 | dtls:coaptic->coap-rs | coaptic | coap-rs | ipv4-loopback | psk-dtls | PASS | PASS |
| 16 | dtls:coap-rs->coaptic | coap-rs | coaptic | ipv4-loopback | psk-dtls | PASS | PASS |
| 17 | dtls:coaptic->libcoap | coaptic | libcoap | ipv4-loopback | psk-dtls | PASS | PASS |
| 18 | dtls:libcoap->coaptic | libcoap | coaptic | ipv4-loopback | psk-dtls | PASS | PASS |
| 19 | methods-udp:coaptic->coaptic | coaptic | coaptic | ipv4-loopback | none | PASS | PASS |
| 20 | methods-udp:coaptic->coap-rs | coaptic | coap-rs | ipv4-loopback | none | PASS | PASS |
| 21 | methods-udp:coap-rs->coaptic | coap-rs | coaptic | ipv4-loopback | none | PASS | PASS |
| 22 | methods-udp:coaptic->libcoap | coaptic | libcoap | ipv4-loopback | none | PASS | PASS |
| 23 | methods-udp:libcoap->coaptic | libcoap | coaptic | ipv4-loopback | none | PASS | PASS |
| 24 | methods-dtls:coaptic->coaptic | coaptic | coaptic | ipv4-loopback | psk-dtls | PASS | PASS |
| 25 | methods-dtls:coaptic->coap-rs | coaptic | coap-rs | ipv4-loopback | psk-dtls | PASS | PASS |
| 26 | methods-dtls:coap-rs->coaptic | coap-rs | coaptic | ipv4-loopback | psk-dtls | PASS | PASS |
| 27 | methods-dtls:coaptic->libcoap | coaptic | libcoap | ipv4-loopback | psk-dtls | PASS | PASS |
| 28 | methods-dtls:libcoap->coaptic | libcoap | coaptic | ipv4-loopback | psk-dtls | PASS | PASS |
| 29 | methods-ipv6-udp:coaptic->coaptic | coaptic | coaptic | ipv6-loopback | none | PASS | PASS |
| 30 | methods-ipv6-udp:coaptic->coap-rs | coaptic | coap-rs | ipv6-loopback | none | PASS | PASS |
| 31 | methods-ipv6-udp:coap-rs->coaptic | coap-rs | coaptic | ipv6-loopback | none | PASS | PASS |
| 32 | methods-ipv6-udp:coaptic->libcoap | coaptic | libcoap | ipv6-loopback | none | PASS | PASS |
| 33 | methods-ipv6-udp:libcoap->coaptic | libcoap | coaptic | ipv6-loopback | none | PASS | PASS |
| 34 | methods-ipv6-dtls:coaptic->coaptic | coaptic | coaptic | ipv6-loopback | psk-dtls | PASS | PASS |
| 35 | methods-ipv6-dtls:coaptic->coap-rs | coaptic | coap-rs | ipv6-loopback | psk-dtls | PASS | PASS |
| 36 | methods-ipv6-dtls:coap-rs->coaptic | coap-rs | coaptic | ipv6-loopback | psk-dtls | PASS | PASS |
| 37 | methods-ipv6-dtls:coaptic->libcoap | coaptic | libcoap | ipv6-loopback | psk-dtls | PASS | PASS |
| 38 | methods-ipv6-dtls:libcoap->coaptic | libcoap | coaptic | ipv6-loopback | psk-dtls | PASS | PASS |
| 39 | ipv6-udp:coaptic->coaptic | coaptic | coaptic | ipv6-loopback | none | PASS | PASS |
| 40 | ipv6-udp:coaptic->coap-rs | coaptic | coap-rs | ipv6-loopback | none | PASS | PASS |
| 41 | ipv6-udp:coap-rs->coaptic | coap-rs | coaptic | ipv6-loopback | none | PASS | PASS |
| 42 | ipv6-udp:coaptic->libcoap | coaptic | libcoap | ipv6-loopback | none | PASS | PASS |
| 43 | ipv6-udp:libcoap->coaptic | libcoap | coaptic | ipv6-loopback | none | PASS | PASS |
| 44 | ipv6-dtls:coaptic->coaptic | coaptic | coaptic | ipv6-loopback | psk-dtls | PASS | PASS |
| 45 | ipv6-dtls:coaptic->coap-rs | coaptic | coap-rs | ipv6-loopback | psk-dtls | PASS | PASS |
| 46 | ipv6-dtls:coap-rs->coaptic | coap-rs | coaptic | ipv6-loopback | psk-dtls | PASS | PASS |
| 47 | ipv6-dtls:coaptic->libcoap | coaptic | libcoap | ipv6-loopback | psk-dtls | PASS | PASS |
| 48 | ipv6-dtls:libcoap->coaptic | libcoap | coaptic | ipv6-loopback | psk-dtls | PASS | PASS |
| 49 | upload-udp:coaptic->coaptic | coaptic | coaptic | ipv4-loopback | none | PASS | PASS |
| 50 | upload-udp:coaptic->coap-rs | coaptic | coap-rs | ipv4-loopback | none | PASS | PASS |
| 51 | upload-udp:coap-rs->coaptic | coap-rs | coaptic | ipv4-loopback | none | PASS | PASS |
| 52 | upload-udp:coaptic->libcoap | coaptic | libcoap | ipv4-loopback | none | PASS | PASS |
| 53 | upload-udp:libcoap->coaptic | libcoap | coaptic | ipv4-loopback | none | PASS | PASS |
| 54 | upload-dtls:coaptic->coaptic | coaptic | coaptic | ipv4-loopback | psk-dtls | PASS | PASS |
| 55 | upload-dtls:coaptic->coap-rs | coaptic | coap-rs | ipv4-loopback | psk-dtls | PASS | PASS |
| 56 | upload-dtls:coap-rs->coaptic | coap-rs | coaptic | ipv4-loopback | psk-dtls | PASS | PASS |
| 57 | upload-dtls:coaptic->libcoap | coaptic | libcoap | ipv4-loopback | psk-dtls | PASS | PASS |
| 58 | upload-dtls:libcoap->coaptic | libcoap | coaptic | ipv4-loopback | psk-dtls | PASS | PASS |
| 59 | upload-ipv6-udp:coaptic->coaptic | coaptic | coaptic | ipv6-loopback | none | PASS | PASS |
| 60 | upload-ipv6-udp:coaptic->coap-rs | coaptic | coap-rs | ipv6-loopback | none | PASS | PASS |
| 61 | upload-ipv6-udp:coap-rs->coaptic | coap-rs | coaptic | ipv6-loopback | none | PASS | PASS |
| 62 | upload-ipv6-udp:coaptic->libcoap | coaptic | libcoap | ipv6-loopback | none | PASS | PASS |
| 63 | upload-ipv6-udp:libcoap->coaptic | libcoap | coaptic | ipv6-loopback | none | PASS | PASS |
| 64 | upload-ipv6-dtls:coaptic->coaptic | coaptic | coaptic | ipv6-loopback | psk-dtls | PASS | PASS |
| 65 | upload-ipv6-dtls:coaptic->coap-rs | coaptic | coap-rs | ipv6-loopback | psk-dtls | PASS | PASS |
| 66 | upload-ipv6-dtls:coap-rs->coaptic | coap-rs | coaptic | ipv6-loopback | psk-dtls | PASS | PASS |
| 67 | upload-ipv6-dtls:coaptic->libcoap | coaptic | libcoap | ipv6-loopback | psk-dtls | PASS | PASS |
| 68 | upload-ipv6-dtls:libcoap->coaptic | libcoap | coaptic | ipv6-loopback | psk-dtls | PASS | PASS |
| 69 | block1-faults:coaptic | coaptic | coaptic | ipv4-loopback | none | PASS | PASS |
| 70 | block1-scaled:coaptic | coaptic | coaptic | ipv4-loopback | none | PASS | PASS |
| 71 | qblock1-upload:coaptic | coaptic | coaptic | ipv4-loopback | none | PASS | PASS |
| 72 | qblock1-missing:coaptic | coaptic | coaptic | ipv4-loopback | none | PASS | PASS |
| 73 | qblock1-window:coaptic | coaptic | coaptic | ipv4-loopback | none | PASS | PASS |
| 74 | oscore-qblock1:coaptic | coaptic | coaptic | ipv4-loopback | oscore | PASS | PASS |
| 75 | oscore-qblock1-faults:coaptic | coaptic | coaptic | ipv4-loopback | oscore | PASS | PASS |
| 76 | oscore-qblock1-recovery:coaptic->libcoap | coaptic | libcoap | ipv4-loopback | oscore | PASS | PASS |
| 77 | no-response:coaptic | coaptic | coaptic | ipv4-loopback | none | PASS | PASS |
| 78 | no-response-4:coaptic | coaptic | coaptic | ipv4-loopback | none | PASS | PASS |
| 79 | discovery:coaptic | coaptic | coaptic | ipv4-loopback | none | PASS | PASS |
| 80 | separate:coaptic | coaptic | coaptic | ipv4-loopback | none | PASS | PASS |
| 81 | separate:coap-rs | coaptic | coap-rs | ipv4-loopback | none | PASS | PASS |
| 82 | separate-client:coaptic->coap-rs | coaptic | coap-rs | ipv4-loopback | none | PASS | PASS |
| 83 | separate-loss:coaptic->coap-rs | coaptic | coap-rs | ipv4-loopback | none | PASS | PASS |
| 84 | ipv6-separate-loss:coaptic->coap-rs | coaptic | coap-rs | ipv6-loopback | none | PASS | PASS |
| 85 | separate-loss:coaptic->coaptic | coaptic | coaptic | ipv4-loopback | none | PASS | PASS |
| 86 | separate-loss:coap-rs->coaptic | coap-rs | coaptic | ipv4-loopback | none | PASS | PASS |
| 87 | no-response-5:coaptic | coaptic | coaptic | ipv4-loopback | none | PASS | PASS |
| 88 | observe:coaptic | coaptic | coaptic | ipv4-loopback | none | PASS | PASS |
| 89 | conditional:coaptic | coaptic | coaptic | ipv4-loopback | none | PASS | PASS |
| 90 | conditional:libcoap | coaptic | libcoap | ipv4-loopback | none | PASS | PASS |
| 91 | merge-patch:coaptic->coaptic | coaptic | coaptic | ipv4-loopback | none | PASS | PASS |
| 92 | merge-patch:coaptic->libcoap | coaptic | libcoap | ipv4-loopback | none | PASS | PASS |
| 93 | merge-patch:libcoap->coaptic | libcoap | coaptic | ipv4-loopback | none | PASS | PASS |
| 94 | merge-patch:coaptic->coap-rs | coaptic | coap-rs | ipv4-loopback | none | PASS | PASS |
| 95 | json-patch:coaptic->coaptic | coaptic | coaptic | ipv4-loopback | none | PASS | PASS |
| 96 | json-patch:coaptic->libcoap | coaptic | libcoap | ipv4-loopback | none | PASS | PASS |
| 97 | json-patch:libcoap->coaptic | libcoap | coaptic | ipv4-loopback | none | PASS | PASS |
| 98 | json-patch:coaptic->coap-rs | coaptic | coap-rs | ipv4-loopback | none | PASS | PASS |
| 99 | separate-client:coaptic->coaptic | coaptic | coaptic | ipv4-loopback | none | PASS | PASS |
| 100 | separate-client:coap-rs->coaptic | coap-rs | coaptic | ipv4-loopback | none | PASS | PASS |
| 101 | separate-client:libcoap->coaptic | libcoap | coaptic | ipv4-loopback | none | PASS | PASS |
| 102 | separate-client:coaptic->libcoap | coaptic | libcoap | ipv4-loopback | none | PASS | PASS |
| 103 | con-qblock1-loss:coaptic->libcoap | coaptic | libcoap | ipv4-loopback | none | PASS | PASS |
| 104 | relay-cap-256:coaptic->libcoap | coaptic | libcoap | ipv4-loopback | none | PASS | PASS |
| 105 | ipv6-relay-cap-256:coaptic->libcoap | coaptic | libcoap | ipv6-loopback | none | PASS | PASS |
| 106 | ipv6-con-qblock1-loss:coaptic->libcoap | coaptic | libcoap | ipv6-loopback | none | PASS | PASS |
| 107 | qblock1-interop:coaptic->coaptic | coaptic | coaptic | ipv4-loopback | none | PASS | PASS |
| 108 | qblock1-interop:coaptic->libcoap | coaptic | libcoap | ipv4-loopback | none | PASS | PASS |
| 109 | qblock1-interop:libcoap->coaptic | libcoap | coaptic | ipv4-loopback | none | PASS | PASS |
| 110 | qblock2-interop:coaptic->coaptic | coaptic | coaptic | ipv4-loopback | none | PASS | PASS |
| 111 | qblock2-interop:coaptic->libcoap | coaptic | libcoap | ipv4-loopback | none | PASS | PASS |
| 112 | qblock2-interop:libcoap->coaptic | libcoap | coaptic | ipv4-loopback | none | PASS | PASS |
| 113 | qblock2-missing:coaptic->coaptic | coaptic | coaptic | ipv4-loopback | none | PASS | PASS |
| 114 | qblock2-missing:libcoap->coaptic | libcoap | coaptic | ipv4-loopback | none | PASS | PASS |
| 115 | qblock2-missing:coaptic->libcoap | coaptic | libcoap | ipv4-loopback | none | PASS | PASS |
| 116 | ipv6-qblock2-loss:coaptic->libcoap | coaptic | libcoap | ipv6-loopback | none | PASS | PASS |
| 117 | ipv6-con-qblock2-loss:coaptic->libcoap | coaptic | libcoap | ipv6-loopback | none | PASS | PASS |
| 118 | con-qblock2-loss:coaptic->libcoap | coaptic | libcoap | ipv4-loopback | none | PASS | PASS |
| 119 | qblock2-reorder:coaptic->coaptic | coaptic | coaptic | ipv4-loopback | none | PASS | PASS |
| 120 | qblock2-window:coaptic->coaptic | coaptic | coaptic | ipv4-loopback | none | PASS | PASS |
| 121 | qblock2-window:coaptic->libcoap | coaptic | libcoap | ipv4-loopback | none | PASS | PASS |
| 122 | qblock2-window:libcoap->coaptic | libcoap | coaptic | ipv4-loopback | none | PASS | PASS |
| 123 | observe-client:coaptic->coaptic | coaptic | coaptic | ipv4-loopback | none | PASS | PASS |
| 124 | observe-client:coaptic->libcoap | coaptic | libcoap | ipv4-loopback | none | PASS | PASS |
| 125 | observe-client:libcoap->coaptic | libcoap | coaptic | ipv4-loopback | none | PASS | PASS |
| 126 | observe-client:coaptic->coap-rs | coaptic | coap-rs | ipv4-loopback | none | PASS | PASS |
| 127 | observe-oscore:coaptic->coaptic | coaptic | coaptic | ipv4-loopback | oscore | PASS | PASS |
| 128 | observe-oscore:coaptic->libcoap | coaptic | libcoap | ipv4-loopback | oscore | PASS | PASS |
| 129 | observe-oscore:libcoap->coaptic | libcoap | coaptic | ipv4-loopback | oscore | PASS | PASS |
| 130 | observe-dtls:coaptic->coaptic | coaptic | coaptic | ipv4-loopback | psk-dtls | PASS | PASS |
| 131 | observe-dtls:coaptic->libcoap | coaptic | libcoap | ipv4-loopback | psk-dtls | PASS | PASS |
| 132 | observe-dtls:libcoap->coaptic | libcoap | coaptic | ipv4-loopback | psk-dtls | PASS | PASS |
| 133 | oscore-echo:coaptic->coaptic | coaptic | coaptic | ipv4-loopback | oscore | PASS | PASS |
| 134 | oscore-replay-restore:coaptic | coaptic | coaptic | ipv4-loopback | oscore | PASS | PASS |
| 135 | concurrent-oscore:coaptic | coaptic | coaptic | ipv4-loopback | oscore | PASS | PASS |
| 136 | empty-request-tag:coaptic | coaptic | coaptic | ipv4-loopback | none | PASS | PASS |
| 137 | problem-details:coaptic | coaptic | coaptic | ipv4-loopback | none | PASS | PASS |
| 138 | concurrent-counter:coaptic | coaptic | coaptic | ipv4-loopback | none | PASS | PASS |
| 139 | concurrent-counter:coap-rs | coap-rs | coap-rs | ipv4-loopback | none | PASS | PASS |
| 140 | block1-szx:coaptic | coaptic | coaptic | ipv4-loopback | none | PASS | PASS |
| 141 | block1-szx:coap-rs | coaptic | coap-rs | ipv4-loopback | none | PASS | PASS |
| 142 | block1-szx:libcoap | coaptic | libcoap | ipv4-loopback | none | PASS | PASS |
| 143 | oscore-upload:coaptic->coaptic | coaptic | coaptic | ipv4-loopback | oscore | PASS | PASS |
| 144 | oscore-upload-faults:coaptic->coaptic | coaptic | coaptic | ipv4-loopback | oscore | PASS | PASS |
| 145 | oscore-upload:coaptic->libcoap | coaptic | libcoap | ipv4-loopback | oscore | PASS | PASS |
| 146 | oscore-upload-faults:coaptic->libcoap | coaptic | libcoap | ipv4-loopback | oscore | PASS | PASS |
| 147 | oscore-upload:libcoap->coaptic | libcoap | coaptic | ipv4-loopback | oscore | PASS | PASS |
| 148 | oscore-upload-faults:libcoap->coaptic | libcoap | coaptic | ipv4-loopback | oscore | PASS | PASS |
| 149 | dtls-reconnect:coaptic->coaptic | coaptic | coaptic | ipv4-loopback | psk-dtls | PASS | PASS |
| 150 | dtls-reconnect:coap-rs->coaptic | coap-rs | coaptic | ipv4-loopback | psk-dtls | PASS | PASS |
| 151 | dtls-reconnect:libcoap->coaptic | libcoap | coaptic | ipv4-loopback | psk-dtls | PASS | PASS |
| 152 | dtls-churn:coaptic->coaptic | coaptic | coaptic | ipv4-loopback | psk-dtls | PASS | PASS |
| 153 | dtls-reconnect:coaptic->coap-rs | coaptic | coap-rs | ipv4-loopback | psk-dtls | PASS | PASS |
| 154 | dtls-reconnect:coap-rs->coap-rs | coap-rs | coap-rs | ipv4-loopback | psk-dtls | PASS | PASS |
| 155 | dtls-reconnect:libcoap->coap-rs | libcoap | coap-rs | ipv4-loopback | psk-dtls | PASS | PASS |
| 156 | dtls-churn:coaptic->coap-rs | coaptic | coap-rs | ipv4-loopback | psk-dtls | PASS | PASS |
| 157 | dtls-clean-reconnect:coaptic->libcoap | coaptic | libcoap | ipv4-loopback | psk-dtls | PASS | PASS |
| 158 | reliability:coaptic->drop-reply | coaptic | coaptic | ipv4-loopback | none | PASS | PASS |
| 159 | reliability:coaptic->duplicate-request | coaptic | coaptic | ipv4-loopback | none | PASS | PASS |
| 160 | reliability:coaptic->blackhole | coaptic | coaptic | ipv4-loopback | none | PASS | PASS |
| 161 | reliability:coaptic->restart | coaptic | coaptic | ipv4-loopback | none | PASS | PASS |
| 162 | reliability:coap-rs->drop-reply | coap-rs | coaptic | ipv4-loopback | none | PASS | PASS |
| 163 | reliability:coap-rs->duplicate-request | coap-rs | coaptic | ipv4-loopback | none | PASS | PASS |
| 164 | reliability:coap-rs->blackhole | coap-rs | coaptic | ipv4-loopback | none | PASS | PASS |
| 165 | reliability:coap-rs->restart | coap-rs | coaptic | ipv4-loopback | none | PASS | PASS |
| 166 | reliability:libcoap->drop-reply | libcoap | coaptic | ipv4-loopback | none | PASS | PASS |
| 167 | reliability:libcoap->duplicate-request | libcoap | coaptic | ipv4-loopback | none | PASS | PASS |
| 168 | reliability:libcoap->blackhole | libcoap | coaptic | ipv4-loopback | none | PASS | PASS |
| 169 | reliability:libcoap->restart | libcoap | coaptic | ipv4-loopback | none | PASS | PASS |
| 170 | reliability:coaptic->coap-rs->drop-reply | coaptic | coap-rs | ipv4-loopback | none | PASS | PASS |
| 171 | reliability:coaptic->coap-rs->duplicate-request | coaptic | coap-rs | ipv4-loopback | none | PASS | PASS |
| 172 | reliability:coaptic->coap-rs->blackhole | coaptic | coap-rs | ipv4-loopback | none | PASS | PASS |
| 173 | reliability:coaptic->coap-rs->restart | coaptic | coap-rs | ipv4-loopback | none | PASS | PASS |
| 174 | reliability:coaptic->libcoap->drop-reply | coaptic | libcoap | ipv4-loopback | none | PASS | PASS |
| 175 | reliability:coaptic->libcoap->duplicate-request | coaptic | libcoap | ipv4-loopback | none | PASS | PASS |
| 176 | reliability:coaptic->libcoap->blackhole | coaptic | libcoap | ipv4-loopback | none | PASS | PASS |
| 177 | reliability:coaptic->libcoap->restart | coaptic | libcoap | ipv4-loopback | none | PASS | PASS |
| 178 | delay-reply:coaptic->coaptic | coaptic | coaptic | ipv4-loopback | none | PASS | PASS |
| 179 | delay-reply:coap-rs->coaptic | coap-rs | coaptic | ipv4-loopback | none | PASS | PASS |
| 180 | delay-reply:libcoap->coaptic | libcoap | coaptic | ipv4-loopback | none | PASS | PASS |

## Cases and acceptance criteria

| Case | Role | Standard | Requirement | Acceptance criteria | Open work |
| --- | --- | --- | --- | --- | --- |
| P-GET | both | [RFC 7252, section 5.8.1](https://www.rfc-editor.org/rfc/rfc7252.html#section-5.8.1), [RFC 7252, section 5.3.1](https://www.rfc-editor.org/rfc/rfc7252.html#section-5.3.1) | Fixture requires 2.05 and body. Server token echo is MUST. | GET /test produces 2.05 with the exact fixture body and the request token. |  |
| P-MISSING | both | [RFC 7252, section 5.9.2.5](https://www.rfc-editor.org/rfc/rfc7252.html#section-5.9.2.5) | Fixture contract | GET /missing produces 4.04. A diagnostic payload is allowed. |  |
| P-PATH | both | [RFC 7252, section 5.10.1](https://www.rfc-editor.org/rfc/rfc7252.html#section-5.10.1) | Option semantics | Two Uri-Path options route to /nested/test. The client emits one option per segment. |  |
| P-NON | server | [RFC 7252, section 5.2.3](https://www.rfc-editor.org/rfc/rfc7252.html#section-5.2.3) | Conditional response rules and fixture contract | The mapped resource replies to a NON GET with separate NON or CON 2.05 and the request token. |  |
| P-SEPARATE | client | [RFC 7252, section 5.2.2](https://www.rfc-editor.org/rfc/rfc7252.html#section-5.2.2) | Conditional MUST | After Empty ACK, the client accepts a separate CON response and sends an Empty ACK for its new MID. |  |
| R-FIRST-LOSS | client | [RFC 7252, section 4.2](https://www.rfc-editor.org/rfc/rfc7252.html#section-4.2) | Single-drop profile recovery | With the first CON request dropped, the client sends the same request after one to six seconds and completes. |  |
| R-DUPLICATE | server | [RFC 7252, section 4.5](https://www.rfc-editor.org/rfc/rfc7252.html#section-4.5) | SHOULD with idempotent relaxation | A second identical CON GET from the same endpoint yields the same ACK. This observes wire behavior only. |  |
| I-GET | pair | [RFC 7252, section 5.8.1](https://www.rfc-editor.org/rfc/rfc7252.html#section-5.8.1) | Fixture contract | Client receives 2.05 with the same exact fixture bytes from each other implementation. |  |
| I-MISSING | pair | [RFC 7252, section 5.9.2.5](https://www.rfc-editor.org/rfc/rfc7252.html#section-5.9.2.5) | Fixture contract | Client receives 4.04 from each other implementation. A diagnostic payload is allowed. |  |
| I-PATH | pair | [RFC 7252, section 5.10.1](https://www.rfc-editor.org/rfc/rfc7252.html#section-5.10.1) | Fixture contract | The two-segment request reaches the right resource on each other implementation. |  |
| I-FIRST-LOSS | pair | [RFC 7252, section 4.2](https://www.rfc-editor.org/rfc/rfc7252.html#section-4.2) | Single-drop profile recovery | Drop the first CON at the relay. The peer accepts the same request after one to six seconds and the original client receives the expected response. |  |
| I-BLOCK2 | pair | [RFC 7959, section 2.4](https://www.rfc-editor.org/rfc/rfc7959.html#section-2.4), [RFC 7959, section 2.2](https://www.rfc-editor.org/rfc/rfc7959.html#section-2.2), [RFC 7959, section 2.3](https://www.rfc-editor.org/rfc/rfc7959.html#section-2.3) | Conditional. Block2 request sender MUST clear M. | Verify the negotiated size, exact on-wire assembly and exact final client body in a directed transfer of the 1024-byte fixture. |  |
| I-BLOCK2-LOSS | pair | [RFC 7959, section 2.4](https://www.rfc-editor.org/rfc/rfc7959.html#section-2.4), [RFC 7959, section 2.2](https://www.rfc-editor.org/rfc/rfc7959.html#section-2.2), [RFC 7959, section 2.3](https://www.rfc-editor.org/rfc/rfc7959.html#section-2.3), [RFC 7252, section 4.2](https://www.rfc-editor.org/rfc/rfc7252.html#section-4.2) | Conditional. Block2 request sender MUST clear M. | Relay discards the second CON GET. Require identical bytes and client endpoint after one to six seconds, consistent representation and exact assembled result. |  |
| P-DISCOVERY | server | [RFC 6690, section 4](https://www.rfc-editor.org/rfc/rfc6690.html#section-4) | Conditional | Discovery returns the configured resources in CoRE Link Format. | Discovery fixture and independent parser are pending. |
| P-OBSERVE | both | [RFC 7641, section 3](https://www.rfc-editor.org/rfc/rfc7641.html#section-3) | Conditional | Register, receive updates in order and cancel an observation. | Shared observable resource and clock are pending. |
| P-BLOCK1 | both | [RFC 7959, section 2.5](https://www.rfc-editor.org/rfc/rfc7959.html#section-2.5) | Conditional | Apply a multi-block upload once and assemble the exact bytes. | Shared write fixture is pending. |
| P-BLOCK2 | both | [RFC 7959, section 2.4](https://www.rfc-editor.org/rfc/rfc7959.html#section-2.4), [RFC 7959, section 2.2](https://www.rfc-editor.org/rfc/rfc7959.html#section-2.2), [RFC 7959, section 2.3](https://www.rfc-editor.org/rfc/rfc7959.html#section-2.3) | Conditional. Block2 request sender MUST clear M. | Retrieve the 1024-byte fixture with CON GETs, negotiate blocks of 64 bytes or less, and match offsets, more flags and exact body. |  |
| P-EXT-TOKEN | both | [RFC 8974, section 2](https://www.rfc-editor.org/rfc/rfc8974.html#section-2) | Conditional | Exchange a request with an extended token when configured. | Extended-token adapters are pending. |
| P-REQUEST-TAG | both | [RFC 9175, section 3](https://www.rfc-editor.org/rfc/rfc9175.html#section-3) | Conditional | Support the selected Request-Tag profile during independent block-wise operations. | Request-Tag adapters are pending. |
| P-QBLOCK | both | [RFC 9177, section 4](https://www.rfc-editor.org/rfc/rfc9177.html#section-4) | Conditional | Complete a Q-Block transfer under the selected profile. | Q-Block transfer fixture is pending. |
| S-OSCORE-KAT | both | [RFC 8613, appendix C.1](https://www.rfc-editor.org/rfc/rfc8613.html#appendix-C.1) | Published reference vector | Using the C.1 public master secret, salt and IDs, derive exactly the published sender key, recipient key and common IV for the role. |  |
| S-OSCORE-INTEROP | pair | [RFC 8613, section 8](https://www.rfc-editor.org/rfc/rfc8613.html#section-8) | Conditional | Complete a protected request and response using matching test contexts. | Independent protected adapters and fixture contexts are pending. |
| S-EDHOC | pair | [RFC 9528, section 5](https://www.rfc-editor.org/rfc/rfc9528.html#section-5) | Conditional | Establish equal application key material with the negotiated test profile. | Independent method- and suite-matched EDHOC adapters are pending. |
| S-EDHOC-COAP | pair | [RFC 9668, section 2](https://www.rfc-editor.org/rfc/rfc9668.html#section-2) | Conditional | Complete the sequential EDHOC-over-CoAP operation and use the resulting OSCORE context. | Sequential flow adapters are pending. |
| S-EDHOC-COMBINED | pair | [RFC 9668, section 3](https://www.rfc-editor.org/rfc/rfc9668.html#section-3) | Optional | Complete the optional combined EDHOC and OSCORE request flow. | Combined flow adapters are pending. |
| S-PERSISTENCE | both | [RFC 8613, section 7.5](https://www.rfc-editor.org/rfc/rfc8613.html#section-7.5) | Conditional | Verify the declared nonce and replay guarantees after actual power loss. | Requires a power controller, storage configuration and device-specific evidence. |
| R-CAPACITY | both | Benchmark profile | Configured resource contract | Measure capacity and documented behavior at the configured ceiling. | Comparable capacity profiles and instrumentation are pending. |
| R-BLOCK2-LOSS | client | [RFC 7959, section 2.4](https://www.rfc-editor.org/rfc/rfc7959.html#section-2.4), [RFC 7252, section 4.2](https://www.rfc-editor.org/rfc/rfc7252.html#section-4.2), [RFC 7959, section 2.2](https://www.rfc-editor.org/rfc/rfc7959.html#section-2.2), [RFC 7959, section 2.3](https://www.rfc-editor.org/rfc/rfc7959.html#section-2.3) | Single-drop profile recovery | Drop the request for the second Block2 segment. The same request is sent again after one to six seconds and the assembled body matches. |  |
| R-INTERRUPTION | both | [RFC 7959, section 2.4](https://www.rfc-editor.org/rfc/rfc7959.html#section-2.4) | Benchmark scenario | Resume or restart a block-wise transfer after an extended link outage and verify the completed body. | Needs a common outage duration, restart policy and recovery budget. |
| R-SOAK | both | Benchmark profile | Configured resource contract | Complete a timed workload within declared error and resource budgets. | Common workload and independent memory measurement are pending. |

## Capabilities reported in sources

Documented and partial cells describe capabilities reported for a version or candidate. Unverified means no matching claim was recorded. See [sources and limitations](#sources-and-limitations).

| Specification | Coaptic | coap-lite | aiocoap | coap-rs | plgd/go-coap | libcoap | Eclipse Californium | RIOT gcoap | Zephyr CoAP |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| [RFC 7252](https://www.rfc-editor.org/rfc/rfc7252.html) | partial | partial | partial | documented | documented | documented | documented | partial | partial |
| [RFC 6690](https://www.rfc-editor.org/rfc/rfc6690.html) | documented | documented | documented | unverified | unverified | documented | unverified | documented | partial |
| [RFC 7641](https://www.rfc-editor.org/rfc/rfc7641.html) | partial | partial | partial | unverified | unverified | documented | documented | partial | partial |
| [RFC 7959](https://www.rfc-editor.org/rfc/rfc7959.html) | documented | documented | documented | unverified | unverified | documented | documented | partial | partial |
| [RFC 7967](https://www.rfc-editor.org/rfc/rfc7967.html) | partial | unverified | documented | unverified | unverified | documented | unverified | unverified | unverified |
| [RFC 8132](https://www.rfc-editor.org/rfc/rfc8132.html) | partial | unverified | partial | unverified | unverified | documented | unverified | unverified | unverified |
| [RFC 8323](https://www.rfc-editor.org/rfc/rfc8323.html) | out-of-scope | unverified | partial | unverified | unverified | documented | unverified | unverified | partial |
| [RFC 8516](https://www.rfc-editor.org/rfc/rfc8516.html) | documented | partial | unverified | unverified | unverified | documented | unverified | unverified | unverified |
| [RFC 8613](https://www.rfc-editor.org/rfc/rfc8613.html) | partial | unverified | partial | unverified | unverified | documented | documented | unverified | partial |
| [RFC 8768](https://www.rfc-editor.org/rfc/rfc8768.html) | partial | unverified | unverified | unverified | unverified | documented | unverified | unverified | unverified |
| [RFC 8949](https://www.rfc-editor.org/rfc/rfc8949.html) | partial | unverified | unverified | unverified | unverified | unverified | unverified | unverified | unverified |
| [RFC 8974](https://www.rfc-editor.org/rfc/rfc8974.html) | partial | unverified | unverified | unverified | unverified | documented | unverified | unverified | unverified |
| [RFC 9175](https://www.rfc-editor.org/rfc/rfc9175.html) | partial | unverified | unverified | unverified | unverified | documented | unverified | unverified | unverified |
| [RFC 9176](https://www.rfc-editor.org/rfc/rfc9176.html) | out-of-scope | unverified | partial | unverified | unverified | unverified | unverified | unverified | unverified |
| [RFC 9177](https://www.rfc-editor.org/rfc/rfc9177.html) | partial | unverified | unverified | unverified | unverified | documented | unverified | unverified | unverified |
| [RFC 9290](https://www.rfc-editor.org/rfc/rfc9290.html) | partial | unverified | unverified | unverified | unverified | unverified | unverified | unverified | unverified |
| [RFC 9528](https://www.rfc-editor.org/rfc/rfc9528.html) | partial | unverified | partial | unverified | unverified | unverified | unverified | unverified | unverified |
| [RFC 9668](https://www.rfc-editor.org/rfc/rfc9668.html) | partial | unverified | unverified | unverified | unverified | unverified | unverified | unverified | unverified |
| [RFC 10020](https://www.rfc-editor.org/rfc/rfc10020.html) | out-of-scope | unverified | unverified | unverified | unverified | unverified | unverified | unverified | unverified |
| [RFC 10021](https://www.rfc-editor.org/rfc/rfc10021.html) | out-of-scope | unverified | unverified | unverified | unverified | unverified | unverified | unverified | unverified |

## Sources and limitations

### Coaptic

[Implementation source](https://github.com/jeffglousher/coaptic/blob/ac307747d60931fe54de82ec72e0189076ddd0d6/architecture/IETF-RFC-PLAN.md)

- RFC 7252 · partial · Unicast UDP origin client and server. DTLS, proxy, cache and multicast roles are outside the declared profile. [Source](https://github.com/jeffglousher/coaptic/blob/ac307747d60931fe54de82ec72e0189076ddd0d6/architecture/requirements/CORE-PROFILES.md)
- RFC 6690 · documented · Direct resource discovery and link metadata. [Source](https://github.com/jeffglousher/coaptic/blob/ac307747d60931fe54de82ec72e0189076ddd0d6/architecture/requirements/RFC6690.md)
- RFC 7641 · partial · Selected unicast GET and FETCH Observe profiles with bounded state. [Source](https://github.com/jeffglousher/coaptic/blob/ac307747d60931fe54de82ec72e0189076ddd0d6/architecture/requirements/OBSERVE-TRANSFERS.md)
- RFC 7959 · documented · Classic Block1 and Block2 in direct endpoint roles. [Source](https://github.com/jeffglousher/coaptic/blob/ac307747d60931fe54de82ec72e0189076ddd0d6/architecture/requirements/OBSERVE-TRANSFERS.md)
- RFC 7967 · partial · Selected masks and interactions. [Source](https://github.com/jeffglousher/coaptic/blob/ac307747d60931fe54de82ec72e0189076ddd0d6/architecture/requirements/OBSERVE-TRANSFERS.md)
- RFC 8132 · partial · Method dispatch and selected FETCH observation. Patch document semantics are application contracts. [Source](https://github.com/jeffglousher/coaptic/blob/ac307747d60931fe54de82ec72e0189076ddd0d6/architecture/IETF-RFC-PLAN.md)
- RFC 8323 · out-of-scope · BERT codecs exist. Reliable-session transports are outside the declared profile. [Source](https://github.com/jeffglousher/coaptic/blob/ac307747d60931fe54de82ec72e0189076ddd0d6/architecture/IETF-RFC-PLAN.md)
- RFC 8516 · documented · 4.29 and 5.03 handling for bounded overload. [Source](https://github.com/jeffglousher/coaptic/blob/ac307747d60931fe54de82ec72e0189076ddd0d6/architecture/requirements/CORE-PROFILES.md)
- RFC 8613 · partial · Pairwise AES-CCM-16-64-128 and HKDF-SHA-256 with the oscore feature. [Source](https://github.com/jeffglousher/coaptic/blob/ac307747d60931fe54de82ec72e0189076ddd0d6/architecture/requirements/SECURITY-PROFILES.md)
- RFC 8768 · partial · Option codec and 5.08 code. Proxy forwarding is outside the declared profile. [Source](https://github.com/jeffglousher/coaptic/blob/ac307747d60931fe54de82ec72e0189076ddd0d6/architecture/IETF-RFC-PLAN.md)
- RFC 8949 · partial · Selected encodings for the security profiles and bounded problem details. [Source](https://github.com/jeffglousher/coaptic/blob/ac307747d60931fe54de82ec72e0189076ddd0d6/architecture/IETF-RFC-PLAN.md)
- RFC 8974 · partial · Extended UDP tokens, probing and capacity refusal for bounded token storage. [Source](https://github.com/jeffglousher/coaptic/blob/ac307747d60931fe54de82ec72e0189076ddd0d6/architecture/requirements/CORE-PROFILES.md)
- RFC 9175 · partial · Selected Echo and Request-Tag behavior. Deployment authentication policy belongs to the caller. [Source](https://github.com/jeffglousher/coaptic/blob/ac307747d60931fe54de82ec72e0189076ddd0d6/architecture/requirements/CORE-PROFILES.md)
- RFC 9176 · out-of-scope · Resource Directory excluded from the declared profile. [Source](https://github.com/jeffglousher/coaptic/blob/ac307747d60931fe54de82ec72e0189076ddd0d6/architecture/IETF-RFC-PLAN.md)
- RFC 9177 · partial · Unicast Q-Block with bounded receive and send state. [Source](https://github.com/jeffglousher/coaptic/blob/ac307747d60931fe54de82ec72e0189076ddd0d6/architecture/requirements/OBSERVE-TRANSFERS.md)
- RFC 9290 · partial · Bounded CBOR problem details. [Source](https://github.com/jeffglousher/coaptic/blob/ac307747d60931fe54de82ec72e0189076ddd0d6/architecture/requirements/CORE-PROFILES.md)
- RFC 9528 · partial · Feature edhoc enables method 3, suites 2 and 3, pinned CCS/kid credentials and required message_4. [Source](https://github.com/jeffglousher/coaptic/blob/ac307747d60931fe54de82ec72e0189076ddd0d6/architecture/requirements/SECURITY-PROFILES.md)
- RFC 9668 · partial · Sequential profile with the edhoc feature. Combined EDHOC and OSCORE request is excluded. [Source](https://github.com/jeffglousher/coaptic/blob/ac307747d60931fe54de82ec72e0189076ddd0d6/architecture/requirements/RFC7252-EDHOC-OPTIONS.md)
- RFC 10020 · out-of-scope · Group and multicast roles excluded from the declared profile. [Source](https://github.com/jeffglousher/coaptic/blob/ac307747d60931fe54de82ec72e0189076ddd0d6/architecture/IETF-RFC-PLAN.md)
- RFC 10021 · out-of-scope · Group security excluded from the declared profile. [Source](https://github.com/jeffglousher/coaptic/blob/ac307747d60931fe54de82ec72e0189076ddd0d6/architecture/IETF-RFC-PLAN.md)

### coap-lite

[Implementation source](https://docs.rs/coap-lite/0.13.3/coap_lite/)

- RFC 7252 · partial · Low-level message library. The application supplies the UDP socket and exchange engine. [Source](https://docs.rs/coap-lite/0.13.3/coap_lite/)
- RFC 6690 · documented · Versioned crate documentation lists CoRE Link Format support. [Source](https://docs.rs/coap-lite/0.13.3/coap_lite/)
- RFC 7641 · partial · Versioned documentation lists the Observe option. Application-driver behavior requires its own evidence. [Source](https://docs.rs/coap-lite/0.13.3/coap_lite/)
- RFC 7959 · documented · Versioned crate documentation lists block-wise transfers. [Source](https://docs.rs/coap-lite/0.13.3/coap_lite/)
- RFC 8516 · partial · The crate lists the response code. Overload policy depends on the application. [Source](https://docs.rs/coap-lite/0.13.3/coap_lite/)

### aiocoap

[Implementation source](https://aiocoap.readthedocs.io/en/0.4.16/)

- RFC 7252 · partial · Client and server. Documentation identifies partial client multicast, experimental DTLS and no library cache. [Source](https://aiocoap.readthedocs.io/en/0.4.16/#features-standards)
- RFC 6690 · documented · WKCResource can serve application/link-format discovery from application resources. [Source](https://aiocoap.readthedocs.io/en/0.4.16/module/aiocoap.resource.html#aiocoap.resource.WKCResource)
- RFC 7641 · partial · Basic client and server roles. Reordering, reregistration and active cancellation are listed as missing. [Source](https://aiocoap.readthedocs.io/en/0.4.16/#features-standards)
- RFC 7959 · documented · Atomic and random-access blockwise. [Source](https://aiocoap.readthedocs.io/en/0.4.16/#features-standards)
- RFC 7967 · documented · No-Response option listed. [Source](https://aiocoap.readthedocs.io/en/0.4.16/#features-standards)
- RFC 8132 · partial · Types and codes, with FETCH observation. [Source](https://aiocoap.readthedocs.io/en/0.4.16/#features-standards)
- RFC 8323 · partial · TCP, TLS and WebSockets. TLS is limited to server certificates. [Source](https://aiocoap.readthedocs.io/en/0.4.16/#features-standards)
- RFC 8613 · partial · Client support with optional dependencies. Protected servers require application integration. [Source](https://aiocoap.readthedocs.io/en/0.4.16/#features-standards)
- RFC 9176 · partial · Directory server and registration helper. Group and security support are limited. [Source](https://aiocoap.readthedocs.io/en/0.4.16/#features-standards)
- RFC 9528 · partial · Experimental EDHOC for configured peers using lakers. [Source](https://aiocoap.readthedocs.io/en/0.4.16/#features-standards)
- RFC 10021 · unverified · The 0.4.16 notes identify an earlier draft profile. Conformance to the published RFC is unverified. [Source](https://aiocoap.readthedocs.io/en/0.4.16/#features-standards)

### coap-rs

[Implementation source](https://docs.rs/coap/0.29.0/coap/)

- RFC 7252 · documented · UDP client and server APIs. Individual protocol obligations require observed cases. [Source](https://docs.rs/coap/0.29.0/coap/)

### plgd/go-coap

[Implementation source](https://pkg.go.dev/github.com/plgd-dev/go-coap/v3@v3.6.0/udp)

- RFC 7252 · documented · UDP client and server APIs. Individual protocol obligations require observed cases. [Source](https://pkg.go.dev/github.com/plgd-dev/go-coap/v3@v3.6.0/udp)

### libcoap

[Implementation source](https://www.libcoap.net/doc/reference/4.3.5/)

- RFC 7252 · documented · C implementation with client and server APIs. Transport modes depend on the build. [Source](https://www.libcoap.net/doc/reference/4.3.5/)
- RFC 6690 · documented · Built-in discovery resource with server attribute and query support. [Source](https://libcoap.net/doc/reference/4.3.5/man_coap_print_wellknown.html)
- RFC 7641 · documented · Observe listed in the 4.3.5 documentation. [Source](https://www.libcoap.net/doc/reference/4.3.5/)
- RFC 7959 · documented · Block transfer API and configuration for library-managed transfers. [Source](https://www.libcoap.net/doc/reference/4.3.5/group__block.html)
- RFC 7967 · documented · No-Response option listed. [Source](https://www.libcoap.net/doc/reference/4.3.5/)
- RFC 8132 · documented · PATCH and FETCH listed. Application payload semantics need their own evidence. [Source](https://www.libcoap.net/doc/reference/4.3.5/)
- RFC 8323 · documented · TCP, TLS and WebSockets listed. Backend and transport build settings apply. [Source](https://www.libcoap.net/doc/reference/4.3.5/)
- RFC 8516 · documented · 4.29 listed. [Source](https://www.libcoap.net/doc/reference/4.3.5/)
- RFC 8613 · documented · Client and server APIs for OSCORE. Builds must report OSCORE support and actual crypto backend. [Source](https://www.libcoap.net/doc/reference/4.3.5/man_coap_oscore.html)
- RFC 8768 · documented · Hop-Limit listed. [Source](https://www.libcoap.net/doc/reference/4.3.5/)
- RFC 8974 · documented · Extended token handling and configurable limits. [Source](https://www.libcoap.net/doc/reference/4.3.5/coap__net_8c_source.html)
- RFC 9175 · documented · Echo and Request-Tag are in the versioned profile. [Source](https://www.libcoap.net/doc/reference/4.3.5/)
- RFC 9177 · documented · Configurable Q-Block mode for builds with support. [Source](https://www.libcoap.net/doc/reference/4.3.5/group__block.html)
- RFC 10020 · unverified · 4.3.5 lists RFC 7390. Conformance to its successor is unverified. [Source](https://www.libcoap.net/doc/reference/4.3.5/)

### Eclipse Californium

[Implementation source](https://github.com/eclipse-californium/californium/tree/3.14.0)

- RFC 7252 · documented · Java client and server framework. [Source](https://github.com/eclipse-californium/californium/tree/3.14.0#californium-cf---coap-for-java)
- RFC 7641 · documented · Californium Core lists Observe. Conformance must be measured per version and configuration. [Source](https://eclipse.dev/californium/#californium-cf-core)
- RFC 7959 · documented · The tagged Core stack handles classic Block1 and Block2 via its blockwise layer. [Source](https://raw.githubusercontent.com/eclipse-californium/californium/3.14.0/californium-core/src/main/java/org/eclipse/californium/core/network/stack/BlockwiseLayer.java)
- RFC 8613 · documented · The tagged repository lists cf-oscore and documents pairwise OSCORE algorithms. [Source](https://github.com/eclipse-californium/californium/tree/3.14.0#interop-server---oscore-support)

### RIOT gcoap

[Implementation source](https://api.riot-os.org/group__net__gcoap.html)

- RFC 7252 · partial · Rolling API docs describe a UDP client and server built on nanocoap. Select a release and target before running. [Source](https://api.riot-os.org/group__net__gcoap.html)
- RFC 6690 · documented · Rolling gcoap docs describe built-in resource discovery at /.well-known/core. [Source](https://api.riot-os.org/group__net__gcoap.html)
- RFC 7641 · partial · Rolling gcoap notes document server registration and notification plus client support. Exact release behavior remains open. [Source](https://api.riot-os.org/group__net__gcoap.html)
- RFC 7959 · partial · Rolling gcoap docs describe block-specific options and application helpers. [Source](https://api.riot-os.org/group__net__gcoap.html)

### Zephyr CoAP

[Implementation source](https://docs.zephyrproject.org/latest/services/connectivity/networking/api/coap.html)

- RFC 7252 · partial · Rolling documentation describes client and server support with CONFIG_COAP and application-managed sockets. [Source](https://docs.zephyrproject.org/latest/services/connectivity/networking/api/coap.html)
- RFC 6690 · partial · Listed in rolling CoAP documentation. Choose a release and confirm the implemented subset. [Source](https://docs.zephyrproject.org/latest/services/connectivity/networking/api/coap.html)
- RFC 7641 · partial · Listed in rolling CoAP documentation. Choose a release and confirm the implemented subset. [Source](https://docs.zephyrproject.org/latest/services/connectivity/networking/api/coap.html)
- RFC 7959 · partial · Listed in rolling CoAP documentation. Choose a release and confirm the implemented subset. [Source](https://docs.zephyrproject.org/latest/services/connectivity/networking/api/coap.html)
- RFC 8323 · partial · TCP and TLS client support described in rolling documentation. Availability depends on release and configuration. [Source](https://docs.zephyrproject.org/latest/services/connectivity/networking/api/coap_client.html#coap-over-tcp)
- RFC 8613 · partial · Rolling documentation covers the OSCORE server integration via uoscore and PSA Crypto. Confirm release, role and provider. [Source](https://docs.zephyrproject.org/latest/services/connectivity/networking/api/coap_oscore.html)
