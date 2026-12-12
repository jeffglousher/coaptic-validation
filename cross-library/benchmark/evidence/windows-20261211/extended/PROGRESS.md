# Release coverage across five endpoint stacks

Suite **PARTIAL**. Coaptic qualification **NOT TESTED**. These are observations across pinned profiles and revisions. No single candidate has run all of them. See [all trial pointers and revisions](progress.json), [timing](TIMING.md), [Plugtest and original cells](../release-gaps.md), [reproduction and limits](../../../BATCH.md).

Of the 370 original obligations, 228 PASS, 18 FAIL, 5 PARTIAL, 119 NOT TESTED. A failure remains in view if any trial failed. Mixed incomplete and passing configurations stay partial. A dash means no trial for that configuration. Pair counts belong to the initiating client.

Observe client modes differ. The explicit App and Go clients both deregistered. The older Coaptic peer CLI exited without cancelling. The combined cell stays partial. aiocoap used passive cancellation and missed its immediate reset target. Go and aiocoap missed the extra two-reset control. This does not establish a general RFC violation.

All five failing Go Block2 loss trials stopped before the drop. Server soak rows use the archived 09e8357 core and its 1,800 s policy. Each hash links to its campaign. All samples are under /candidate_soak/epochs.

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
| P-OBSERVE | client | PARTIAL | FAIL | PASS | — | FAIL |
| P-OBSERVE | server | PASS | PASS | — | FAIL | PASS |
| P-BLOCK1 | client | PASS | PASS | PASS | PASS | PASS |
| P-BLOCK1 | server | PASS | PASS | PASS | FAIL | PASS |
| P-BLOCK2 | client | PASS | PASS | FAIL | PASS | PASS |
| P-BLOCK2 | server | PASS | PASS | PASS | PASS | PASS |
| P-EXT-TOKEN | client | PASS | PASS | — | — | — |
| P-EXT-TOKEN | server | PARTIAL | PARTIAL | PARTIAL | PARTIAL | FAIL |
| P-REQUEST-TAG | client | — | — | — | — | — |
| P-REQUEST-TAG | server | PASS | FAIL | PASS | FAIL | PASS |
| P-QBLOCK | client | PASS | PASS | — | — | — |
| P-QBLOCK | server | PASS | PASS | — | — | — |
| S-OSCORE-KAT | client | PASS | PASS | — | — | PASS |
| S-OSCORE-KAT | server | PASS | PASS | — | — | PASS |
| S-OSCORE-INTEROP | pair | 2 PASS · 2 — | 2 PASS · 2 — | 4 — | 4 — | 2 PASS · 2 — |
| S-EDHOC | pair | 4 — | 4 — | 4 — | 4 — | 4 — |
| S-EDHOC-COAP | pair | 4 — | 4 — | 4 — | 4 — | 4 — |
| S-EDHOC-COMBINED | pair | 4 — | 4 — | 4 — | 4 — | 4 — |
| S-PERSISTENCE | client | — | — | — | — | — |
| S-PERSISTENCE | server | — | — | — | — | — |
| R-CAPACITY | client | — | — | — | — | — |
| R-CAPACITY | server | — | — | — | — | — |
| R-BLOCK2-LOSS | client | PASS | PASS | FAIL | PASS | PASS |
| R-INTERRUPTION | client | PASS | PASS | FAIL | PASS | PASS |
| R-INTERRUPTION | server | PASS | PASS | PASS | PASS | PASS |
| R-SOAK | client | — | — | — | — | — |
| R-SOAK | server | PASS | PASS | PASS | PASS | PASS |

## Additional directed trials and controls

| Case | Role | coaptic 0.0.10 | libcoap 4.3.5 | go-coap 3.6.0 | coap-rs 0.29.0 | aiocoap 0.4.16 |
|---|---|---|---|---|---|---|
| P-OBSERVE-RESET | client | PASS | — | FAIL | — | FAIL |
| S-OSCORE-REPLAY | pair | 2 PASS | 2 PASS | — | — | 2 PASS |
| I-BLOCK1 | pair | 3 PASS · 1 FAIL | 3 PASS · 1 FAIL | 3 PASS · 1 FAIL | 3 PASS · 1 FAIL | 3 PASS · 1 FAIL |
| P-EXT-TOKEN-SUFFIX | client | PASS | PARTIAL | — | — | — |
| I-EXT-TOKEN | pair | 1 PASS | 1 PASS | — | — | — |
| P-BLOCK1-FINAL-ECHO | client | PASS | PASS | PASS | FAIL | PASS |

## Native transfer support from pinned source

These are source findings. The corresponding unmeasured transfer cells stay open. See [source paths, build features and limits](../../../BATCH.md).

| Profile | Coaptic | libcoap | go-coap | coap-rs | aiocoap |
|---|---|---|---|---|---|
| Q-Block transfer | Enabled peer | Enabled peer | NOT IMPLEMENTED | NOT IMPLEMENTED | NOT IMPLEMENTED |
| Tokens beyond 8 | Wide build | Context max 32 | NOT IMPLEMENTED | NOT IMPLEMENTED | Direct nibble only |
| EDHOC | Lakers fork | No matched build | No matched build | Optional Lakers | Optional Lakers |

## Supplementary trials by configuration

Paths after # are JSON Pointers. Read the configuration before comparing results. The separate suffix and final-option controls do not change a clean exchange grade.

| Case | Actor | Profile | Result | Observation | Evidence |
|---|---|---|---|---|---|
| P-OBSERVE | coaptic client | Prior delivery from libcoap | PARTIAL | 0, 1, 2. No replayable cancellation trace. | [/candidate_process/capture/cases/124](../results.json) |
| P-OBSERVE | coaptic client | Prior delivery from coap-rs | PARTIAL | 0, 1, 2. No replayable cancellation trace. | [/candidate_process/capture/cases/126](../results.json) |
| P-OBSERVE | coaptic client | Process client and callback, clean | PASS | Ordered wrap delivered. Delivered 0,1,2 | [/rows/0](observe-more-1.json) |
| P-OBSERVE | coaptic client | Process client and callback, stale | PASS | Ordered wrap delivered. Delivered 0,1,2 | [/rows/2](observe-more-1.json) |
| P-OBSERVE | coaptic client | Process client and callback, pair | PARTIAL | Client process exited without sending cancellation. Delivered 0,1,2. The retained CLI supports observe-cancel only with protection. See rows/6. | [/rows/4](observe-more-1.json) |
| P-OBSERVE | coaptic client | App explicit cancellation | PASS | Explicit cancellation confirmed, no further application deliveries | [/row](observe-watch-1.json) |
| P-OBSERVE | aiocoap client | Passive client cancellation | FAIL | Immediate passive cancellation objective missed. Received ACK, RST | [/rows/client](observe-python.json) |
| P-OBSERVE | go-coap client | Explicit client cancellation | PASS | Explicit cancellation confirmed, no further application deliveries | [/rows/go-coap](observe-native.json) |
| P-OBSERVE | libcoap client | Prior delivery from coaptic | PARTIAL | 0, 1, 2. No replayable cancellation trace. | [/candidate_process/capture/cases/125](../results.json) |
| P-OBSERVE | libcoap client | Process client and callback, clean | PASS | Ordered wrap delivered. Delivered 0,1,2 | [/rows/1](observe-more-1.json) |
| P-OBSERVE | libcoap client | Process client and callback, stale | FAIL | Stale update delivered to callback. Delivered 0,1,9 | [/rows/3](observe-more-1.json) |
| P-OBSERVE | libcoap client | Process client and callback, pair | PASS | Server confirmed NON deregistration and was silent through POST 3. Delivered 0,1,2 | [/rows/5](observe-more-1.json) |
| P-OBSERVE | coaptic server | Explicit and RST | PASS | Counter lifecycle completed | [/rows/coaptic](observe-native.json) |
| P-OBSERVE | aiocoap server | Explicit and RST | PASS | Two quiet windows | [/rows/server](observe-python.json) |
| P-OBSERVE | coap-rs server | Explicit and RST | FAIL | No ACK for CON registration within budget | [/rows/coap-rs](observe-native.json) |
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
| P-EXT-TOKEN | coaptic client | Wide, clean GET, 8 B | PASS |  | [/gets/0](vectors-1.json) |
| P-EXT-TOKEN | coaptic client | Wide, clean GET, 9 B | PASS |  | [/gets/1](vectors-1.json) |
| P-EXT-TOKEN | coaptic client | Wide, clean GET, 12 B | PASS |  | [/gets/2](vectors-1.json) |
| P-EXT-TOKEN | coaptic client | Wide, clean GET, 13 B | PASS |  | [/gets/3](vectors-1.json) |
| P-EXT-TOKEN | coaptic client | Wide, clean GET, 32 B | PASS |  | [/gets/4](vectors-1.json) |
| P-EXT-TOKEN | libcoap client | Wide, clean GET, 8 B | PASS |  | [/gets/5](vectors-1.json) |
| P-EXT-TOKEN | libcoap client | Wide, clean GET, 9 B | PASS |  | [/gets/6](vectors-1.json) |
| P-EXT-TOKEN | libcoap client | Wide, clean GET, 12 B | PASS |  | [/gets/7](vectors-1.json) |
| P-EXT-TOKEN | libcoap client | Wide, clean GET, 13 B | PASS |  | [/gets/8](vectors-1.json) |
| P-EXT-TOKEN | libcoap client | Wide, clean GET, 32 B | PASS |  | [/gets/9](vectors-1.json) |
| P-EXT-TOKEN | coaptic server | Default configuration | PARTIAL | echo, refused, refused, refused, refused, echo | [/tokens/coaptic](retained-gap-1.json) |
| P-EXT-TOKEN | coaptic server | 32-byte configuration | PASS | echo, echo, echo, echo, echo, echo | [/servers/coaptic](wide-1.json) |
| P-EXT-TOKEN | aiocoap server | Default configuration | FAIL | echo, echo, echo, unmatched, timeout, echo | [/tokens/aiocoap](retained-gap-1.json) |
| P-EXT-TOKEN | coap-rs server | Default configuration | PARTIAL | echo, timeout, timeout, timeout, timeout, echo | [/tokens/coap-rs](retained-gap-1.json) |
| P-EXT-TOKEN | go-coap server | Default configuration | PARTIAL | echo, reset, reset, reset, reset, echo | [/tokens/go-coap](retained-gap-1.json) |
| P-EXT-TOKEN | libcoap server | Default configuration | PARTIAL | echo, reset, reset, reset, reset, echo | [/tokens/libcoap](retained-gap-1.json) |
| P-EXT-TOKEN | libcoap server | 32-byte configuration | PASS | echo, echo, echo, echo, echo, echo | [/servers/libcoap](wide-1.json) |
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
| S-OSCORE-KAT | coaptic client | RFC 8613 C.1 keys and IV | PASS |  | [/kat/0](vectors-1.json) |
| S-OSCORE-KAT | aiocoap client | RFC 8613 C.1 keys and IV | PASS |  | [/kat/4](vectors-1.json) |
| S-OSCORE-KAT | libcoap client | RFC 8613 C.1 keys and IV | PASS |  | [/kat/2](vectors-1.json) |
| S-OSCORE-KAT | coaptic server | RFC 8613 C.1 keys and IV | PASS |  | [/kat/1](vectors-1.json) |
| S-OSCORE-KAT | aiocoap server | RFC 8613 C.1 keys and IV | PASS |  | [/kat/5](vectors-1.json) |
| S-OSCORE-KAT | libcoap server | RFC 8613 C.1 keys and IV | PASS |  | [/kat/3](vectors-1.json) |
| S-OSCORE-INTEROP | coaptic → aiocoap | Established context, volatile protected PUT and GET | PASS | Authenticated readbacks after wrong-key and unprotected writes | [/rows/coaptic->aiocoap](protected-1.json) |
| S-OSCORE-INTEROP | coaptic → libcoap | Established context, volatile protected PUT and GET | PASS | Authenticated readbacks after wrong-key and unprotected writes | [/rows/coaptic->libcoap](protected-1.json) |
| S-OSCORE-INTEROP | aiocoap → coaptic | Established context, volatile protected PUT and GET | PASS | Authenticated readbacks after wrong-key and unprotected writes | [/rows/aiocoap->coaptic](protected-1.json) |
| S-OSCORE-INTEROP | aiocoap → libcoap | Established context, volatile protected PUT and GET | PASS | Authenticated readbacks after wrong-key and unprotected writes | [/rows/aiocoap->libcoap](protected-1.json) |
| S-OSCORE-INTEROP | libcoap → coaptic | Established context, volatile protected PUT and GET | PASS | Authenticated readbacks after wrong-key and unprotected writes | [/rows/libcoap->coaptic](protected-1.json) |
| S-OSCORE-INTEROP | libcoap → aiocoap | Established context, volatile protected PUT and GET | PASS | Authenticated readbacks after wrong-key and unprotected writes | [/rows/libcoap->aiocoap](protected-1.json) |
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
| R-SOAK | coaptic server | R-SERVER-1800, 30 min. Older candidate | PASS | 1560 verified, 0 failed, peak private growth 0 B. No client or long-term guarantee. | [/candidate_soak/plan/hashes/coaptic](../results.json) |
| R-SOAK | aiocoap server | R-SERVER-1800, 30 min. Older candidate | PASS | 1560 verified, 0 failed, peak private growth 6418432 B. No client or long-term guarantee. | [/candidate_soak/plan/hashes/aiocoap](../results.json) |
| R-SOAK | coap-rs server | R-SERVER-1800, 30 min. Older candidate | PASS | 1560 verified, 0 failed, peak private growth 0 B. No client or long-term guarantee. | [/candidate_soak/plan/hashes/coap-rs](../results.json) |
| R-SOAK | go-coap server | R-SERVER-1800, 30 min. Older candidate | PASS | 1560 verified, 0 failed, peak private growth 5042176 B. No client or long-term guarantee. | [/candidate_soak/plan/hashes/go-coap](../results.json) |
| R-SOAK | libcoap server | R-SERVER-1800, 30 min. Older candidate | PASS | 1560 verified, 0 failed, peak private growth 0 B. No client or long-term guarantee. | [/candidate_soak/plan/hashes/libcoap](../results.json) |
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
