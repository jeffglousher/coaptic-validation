# Common cases with the Block2 campaign builds

Validation 21719592a4ed9e66273815de111abb0cbd906f85. Coaptic dc685f9fc20fe25f3bfd3fce3a3eeda2cd738bc5, built at 6b539f1e973ce1141f57dea1e4b5731778fffbca (plan only). [Raw receipt](common-392.json) · [Build inventory](blocks-current/plan.json) · [Block2 performance](CURRENT-BLOCK2.md).

Same five images as blocks-current. IPv4 UDP loopback. New native processes per common case. No codec or repeat arm. Unprotected traffic. Only published C.1 derivation uses cryptographic inputs. No timing or qualification grade.

Verify all artifacts and versions twice. Require a fresh unpredictable client receipt control on each executable before proceeding. Run the original catalog once, in order. Keep every case, including unsupported and not reached. Never substitute older trials.

The common adapter does not expose every feature in its library. The role under test is the client, server or directed pair. The independent relay stops at a wire violation. An aborted request does not establish server failure or a successful fault injection.

Client and server roles use the reference endpoint. Pair rows name the initiating client first. The reference and relay count captured datagrams, including forwards. Only the client retry interval is shown. The UDP trace has no per-packet clock. C.1 uses the public example. Capabilities and additional profiles from other sources remain outside these results.

The two aiocoap C.1 attempts were blocked by a missing cryptography package. The [separate repeat](common-vector.json) at 48b74ebc9bd858ddbbe602741317d0485c6d98b4 with the pinned replay dependencies passed for client and server. Their original interpreter had the same aiocoap package code. This gives no additional protected traffic credit.

The ten failures concern Go requests with M set in Block2. In five, the relay or reference stopped before injecting loss. Across the other 45 loss cases the retry arrived and the exchange completed. The five Go first-request retries at 4,000–4,001 ms meet this fixture’s one-to-six-second interval. No default timer qualification follows. See [the extended controls](PROGRESS.md) for the independent drop after an invalid request. None of these sender errors is assigned to the responding server.

| Implementation | Version | Executable SHA-256 |
|---|---|---|
| coaptic | 0.0.10 | fc781eeab0782366f06ca87fbb79040a3e996eee91e3353117924c65b832927a |
| libcoap | libcoap 4.3.5 | 1c198d7d20bd878aab2b8a2ad530aa881a22356a638a91a11d0df4abe1a1805a |
| go-coap | 3.9.2 | 628d52a300ec3aa36d5b5e547979bafe3f99d8074707e8b532780d80ccfe2b92 |
| coap-rs | 0.29.0 | 92b4cb576d84bbd9c175537c7d81ab366212cd5002d8c12688ad724e83ce652d |
| aiocoap | 0.4.16 | 7ca24f26d6e3f463419ee4f537ddd3acd312c38fe45e678cce08572f26a8bd1a |

The Python hash identifies the interpreter. The package digest is under inputs/package. Resolve inputs/builds from the Block2 plan directory. Compare the aiocoap worker script digest under candidate_common/implementations/aiocoap in the [original archive](../results.json) with meta/script in the [repeat](common-vector.json). All five fresh client controls passed. A pending case applies to this runner only.

182 PASS · 10 FAIL · 176 NOT TESTED · 2 BLOCKED

| Case | Role | Endpoint | Server | Result | Datagrams | Loss | Retry ms | Evidence |
|---|---|---|---|---|---:|---|---:|---|
| P-GET | client | coaptic | — | [PASS](common-392.json#/results/0) | 2 | — | — | RFC 7252#section-5.8.1 · Observed the declared acceptance criteria. |
| P-GET | client | libcoap | — | [PASS](common-392.json#/results/1) | 2 | — | — | RFC 7252#section-5.8.1 · Observed the declared acceptance criteria. |
| P-GET | client | go-coap | — | [PASS](common-392.json#/results/2) | 2 | — | — | RFC 7252#section-5.8.1 · Observed the declared acceptance criteria. |
| P-GET | client | coap-rs | — | [PASS](common-392.json#/results/3) | 2 | — | — | RFC 7252#section-5.8.1 · Observed the declared acceptance criteria. |
| P-GET | client | aiocoap | — | [PASS](common-392.json#/results/4) | 2 | — | — | RFC 7252#section-5.8.1 · Observed the declared acceptance criteria. |
| P-GET | server | coaptic | — | [PASS](common-392.json#/results/5) | 2 | — | — | RFC 7252#section-5.8.1 · Observed the declared acceptance criteria. |
| P-GET | server | libcoap | — | [PASS](common-392.json#/results/6) | 2 | — | — | RFC 7252#section-5.8.1 · Observed the declared acceptance criteria. |
| P-GET | server | go-coap | — | [PASS](common-392.json#/results/7) | 2 | — | — | RFC 7252#section-5.8.1 · Observed the declared acceptance criteria. |
| P-GET | server | coap-rs | — | [PASS](common-392.json#/results/8) | 2 | — | — | RFC 7252#section-5.8.1 · Observed the declared acceptance criteria. |
| P-GET | server | aiocoap | — | [PASS](common-392.json#/results/9) | 2 | — | — | RFC 7252#section-5.8.1 · Observed the declared acceptance criteria. |
| P-MISSING | client | coaptic | — | [PASS](common-392.json#/results/10) | 2 | — | — | RFC 7252#section-5.9.2.5 · Observed the declared acceptance criteria. |
| P-MISSING | client | libcoap | — | [PASS](common-392.json#/results/11) | 2 | — | — | RFC 7252#section-5.9.2.5 · Observed the declared acceptance criteria. |
| P-MISSING | client | go-coap | — | [PASS](common-392.json#/results/12) | 2 | — | — | RFC 7252#section-5.9.2.5 · Observed the declared acceptance criteria. |
| P-MISSING | client | coap-rs | — | [PASS](common-392.json#/results/13) | 2 | — | — | RFC 7252#section-5.9.2.5 · Observed the declared acceptance criteria. |
| P-MISSING | client | aiocoap | — | [PASS](common-392.json#/results/14) | 2 | — | — | RFC 7252#section-5.9.2.5 · Observed the declared acceptance criteria. |
| P-MISSING | server | coaptic | — | [PASS](common-392.json#/results/15) | 2 | — | — | RFC 7252#section-5.9.2.5 · Observed the declared acceptance criteria. |
| P-MISSING | server | libcoap | — | [PASS](common-392.json#/results/16) | 2 | — | — | RFC 7252#section-5.9.2.5 · Observed the declared acceptance criteria. |
| P-MISSING | server | go-coap | — | [PASS](common-392.json#/results/17) | 2 | — | — | RFC 7252#section-5.9.2.5 · Observed the declared acceptance criteria. |
| P-MISSING | server | coap-rs | — | [PASS](common-392.json#/results/18) | 2 | — | — | RFC 7252#section-5.9.2.5 · Observed the declared acceptance criteria. |
| P-MISSING | server | aiocoap | — | [PASS](common-392.json#/results/19) | 2 | — | — | RFC 7252#section-5.9.2.5 · Observed the declared acceptance criteria. |
| P-PATH | client | coaptic | — | [PASS](common-392.json#/results/20) | 2 | — | — | RFC 7252#section-5.10.1 · Observed the declared acceptance criteria. |
| P-PATH | client | libcoap | — | [PASS](common-392.json#/results/21) | 2 | — | — | RFC 7252#section-5.10.1 · Observed the declared acceptance criteria. |
| P-PATH | client | go-coap | — | [PASS](common-392.json#/results/22) | 2 | — | — | RFC 7252#section-5.10.1 · Observed the declared acceptance criteria. |
| P-PATH | client | coap-rs | — | [PASS](common-392.json#/results/23) | 2 | — | — | RFC 7252#section-5.10.1 · Observed the declared acceptance criteria. |
| P-PATH | client | aiocoap | — | [PASS](common-392.json#/results/24) | 2 | — | — | RFC 7252#section-5.10.1 · Observed the declared acceptance criteria. |
| P-PATH | server | coaptic | — | [PASS](common-392.json#/results/25) | 2 | — | — | RFC 7252#section-5.10.1 · Observed the declared acceptance criteria. |
| P-PATH | server | libcoap | — | [PASS](common-392.json#/results/26) | 2 | — | — | RFC 7252#section-5.10.1 · Observed the declared acceptance criteria. |
| P-PATH | server | go-coap | — | [PASS](common-392.json#/results/27) | 2 | — | — | RFC 7252#section-5.10.1 · Observed the declared acceptance criteria. |
| P-PATH | server | coap-rs | — | [PASS](common-392.json#/results/28) | 2 | — | — | RFC 7252#section-5.10.1 · Observed the declared acceptance criteria. |
| P-PATH | server | aiocoap | — | [PASS](common-392.json#/results/29) | 2 | — | — | RFC 7252#section-5.10.1 · Observed the declared acceptance criteria. |
| P-NON | server | coaptic | — | [PASS](common-392.json#/results/30) | 2 | — | — | RFC 7252#section-5.2.3 · Observed the declared acceptance criteria. |
| P-NON | server | libcoap | — | [PASS](common-392.json#/results/31) | 2 | — | — | RFC 7252#section-5.2.3 · Observed the declared acceptance criteria. |
| P-NON | server | go-coap | — | [PASS](common-392.json#/results/32) | 3 | — | — | RFC 7252#section-5.2.3 · Observed the declared acceptance criteria. |
| P-NON | server | coap-rs | — | [PASS](common-392.json#/results/33) | 2 | — | — | RFC 7252#section-5.2.3 · Observed the declared acceptance criteria. |
| P-NON | server | aiocoap | — | [PASS](common-392.json#/results/34) | 2 | — | — | RFC 7252#section-5.2.3 · Observed the declared acceptance criteria. |
| P-SEPARATE | client | coaptic | — | [PASS](common-392.json#/results/35) | 4 | — | — | RFC 7252#section-5.2.2 · Observed the declared acceptance criteria. |
| P-SEPARATE | client | libcoap | — | [PASS](common-392.json#/results/36) | 4 | — | — | RFC 7252#section-5.2.2 · Observed the declared acceptance criteria. |
| P-SEPARATE | client | go-coap | — | [PASS](common-392.json#/results/37) | 4 | — | — | RFC 7252#section-5.2.2 · Observed the declared acceptance criteria. |
| P-SEPARATE | client | coap-rs | — | [PASS](common-392.json#/results/38) | 4 | — | — | RFC 7252#section-5.2.2 · Observed the declared acceptance criteria. |
| P-SEPARATE | client | aiocoap | — | [PASS](common-392.json#/results/39) | 4 | — | — | RFC 7252#section-5.2.2 · Observed the declared acceptance criteria. |
| R-FIRST-LOSS | client | coaptic | — | [PASS](common-392.json#/results/40) | 3 | injected | 2003 | RFC 7252#section-4.2 · Observed the declared acceptance criteria. |
| R-FIRST-LOSS | client | libcoap | — | [PASS](common-392.json#/results/41) | 3 | injected | 2284 | RFC 7252#section-4.2 · Observed the declared acceptance criteria. |
| R-FIRST-LOSS | client | go-coap | — | [PASS](common-392.json#/results/42) | 3 | injected | 4000 | RFC 7252#section-4.2 · Observed the declared acceptance criteria. |
| R-FIRST-LOSS | client | coap-rs | — | [PASS](common-392.json#/results/43) | 3 | injected | 2839 | RFC 7252#section-4.2 · Observed the declared acceptance criteria. |
| R-FIRST-LOSS | client | aiocoap | — | [PASS](common-392.json#/results/44) | 3 | injected | 2539 | RFC 7252#section-4.2 · Observed the declared acceptance criteria. |
| R-DUPLICATE | server | coaptic | — | [PASS](common-392.json#/results/45) | 4 | — | — | RFC 7252#section-4.5 · Observed the declared acceptance criteria. |
| R-DUPLICATE | server | libcoap | — | [PASS](common-392.json#/results/46) | 4 | — | — | RFC 7252#section-4.5 · Observed the declared acceptance criteria. |
| R-DUPLICATE | server | go-coap | — | [PASS](common-392.json#/results/47) | 4 | — | — | RFC 7252#section-4.5 · Observed the declared acceptance criteria. |
| R-DUPLICATE | server | coap-rs | — | [PASS](common-392.json#/results/48) | 4 | — | — | RFC 7252#section-4.5 · Observed the declared acceptance criteria. |
| R-DUPLICATE | server | aiocoap | — | [PASS](common-392.json#/results/49) | 4 | — | — | RFC 7252#section-4.5 · Observed the declared acceptance criteria. |
| I-GET | pair | coaptic | libcoap | [PASS](common-392.json#/results/50) | 4 | — | — | RFC 7252#section-5.8.1 · Observed the declared acceptance criteria. |
| I-GET | pair | coaptic | go-coap | [PASS](common-392.json#/results/51) | 4 | — | — | RFC 7252#section-5.8.1 · Observed the declared acceptance criteria. |
| I-GET | pair | coaptic | coap-rs | [PASS](common-392.json#/results/52) | 4 | — | — | RFC 7252#section-5.8.1 · Observed the declared acceptance criteria. |
| I-GET | pair | coaptic | aiocoap | [PASS](common-392.json#/results/53) | 4 | — | — | RFC 7252#section-5.8.1 · Observed the declared acceptance criteria. |
| I-GET | pair | libcoap | coaptic | [PASS](common-392.json#/results/54) | 4 | — | — | RFC 7252#section-5.8.1 · Observed the declared acceptance criteria. |
| I-GET | pair | libcoap | go-coap | [PASS](common-392.json#/results/55) | 4 | — | — | RFC 7252#section-5.8.1 · Observed the declared acceptance criteria. |
| I-GET | pair | libcoap | coap-rs | [PASS](common-392.json#/results/56) | 4 | — | — | RFC 7252#section-5.8.1 · Observed the declared acceptance criteria. |
| I-GET | pair | libcoap | aiocoap | [PASS](common-392.json#/results/57) | 4 | — | — | RFC 7252#section-5.8.1 · Observed the declared acceptance criteria. |
| I-GET | pair | go-coap | coaptic | [PASS](common-392.json#/results/58) | 4 | — | — | RFC 7252#section-5.8.1 · Observed the declared acceptance criteria. |
| I-GET | pair | go-coap | libcoap | [PASS](common-392.json#/results/59) | 4 | — | — | RFC 7252#section-5.8.1 · Observed the declared acceptance criteria. |
| I-GET | pair | go-coap | coap-rs | [PASS](common-392.json#/results/60) | 4 | — | — | RFC 7252#section-5.8.1 · Observed the declared acceptance criteria. |
| I-GET | pair | go-coap | aiocoap | [PASS](common-392.json#/results/61) | 4 | — | — | RFC 7252#section-5.8.1 · Observed the declared acceptance criteria. |
| I-GET | pair | coap-rs | coaptic | [PASS](common-392.json#/results/62) | 4 | — | — | RFC 7252#section-5.8.1 · Observed the declared acceptance criteria. |
| I-GET | pair | coap-rs | libcoap | [PASS](common-392.json#/results/63) | 4 | — | — | RFC 7252#section-5.8.1 · Observed the declared acceptance criteria. |
| I-GET | pair | coap-rs | go-coap | [PASS](common-392.json#/results/64) | 4 | — | — | RFC 7252#section-5.8.1 · Observed the declared acceptance criteria. |
| I-GET | pair | coap-rs | aiocoap | [PASS](common-392.json#/results/65) | 4 | — | — | RFC 7252#section-5.8.1 · Observed the declared acceptance criteria. |
| I-GET | pair | aiocoap | coaptic | [PASS](common-392.json#/results/66) | 4 | — | — | RFC 7252#section-5.8.1 · Observed the declared acceptance criteria. |
| I-GET | pair | aiocoap | libcoap | [PASS](common-392.json#/results/67) | 4 | — | — | RFC 7252#section-5.8.1 · Observed the declared acceptance criteria. |
| I-GET | pair | aiocoap | go-coap | [PASS](common-392.json#/results/68) | 4 | — | — | RFC 7252#section-5.8.1 · Observed the declared acceptance criteria. |
| I-GET | pair | aiocoap | coap-rs | [PASS](common-392.json#/results/69) | 4 | — | — | RFC 7252#section-5.8.1 · Observed the declared acceptance criteria. |
| I-MISSING | pair | coaptic | libcoap | [PASS](common-392.json#/results/70) | 4 | — | — | RFC 7252#section-5.9.2.5 · Observed the declared acceptance criteria. |
| I-MISSING | pair | coaptic | go-coap | [PASS](common-392.json#/results/71) | 4 | — | — | RFC 7252#section-5.9.2.5 · Observed the declared acceptance criteria. |
| I-MISSING | pair | coaptic | coap-rs | [PASS](common-392.json#/results/72) | 4 | — | — | RFC 7252#section-5.9.2.5 · Observed the declared acceptance criteria. |
| I-MISSING | pair | coaptic | aiocoap | [PASS](common-392.json#/results/73) | 4 | — | — | RFC 7252#section-5.9.2.5 · Observed the declared acceptance criteria. |
| I-MISSING | pair | libcoap | coaptic | [PASS](common-392.json#/results/74) | 4 | — | — | RFC 7252#section-5.9.2.5 · Observed the declared acceptance criteria. |
| I-MISSING | pair | libcoap | go-coap | [PASS](common-392.json#/results/75) | 4 | — | — | RFC 7252#section-5.9.2.5 · Observed the declared acceptance criteria. |
| I-MISSING | pair | libcoap | coap-rs | [PASS](common-392.json#/results/76) | 4 | — | — | RFC 7252#section-5.9.2.5 · Observed the declared acceptance criteria. |
| I-MISSING | pair | libcoap | aiocoap | [PASS](common-392.json#/results/77) | 4 | — | — | RFC 7252#section-5.9.2.5 · Observed the declared acceptance criteria. |
| I-MISSING | pair | go-coap | coaptic | [PASS](common-392.json#/results/78) | 4 | — | — | RFC 7252#section-5.9.2.5 · Observed the declared acceptance criteria. |
| I-MISSING | pair | go-coap | libcoap | [PASS](common-392.json#/results/79) | 4 | — | — | RFC 7252#section-5.9.2.5 · Observed the declared acceptance criteria. |
| I-MISSING | pair | go-coap | coap-rs | [PASS](common-392.json#/results/80) | 4 | — | — | RFC 7252#section-5.9.2.5 · Observed the declared acceptance criteria. |
| I-MISSING | pair | go-coap | aiocoap | [PASS](common-392.json#/results/81) | 4 | — | — | RFC 7252#section-5.9.2.5 · Observed the declared acceptance criteria. |
| I-MISSING | pair | coap-rs | coaptic | [PASS](common-392.json#/results/82) | 4 | — | — | RFC 7252#section-5.9.2.5 · Observed the declared acceptance criteria. |
| I-MISSING | pair | coap-rs | libcoap | [PASS](common-392.json#/results/83) | 4 | — | — | RFC 7252#section-5.9.2.5 · Observed the declared acceptance criteria. |
| I-MISSING | pair | coap-rs | go-coap | [PASS](common-392.json#/results/84) | 4 | — | — | RFC 7252#section-5.9.2.5 · Observed the declared acceptance criteria. |
| I-MISSING | pair | coap-rs | aiocoap | [PASS](common-392.json#/results/85) | 4 | — | — | RFC 7252#section-5.9.2.5 · Observed the declared acceptance criteria. |
| I-MISSING | pair | aiocoap | coaptic | [PASS](common-392.json#/results/86) | 4 | — | — | RFC 7252#section-5.9.2.5 · Observed the declared acceptance criteria. |
| I-MISSING | pair | aiocoap | libcoap | [PASS](common-392.json#/results/87) | 4 | — | — | RFC 7252#section-5.9.2.5 · Observed the declared acceptance criteria. |
| I-MISSING | pair | aiocoap | go-coap | [PASS](common-392.json#/results/88) | 4 | — | — | RFC 7252#section-5.9.2.5 · Observed the declared acceptance criteria. |
| I-MISSING | pair | aiocoap | coap-rs | [PASS](common-392.json#/results/89) | 4 | — | — | RFC 7252#section-5.9.2.5 · Observed the declared acceptance criteria. |
| I-PATH | pair | coaptic | libcoap | [PASS](common-392.json#/results/90) | 4 | — | — | RFC 7252#section-5.10.1 · Observed the declared acceptance criteria. |
| I-PATH | pair | coaptic | go-coap | [PASS](common-392.json#/results/91) | 4 | — | — | RFC 7252#section-5.10.1 · Observed the declared acceptance criteria. |
| I-PATH | pair | coaptic | coap-rs | [PASS](common-392.json#/results/92) | 4 | — | — | RFC 7252#section-5.10.1 · Observed the declared acceptance criteria. |
| I-PATH | pair | coaptic | aiocoap | [PASS](common-392.json#/results/93) | 4 | — | — | RFC 7252#section-5.10.1 · Observed the declared acceptance criteria. |
| I-PATH | pair | libcoap | coaptic | [PASS](common-392.json#/results/94) | 4 | — | — | RFC 7252#section-5.10.1 · Observed the declared acceptance criteria. |
| I-PATH | pair | libcoap | go-coap | [PASS](common-392.json#/results/95) | 4 | — | — | RFC 7252#section-5.10.1 · Observed the declared acceptance criteria. |
| I-PATH | pair | libcoap | coap-rs | [PASS](common-392.json#/results/96) | 4 | — | — | RFC 7252#section-5.10.1 · Observed the declared acceptance criteria. |
| I-PATH | pair | libcoap | aiocoap | [PASS](common-392.json#/results/97) | 4 | — | — | RFC 7252#section-5.10.1 · Observed the declared acceptance criteria. |
| I-PATH | pair | go-coap | coaptic | [PASS](common-392.json#/results/98) | 4 | — | — | RFC 7252#section-5.10.1 · Observed the declared acceptance criteria. |
| I-PATH | pair | go-coap | libcoap | [PASS](common-392.json#/results/99) | 4 | — | — | RFC 7252#section-5.10.1 · Observed the declared acceptance criteria. |
| I-PATH | pair | go-coap | coap-rs | [PASS](common-392.json#/results/100) | 4 | — | — | RFC 7252#section-5.10.1 · Observed the declared acceptance criteria. |
| I-PATH | pair | go-coap | aiocoap | [PASS](common-392.json#/results/101) | 4 | — | — | RFC 7252#section-5.10.1 · Observed the declared acceptance criteria. |
| I-PATH | pair | coap-rs | coaptic | [PASS](common-392.json#/results/102) | 4 | — | — | RFC 7252#section-5.10.1 · Observed the declared acceptance criteria. |
| I-PATH | pair | coap-rs | libcoap | [PASS](common-392.json#/results/103) | 4 | — | — | RFC 7252#section-5.10.1 · Observed the declared acceptance criteria. |
| I-PATH | pair | coap-rs | go-coap | [PASS](common-392.json#/results/104) | 4 | — | — | RFC 7252#section-5.10.1 · Observed the declared acceptance criteria. |
| I-PATH | pair | coap-rs | aiocoap | [PASS](common-392.json#/results/105) | 4 | — | — | RFC 7252#section-5.10.1 · Observed the declared acceptance criteria. |
| I-PATH | pair | aiocoap | coaptic | [PASS](common-392.json#/results/106) | 4 | — | — | RFC 7252#section-5.10.1 · Observed the declared acceptance criteria. |
| I-PATH | pair | aiocoap | libcoap | [PASS](common-392.json#/results/107) | 4 | — | — | RFC 7252#section-5.10.1 · Observed the declared acceptance criteria. |
| I-PATH | pair | aiocoap | go-coap | [PASS](common-392.json#/results/108) | 4 | — | — | RFC 7252#section-5.10.1 · Observed the declared acceptance criteria. |
| I-PATH | pair | aiocoap | coap-rs | [PASS](common-392.json#/results/109) | 4 | — | — | RFC 7252#section-5.10.1 · Observed the declared acceptance criteria. |
| I-FIRST-LOSS | pair | coaptic | libcoap | [PASS](common-392.json#/results/110) | 5 | injected | 2000 | RFC 7252#section-4.2 · Observed the declared acceptance criteria. |
| I-FIRST-LOSS | pair | coaptic | go-coap | [PASS](common-392.json#/results/111) | 5 | injected | 2002 | RFC 7252#section-4.2 · Observed the declared acceptance criteria. |
| I-FIRST-LOSS | pair | coaptic | coap-rs | [PASS](common-392.json#/results/112) | 5 | injected | 2000 | RFC 7252#section-4.2 · Observed the declared acceptance criteria. |
| I-FIRST-LOSS | pair | coaptic | aiocoap | [PASS](common-392.json#/results/113) | 5 | injected | 2002 | RFC 7252#section-4.2 · Observed the declared acceptance criteria. |
| I-FIRST-LOSS | pair | libcoap | coaptic | [PASS](common-392.json#/results/114) | 5 | injected | 2316 | RFC 7252#section-4.2 · Observed the declared acceptance criteria. |
| I-FIRST-LOSS | pair | libcoap | go-coap | [PASS](common-392.json#/results/115) | 5 | injected | 2815 | RFC 7252#section-4.2 · Observed the declared acceptance criteria. |
| I-FIRST-LOSS | pair | libcoap | coap-rs | [PASS](common-392.json#/results/116) | 5 | injected | 2626 | RFC 7252#section-4.2 · Observed the declared acceptance criteria. |
| I-FIRST-LOSS | pair | libcoap | aiocoap | [PASS](common-392.json#/results/117) | 5 | injected | 2816 | RFC 7252#section-4.2 · Observed the declared acceptance criteria. |
| I-FIRST-LOSS | pair | go-coap | coaptic | [PASS](common-392.json#/results/118) | 5 | injected | 4000 | RFC 7252#section-4.2 · Observed the declared acceptance criteria. |
| I-FIRST-LOSS | pair | go-coap | libcoap | [PASS](common-392.json#/results/119) | 5 | injected | 4000 | RFC 7252#section-4.2 · Observed the declared acceptance criteria. |
| I-FIRST-LOSS | pair | go-coap | coap-rs | [PASS](common-392.json#/results/120) | 5 | injected | 4001 | RFC 7252#section-4.2 · Observed the declared acceptance criteria. |
| I-FIRST-LOSS | pair | go-coap | aiocoap | [PASS](common-392.json#/results/121) | 5 | injected | 4000 | RFC 7252#section-4.2 · Observed the declared acceptance criteria. |
| I-FIRST-LOSS | pair | coap-rs | coaptic | [PASS](common-392.json#/results/122) | 5 | injected | 2666 | RFC 7252#section-4.2 · Observed the declared acceptance criteria. |
| I-FIRST-LOSS | pair | coap-rs | libcoap | [PASS](common-392.json#/results/123) | 5 | injected | 2559 | RFC 7252#section-4.2 · Observed the declared acceptance criteria. |
| I-FIRST-LOSS | pair | coap-rs | go-coap | [PASS](common-392.json#/results/124) | 5 | injected | 2949 | RFC 7252#section-4.2 · Observed the declared acceptance criteria. |
| I-FIRST-LOSS | pair | coap-rs | aiocoap | [PASS](common-392.json#/results/125) | 5 | injected | 2548 | RFC 7252#section-4.2 · Observed the declared acceptance criteria. |
| I-FIRST-LOSS | pair | aiocoap | coaptic | [PASS](common-392.json#/results/126) | 5 | injected | 2267 | RFC 7252#section-4.2 · Observed the declared acceptance criteria. |
| I-FIRST-LOSS | pair | aiocoap | libcoap | [PASS](common-392.json#/results/127) | 5 | injected | 2075 | RFC 7252#section-4.2 · Observed the declared acceptance criteria. |
| I-FIRST-LOSS | pair | aiocoap | go-coap | [PASS](common-392.json#/results/128) | 5 | injected | 2811 | RFC 7252#section-4.2 · Observed the declared acceptance criteria. |
| I-FIRST-LOSS | pair | aiocoap | coap-rs | [PASS](common-392.json#/results/129) | 5 | injected | 2537 | RFC 7252#section-4.2 · Observed the declared acceptance criteria. |
| I-BLOCK2 | pair | coaptic | libcoap | [PASS](common-392.json#/results/130) | 64 | — | — | RFC 7959#section-2.4 · Observed the declared acceptance criteria. |
| I-BLOCK2 | pair | coaptic | go-coap | [PASS](common-392.json#/results/131) | 64 | — | — | RFC 7959#section-2.4 · Observed the declared acceptance criteria. |
| I-BLOCK2 | pair | coaptic | coap-rs | [PASS](common-392.json#/results/132) | 64 | — | — | RFC 7959#section-2.4 · Observed the declared acceptance criteria. |
| I-BLOCK2 | pair | coaptic | aiocoap | [PASS](common-392.json#/results/133) | 64 | — | — | RFC 7959#section-2.4 · Observed the declared acceptance criteria. |
| I-BLOCK2 | pair | libcoap | coaptic | [PASS](common-392.json#/results/134) | 64 | — | — | RFC 7959#section-2.4 · Observed the declared acceptance criteria. |
| I-BLOCK2 | pair | libcoap | go-coap | [PASS](common-392.json#/results/135) | 64 | — | — | RFC 7959#section-2.4 · Observed the declared acceptance criteria. |
| I-BLOCK2 | pair | libcoap | coap-rs | [PASS](common-392.json#/results/136) | 64 | — | — | RFC 7959#section-2.4 · Observed the declared acceptance criteria. |
| I-BLOCK2 | pair | libcoap | aiocoap | [PASS](common-392.json#/results/137) | 64 | — | — | RFC 7959#section-2.4 · Observed the declared acceptance criteria. |
| I-BLOCK2 | pair | go-coap | coaptic | [FAIL](common-392.json#/results/138) | 5 | — | — | RFC 7959#section-2.4 · Block2 request must clear M |
| I-BLOCK2 | pair | go-coap | libcoap | [FAIL](common-392.json#/results/139) | 5 | — | — | RFC 7959#section-2.4 · Block2 request must clear M |
| I-BLOCK2 | pair | go-coap | coap-rs | [FAIL](common-392.json#/results/140) | 5 | — | — | RFC 7959#section-2.4 · Block2 request must clear M |
| I-BLOCK2 | pair | go-coap | aiocoap | [FAIL](common-392.json#/results/141) | 5 | — | — | RFC 7959#section-2.4 · Block2 request must clear M |
| I-BLOCK2 | pair | coap-rs | coaptic | [PASS](common-392.json#/results/142) | 64 | — | — | RFC 7959#section-2.4 · Observed the declared acceptance criteria. |
| I-BLOCK2 | pair | coap-rs | libcoap | [PASS](common-392.json#/results/143) | 64 | — | — | RFC 7959#section-2.4 · Observed the declared acceptance criteria. |
| I-BLOCK2 | pair | coap-rs | go-coap | [PASS](common-392.json#/results/144) | 64 | — | — | RFC 7959#section-2.4 · Observed the declared acceptance criteria. |
| I-BLOCK2 | pair | coap-rs | aiocoap | [PASS](common-392.json#/results/145) | 64 | — | — | RFC 7959#section-2.4 · Observed the declared acceptance criteria. |
| I-BLOCK2 | pair | aiocoap | coaptic | [PASS](common-392.json#/results/146) | 64 | — | — | RFC 7959#section-2.4 · Observed the declared acceptance criteria. |
| I-BLOCK2 | pair | aiocoap | libcoap | [PASS](common-392.json#/results/147) | 64 | — | — | RFC 7959#section-2.4 · Observed the declared acceptance criteria. |
| I-BLOCK2 | pair | aiocoap | go-coap | [PASS](common-392.json#/results/148) | 64 | — | — | RFC 7959#section-2.4 · Observed the declared acceptance criteria. |
| I-BLOCK2 | pair | aiocoap | coap-rs | [PASS](common-392.json#/results/149) | 64 | — | — | RFC 7959#section-2.4 · Observed the declared acceptance criteria. |
| I-BLOCK2-LOSS | pair | coaptic | libcoap | [PASS](common-392.json#/results/150) | 65 | injected | 2003 | RFC 7959#section-2.4 · Observed the declared acceptance criteria. |
| I-BLOCK2-LOSS | pair | coaptic | go-coap | [PASS](common-392.json#/results/151) | 65 | injected | 2003 | RFC 7959#section-2.4 · Observed the declared acceptance criteria. |
| I-BLOCK2-LOSS | pair | coaptic | coap-rs | [PASS](common-392.json#/results/152) | 65 | injected | 2001 | RFC 7959#section-2.4 · Observed the declared acceptance criteria. |
| I-BLOCK2-LOSS | pair | coaptic | aiocoap | [PASS](common-392.json#/results/153) | 65 | injected | 2001 | RFC 7959#section-2.4 · Observed the declared acceptance criteria. |
| I-BLOCK2-LOSS | pair | libcoap | coaptic | [PASS](common-392.json#/results/154) | 65 | injected | 2971 | RFC 7959#section-2.4 · Observed the declared acceptance criteria. |
| I-BLOCK2-LOSS | pair | libcoap | go-coap | [PASS](common-392.json#/results/155) | 65 | injected | 2580 | RFC 7959#section-2.4 · Observed the declared acceptance criteria. |
| I-BLOCK2-LOSS | pair | libcoap | coap-rs | [PASS](common-392.json#/results/156) | 65 | injected | 2255 | RFC 7959#section-2.4 · Observed the declared acceptance criteria. |
| I-BLOCK2-LOSS | pair | libcoap | aiocoap | [PASS](common-392.json#/results/157) | 65 | injected | 2283 | RFC 7959#section-2.4 · Observed the declared acceptance criteria. |
| I-BLOCK2-LOSS | pair | go-coap | coaptic | [FAIL](common-392.json#/results/158) | 5 | not reached | — | RFC 7959#section-2.4 · Block2 request must clear M |
| I-BLOCK2-LOSS | pair | go-coap | libcoap | [FAIL](common-392.json#/results/159) | 5 | not reached | — | RFC 7959#section-2.4 · Block2 request must clear M |
| I-BLOCK2-LOSS | pair | go-coap | coap-rs | [FAIL](common-392.json#/results/160) | 5 | not reached | — | RFC 7959#section-2.4 · Block2 request must clear M |
| I-BLOCK2-LOSS | pair | go-coap | aiocoap | [FAIL](common-392.json#/results/161) | 5 | not reached | — | RFC 7959#section-2.4 · Block2 request must clear M |
| I-BLOCK2-LOSS | pair | coap-rs | coaptic | [PASS](common-392.json#/results/162) | 65 | injected | 2417 | RFC 7959#section-2.4 · Observed the declared acceptance criteria. |
| I-BLOCK2-LOSS | pair | coap-rs | libcoap | [PASS](common-392.json#/results/163) | 65 | injected | 2989 | RFC 7959#section-2.4 · Observed the declared acceptance criteria. |
| I-BLOCK2-LOSS | pair | coap-rs | go-coap | [PASS](common-392.json#/results/164) | 65 | injected | 2613 | RFC 7959#section-2.4 · Observed the declared acceptance criteria. |
| I-BLOCK2-LOSS | pair | coap-rs | aiocoap | [PASS](common-392.json#/results/165) | 65 | injected | 2497 | RFC 7959#section-2.4 · Observed the declared acceptance criteria. |
| I-BLOCK2-LOSS | pair | aiocoap | coaptic | [PASS](common-392.json#/results/166) | 65 | injected | 2249 | RFC 7959#section-2.4 · Observed the declared acceptance criteria. |
| I-BLOCK2-LOSS | pair | aiocoap | libcoap | [PASS](common-392.json#/results/167) | 65 | injected | 2627 | RFC 7959#section-2.4 · Observed the declared acceptance criteria. |
| I-BLOCK2-LOSS | pair | aiocoap | go-coap | [PASS](common-392.json#/results/168) | 65 | injected | 2734 | RFC 7959#section-2.4 · Observed the declared acceptance criteria. |
| I-BLOCK2-LOSS | pair | aiocoap | coap-rs | [PASS](common-392.json#/results/169) | 65 | injected | 2040 | RFC 7959#section-2.4 · Observed the declared acceptance criteria. |
| P-DISCOVERY | server | coaptic | — | [PASS](common-392.json#/results/170) | 2 | — | — | RFC 6690#section-4 · Observed the declared acceptance criteria. |
| P-DISCOVERY | server | libcoap | — | [PASS](common-392.json#/results/171) | 2 | — | — | RFC 6690#section-4 · Observed the declared acceptance criteria. |
| P-DISCOVERY | server | go-coap | — | [PASS](common-392.json#/results/172) | 2 | — | — | RFC 6690#section-4 · Observed the declared acceptance criteria. |
| P-DISCOVERY | server | coap-rs | — | [PASS](common-392.json#/results/173) | 2 | — | — | RFC 6690#section-4 · Observed the declared acceptance criteria. |
| P-DISCOVERY | server | aiocoap | — | [PASS](common-392.json#/results/174) | 2 | — | — | RFC 6690#section-4 · Observed the declared acceptance criteria. |
| P-OBSERVE | client | coaptic | — | [NOT TESTED](common-392.json#/results/175) | — | — | — | RFC 7641#section-3 · Shared observable resource and clock are pending. |
| P-OBSERVE | client | libcoap | — | [NOT TESTED](common-392.json#/results/176) | — | — | — | RFC 7641#section-3 · Shared observable resource and clock are pending. |
| P-OBSERVE | client | go-coap | — | [NOT TESTED](common-392.json#/results/177) | — | — | — | RFC 7641#section-3 · Shared observable resource and clock are pending. |
| P-OBSERVE | client | coap-rs | — | [NOT TESTED](common-392.json#/results/178) | — | — | — | RFC 7641#section-3 · Shared observable resource and clock are pending. |
| P-OBSERVE | client | aiocoap | — | [NOT TESTED](common-392.json#/results/179) | — | — | — | RFC 7641#section-3 · Shared observable resource and clock are pending. |
| P-OBSERVE | server | coaptic | — | [NOT TESTED](common-392.json#/results/180) | — | — | — | RFC 7641#section-3 · Shared observable resource and clock are pending. |
| P-OBSERVE | server | libcoap | — | [NOT TESTED](common-392.json#/results/181) | — | — | — | RFC 7641#section-3 · Shared observable resource and clock are pending. |
| P-OBSERVE | server | go-coap | — | [NOT TESTED](common-392.json#/results/182) | — | — | — | RFC 7641#section-3 · Shared observable resource and clock are pending. |
| P-OBSERVE | server | coap-rs | — | [NOT TESTED](common-392.json#/results/183) | — | — | — | RFC 7641#section-3 · Shared observable resource and clock are pending. |
| P-OBSERVE | server | aiocoap | — | [NOT TESTED](common-392.json#/results/184) | — | — | — | RFC 7641#section-3 · Shared observable resource and clock are pending. |
| P-BLOCK1 | client | coaptic | — | [NOT TESTED](common-392.json#/results/185) | — | — | — | RFC 7959#section-2.5 · Shared write fixture is pending. |
| P-BLOCK1 | client | libcoap | — | [NOT TESTED](common-392.json#/results/186) | — | — | — | RFC 7959#section-2.5 · Shared write fixture is pending. |
| P-BLOCK1 | client | go-coap | — | [NOT TESTED](common-392.json#/results/187) | — | — | — | RFC 7959#section-2.5 · Shared write fixture is pending. |
| P-BLOCK1 | client | coap-rs | — | [NOT TESTED](common-392.json#/results/188) | — | — | — | RFC 7959#section-2.5 · Shared write fixture is pending. |
| P-BLOCK1 | client | aiocoap | — | [NOT TESTED](common-392.json#/results/189) | — | — | — | RFC 7959#section-2.5 · Shared write fixture is pending. |
| P-BLOCK1 | server | coaptic | — | [NOT TESTED](common-392.json#/results/190) | — | — | — | RFC 7959#section-2.5 · Shared write fixture is pending. |
| P-BLOCK1 | server | libcoap | — | [NOT TESTED](common-392.json#/results/191) | — | — | — | RFC 7959#section-2.5 · Shared write fixture is pending. |
| P-BLOCK1 | server | go-coap | — | [NOT TESTED](common-392.json#/results/192) | — | — | — | RFC 7959#section-2.5 · Shared write fixture is pending. |
| P-BLOCK1 | server | coap-rs | — | [NOT TESTED](common-392.json#/results/193) | — | — | — | RFC 7959#section-2.5 · Shared write fixture is pending. |
| P-BLOCK1 | server | aiocoap | — | [NOT TESTED](common-392.json#/results/194) | — | — | — | RFC 7959#section-2.5 · Shared write fixture is pending. |
| P-BLOCK2 | client | coaptic | — | [PASS](common-392.json#/results/195) | 32 | — | — | RFC 7959#section-2.4 · Observed the declared acceptance criteria. |
| P-BLOCK2 | client | libcoap | — | [PASS](common-392.json#/results/196) | 32 | — | — | RFC 7959#section-2.4 · Observed the declared acceptance criteria. |
| P-BLOCK2 | client | go-coap | — | [FAIL](common-392.json#/results/197) | 3 | — | — | RFC 7959#section-2.4 · Block2 request must clear M |
| P-BLOCK2 | client | coap-rs | — | [PASS](common-392.json#/results/198) | 32 | — | — | RFC 7959#section-2.4 · Observed the declared acceptance criteria. |
| P-BLOCK2 | client | aiocoap | — | [PASS](common-392.json#/results/199) | 32 | — | — | RFC 7959#section-2.4 · Observed the declared acceptance criteria. |
| P-BLOCK2 | server | coaptic | — | [PASS](common-392.json#/results/200) | 32 | — | — | RFC 7959#section-2.4 · Observed the declared acceptance criteria. |
| P-BLOCK2 | server | libcoap | — | [PASS](common-392.json#/results/201) | 32 | — | — | RFC 7959#section-2.4 · Observed the declared acceptance criteria. |
| P-BLOCK2 | server | go-coap | — | [PASS](common-392.json#/results/202) | 32 | — | — | RFC 7959#section-2.4 · Observed the declared acceptance criteria. |
| P-BLOCK2 | server | coap-rs | — | [PASS](common-392.json#/results/203) | 32 | — | — | RFC 7959#section-2.4 · Observed the declared acceptance criteria. |
| P-BLOCK2 | server | aiocoap | — | [PASS](common-392.json#/results/204) | 32 | — | — | RFC 7959#section-2.4 · Observed the declared acceptance criteria. |
| P-EXT-TOKEN | client | coaptic | — | [NOT TESTED](common-392.json#/results/205) | — | — | — | RFC 8974#section-2 · Extended-token adapters are pending. |
| P-EXT-TOKEN | client | libcoap | — | [NOT TESTED](common-392.json#/results/206) | — | — | — | RFC 8974#section-2 · Extended-token adapters are pending. |
| P-EXT-TOKEN | client | go-coap | — | [NOT TESTED](common-392.json#/results/207) | — | — | — | RFC 8974#section-2 · Extended-token adapters are pending. |
| P-EXT-TOKEN | client | coap-rs | — | [NOT TESTED](common-392.json#/results/208) | — | — | — | RFC 8974#section-2 · Extended-token adapters are pending. |
| P-EXT-TOKEN | client | aiocoap | — | [NOT TESTED](common-392.json#/results/209) | — | — | — | RFC 8974#section-2 · Extended-token adapters are pending. |
| P-EXT-TOKEN | server | coaptic | — | [NOT TESTED](common-392.json#/results/210) | — | — | — | RFC 8974#section-2 · Extended-token adapters are pending. |
| P-EXT-TOKEN | server | libcoap | — | [NOT TESTED](common-392.json#/results/211) | — | — | — | RFC 8974#section-2 · Extended-token adapters are pending. |
| P-EXT-TOKEN | server | go-coap | — | [NOT TESTED](common-392.json#/results/212) | — | — | — | RFC 8974#section-2 · Extended-token adapters are pending. |
| P-EXT-TOKEN | server | coap-rs | — | [NOT TESTED](common-392.json#/results/213) | — | — | — | RFC 8974#section-2 · Extended-token adapters are pending. |
| P-EXT-TOKEN | server | aiocoap | — | [NOT TESTED](common-392.json#/results/214) | — | — | — | RFC 8974#section-2 · Extended-token adapters are pending. |
| P-REQUEST-TAG | client | coaptic | — | [NOT TESTED](common-392.json#/results/215) | — | — | — | RFC 9175#section-3 · Request-Tag adapters are pending. |
| P-REQUEST-TAG | client | libcoap | — | [NOT TESTED](common-392.json#/results/216) | — | — | — | RFC 9175#section-3 · Request-Tag adapters are pending. |
| P-REQUEST-TAG | client | go-coap | — | [NOT TESTED](common-392.json#/results/217) | — | — | — | RFC 9175#section-3 · Request-Tag adapters are pending. |
| P-REQUEST-TAG | client | coap-rs | — | [NOT TESTED](common-392.json#/results/218) | — | — | — | RFC 9175#section-3 · Request-Tag adapters are pending. |
| P-REQUEST-TAG | client | aiocoap | — | [NOT TESTED](common-392.json#/results/219) | — | — | — | RFC 9175#section-3 · Request-Tag adapters are pending. |
| P-REQUEST-TAG | server | coaptic | — | [NOT TESTED](common-392.json#/results/220) | — | — | — | RFC 9175#section-3 · Request-Tag adapters are pending. |
| P-REQUEST-TAG | server | libcoap | — | [NOT TESTED](common-392.json#/results/221) | — | — | — | RFC 9175#section-3 · Request-Tag adapters are pending. |
| P-REQUEST-TAG | server | go-coap | — | [NOT TESTED](common-392.json#/results/222) | — | — | — | RFC 9175#section-3 · Request-Tag adapters are pending. |
| P-REQUEST-TAG | server | coap-rs | — | [NOT TESTED](common-392.json#/results/223) | — | — | — | RFC 9175#section-3 · Request-Tag adapters are pending. |
| P-REQUEST-TAG | server | aiocoap | — | [NOT TESTED](common-392.json#/results/224) | — | — | — | RFC 9175#section-3 · Request-Tag adapters are pending. |
| P-QBLOCK | client | coaptic | — | [NOT TESTED](common-392.json#/results/225) | — | — | — | RFC 9177#section-4 · Q-Block transfer fixture is pending. |
| P-QBLOCK | client | libcoap | — | [NOT TESTED](common-392.json#/results/226) | — | — | — | RFC 9177#section-4 · Q-Block transfer fixture is pending. |
| P-QBLOCK | client | go-coap | — | [NOT TESTED](common-392.json#/results/227) | — | — | — | RFC 9177#section-4 · Q-Block transfer fixture is pending. |
| P-QBLOCK | client | coap-rs | — | [NOT TESTED](common-392.json#/results/228) | — | — | — | RFC 9177#section-4 · Q-Block transfer fixture is pending. |
| P-QBLOCK | client | aiocoap | — | [NOT TESTED](common-392.json#/results/229) | — | — | — | RFC 9177#section-4 · Q-Block transfer fixture is pending. |
| P-QBLOCK | server | coaptic | — | [NOT TESTED](common-392.json#/results/230) | — | — | — | RFC 9177#section-4 · Q-Block transfer fixture is pending. |
| P-QBLOCK | server | libcoap | — | [NOT TESTED](common-392.json#/results/231) | — | — | — | RFC 9177#section-4 · Q-Block transfer fixture is pending. |
| P-QBLOCK | server | go-coap | — | [NOT TESTED](common-392.json#/results/232) | — | — | — | RFC 9177#section-4 · Q-Block transfer fixture is pending. |
| P-QBLOCK | server | coap-rs | — | [NOT TESTED](common-392.json#/results/233) | — | — | — | RFC 9177#section-4 · Q-Block transfer fixture is pending. |
| P-QBLOCK | server | aiocoap | — | [NOT TESTED](common-392.json#/results/234) | — | — | — | RFC 9177#section-4 · Q-Block transfer fixture is pending. |
| S-OSCORE-KAT | client | coaptic | — | [PASS](common-392.json#/results/235) | — | — | — | RFC 8613#appendix-C.1 · Observed the declared acceptance criteria. |
| S-OSCORE-KAT | client | libcoap | — | [NOT TESTED](common-392.json#/results/236) | — | — | — | RFC 8613#appendix-C.1 · The bundled UDP adapter does not expose OSCORE derivation. |
| S-OSCORE-KAT | client | go-coap | — | [NOT TESTED](common-392.json#/results/237) | — | — | — | RFC 8613#appendix-C.1 · The bundled UDP adapter does not expose OSCORE derivation. |
| S-OSCORE-KAT | client | coap-rs | — | [NOT TESTED](common-392.json#/results/238) | — | — | — | RFC 8613#appendix-C.1 · The bundled UDP adapter does not expose OSCORE derivation. |
| S-OSCORE-KAT | client | aiocoap | — | [BLOCKED](common-392.json#/results/239) | — | — | — | RFC 8613#appendix-C.1 · OSCORE adapter prerequisites unavailable: aiocoap OSCORE dependencies unavailable: No module named 'cryptography' |
| S-OSCORE-KAT | server | coaptic | — | [PASS](common-392.json#/results/240) | — | — | — | RFC 8613#appendix-C.1 · Observed the declared acceptance criteria. |
| S-OSCORE-KAT | server | libcoap | — | [NOT TESTED](common-392.json#/results/241) | — | — | — | RFC 8613#appendix-C.1 · The bundled UDP adapter does not expose OSCORE derivation. |
| S-OSCORE-KAT | server | go-coap | — | [NOT TESTED](common-392.json#/results/242) | — | — | — | RFC 8613#appendix-C.1 · The bundled UDP adapter does not expose OSCORE derivation. |
| S-OSCORE-KAT | server | coap-rs | — | [NOT TESTED](common-392.json#/results/243) | — | — | — | RFC 8613#appendix-C.1 · The bundled UDP adapter does not expose OSCORE derivation. |
| S-OSCORE-KAT | server | aiocoap | — | [BLOCKED](common-392.json#/results/244) | — | — | — | RFC 8613#appendix-C.1 · OSCORE adapter prerequisites unavailable: aiocoap OSCORE dependencies unavailable: No module named 'cryptography' |
| S-OSCORE-INTEROP | pair | coaptic | libcoap | [NOT TESTED](common-392.json#/results/245) | — | — | — | RFC 8613#section-8 · Independent protected adapters and fixture contexts are pending. |
| S-OSCORE-INTEROP | pair | coaptic | go-coap | [NOT TESTED](common-392.json#/results/246) | — | — | — | RFC 8613#section-8 · Independent protected adapters and fixture contexts are pending. |
| S-OSCORE-INTEROP | pair | coaptic | coap-rs | [NOT TESTED](common-392.json#/results/247) | — | — | — | RFC 8613#section-8 · Independent protected adapters and fixture contexts are pending. |
| S-OSCORE-INTEROP | pair | coaptic | aiocoap | [NOT TESTED](common-392.json#/results/248) | — | — | — | RFC 8613#section-8 · Independent protected adapters and fixture contexts are pending. |
| S-OSCORE-INTEROP | pair | libcoap | coaptic | [NOT TESTED](common-392.json#/results/249) | — | — | — | RFC 8613#section-8 · Independent protected adapters and fixture contexts are pending. |
| S-OSCORE-INTEROP | pair | libcoap | go-coap | [NOT TESTED](common-392.json#/results/250) | — | — | — | RFC 8613#section-8 · Independent protected adapters and fixture contexts are pending. |
| S-OSCORE-INTEROP | pair | libcoap | coap-rs | [NOT TESTED](common-392.json#/results/251) | — | — | — | RFC 8613#section-8 · Independent protected adapters and fixture contexts are pending. |
| S-OSCORE-INTEROP | pair | libcoap | aiocoap | [NOT TESTED](common-392.json#/results/252) | — | — | — | RFC 8613#section-8 · Independent protected adapters and fixture contexts are pending. |
| S-OSCORE-INTEROP | pair | go-coap | coaptic | [NOT TESTED](common-392.json#/results/253) | — | — | — | RFC 8613#section-8 · Independent protected adapters and fixture contexts are pending. |
| S-OSCORE-INTEROP | pair | go-coap | libcoap | [NOT TESTED](common-392.json#/results/254) | — | — | — | RFC 8613#section-8 · Independent protected adapters and fixture contexts are pending. |
| S-OSCORE-INTEROP | pair | go-coap | coap-rs | [NOT TESTED](common-392.json#/results/255) | — | — | — | RFC 8613#section-8 · Independent protected adapters and fixture contexts are pending. |
| S-OSCORE-INTEROP | pair | go-coap | aiocoap | [NOT TESTED](common-392.json#/results/256) | — | — | — | RFC 8613#section-8 · Independent protected adapters and fixture contexts are pending. |
| S-OSCORE-INTEROP | pair | coap-rs | coaptic | [NOT TESTED](common-392.json#/results/257) | — | — | — | RFC 8613#section-8 · Independent protected adapters and fixture contexts are pending. |
| S-OSCORE-INTEROP | pair | coap-rs | libcoap | [NOT TESTED](common-392.json#/results/258) | — | — | — | RFC 8613#section-8 · Independent protected adapters and fixture contexts are pending. |
| S-OSCORE-INTEROP | pair | coap-rs | go-coap | [NOT TESTED](common-392.json#/results/259) | — | — | — | RFC 8613#section-8 · Independent protected adapters and fixture contexts are pending. |
| S-OSCORE-INTEROP | pair | coap-rs | aiocoap | [NOT TESTED](common-392.json#/results/260) | — | — | — | RFC 8613#section-8 · Independent protected adapters and fixture contexts are pending. |
| S-OSCORE-INTEROP | pair | aiocoap | coaptic | [NOT TESTED](common-392.json#/results/261) | — | — | — | RFC 8613#section-8 · Independent protected adapters and fixture contexts are pending. |
| S-OSCORE-INTEROP | pair | aiocoap | libcoap | [NOT TESTED](common-392.json#/results/262) | — | — | — | RFC 8613#section-8 · Independent protected adapters and fixture contexts are pending. |
| S-OSCORE-INTEROP | pair | aiocoap | go-coap | [NOT TESTED](common-392.json#/results/263) | — | — | — | RFC 8613#section-8 · Independent protected adapters and fixture contexts are pending. |
| S-OSCORE-INTEROP | pair | aiocoap | coap-rs | [NOT TESTED](common-392.json#/results/264) | — | — | — | RFC 8613#section-8 · Independent protected adapters and fixture contexts are pending. |
| S-EDHOC | pair | coaptic | libcoap | [NOT TESTED](common-392.json#/results/265) | — | — | — | RFC 9528#section-5 · Independent method- and suite-matched EDHOC adapters are pending. |
| S-EDHOC | pair | coaptic | go-coap | [NOT TESTED](common-392.json#/results/266) | — | — | — | RFC 9528#section-5 · Independent method- and suite-matched EDHOC adapters are pending. |
| S-EDHOC | pair | coaptic | coap-rs | [NOT TESTED](common-392.json#/results/267) | — | — | — | RFC 9528#section-5 · Independent method- and suite-matched EDHOC adapters are pending. |
| S-EDHOC | pair | coaptic | aiocoap | [NOT TESTED](common-392.json#/results/268) | — | — | — | RFC 9528#section-5 · Independent method- and suite-matched EDHOC adapters are pending. |
| S-EDHOC | pair | libcoap | coaptic | [NOT TESTED](common-392.json#/results/269) | — | — | — | RFC 9528#section-5 · Independent method- and suite-matched EDHOC adapters are pending. |
| S-EDHOC | pair | libcoap | go-coap | [NOT TESTED](common-392.json#/results/270) | — | — | — | RFC 9528#section-5 · Independent method- and suite-matched EDHOC adapters are pending. |
| S-EDHOC | pair | libcoap | coap-rs | [NOT TESTED](common-392.json#/results/271) | — | — | — | RFC 9528#section-5 · Independent method- and suite-matched EDHOC adapters are pending. |
| S-EDHOC | pair | libcoap | aiocoap | [NOT TESTED](common-392.json#/results/272) | — | — | — | RFC 9528#section-5 · Independent method- and suite-matched EDHOC adapters are pending. |
| S-EDHOC | pair | go-coap | coaptic | [NOT TESTED](common-392.json#/results/273) | — | — | — | RFC 9528#section-5 · Independent method- and suite-matched EDHOC adapters are pending. |
| S-EDHOC | pair | go-coap | libcoap | [NOT TESTED](common-392.json#/results/274) | — | — | — | RFC 9528#section-5 · Independent method- and suite-matched EDHOC adapters are pending. |
| S-EDHOC | pair | go-coap | coap-rs | [NOT TESTED](common-392.json#/results/275) | — | — | — | RFC 9528#section-5 · Independent method- and suite-matched EDHOC adapters are pending. |
| S-EDHOC | pair | go-coap | aiocoap | [NOT TESTED](common-392.json#/results/276) | — | — | — | RFC 9528#section-5 · Independent method- and suite-matched EDHOC adapters are pending. |
| S-EDHOC | pair | coap-rs | coaptic | [NOT TESTED](common-392.json#/results/277) | — | — | — | RFC 9528#section-5 · Independent method- and suite-matched EDHOC adapters are pending. |
| S-EDHOC | pair | coap-rs | libcoap | [NOT TESTED](common-392.json#/results/278) | — | — | — | RFC 9528#section-5 · Independent method- and suite-matched EDHOC adapters are pending. |
| S-EDHOC | pair | coap-rs | go-coap | [NOT TESTED](common-392.json#/results/279) | — | — | — | RFC 9528#section-5 · Independent method- and suite-matched EDHOC adapters are pending. |
| S-EDHOC | pair | coap-rs | aiocoap | [NOT TESTED](common-392.json#/results/280) | — | — | — | RFC 9528#section-5 · Independent method- and suite-matched EDHOC adapters are pending. |
| S-EDHOC | pair | aiocoap | coaptic | [NOT TESTED](common-392.json#/results/281) | — | — | — | RFC 9528#section-5 · Independent method- and suite-matched EDHOC adapters are pending. |
| S-EDHOC | pair | aiocoap | libcoap | [NOT TESTED](common-392.json#/results/282) | — | — | — | RFC 9528#section-5 · Independent method- and suite-matched EDHOC adapters are pending. |
| S-EDHOC | pair | aiocoap | go-coap | [NOT TESTED](common-392.json#/results/283) | — | — | — | RFC 9528#section-5 · Independent method- and suite-matched EDHOC adapters are pending. |
| S-EDHOC | pair | aiocoap | coap-rs | [NOT TESTED](common-392.json#/results/284) | — | — | — | RFC 9528#section-5 · Independent method- and suite-matched EDHOC adapters are pending. |
| S-EDHOC-COAP | pair | coaptic | libcoap | [NOT TESTED](common-392.json#/results/285) | — | — | — | RFC 9668#section-2 · Sequential flow adapters are pending. |
| S-EDHOC-COAP | pair | coaptic | go-coap | [NOT TESTED](common-392.json#/results/286) | — | — | — | RFC 9668#section-2 · Sequential flow adapters are pending. |
| S-EDHOC-COAP | pair | coaptic | coap-rs | [NOT TESTED](common-392.json#/results/287) | — | — | — | RFC 9668#section-2 · Sequential flow adapters are pending. |
| S-EDHOC-COAP | pair | coaptic | aiocoap | [NOT TESTED](common-392.json#/results/288) | — | — | — | RFC 9668#section-2 · Sequential flow adapters are pending. |
| S-EDHOC-COAP | pair | libcoap | coaptic | [NOT TESTED](common-392.json#/results/289) | — | — | — | RFC 9668#section-2 · Sequential flow adapters are pending. |
| S-EDHOC-COAP | pair | libcoap | go-coap | [NOT TESTED](common-392.json#/results/290) | — | — | — | RFC 9668#section-2 · Sequential flow adapters are pending. |
| S-EDHOC-COAP | pair | libcoap | coap-rs | [NOT TESTED](common-392.json#/results/291) | — | — | — | RFC 9668#section-2 · Sequential flow adapters are pending. |
| S-EDHOC-COAP | pair | libcoap | aiocoap | [NOT TESTED](common-392.json#/results/292) | — | — | — | RFC 9668#section-2 · Sequential flow adapters are pending. |
| S-EDHOC-COAP | pair | go-coap | coaptic | [NOT TESTED](common-392.json#/results/293) | — | — | — | RFC 9668#section-2 · Sequential flow adapters are pending. |
| S-EDHOC-COAP | pair | go-coap | libcoap | [NOT TESTED](common-392.json#/results/294) | — | — | — | RFC 9668#section-2 · Sequential flow adapters are pending. |
| S-EDHOC-COAP | pair | go-coap | coap-rs | [NOT TESTED](common-392.json#/results/295) | — | — | — | RFC 9668#section-2 · Sequential flow adapters are pending. |
| S-EDHOC-COAP | pair | go-coap | aiocoap | [NOT TESTED](common-392.json#/results/296) | — | — | — | RFC 9668#section-2 · Sequential flow adapters are pending. |
| S-EDHOC-COAP | pair | coap-rs | coaptic | [NOT TESTED](common-392.json#/results/297) | — | — | — | RFC 9668#section-2 · Sequential flow adapters are pending. |
| S-EDHOC-COAP | pair | coap-rs | libcoap | [NOT TESTED](common-392.json#/results/298) | — | — | — | RFC 9668#section-2 · Sequential flow adapters are pending. |
| S-EDHOC-COAP | pair | coap-rs | go-coap | [NOT TESTED](common-392.json#/results/299) | — | — | — | RFC 9668#section-2 · Sequential flow adapters are pending. |
| S-EDHOC-COAP | pair | coap-rs | aiocoap | [NOT TESTED](common-392.json#/results/300) | — | — | — | RFC 9668#section-2 · Sequential flow adapters are pending. |
| S-EDHOC-COAP | pair | aiocoap | coaptic | [NOT TESTED](common-392.json#/results/301) | — | — | — | RFC 9668#section-2 · Sequential flow adapters are pending. |
| S-EDHOC-COAP | pair | aiocoap | libcoap | [NOT TESTED](common-392.json#/results/302) | — | — | — | RFC 9668#section-2 · Sequential flow adapters are pending. |
| S-EDHOC-COAP | pair | aiocoap | go-coap | [NOT TESTED](common-392.json#/results/303) | — | — | — | RFC 9668#section-2 · Sequential flow adapters are pending. |
| S-EDHOC-COAP | pair | aiocoap | coap-rs | [NOT TESTED](common-392.json#/results/304) | — | — | — | RFC 9668#section-2 · Sequential flow adapters are pending. |
| S-EDHOC-COMBINED | pair | coaptic | libcoap | [NOT TESTED](common-392.json#/results/305) | — | — | — | RFC 9668#section-3 · Combined flow adapters are pending. |
| S-EDHOC-COMBINED | pair | coaptic | go-coap | [NOT TESTED](common-392.json#/results/306) | — | — | — | RFC 9668#section-3 · Combined flow adapters are pending. |
| S-EDHOC-COMBINED | pair | coaptic | coap-rs | [NOT TESTED](common-392.json#/results/307) | — | — | — | RFC 9668#section-3 · Combined flow adapters are pending. |
| S-EDHOC-COMBINED | pair | coaptic | aiocoap | [NOT TESTED](common-392.json#/results/308) | — | — | — | RFC 9668#section-3 · Combined flow adapters are pending. |
| S-EDHOC-COMBINED | pair | libcoap | coaptic | [NOT TESTED](common-392.json#/results/309) | — | — | — | RFC 9668#section-3 · Combined flow adapters are pending. |
| S-EDHOC-COMBINED | pair | libcoap | go-coap | [NOT TESTED](common-392.json#/results/310) | — | — | — | RFC 9668#section-3 · Combined flow adapters are pending. |
| S-EDHOC-COMBINED | pair | libcoap | coap-rs | [NOT TESTED](common-392.json#/results/311) | — | — | — | RFC 9668#section-3 · Combined flow adapters are pending. |
| S-EDHOC-COMBINED | pair | libcoap | aiocoap | [NOT TESTED](common-392.json#/results/312) | — | — | — | RFC 9668#section-3 · Combined flow adapters are pending. |
| S-EDHOC-COMBINED | pair | go-coap | coaptic | [NOT TESTED](common-392.json#/results/313) | — | — | — | RFC 9668#section-3 · Combined flow adapters are pending. |
| S-EDHOC-COMBINED | pair | go-coap | libcoap | [NOT TESTED](common-392.json#/results/314) | — | — | — | RFC 9668#section-3 · Combined flow adapters are pending. |
| S-EDHOC-COMBINED | pair | go-coap | coap-rs | [NOT TESTED](common-392.json#/results/315) | — | — | — | RFC 9668#section-3 · Combined flow adapters are pending. |
| S-EDHOC-COMBINED | pair | go-coap | aiocoap | [NOT TESTED](common-392.json#/results/316) | — | — | — | RFC 9668#section-3 · Combined flow adapters are pending. |
| S-EDHOC-COMBINED | pair | coap-rs | coaptic | [NOT TESTED](common-392.json#/results/317) | — | — | — | RFC 9668#section-3 · Combined flow adapters are pending. |
| S-EDHOC-COMBINED | pair | coap-rs | libcoap | [NOT TESTED](common-392.json#/results/318) | — | — | — | RFC 9668#section-3 · Combined flow adapters are pending. |
| S-EDHOC-COMBINED | pair | coap-rs | go-coap | [NOT TESTED](common-392.json#/results/319) | — | — | — | RFC 9668#section-3 · Combined flow adapters are pending. |
| S-EDHOC-COMBINED | pair | coap-rs | aiocoap | [NOT TESTED](common-392.json#/results/320) | — | — | — | RFC 9668#section-3 · Combined flow adapters are pending. |
| S-EDHOC-COMBINED | pair | aiocoap | coaptic | [NOT TESTED](common-392.json#/results/321) | — | — | — | RFC 9668#section-3 · Combined flow adapters are pending. |
| S-EDHOC-COMBINED | pair | aiocoap | libcoap | [NOT TESTED](common-392.json#/results/322) | — | — | — | RFC 9668#section-3 · Combined flow adapters are pending. |
| S-EDHOC-COMBINED | pair | aiocoap | go-coap | [NOT TESTED](common-392.json#/results/323) | — | — | — | RFC 9668#section-3 · Combined flow adapters are pending. |
| S-EDHOC-COMBINED | pair | aiocoap | coap-rs | [NOT TESTED](common-392.json#/results/324) | — | — | — | RFC 9668#section-3 · Combined flow adapters are pending. |
| S-PERSISTENCE | client | coaptic | — | [NOT TESTED](common-392.json#/results/325) | — | — | — | RFC 8613#section-7.5 · Requires a power controller, storage configuration and device-specific evidence. |
| S-PERSISTENCE | client | libcoap | — | [NOT TESTED](common-392.json#/results/326) | — | — | — | RFC 8613#section-7.5 · Requires a power controller, storage configuration and device-specific evidence. |
| S-PERSISTENCE | client | go-coap | — | [NOT TESTED](common-392.json#/results/327) | — | — | — | RFC 8613#section-7.5 · Requires a power controller, storage configuration and device-specific evidence. |
| S-PERSISTENCE | client | coap-rs | — | [NOT TESTED](common-392.json#/results/328) | — | — | — | RFC 8613#section-7.5 · Requires a power controller, storage configuration and device-specific evidence. |
| S-PERSISTENCE | client | aiocoap | — | [NOT TESTED](common-392.json#/results/329) | — | — | — | RFC 8613#section-7.5 · Requires a power controller, storage configuration and device-specific evidence. |
| S-PERSISTENCE | server | coaptic | — | [NOT TESTED](common-392.json#/results/330) | — | — | — | RFC 8613#section-7.5 · Requires a power controller, storage configuration and device-specific evidence. |
| S-PERSISTENCE | server | libcoap | — | [NOT TESTED](common-392.json#/results/331) | — | — | — | RFC 8613#section-7.5 · Requires a power controller, storage configuration and device-specific evidence. |
| S-PERSISTENCE | server | go-coap | — | [NOT TESTED](common-392.json#/results/332) | — | — | — | RFC 8613#section-7.5 · Requires a power controller, storage configuration and device-specific evidence. |
| S-PERSISTENCE | server | coap-rs | — | [NOT TESTED](common-392.json#/results/333) | — | — | — | RFC 8613#section-7.5 · Requires a power controller, storage configuration and device-specific evidence. |
| S-PERSISTENCE | server | aiocoap | — | [NOT TESTED](common-392.json#/results/334) | — | — | — | RFC 8613#section-7.5 · Requires a power controller, storage configuration and device-specific evidence. |
| R-CAPACITY | client | coaptic | — | [NOT TESTED](common-392.json#/results/335) | — | — | — | RFC None · Comparable capacity profiles and instrumentation are pending. |
| R-CAPACITY | client | libcoap | — | [NOT TESTED](common-392.json#/results/336) | — | — | — | RFC None · Comparable capacity profiles and instrumentation are pending. |
| R-CAPACITY | client | go-coap | — | [NOT TESTED](common-392.json#/results/337) | — | — | — | RFC None · Comparable capacity profiles and instrumentation are pending. |
| R-CAPACITY | client | coap-rs | — | [NOT TESTED](common-392.json#/results/338) | — | — | — | RFC None · Comparable capacity profiles and instrumentation are pending. |
| R-CAPACITY | client | aiocoap | — | [NOT TESTED](common-392.json#/results/339) | — | — | — | RFC None · Comparable capacity profiles and instrumentation are pending. |
| R-CAPACITY | server | coaptic | — | [NOT TESTED](common-392.json#/results/340) | — | — | — | RFC None · Comparable capacity profiles and instrumentation are pending. |
| R-CAPACITY | server | libcoap | — | [NOT TESTED](common-392.json#/results/341) | — | — | — | RFC None · Comparable capacity profiles and instrumentation are pending. |
| R-CAPACITY | server | go-coap | — | [NOT TESTED](common-392.json#/results/342) | — | — | — | RFC None · Comparable capacity profiles and instrumentation are pending. |
| R-CAPACITY | server | coap-rs | — | [NOT TESTED](common-392.json#/results/343) | — | — | — | RFC None · Comparable capacity profiles and instrumentation are pending. |
| R-CAPACITY | server | aiocoap | — | [NOT TESTED](common-392.json#/results/344) | — | — | — | RFC None · Comparable capacity profiles and instrumentation are pending. |
| R-BLOCK2-LOSS | client | coaptic | — | [PASS](common-392.json#/results/345) | 33 | injected | 2003 | RFC 7959#section-2.4 · Observed the declared acceptance criteria. |
| R-BLOCK2-LOSS | client | libcoap | — | [PASS](common-392.json#/results/346) | 33 | injected | 2695 | RFC 7959#section-2.4 · Observed the declared acceptance criteria. |
| R-BLOCK2-LOSS | client | go-coap | — | [FAIL](common-392.json#/results/347) | 3 | not reached | — | RFC 7959#section-2.4 · Block2 request must clear M |
| R-BLOCK2-LOSS | client | coap-rs | — | [PASS](common-392.json#/results/348) | 33 | injected | 2325 | RFC 7959#section-2.4 · Observed the declared acceptance criteria. |
| R-BLOCK2-LOSS | client | aiocoap | — | [PASS](common-392.json#/results/349) | 33 | injected | 2123 | RFC 7959#section-2.4 · Observed the declared acceptance criteria. |
| R-INTERRUPTION | client | coaptic | — | [NOT TESTED](common-392.json#/results/350) | — | — | — | RFC 7959#section-2.4 · Needs a common outage duration, restart policy and recovery budget. |
| R-INTERRUPTION | client | libcoap | — | [NOT TESTED](common-392.json#/results/351) | — | — | — | RFC 7959#section-2.4 · Needs a common outage duration, restart policy and recovery budget. |
| R-INTERRUPTION | client | go-coap | — | [NOT TESTED](common-392.json#/results/352) | — | — | — | RFC 7959#section-2.4 · Needs a common outage duration, restart policy and recovery budget. |
| R-INTERRUPTION | client | coap-rs | — | [NOT TESTED](common-392.json#/results/353) | — | — | — | RFC 7959#section-2.4 · Needs a common outage duration, restart policy and recovery budget. |
| R-INTERRUPTION | client | aiocoap | — | [NOT TESTED](common-392.json#/results/354) | — | — | — | RFC 7959#section-2.4 · Needs a common outage duration, restart policy and recovery budget. |
| R-INTERRUPTION | server | coaptic | — | [NOT TESTED](common-392.json#/results/355) | — | — | — | RFC 7959#section-2.4 · Needs a common outage duration, restart policy and recovery budget. |
| R-INTERRUPTION | server | libcoap | — | [NOT TESTED](common-392.json#/results/356) | — | — | — | RFC 7959#section-2.4 · Needs a common outage duration, restart policy and recovery budget. |
| R-INTERRUPTION | server | go-coap | — | [NOT TESTED](common-392.json#/results/357) | — | — | — | RFC 7959#section-2.4 · Needs a common outage duration, restart policy and recovery budget. |
| R-INTERRUPTION | server | coap-rs | — | [NOT TESTED](common-392.json#/results/358) | — | — | — | RFC 7959#section-2.4 · Needs a common outage duration, restart policy and recovery budget. |
| R-INTERRUPTION | server | aiocoap | — | [NOT TESTED](common-392.json#/results/359) | — | — | — | RFC 7959#section-2.4 · Needs a common outage duration, restart policy and recovery budget. |
| R-SOAK | client | coaptic | — | [NOT TESTED](common-392.json#/results/360) | — | — | — | RFC None · Common workload and independent memory measurement are pending. |
| R-SOAK | client | libcoap | — | [NOT TESTED](common-392.json#/results/361) | — | — | — | RFC None · Common workload and independent memory measurement are pending. |
| R-SOAK | client | go-coap | — | [NOT TESTED](common-392.json#/results/362) | — | — | — | RFC None · Common workload and independent memory measurement are pending. |
| R-SOAK | client | coap-rs | — | [NOT TESTED](common-392.json#/results/363) | — | — | — | RFC None · Common workload and independent memory measurement are pending. |
| R-SOAK | client | aiocoap | — | [NOT TESTED](common-392.json#/results/364) | — | — | — | RFC None · Common workload and independent memory measurement are pending. |
| R-SOAK | server | coaptic | — | [NOT TESTED](common-392.json#/results/365) | — | — | — | RFC None · Common workload and independent memory measurement are pending. |
| R-SOAK | server | libcoap | — | [NOT TESTED](common-392.json#/results/366) | — | — | — | RFC None · Common workload and independent memory measurement are pending. |
| R-SOAK | server | go-coap | — | [NOT TESTED](common-392.json#/results/367) | — | — | — | RFC None · Common workload and independent memory measurement are pending. |
| R-SOAK | server | coap-rs | — | [NOT TESTED](common-392.json#/results/368) | — | — | — | RFC None · Common workload and independent memory measurement are pending. |
| R-SOAK | server | aiocoap | — | [NOT TESTED](common-392.json#/results/369) | — | — | — | RFC None · Common workload and independent memory measurement are pending. |
