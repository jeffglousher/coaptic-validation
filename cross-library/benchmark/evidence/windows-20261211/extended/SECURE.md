# Established OSCORE on Windows loopback

Stock libcoap 851533c3cf63d16984d370ce39d586ecb3694971. See [procedure and exclusions](../../../SECURE.md).

Volatile established OSCORE AES-CCM-16-64-128, HKDF SHA256, replay 32. One outstanding CON GET /bench, empty ACK, separate CON, final ACK. 64 B control or 4096 B via four 1024 B blocks. Same native spin client.

Check every response code, complete byte pattern, format and ETag outside the server. One bootstrap, optional authenticated C Echo retry, 32 warmups and 1 s idle precede each fresh timed window. No setup cost mixed into measured work.

Coaptic async and stock libcoap only for this separate CON profile. Piggybacked OSCORE and the 64-slot Go composite do not match. All C trials include stock cache.

Native plgd 3.9.2 OSCORE performance with separate CON responses is NOT TESTED. Its positive interoperability checks are separate from the older Go composite.

Same Coaptic client and security lineage. An independent relay checks separate samples. No per-packet independent witness during timing. Different cache retention and runtime reservations preclude capacity, memory and product ranking. Idle is OS-accounted, not sub-tick precision. The phase timer combines setup and warmup.

Assess payloads separately. Require all verified windows, both endpoints >=20 CPU ticks, durations within 1%, starts and completions missing one 2.5 ms period each below 1%, maximum scheduled time under 1 s. Compare paired four-label round means. Require all four signed server CPU differences to clear both the largest absolute same-binary repeat difference and two clock ticks per window, with cycle sign agreement. Keep every round and every failed window. Diagnostic direction only.

Positive deltas mean Coaptic used more server CPU than libcoap. Per-stack values give the median [minimum, maximum] across completed windows only. Paired changes use complete four-arm rounds only. An interrupted attempt vetoes direction. No pooling between payloads, builds or window lengths.

All runs after run 1 used passive UDP ownership checks. Run 1 retained the original bind probe. The 1cb9dfc and 25207ac builds differ in both Rust binaries. Changes across runs cannot be attributed to the server alone. The 40 s follow-up uses the same 25207ac binaries with a larger timing vector. For the 40 s run only PLAN.md differs between Coaptic 25207ac and checkout a3a1c4a. Each campaign has separate arms, controls and decisions. See the trial ledger for the interrupted attempt.

## Shared transfer metadata, 16 s · [00988387c160ee9e318a6b97a678c838aec1d4ae](secure-windows/metadata-1cb9dfc/campaign.json)

Coaptic 1cb9dfc9f31354cb34c130694131c815645267b3. Native build 7b203e037aba3c84875ef62bf68747f9b9014893.
Observed Coaptic checkout 1cb9dfc9f31354cb34c130694131c815645267b3.
Each full window scheduled 6,400 GETs at 400/s.

| Bytes | Server | Verified | Deadline misses | Timing eligible | Both CPU floors | Useful/s | Service p99 ms | Scheduled p99 ms | Scheduled jitter ms | Server µs/GET | Client µs/GET |
|---:|---|---:|---:|---:|---:|---|---|---|---|---|---|
| 64 | coaptic-async | 51200 | 266 | 6/8 | 7/8 | 400.05 [400.03, 400.06] | 0.16 [0.12, 0.20] | 0.67 [0.61, 3.09] | 0.41 [0.37, 2.67] | 80.57 [12.21, 151.37] | 101.32 [56.15, 205.08] |
| 64 | libcoap | 51200 | 11 | 8/8 | 6/8 | 400.05 [400.05, 400.06] | 0.19 [0.17, 0.22] | 0.68 [0.66, 0.73] | 0.35 [0.32, 0.40] | 100.10 [12.21, 200.20] | 141.60 [58.59, 251.46] |
| 4096 | coaptic-async | 51200 | 2515 | 5/8 | 8/8 | 400.05 [400.04, 400.06] | 0.49 [0.38, 4.07] | 1.64 [0.85, 9.68] | 1.14 [0.32, 8.05] | 247.80 [129.39, 388.18] | 258.79 [146.48, 400.39] |
| 4096 | libcoap | 51200 | 1716 | 5/8 | 8/8 | 400.04 [400.01, 400.05] | 0.69 [0.60, 3.16] | 1.12 [1.07, 8.53] | 0.42 [0.35, 7.43] | 430.91 [366.21, 471.19] | 494.38 [458.98, 541.99] |

Each late GET belongs to exactly one column. Start only, service only and both identify which intervals reached 2.5 ms. Sum only means neither reached 2.5 ms alone. Service includes the client and host runtime. These intervals cannot identify a cause.

| Bytes | Server | Start only | Service only | Both | Sum only | Late GETs |
|---:|---|---:|---:|---:|---:|---:|
| 64 | coaptic-async | 211 | 5 | 1 | 49 | 266 |
| 64 | libcoap | 9 | 0 | 0 | 2 | 11 |
| 4096 | coaptic-async | 1,437 | 160 | 83 | 835 | 2,515 |
| 4096 | libcoap | 602 | 166 | 44 | 904 | 1,716 |

| Bytes | Paired Δ µs | Paired Δ % | Largest repeat gap µs | Guard µs | Server CPU direction | Unmet conditions |
|---:|---|---|---:|---:|---|---|
| 64 | -19.53 [-57.37, 59.81] | -18.24 [-57.32, 74.24] | 187.99 | 187.99 | Inconclusive | timing, CPU resolution, repeat guard or inconsistent direction, cycle agreement |
| 4096 | -151.98 [-291.75, -79.35] | -36.52 [-64.42, -19.58] | 212.40 | 212.40 | Inconclusive | timing, repeat guard or inconsistent direction |

## Variability within each rotation

| Bytes | Round | Coaptic repeat Δ µs | libcoap repeat Δ µs | Server Δ µs | Server Δ cycles | Client Δ µs |
|---:|---:|---:|---:|---:|---:|---:|
| 64 | 1 | 21.97 | 187.99 | -29.30 | -87248.9 | -67.14 |
| 64 | 2 | 21.97 | -97.66 | 59.81 | -90093.4 | 24.41 |
| 64 | 3 | -61.04 | -19.53 | -57.37 | -84658.0 | -63.48 |
| 64 | 4 | -63.48 | -39.06 | -9.77 | -102668.0 | -6.10 |
| 4096 | 1 | 63.48 | -36.62 | -291.75 | -633248.4 | -286.87 |
| 4096 | 2 | -51.27 | 65.92 | -158.69 | -477050.9 | -253.91 |
| 4096 | 3 | -212.40 | 0.00 | -145.26 | -487253.9 | -231.93 |
| 4096 | 4 | -75.68 | 78.12 | -79.35 | -380993.8 | -185.55 |

## Resolution check, 40 s · [c57fbfdc00efa0f533a6a4ef5748cf5017f36b7c](secure-windows/resolution-25207ac/campaign.json)

Coaptic 25207ace119e793bd552b4d88f49561c1dea8190. Native build 9290ee13359fd3d256fde931417a91beed977062.
Observed Coaptic checkout a3a1c4a3b8376638a9e4d8a3832f86a2cc92634d.
Each full window scheduled 16,000 GETs at 400/s.

| Bytes | Server | Verified | Deadline misses | Timing eligible | Both CPU floors | Useful/s | Service p99 ms | Scheduled p99 ms | Scheduled jitter ms | Server µs/GET | Client µs/GET |
|---:|---|---:|---:|---:|---:|---|---|---|---|---|---|
| 64 | coaptic-async | 128000 | 5 | 8/8 | 8/8 | 400.02 [400.02, 400.02] | 0.13 [0.12, 0.13] | 0.85 [0.83, 0.86] | 0.40 [0.39, 0.41] | 70.31 [21.48, 115.23] | 77.64 [39.06, 149.41] |
| 64 | libcoap | 128000 | 5 | 8/8 | 8/8 | 400.02 [400.02, 400.02] | 0.18 [0.17, 0.23] | 0.89 [0.85, 0.90] | 0.37 [0.35, 0.37] | 139.65 [60.55, 157.23] | 176.27 [102.54, 209.96] |

Each late GET belongs to exactly one column. Start only, service only and both identify which intervals reached 2.5 ms. Sum only means neither reached 2.5 ms alone. Service includes the client and host runtime. These intervals cannot identify a cause.

| Bytes | Server | Start only | Service only | Both | Sum only | Late GETs |
|---:|---|---:|---:|---:|---:|---:|
| 64 | coaptic-async | 3 | 0 | 0 | 2 | 5 |
| 64 | libcoap | 2 | 0 | 0 | 3 | 5 |

| Bytes | Paired Δ µs | Paired Δ % | Largest repeat gap µs | Guard µs | Server CPU direction | Unmet conditions |
|---:|---|---|---:|---:|---|---|
| 64 | -57.13 [-76.66, -21.48] | -46.65 [-58.15, -17.53] | 87.89 | 87.89 | Inconclusive | repeat guard or inconsistent direction |

## Variability within each rotation

| Bytes | Round | Coaptic repeat Δ µs | libcoap repeat Δ µs | Server Δ µs | Server Δ cycles | Client Δ µs |
|---:|---:|---:|---:|---:|---:|---:|
| 64 | 1 | 50.78 | -87.89 | -57.62 | -98790.2 | -82.52 |
| 64 | 2 | 46.88 | -17.58 | -56.64 | -98614.6 | -104.98 |
| 64 | 3 | -24.41 | 50.78 | -76.66 | -94096.8 | -99.61 |
| 64 | 4 | 24.41 | -34.18 | -21.48 | -94072.6 | -42.48 |

## Rebuilt candidate, 16 s · [b79da7d6da0dba6dabce37096395e1956887aa32](secure-windows/candidate-25207ac/campaign.json)

Coaptic 25207ace119e793bd552b4d88f49561c1dea8190. Native build 9290ee13359fd3d256fde931417a91beed977062.
Observed Coaptic checkout 25207ace119e793bd552b4d88f49561c1dea8190.
Each full window scheduled 6,400 GETs at 400/s.

| Bytes | Server | Verified | Deadline misses | Timing eligible | Both CPU floors | Useful/s | Service p99 ms | Scheduled p99 ms | Scheduled jitter ms | Server µs/GET | Client µs/GET |
|---:|---|---:|---:|---:|---:|---|---|---|---|---|---|
| 64 | coaptic-async | 51200 | 1 | 8/8 | 8/8 | 400.05 [400.04, 400.06] | 0.13 [0.13, 0.14] | 0.85 [0.84, 0.86] | 0.39 [0.39, 0.42] | 90.33 [56.15, 134.28] | 103.76 [63.48, 156.25] |
| 64 | libcoap | 51200 | 1 | 8/8 | 6/8 | 400.05 [400.05, 400.06] | 0.19 [0.19, 0.22] | 0.90 [0.87, 0.91] | 0.36 [0.36, 0.38] | 86.67 [31.74, 212.40] | 102.54 [53.71, 261.23] |
| 4096 | coaptic-async | 51200 | 7 | 8/8 | 8/8 | 400.04 [400.04, 400.05] | 0.47 [0.40, 0.50] | 1.08 [1.07, 1.10] | 0.42 [0.41, 0.44] | 271.00 [173.34, 373.54] | 295.41 [202.64, 395.51] |
| 4096 | libcoap | 51200 | 4 | 8/8 | 8/8 | 400.05 [400.04, 400.05] | 0.69 [0.68, 0.71] | 1.26 [1.21, 1.28] | 0.45 [0.44, 0.47] | 412.60 [180.66, 541.99] | 490.72 [231.93, 644.53] |

Each late GET belongs to exactly one column. Start only, service only and both identify which intervals reached 2.5 ms. Sum only means neither reached 2.5 ms alone. Service includes the client and host runtime. These intervals cannot identify a cause.

| Bytes | Server | Start only | Service only | Both | Sum only | Late GETs |
|---:|---|---:|---:|---:|---:|---:|
| 64 | coaptic-async | 1 | 0 | 0 | 0 | 1 |
| 64 | libcoap | 1 | 0 | 0 | 0 | 1 |
| 4096 | coaptic-async | 3 | 0 | 0 | 4 | 7 |
| 4096 | libcoap | 2 | 1 | 0 | 1 | 4 |

| Bytes | Paired Δ µs | Paired Δ % | Largest repeat gap µs | Guard µs | Server CPU direction | Unmet conditions |
|---:|---|---|---:|---:|---|---|
| 64 | -29.91 [-61.04, 68.36] | -24.00 [-39.68, 207.41] | 158.69 | 158.69 | Inconclusive | CPU resolution, repeat guard or inconsistent direction, cycle agreement |
| 4096 | -157.47 [-209.96, 26.86] | -33.98 [-50.29, 10.53] | 175.78 | 175.78 | Inconclusive | repeat guard or inconsistent direction, cycle agreement |

## Variability within each rotation

| Bytes | Round | Coaptic repeat Δ µs | libcoap repeat Δ µs | Server Δ µs | Server Δ cycles | Client Δ µs |
|---:|---:|---:|---:|---:|---:|---:|
| 64 | 1 | 73.24 | -87.89 | -61.04 | -112010.7 | -67.14 |
| 64 | 2 | -65.92 | 2.44 | 68.36 | -75019.2 | 52.49 |
| 64 | 3 | 39.06 | -158.69 | -37.84 | -109248.7 | -57.37 |
| 64 | 4 | -19.53 | 97.66 | -21.97 | -103719.8 | -70.80 |
| 4096 | 1 | 12.21 | 148.93 | 26.86 | -488518.1 | -9.77 |
| 4096 | 2 | -39.06 | 39.06 | -124.51 | -589249.6 | -163.57 |
| 4096 | 3 | 4.88 | 175.78 | -190.43 | -542883.8 | -261.23 |
| 4096 | 4 | 68.36 | 136.72 | -209.96 | -535657.7 | -249.02 |

## Passive owner check · [0a8f1ff3005ad969d419787cb02a9f5ea8578634](secure-windows/run-2/campaign.json)

Coaptic 2bcc976d29f089107fd540587a6a479b10e6a3cb. Native build 822ad6426b5fcd7069495e7c5594e541c50a942c.
Observed Coaptic checkout 2bcc976d29f089107fd540587a6a479b10e6a3cb.
Each full window scheduled 6,400 GETs at 400/s.

| Bytes | Server | Verified | Deadline misses | Timing eligible | Both CPU floors | Useful/s | Service p99 ms | Scheduled p99 ms | Scheduled jitter ms | Server µs/GET | Client µs/GET |
|---:|---|---:|---:|---:|---:|---|---|---|---|---|---|
| 64 | coaptic-async | 51200 | 2839 | 7/8 | 8/8 | 400.05 [400.04, 400.05] | 0.13 [0.13, 2.43] | 0.85 [0.83, 13.12] | 0.40 [0.38, 11.02] | 97.66 [73.24, 119.63] | 100.10 [63.48, 134.28] |
| 64 | libcoap | 51200 | 3172 | 6/8 | 7/8 | 400.05 [399.98, 400.06] | 0.31 [0.22, 2.73] | 0.90 [0.89, 14.66] | 0.38 [0.36, 13.33] | 106.20 [46.39, 136.72] | 133.06 [61.04, 175.78] |
| 4096 | coaptic-async | 51200 | 119 | 7/8 | 8/8 | 400.04 [400.04, 400.05] | 0.50 [0.45, 0.54] | 1.08 [1.06, 5.17] | 0.41 [0.40, 4.50] | 233.15 [175.78, 332.03] | 267.33 [166.02, 344.24] |
| 4096 | libcoap | 51200 | 3094 | 6/8 | 8/8 | 400.04 [399.77, 400.05] | 0.72 [0.67, 4.18] | 1.26 [1.22, 14.92] | 0.48 [0.45, 13.05] | 374.76 [324.71, 546.88] | 451.66 [368.65, 646.97] |

Each late GET belongs to exactly one column. Start only, service only and both identify which intervals reached 2.5 ms. Sum only means neither reached 2.5 ms alone. Service includes the client and host runtime. These intervals cannot identify a cause.

| Bytes | Server | Start only | Service only | Both | Sum only | Late GETs |
|---:|---|---:|---:|---:|---:|---:|
| 64 | coaptic-async | 2,644 | 33 | 29 | 133 | 2,839 |
| 64 | libcoap | 2,877 | 49 | 34 | 212 | 3,172 |
| 4096 | coaptic-async | 106 | 0 | 1 | 12 | 119 |
| 4096 | libcoap | 2,376 | 85 | 61 | 572 | 3,094 |

| Bytes | Paired Δ µs | Paired Δ % | Largest repeat gap µs | Guard µs | Server CPU direction | Unmet conditions |
|---:|---|---|---:|---:|---|---|
| 64 | -3.05 [-29.30, 10.99] | -0.95 [-23.30, 12.86] | 68.36 | 68.36 | Inconclusive | timing, CPU resolution, repeat guard or inconsistent direction, cycle agreement |
| 4096 | -150.76 [-230.71, -118.41] | -36.29 [-50.27, -34.77] | 175.78 | 175.78 | Inconclusive | timing, repeat guard or inconsistent direction |

## Variability within each rotation

| Bytes | Round | Coaptic repeat Δ µs | libcoap repeat Δ µs | Server Δ µs | Server Δ cycles | Client Δ µs |
|---:|---:|---:|---:|---:|---:|---:|
| 64 | 1 | 0.00 | 39.06 | -14.65 | -105815.7 | -24.41 |
| 64 | 2 | 46.39 | 19.53 | 10.99 | -93868.8 | -37.84 |
| 64 | 3 | -17.09 | -68.36 | 8.54 | -95716.7 | 2.44 |
| 64 | 4 | 2.44 | -21.97 | -29.30 | -90558.0 | -63.48 |
| 4096 | 1 | -75.68 | 175.78 | -230.71 | -519361.3 | -294.19 |
| 4096 | 2 | 151.37 | 17.09 | -135.50 | -432414.3 | -222.17 |
| 4096 | 3 | -48.83 | 31.74 | -118.41 | -531292.6 | -136.72 |
| 4096 | 4 | 112.30 | -141.60 | -166.02 | -549476.4 | -192.87 |

## Original bind probe · [51e3130a6a6dc1ca6253cb8a9fb6a77c31b90748](secure-windows/run-1/incomplete.json)

Coaptic 2bcc976d29f089107fd540587a6a479b10e6a3cb. Native build 822ad6426b5fcd7069495e7c5594e541c50a942c.
Observed Coaptic checkout 2bcc976d29f089107fd540587a6a479b10e6a3cb.
Each full window scheduled 6,400 GETs at 400/s.

| Bytes | Server | Verified | Deadline misses | Timing eligible | Both CPU floors | Useful/s | Service p99 ms | Scheduled p99 ms | Scheduled jitter ms | Server µs/GET | Client µs/GET |
|---:|---|---:|---:|---:|---:|---|---|---|---|---|---|
| 64 | coaptic-async | 44800 | 242 | 6/8 | 5/8 | 400.05 [400.02, 400.06] | 0.15 [0.13, 0.25] | 0.86 [0.85, 7.31] | 0.41 [0.40, 6.83] | 63.48 [41.50, 126.95] | 100.10 [70.80, 192.87] |
| 64 | libcoap | 51200 | 4165 | 4/8 | 8/8 | 400.05 [400.05, 400.05] | 0.34 [0.28, 0.47] | 3.03 [0.92, 15.68] | 2.55 [0.38, 14.88] | 142.82 [56.15, 163.57] | 179.44 [68.36, 219.73] |
| 4096 | coaptic-async | 51200 | 10904 | 1/8 | 8/8 | 400.04 [399.83, 400.05] | 1.49 [0.52, 5.27] | 13.42 [1.11, 17.78] | 11.85 [0.49, 16.50] | 275.88 [207.52, 332.03] | 280.76 [205.08, 332.03] |
| 4096 | libcoap | 51200 | 7337 | 3/8 | 8/8 | 400.04 [400.01, 400.05] | 2.01 [0.73, 4.97] | 9.58 [1.28, 23.97] | 8.64 [0.50, 22.82] | 429.69 [310.06, 529.79] | 501.71 [349.12, 612.79] |

Each late GET belongs to exactly one column. Start only, service only and both identify which intervals reached 2.5 ms. Sum only means neither reached 2.5 ms alone. Service includes the client and host runtime. These intervals cannot identify a cause.

| Bytes | Server | Start only | Service only | Both | Sum only | Late GETs |
|---:|---|---:|---:|---:|---:|---:|
| 64 | coaptic-async | 228 | 2 | 0 | 12 | 242 |
| 64 | libcoap | 3,957 | 13 | 23 | 172 | 4,165 |
| 4096 | coaptic-async | 8,938 | 320 | 259 | 1,387 | 10,904 |
| 4096 | libcoap | 5,280 | 358 | 200 | 1,499 | 7,337 |

| Bytes | Paired Δ µs | Paired Δ % | Largest repeat gap µs | Guard µs | Server CPU direction | Unmet conditions |
|---:|---|---|---:|---:|---|---|
| 64 | -92.77 [-103.76, -36.62] | -60.32 [-68.55, -27.78] | 63.48 | 63.48 | Inconclusive | interrupted window, timing, CPU resolution, repeat guard or inconsistent direction |
| 4096 | -158.69 [-175.78, -91.55] | -36.94 [-40.79, -25.17] | 197.75 | 197.75 | Inconclusive | timing, repeat guard or inconsistent direction |

## Variability within each rotation

| Bytes | Round | Coaptic repeat Δ µs | libcoap repeat Δ µs | Server Δ µs | Server Δ cycles | Client Δ µs |
|---:|---:|---:|---:|---:|---:|---:|
| 64 | 1 | -39.06 | 14.65 | -92.77 | -103190.1 | -102.54 |
| 64 | 2 | 63.48 | 34.18 | -36.62 | -93393.5 | -23.19 |
| 64 | 4 | -12.21 | 24.41 | -103.76 | -105653.9 | -104.98 |
| 4096 | 1 | 53.71 | 56.15 | -164.79 | -582403.5 | -200.20 |
| 4096 | 2 | -85.45 | 197.75 | -175.78 | -570918.1 | -251.46 |
| 4096 | 3 | -65.92 | -136.72 | -152.59 | -577178.6 | -230.71 |
| 4096 | 4 | -56.15 | 107.42 | -91.55 | -491191.2 | -124.51 |


## 1cb9dfc deadline misses by rotation

Each rotation contains both sizes. Its two adjacent socket-free controls are shared across both rows. The trailing timer also precedes the next rotation. Each timer has 6,400 scheduled starts. Each server has 12,800 scheduled completions per row. Timers run outside measurement windows and cannot assign a cause or offset a miss.

| Rotation | Bytes | Window IDs | Timer before | Coaptic late | libcoap late | Timer after |
|---:|---:|---|---:|---:|---:|---:|
| 1 | 64 | 0, 1, 2, 3 | 0 | 115 | 0 | 0 |
| 1 | 4096 | 4, 5, 6, 7 | 0 | 258 | 1309 | 0 |
| 2 | 64 | 12, 13, 14, 15 | 0 | 148 | 9 | 1 |
| 2 | 4096 | 8, 9, 10, 11 | 0 | 10 | 0 | 1 |
| 3 | 64 | 16, 17, 18, 19 | 1 | 3 | 2 | 1530 |
| 3 | 4096 | 20, 21, 22, 23 | 1 | 10 | 2 | 1530 |
| 4 | 64 | 28, 29, 30, 31 | 1530 | 0 | 0 | 0 |
| 4 | 4096 | 24, 25, 26, 27 | 1530 | 2237 | 405 | 0 |


## Matched Rust component sizes

Each payload has 16 client readings and eight Rust server readings per build. Both 16-second campaigns used the same native fixture and 1,024-byte blocks, one Call, one receive body rounded up to a whole block and one 1,024-byte transmit body. The server App includes its adapter. The client App includes UDP scratch. The timing and verification vectors belong to the driver. The heap request excludes allocator overhead. The borrowing future does not measure stack high water. No total, peer memory rank or attribution to an individual change follows.

| Payload B | Component | 25207ac B | 1cb9dfc B | Change B |
|---:|---|---:|---:|---:|
| 64 | Client core heap request | 21,636 | 21,588 | -48 |
| 64 | Client App including UDP scratch | 12,824 | 12,824 | +0 |
| 64 | Client pending Call array | 352 | 352 | +0 |
| 64 | Driver body verification | 128 | 128 | +0 |
| 64 | Driver timing vector | 153,600 | 153,600 | +0 |
| 64 | Server App including adapter | 13,416 | 13,416 | +0 |
| 64 | Server loop future borrowing App | 11,448 | 11,328 | -120 |
| 4096 | Client core heap request | 24,708 | 24,660 | -48 |
| 4096 | Client App including UDP scratch | 12,824 | 12,824 | +0 |
| 4096 | Client pending Call array | 352 | 352 | +0 |
| 4096 | Driver body verification | 8,192 | 8,192 | +0 |
| 4096 | Driver timing vector | 153,600 | 153,600 | +0 |
| 4096 | Server App including adapter | 13,416 | 13,416 | +0 |
| 4096 | Server loop future borrowing App | 11,448 | 11,328 | -120 |

## Timer backlog on 1cb9dfc

Lag measures time since a due release. Gap measures time between releases. Already due counts late releases whose predecessor reached their due time. Forced late is the subset already one full period behind at that point. Streak counts consecutive late releases. These are separate no-socket runs.

| Timer | Late | Max lag ms | Max gap ms | Late and already due | Forced late | Streak |
|---|---:|---:|---:|---:|---:|---:|
| [1](secure-windows/metadata-1cb9dfc/clock-0.json.gz) | 0 | 0.9162 | 3.3660 | 0 | 0 | 0 |
| [2](secure-windows/metadata-1cb9dfc/clock-1.json.gz) | 0 | 0.7711 | 3.1134 | 0 | 0 | 0 |
| [3](secure-windows/metadata-1cb9dfc/clock-2.json.gz) | 1 | 3.6231 | 5.6075 | 0 | 0 | 1 |
| [4](secure-windows/metadata-1cb9dfc/clock-3.json.gz) | 1530 | 473.4108 | 37.1304 | 1417 | 1232 | 535 |
| [5](secure-windows/metadata-1cb9dfc/clock-4.json.gz) | 0 | 1.1046 | 3.1958 | 0 | 0 | 0 |

### HOST-WAIT-400

The timer calls sleep even when due. The client can dispatch immediately. A and C always call sleep after slot zero. B and D skip an expired wait. The diagnostic forces a backlog four times per window. Δ is the mean of A and C minus the mean of B and D.

Mean wall ns from decision to release across 64 forced slots per window. All four signed paired mean differences must exceed the largest absolute within-arm repeat gap in a consistent direction. Keep all raw timestamps.

| Rotation | A ns | B ns | C ns | D ns | Δ ns |
|---|---:|---:|---:|---:|---:|
| 1 | 412.50 | 43.75 | 354.69 | 40.62 | 341.41 |
| 2 | 339.06 | 37.50 | 307.81 | 37.50 | 285.94 |
| 3 | 340.62 | 37.50 | 339.06 | 37.50 | 302.34 |
| 4 | 359.38 | 48.44 | 314.06 | 39.06 | 292.97 |

Skipping overdue waits took less time. Largest repeat gap 57.81 ns. Elapsed 10.261 s. Two clock reads bracket a branch and an optional wait. Includes scheduling. No simulated network, application work, or estimate of endpoint savings.

Of 512 intervals per policy, 308 skipped waits and 0 unconditional waits read zero at the observed 100 ns timestamp granularity. A zero reading does not imply zero work.

[Plan and raw timestamp pairs](catchup-clock.json) at validation 925da1e8db96d68efb9e02f3a5e7803131e93327.


## Separate authenticated wire control

Coaptic 1cb9dfc9f31354cb34c130694131c815645267b3. SHA-256 31e063f1bfb23afae196db0f86e0396cc533721eaf69d4981010c52857941218.

[Wire proof](secure-windows/metadata-1cb9dfc-wire.json.gz) at 00988387c160ee9e318a6b97a678c838aec1d4ae. Passive aiocoap decrypts requests and responses using fresh ephemeral context material. Native client independently checks completed bodies. Replay checks exact relay bytes, per-sender MIDs, tokens, OSCORE options, inner receipts, body digests and native counts.

No credentials or plaintext Echo retained. Offline replay cannot independently repeat authentication. Pin the complete proof externally. This control cannot establish the packet sequence of a separate performance run.

| Server | Bytes | Measured reads | Data requests | Separate responses | Bootstrap Echo | All datagrams |
|---|---:|---:|---:|---:|---:|---:|
| coaptic-async | 64 | 32 | 32 | 32 | 0 | 148 |
| libcoap | 64 | 32 | 32 | 32 | 1 | 150 |
| coaptic-async | 4096 | 32 | 128 | 128 | 0 | 592 |
| libcoap | 4096 | 32 | 128 | 128 | 1 | 594 |

## Separate authenticated wire control

Coaptic 25207ace119e793bd552b4d88f49561c1dea8190. SHA-256 f2a4d986e8a7d8ad684a550af3e1cb8af2568545b9d1107ad6e0400f97d7bf7b.

[Wire proof](secure-windows/resolution-25207ac-wire.json.gz) at c57fbfdc00efa0f533a6a4ef5748cf5017f36b7c. Passive aiocoap decrypts requests and responses using fresh ephemeral context material. Native client independently checks completed bodies. Replay checks exact relay bytes, per-sender MIDs, tokens, OSCORE options, inner receipts, body digests and native counts.

No credentials or plaintext Echo retained. Offline replay cannot independently repeat authentication. Pin the complete proof externally. This control cannot establish the packet sequence of a separate performance run.

| Server | Bytes | Measured reads | Data requests | Separate responses | Bootstrap Echo | All datagrams |
|---|---:|---:|---:|---:|---:|---:|
| coaptic-async | 64 | 32 | 32 | 32 | 0 | 148 |
| libcoap | 64 | 32 | 32 | 32 | 1 | 150 |
| coaptic-async | 4096 | 32 | 128 | 128 | 0 | 592 |
| libcoap | 4096 | 32 | 128 | 128 | 1 | 594 |

## Separate authenticated wire control

Coaptic 25207ace119e793bd552b4d88f49561c1dea8190. SHA-256 b403a42156de818efc56dd8575a63a30857bab3821343ef5bd00bb0c17e4aeec.

[Wire proof](secure-windows/candidate-25207ac-wire.json.gz) at b79da7d6da0dba6dabce37096395e1956887aa32. Passive aiocoap decrypts requests and responses using fresh ephemeral context material. Native client independently checks completed bodies. Replay checks exact relay bytes, per-sender MIDs, tokens, OSCORE options, inner receipts, body digests and native counts.

No credentials or plaintext Echo retained. Offline replay cannot independently repeat authentication. Pin the complete proof externally. This control cannot establish the packet sequence of a separate performance run.

| Server | Bytes | Measured reads | Data requests | Separate responses | Bootstrap Echo | All datagrams |
|---|---:|---:|---:|---:|---:|---:|
| coaptic-async | 64 | 32 | 32 | 32 | 0 | 148 |
| libcoap | 64 | 32 | 32 | 32 | 1 | 150 |
| coaptic-async | 4096 | 32 | 128 | 128 | 0 | 592 |
| libcoap | 4096 | 32 | 128 | 128 | 1 | 594 |

## Separate authenticated wire control

Coaptic 2bcc976d29f089107fd540587a6a479b10e6a3cb. SHA-256 6e5d1fee4430c4a375c7f7d605348ee22749e953a2244ed533d2f399605a9741.

[Wire proof](secure-windows/wire.json.gz) at 7b06e036689d1bb1ae6c030b2f0a3c81dc67e982. Passive aiocoap decrypts requests and responses using fresh ephemeral context material. Native client independently checks completed bodies. Replay checks exact relay bytes, per-sender MIDs, tokens, OSCORE options, inner receipts, body digests and native counts.

No credentials or plaintext Echo retained. Offline replay cannot independently repeat authentication. Pin the complete proof externally. This control cannot establish the packet sequence of a separate performance run.

| Server | Bytes | Measured reads | Data requests | Separate responses | Bootstrap Echo | All datagrams |
|---|---:|---:|---:|---:|---:|---:|
| coaptic-async | 64 | 32 | 32 | 32 | 0 | 148 |
| libcoap | 64 | 32 | 32 | 32 | 1 | 150 |
| coaptic-async | 4096 | 32 | 128 | 128 | 0 | 592 |
| libcoap | 4096 | 32 | 128 | 128 | 1 | 594 |

## Timer without sockets

6,400 absolute releases at 2.5 ms without sockets. Run before each round and after the last. Host context only. No subtraction, eligibility adjustment or attribution.

| Run | Sample | Late starts | Median ms | p99 ms | Maximum ms |
|---|---|---:|---:|---:|---:|
| metadata-1cb9dfc | [1](secure-windows/metadata-1cb9dfc/clock-0.json.gz) | 0/6400 | 0.053 | 0.515 | 0.916 |
| metadata-1cb9dfc | [2](secure-windows/metadata-1cb9dfc/clock-1.json.gz) | 0/6400 | 0.270 | 0.514 | 0.771 |
| metadata-1cb9dfc | [3](secure-windows/metadata-1cb9dfc/clock-2.json.gz) | 1/6400 | 0.272 | 0.520 | 3.623 |
| metadata-1cb9dfc | [4](secure-windows/metadata-1cb9dfc/clock-3.json.gz) | 1530/6400 | 0.480 | 452.130 | 473.411 |
| metadata-1cb9dfc | [5](secure-windows/metadata-1cb9dfc/clock-4.json.gz) | 0/6400 | 0.131 | 0.515 | 1.105 |
| resolution-25207ac | [1](secure-windows/resolution-25207ac/clock-0.json.gz) | 0/6400 | 0.304 | 0.758 | 1.862 |
| resolution-25207ac | [2](secure-windows/resolution-25207ac/clock-1.json.gz) | 0/6400 | 0.307 | 0.760 | 1.495 |
| resolution-25207ac | [3](secure-windows/resolution-25207ac/clock-2.json.gz) | 0/6400 | 0.309 | 0.677 | 1.078 |
| resolution-25207ac | [4](secure-windows/resolution-25207ac/clock-3.json.gz) | 0/6400 | 0.307 | 0.743 | 1.386 |
| resolution-25207ac | [5](secure-windows/resolution-25207ac/clock-4.json.gz) | 0/6400 | 0.300 | 0.734 | 1.615 |
| candidate-25207ac | [1](secure-windows/candidate-25207ac/clock-0.json.gz) | 0/6400 | 0.311 | 0.757 | 1.817 |
| candidate-25207ac | [2](secure-windows/candidate-25207ac/clock-1.json.gz) | 0/6400 | 0.307 | 0.754 | 1.443 |
| candidate-25207ac | [3](secure-windows/candidate-25207ac/clock-2.json.gz) | 0/6400 | 0.312 | 0.743 | 2.359 |
| candidate-25207ac | [4](secure-windows/candidate-25207ac/clock-3.json.gz) | 0/6400 | 0.309 | 0.752 | 1.610 |
| candidate-25207ac | [5](secure-windows/candidate-25207ac/clock-4.json.gz) | 0/6400 | 0.315 | 0.747 | 2.239 |
| run-2 | [1](secure-windows/run-2/clock-0.json.gz) | 0/6400 | 0.303 | 0.735 | 1.674 |
| run-2 | [2](secure-windows/run-2/clock-1.json.gz) | 0/6400 | 0.302 | 0.753 | 2.153 |
| run-2 | [3](secure-windows/run-2/clock-2.json.gz) | 4/6400 | 0.319 | 0.768 | 3.359 |
| run-2 | [4](secure-windows/run-2/clock-3.json.gz) | 0/6400 | 0.314 | 0.761 | 1.557 |
| run-2 | [5](secure-windows/run-2/clock-4.json.gz) | 263/6400 | 0.362 | 5.841 | 15.700 |
| run-1 | [1](secure-windows/run-1/clock-0.json.gz) | 0/6400 | 0.304 | 0.752 | 1.827 |
| run-1 | [2](secure-windows/run-1/clock-1.json.gz) | 2200/6400 | 1.372 | 29.259 | 60.603 |
| run-1 | [3](secure-windows/run-1/clock-2.json.gz) | 0/6400 | 0.309 | 0.756 | 2.099 |
| run-1 | [4](secure-windows/run-1/clock-3.json.gz) | 0/6400 | 0.298 | 0.790 | 2.044 |
| run-1 | [5](secure-windows/run-1/clock-4.json.gz) | 1/6400 | 0.319 | 0.733 | 2.547 |

## Trial ledger

A and C repeat the same Coaptic binary. B and D repeat the same libcoap binary. Complete windows contain 16,000 verified responses in the 40 s study and 6,400 elsewhere. A late start is forced when the prior completion has already consumed the entire release period. Other late starts may include scheduling, driver or runtime delays. The 2.5 ms scheduled deadline and the 1 s operation timeout are distinct. See each compressed receipt for the original per-operation arrays and both endpoint snapshots.

### [Shared transfer metadata, 16 s](secure-windows/metadata-1cb9dfc/campaign.json)

| Window | Arm | Bytes | Late starts | Forced | Service ≥2.5 ms | Scheduled misses | Timing | Server/client ticks | Idle ticks | Server/client private KiB after |
|---|---|---:|---:|---:|---:|---:|---|---:|---:|---:|
| [0](secure-windows/metadata-1cb9dfc/00.json.gz) | A | 64 | 0 | 0 | 0 | 0 | PASS | 27 / 34 | 0 / 0 | 1192 / 980 |
| [1](secure-windows/metadata-1cb9dfc/01.json.gz) | B | 64 | 0 | 0 | 0 | 0 | PASS | 5 / 28 | 0 / 0 | 988 / 976 |
| [2](secure-windows/metadata-1cb9dfc/02.json.gz) | D | 64 | 0 | 0 | 0 | 0 | PASS | 82 / 103 | 0 / 0 | 992 / 972 |
| [3](secure-windows/metadata-1cb9dfc/03.json.gz) | C | 64 | 85 | 7 | 2 | 115 | FAIL | 36 / 42 | 0 / 0 | 1188 / 968 |
| [4](secure-windows/metadata-1cb9dfc/04.json.gz) | A | 4096 | 105 | 10 | 5 | 199 | FAIL | 53 / 60 | 0 / 0 | 1200 / 952 |
| [5](secure-windows/metadata-1cb9dfc/05.json.gz) | B | 4096 | 133 | 19 | 37 | 529 | FAIL | 193 / 197 | 0 / 0 | 956 / 956 |
| [6](secure-windows/metadata-1cb9dfc/06.json.gz) | D | 4096 | 342 | 164 | 110 | 780 | FAIL | 178 / 188 | 0 / 0 | 984 / 964 |
| [7](secure-windows/metadata-1cb9dfc/07.json.gz) | C | 4096 | 42 | 12 | 6 | 59 | PASS | 79 / 90 | 0 / 0 | 1220 / 988 |
| [8](secure-windows/metadata-1cb9dfc/08.json.gz) | B | 4096 | 0 | 0 | 0 | 0 | PASS | 153 / 198 | 0 / 0 | 1004 / 1000 |
| [9](secure-windows/metadata-1cb9dfc/09.json.gz) | C | 4096 | 0 | 0 | 0 | 0 | PASS | 91 / 92 | 0 / 0 | 1208 / 984 |
| [10](secure-windows/metadata-1cb9dfc/10.json.gz) | A | 4096 | 6 | 1 | 0 | 10 | PASS | 112 / 120 | 0 / 0 | 1204 / 984 |
| [11](secure-windows/metadata-1cb9dfc/11.json.gz) | D | 4096 | 0 | 0 | 0 | 0 | PASS | 180 / 222 | 0 / 0 | 1000 / 996 |
| [12](secure-windows/metadata-1cb9dfc/12.json.gz) | B | 64 | 3 | 1 | 0 | 4 | PASS | 53 / 90 | 0 / 0 | 996 / 980 |
| [13](secure-windows/metadata-1cb9dfc/13.json.gz) | C | 64 | 24 | 3 | 0 | 31 | PASS | 62 / 72 | 0 / 0 | 1200 / 956 |
| [14](secure-windows/metadata-1cb9dfc/14.json.gz) | A | 64 | 100 | 12 | 4 | 117 | FAIL | 53 / 62 | 0 / 0 | 1192 / 980 |
| [15](secure-windows/metadata-1cb9dfc/15.json.gz) | D | 64 | 4 | 1 | 0 | 5 | PASS | 13 / 24 | 0 / 0 | 988 / 980 |
| [16](secure-windows/metadata-1cb9dfc/16.json.gz) | C | 64 | 3 | 0 | 0 | 3 | PASS | 5 / 23 | 0 / 0 | 1188 / 988 |
| [17](secure-windows/metadata-1cb9dfc/17.json.gz) | D | 64 | 2 | 0 | 0 | 2 | PASS | 37 / 55 | 0 / 0 | 972 / 964 |
| [18](secure-windows/metadata-1cb9dfc/18.json.gz) | B | 64 | 0 | 0 | 0 | 0 | PASS | 45 / 61 | 0 / 0 | 980 / 964 |
| [19](secure-windows/metadata-1cb9dfc/19.json.gz) | A | 64 | 0 | 0 | 0 | 0 | PASS | 30 / 41 | 0 / 0 | 1196 / 968 |
| [20](secure-windows/metadata-1cb9dfc/20.json.gz) | C | 4096 | 5 | 4 | 0 | 5 | PASS | 72 / 69 | 0 / 0 | 1212 / 984 |
| [21](secure-windows/metadata-1cb9dfc/21.json.gz) | D | 4096 | 0 | 0 | 0 | 0 | PASS | 175 / 216 | 0 / 0 | 1004 / 984 |
| [22](secure-windows/metadata-1cb9dfc/22.json.gz) | B | 4096 | 0 | 0 | 0 | 2 | PASS | 175 / 207 | 0 / 0 | 1000 / 976 |
| [23](secure-windows/metadata-1cb9dfc/23.json.gz) | A | 4096 | 3 | 3 | 2 | 5 | PASS | 159 / 164 | 0 / 0 | 1204 / 980 |
| [24](secure-windows/metadata-1cb9dfc/24.json.gz) | D | 4096 | 170 | 75 | 63 | 401 | FAIL | 182 / 219 | 0 / 0 | 992 / 956 |
| [25](secure-windows/metadata-1cb9dfc/25.json.gz) | A | 4096 | 1138 | 374 | 173 | 1795 | FAIL | 149 / 136 | 0 / 0 | 1192 / 948 |
| [26](secure-windows/metadata-1cb9dfc/26.json.gz) | C | 4096 | 221 | 82 | 57 | 442 | FAIL | 118 / 120 | 0 / 0 | 1200 / 964 |
| [27](secure-windows/metadata-1cb9dfc/27.json.gz) | B | 4096 | 1 | 0 | 0 | 4 | PASS | 150 / 189 | 0 / 0 | 1004 / 984 |
| [28](secure-windows/metadata-1cb9dfc/28.json.gz) | D | 64 | 0 | 0 | 0 | 0 | PASS | 37 / 46 | 0 / 0 | 1000 / 972 |
| [29](secure-windows/metadata-1cb9dfc/29.json.gz) | A | 64 | 0 | 0 | 0 | 0 | PASS | 54 / 84 | 0 / 0 | 1180 / 968 |
| [30](secure-windows/metadata-1cb9dfc/30.json.gz) | C | 64 | 0 | 0 | 0 | 0 | PASS | 28 / 30 | 0 / 0 | 1192 / 968 |
| [31](secure-windows/metadata-1cb9dfc/31.json.gz) | B | 64 | 0 | 0 | 0 | 0 | PASS | 53 / 73 | 0 / 0 | 968 / 968 |

### [Resolution check, 40 s](secure-windows/resolution-25207ac/campaign.json)

| Window | Arm | Bytes | Late starts | Forced | Service ≥2.5 ms | Scheduled misses | Timing | Server/client ticks | Idle ticks | Server/client private KiB after |
|---|---|---:|---:|---:|---:|---:|---|---:|---:|---:|
| [0](secure-windows/resolution-25207ac/00.json.gz) | A | 64 | 1 | 0 | 0 | 2 | PASS | 22 / 40 | 0 / 0 | 1096 / 1104 |
| [1](secure-windows/resolution-25207ac/01.json.gz) | B | 64 | 1 | 0 | 0 | 1 | PASS | 152 / 188 | 0 / 0 | 920 / 1112 |
| [2](secure-windows/resolution-25207ac/02.json.gz) | D | 64 | 0 | 0 | 0 | 1 | PASS | 62 / 105 | 0 / 0 | 892 / 1108 |
| [3](secure-windows/resolution-25207ac/03.json.gz) | C | 64 | 0 | 0 | 0 | 0 | PASS | 74 / 84 | 0 / 0 | 1096 / 1112 |
| [4](secure-windows/resolution-25207ac/04.json.gz) | B | 64 | 0 | 0 | 0 | 0 | PASS | 161 / 210 | 0 / 0 | 896 / 1108 |
| [5](secure-windows/resolution-25207ac/05.json.gz) | C | 64 | 2 | 0 | 0 | 2 | PASS | 118 / 117 | 0 / 0 | 1100 / 1112 |
| [6](secure-windows/resolution-25207ac/06.json.gz) | A | 64 | 0 | 0 | 0 | 0 | PASS | 70 / 75 | 0 / 0 | 1096 / 1104 |
| [7](secure-windows/resolution-25207ac/07.json.gz) | D | 64 | 0 | 0 | 0 | 1 | PASS | 143 / 197 | 0 / 0 | 900 / 1112 |
| [8](secure-windows/resolution-25207ac/08.json.gz) | C | 64 | 0 | 0 | 0 | 0 | PASS | 44 / 65 | 0 / 0 | 1100 / 1096 |
| [9](secure-windows/resolution-25207ac/09.json.gz) | D | 64 | 1 | 0 | 0 | 2 | PASS | 161 / 215 | 0 / 0 | 936 / 1108 |
| [10](secure-windows/resolution-25207ac/10.json.gz) | B | 64 | 0 | 0 | 0 | 0 | PASS | 109 / 129 | 0 / 0 | 892 / 1100 |
| [11](secure-windows/resolution-25207ac/11.json.gz) | A | 64 | 0 | 0 | 0 | 1 | PASS | 69 / 75 | 0 / 0 | 1096 / 1124 |
| [12](secure-windows/resolution-25207ac/12.json.gz) | D | 64 | 0 | 0 | 0 | 0 | PASS | 108 / 157 | 0 / 0 | 892 / 1108 |
| [13](secure-windows/resolution-25207ac/13.json.gz) | A | 64 | 0 | 0 | 0 | 0 | PASS | 91 / 90 | 0 / 0 | 1092 / 1104 |
| [14](secure-windows/resolution-25207ac/14.json.gz) | C | 64 | 0 | 0 | 0 | 0 | PASS | 116 / 153 | 0 / 0 | 1100 / 1104 |
| [15](secure-windows/resolution-25207ac/15.json.gz) | B | 64 | 0 | 0 | 0 | 0 | PASS | 143 / 173 | 0 / 0 | 892 / 1092 |

### [Rebuilt candidate, 16 s](secure-windows/candidate-25207ac/campaign.json)

| Window | Arm | Bytes | Late starts | Forced | Service ≥2.5 ms | Scheduled misses | Timing | Server/client ticks | Idle ticks | Server/client private KiB after |
|---|---|---:|---:|---:|---:|---:|---|---:|---:|---:|
| [0](secure-windows/candidate-25207ac/00.json.gz) | A | 64 | 0 | 0 | 0 | 0 | PASS | 23 / 29 | 0 / 0 | 1184 / 956 |
| [1](secure-windows/candidate-25207ac/01.json.gz) | B | 64 | 0 | 0 | 0 | 0 | PASS | 81 / 97 | 0 / 0 | 988 / 960 |
| [2](secure-windows/candidate-25207ac/02.json.gz) | D | 64 | 1 | 0 | 0 | 1 | PASS | 45 / 51 | 0 / 0 | 980 / 964 |
| [3](secure-windows/candidate-25207ac/03.json.gz) | C | 64 | 1 | 0 | 0 | 1 | PASS | 53 / 64 | 0 / 0 | 1180 / 980 |
| [4](secure-windows/candidate-25207ac/04.json.gz) | A | 4096 | 1 | 0 | 0 | 1 | PASS | 113 / 121 | 0 / 0 | 1204 / 976 |
| [5](secure-windows/candidate-25207ac/05.json.gz) | B | 4096 | 0 | 0 | 0 | 0 | PASS | 74 / 95 | 0 / 0 | 1004 / 996 |
| [6](secure-windows/candidate-25207ac/06.json.gz) | D | 4096 | 0 | 0 | 0 | 0 | PASS | 135 / 155 | 0 / 0 | 1000 / 992 |
| [7](secure-windows/candidate-25207ac/07.json.gz) | C | 4096 | 0 | 0 | 0 | 0 | PASS | 118 / 121 | 0 / 0 | 1204 / 996 |
| [8](secure-windows/candidate-25207ac/08.json.gz) | B | 4096 | 0 | 0 | 0 | 0 | PASS | 188 / 207 | 0 / 0 | 1012 / 972 |
| [9](secure-windows/candidate-25207ac/09.json.gz) | C | 4096 | 2 | 0 | 0 | 5 | PASS | 137 / 150 | 0 / 0 | 1220 / 976 |
| [10](secure-windows/candidate-25207ac/10.json.gz) | A | 4096 | 0 | 0 | 0 | 0 | PASS | 153 / 162 | 0 / 0 | 1208 / 984 |
| [11](secure-windows/candidate-25207ac/11.json.gz) | D | 4096 | 0 | 0 | 0 | 0 | PASS | 204 / 239 | 0 / 0 | 1004 / 992 |
| [12](secure-windows/candidate-25207ac/12.json.gz) | B | 64 | 0 | 0 | 0 | 0 | PASS | 13 / 33 | 0 / 0 | 996 / 988 |
| [13](secure-windows/candidate-25207ac/13.json.gz) | C | 64 | 0 | 0 | 0 | 0 | PASS | 28 / 47 | 0 / 0 | 1196 / 956 |
| [14](secure-windows/candidate-25207ac/14.json.gz) | A | 64 | 0 | 0 | 0 | 0 | PASS | 55 / 51 | 0 / 0 | 1188 / 972 |
| [15](secure-windows/candidate-25207ac/15.json.gz) | D | 64 | 0 | 0 | 0 | 0 | PASS | 14 / 22 | 0 / 0 | 996 / 964 |
| [16](secure-windows/candidate-25207ac/16.json.gz) | C | 64 | 0 | 0 | 0 | 0 | PASS | 47 / 61 | 0 / 0 | 1184 / 976 |
| [17](secure-windows/candidate-25207ac/17.json.gz) | D | 64 | 0 | 0 | 0 | 0 | PASS | 22 / 33 | 0 / 0 | 988 / 968 |
| [18](secure-windows/candidate-25207ac/18.json.gz) | B | 64 | 0 | 0 | 0 | 0 | PASS | 87 / 107 | 0 / 0 | 992 / 960 |
| [19](secure-windows/candidate-25207ac/19.json.gz) | A | 64 | 0 | 0 | 0 | 0 | PASS | 31 / 32 | 0 / 0 | 1188 / 960 |
| [20](secure-windows/candidate-25207ac/20.json.gz) | C | 4096 | 0 | 0 | 0 | 0 | PASS | 109 / 131 | 0 / 0 | 1200 / 980 |
| [21](secure-windows/candidate-25207ac/21.json.gz) | D | 4096 | 0 | 0 | 0 | 0 | PASS | 222 / 264 | 0 / 0 | 1016 / 980 |
| [22](secure-windows/candidate-25207ac/22.json.gz) | B | 4096 | 0 | 0 | 1 | 2 | PASS | 150 / 195 | 0 / 0 | 996 / 996 |
| [23](secure-windows/candidate-25207ac/23.json.gz) | A | 4096 | 0 | 0 | 0 | 1 | PASS | 107 / 114 | 0 / 0 | 1200 / 976 |
| [24](secure-windows/candidate-25207ac/24.json.gz) | D | 4096 | 2 | 0 | 0 | 2 | PASS | 199 / 221 | 0 / 0 | 988 / 996 |
| [25](secure-windows/candidate-25207ac/25.json.gz) | A | 4096 | 0 | 0 | 0 | 0 | PASS | 71 / 83 | 0 / 0 | 1200 / 1000 |
| [26](secure-windows/candidate-25207ac/26.json.gz) | C | 4096 | 0 | 0 | 0 | 0 | PASS | 99 / 105 | 0 / 0 | 1216 / 980 |
| [27](secure-windows/candidate-25207ac/27.json.gz) | B | 4096 | 0 | 0 | 0 | 0 | PASS | 143 / 171 | 0 / 0 | 1008 / 992 |
| [28](secure-windows/candidate-25207ac/28.json.gz) | D | 64 | 0 | 0 | 0 | 0 | PASS | 66 / 91 | 0 / 0 | 992 / 980 |
| [29](secure-windows/candidate-25207ac/29.json.gz) | A | 64 | 0 | 0 | 0 | 0 | PASS | 41 / 38 | 0 / 0 | 1188 / 964 |
| [30](secure-windows/candidate-25207ac/30.json.gz) | C | 64 | 0 | 0 | 0 | 0 | PASS | 33 / 26 | 0 / 0 | 1188 / 972 |
| [31](secure-windows/candidate-25207ac/31.json.gz) | B | 64 | 0 | 0 | 0 | 0 | PASS | 26 / 31 | 0 / 0 | 992 / 980 |

### [Passive owner check](secure-windows/run-2/campaign.json)

| Window | Arm | Bytes | Late starts | Forced | Service ≥2.5 ms | Scheduled misses | Timing | Server/client ticks | Idle ticks | Server/client private KiB after |
|---|---|---:|---:|---:|---:|---:|---|---:|---:|---:|
| [0](secure-windows/run-2/00.json.gz) | A | 64 | 0 | 0 | 0 | 0 | PASS | 42 / 55 | 0 / 0 | 1200 / 956 |
| [1](secure-windows/run-2/01.json.gz) | B | 64 | 1 | 0 | 0 | 1 | PASS | 40 / 47 | 0 / 0 | 984 / 952 |
| [2](secure-windows/run-2/02.json.gz) | D | 64 | 0 | 0 | 0 | 1 | PASS | 56 / 72 | 0 / 0 | 968 / 956 |
| [3](secure-windows/run-2/03.json.gz) | C | 64 | 0 | 0 | 0 | 0 | PASS | 42 / 44 | 0 / 0 | 1188 / 972 |
| [4](secure-windows/run-2/04.json.gz) | A | 4096 | 0 | 0 | 0 | 0 | PASS | 109 / 118 | 0 / 0 | 1216 / 980 |
| [5](secure-windows/run-2/05.json.gz) | B | 4096 | 1 | 0 | 0 | 1 | PASS | 152 / 183 | 0 / 0 | 992 / 984 |
| [6](secure-windows/run-2/06.json.gz) | D | 4096 | 3 | 1 | 2 | 7 | PASS | 224 / 265 | 0 / 0 | 992 / 972 |
| [7](secure-windows/run-2/07.json.gz) | C | 4096 | 0 | 0 | 0 | 0 | PASS | 78 / 89 | 0 / 0 | 1216 / 976 |
| [8](secure-windows/run-2/08.json.gz) | B | 4096 | 0 | 0 | 0 | 1 | PASS | 155 / 181 | 0 / 0 | 1004 / 988 |
| [9](secure-windows/run-2/09.json.gz) | C | 4096 | 0 | 0 | 0 | 0 | PASS | 134 / 136 | 0 / 0 | 1216 / 984 |
| [10](secure-windows/run-2/10.json.gz) | A | 4096 | 0 | 0 | 0 | 0 | PASS | 72 / 68 | 0 / 0 | 1216 / 968 |
| [11](secure-windows/run-2/11.json.gz) | D | 4096 | 0 | 0 | 0 | 0 | PASS | 162 / 205 | 0 / 0 | 984 / 984 |
| [12](secure-windows/run-2/12.json.gz) | B | 64 | 3 | 1 | 0 | 4 | PASS | 31 / 48 | 0 / 0 | 988 / 960 |
| [13](secure-windows/run-2/13.json.gz) | C | 64 | 0 | 0 | 0 | 0 | PASS | 49 / 44 | 0 / 0 | 1204 / 968 |
| [14](secure-windows/run-2/14.json.gz) | A | 64 | 0 | 0 | 0 | 0 | PASS | 30 / 28 | 0 / 0 | 1192 / 988 |
| [15](secure-windows/run-2/15.json.gz) | D | 64 | 0 | 0 | 0 | 0 | PASS | 39 / 55 | 0 / 0 | 976 / 956 |
| [16](secure-windows/run-2/16.json.gz) | C | 64 | 0 | 0 | 0 | 1 | PASS | 33 / 26 | 0 / 0 | 1184 / 968 |
| [17](secure-windows/run-2/17.json.gz) | D | 64 | 0 | 0 | 0 | 0 | PASS | 19 / 25 | 0 / 0 | 992 / 964 |
| [18](secure-windows/run-2/18.json.gz) | B | 64 | 2 | 1 | 0 | 4 | PASS | 47 / 54 | 0 / 0 | 984 / 948 |
| [19](secure-windows/run-2/19.json.gz) | A | 64 | 0 | 0 | 0 | 0 | PASS | 40 / 55 | 0 / 0 | 1200 / 956 |
| [20](secure-windows/run-2/20.json.gz) | C | 4096 | 0 | 0 | 0 | 0 | PASS | 81 / 99 | 0 / 0 | 1212 / 1000 |
| [21](secure-windows/run-2/21.json.gz) | D | 4096 | 0 | 0 | 0 | 0 | PASS | 146 / 187 | 0 / 0 | 992 / 972 |
| [22](secure-windows/run-2/22.json.gz) | B | 4096 | 4 | 3 | 2 | 6 | PASS | 133 / 151 | 0 / 0 | 1004 / 992 |
| [23](secure-windows/run-2/23.json.gz) | A | 4096 | 0 | 0 | 0 | 0 | PASS | 101 / 127 | 0 / 0 | 1220 / 992 |
| [24](secure-windows/run-2/24.json.gz) | D | 4096 | 326 | 217 | 16 | 400 | FAIL | 152 / 183 | 0 / 0 | 1000 / 972 |
| [25](secure-windows/run-2/25.json.gz) | A | 4096 | 107 | 68 | 1 | 119 | FAIL | 90 / 101 | 0 / 0 | 1176 / 948 |
| [26](secure-windows/run-2/26.json.gz) | C | 4096 | 0 | 0 | 0 | 0 | PASS | 136 / 141 | 0 / 0 | 1212 / 968 |
| [27](secure-windows/run-2/27.json.gz) | B | 4096 | 2103 | 1339 | 126 | 2679 | FAIL | 210 / 217 | 0 / 0 | 1008 / 976 |
| [28](secure-windows/run-2/28.json.gz) | D | 64 | 1001 | 559 | 11 | 1078 | FAIL | 47 / 59 | 0 / 0 | 940 / 924 |
| [29](secure-windows/run-2/29.json.gz) | A | 64 | 2669 | 1364 | 62 | 2832 | FAIL | 39 / 38 | 0 / 0 | 1144 / 936 |
| [30](secure-windows/run-2/30.json.gz) | C | 64 | 4 | 3 | 0 | 6 | PASS | 40 / 33 | 0 / 0 | 1156 / 932 |
| [31](secure-windows/run-2/31.json.gz) | B | 64 | 1904 | 982 | 72 | 2084 | FAIL | 56 / 64 | 0 / 0 | 960 / 964 |

### [Original bind probe](secure-windows/run-1/incomplete.json)

| Window | Arm | Bytes | Late starts | Forced | Service ≥2.5 ms | Scheduled misses | Timing | Server/client ticks | Idle ticks | Server/client private KiB after |
|---|---|---:|---:|---:|---:|---:|---|---:|---:|---:|
| [0](secure-windows/run-1/00.json.gz) | A | 64 | 0 | 0 | 0 | 0 | PASS | 33 / 56 | 0 / 0 | 1196 / 952 |
| [1](secure-windows/run-1/01.json.gz) | B | 64 | 891 | 518 | 11 | 947 | FAIL | 60 / 82 | 0 / 0 | 980 / 960 |
| [2](secure-windows/run-1/02.json.gz) | D | 64 | 0 | 0 | 0 | 0 | PASS | 66 / 90 | 0 / 0 | 984 / 960 |
| [3](secure-windows/run-1/03.json.gz) | C | 64 | 227 | 120 | 1 | 238 | FAIL | 17 / 32 | 0 / 0 | 1180 / 972 |
| [4](secure-windows/run-1/04.json.gz) | A | 4096 | 1040 | 553 | 95 | 1296 | FAIL | 114 / 122 | 0 / 0 | 1184 / 944 |
| [5](secure-windows/run-1/05.json.gz) | B | 4096 | 2681 | 1771 | 92 | 3233 | FAIL | 181 / 213 | 0 / 0 | 992 / 980 |
| [6](secure-windows/run-1/06.json.gz) | D | 4096 | 1441 | 1030 | 200 | 1943 | FAIL | 204 / 207 | 0 / 0 | 952 / 948 |
| [7](secure-windows/run-1/07.json.gz) | C | 4096 | 1151 | 745 | 23 | 1260 | FAIL | 136 / 134 | 0 / 0 | 1220 / 992 |
| [8](secure-windows/run-1/08.json.gz) | B | 4096 | 490 | 315 | 91 | 741 | FAIL | 136 / 153 | 0 / 0 | 952 / 948 |
| [9](secure-windows/run-1/09.json.gz) | C | 4096 | 2145 | 1457 | 129 | 2471 | FAIL | 87 / 84 | 0 / 0 | 1216 / 996 |
| [10](secure-windows/run-1/10.json.gz) | A | 4096 | 2326 | 1299 | 257 | 3036 | FAIL | 122 / 114 | 0 / 0 | 1168 / 932 |
| [11](secure-windows/run-1/11.json.gz) | D | 4096 | 426 | 260 | 152 | 870 | FAIL | 217 / 251 | 0 / 0 | 952 / 940 |
| [12](secure-windows/run-1/12.json.gz) | B | 64 | 11 | 5 | 0 | 13 | PASS | 47 / 61 | 0 / 0 | 984 / 968 |
| [13](secure-windows/run-1/13.json.gz) | C | 64 | 0 | 0 | 0 | 0 | PASS | 52 / 79 | 0 / 0 | 1196 / 980 |
| [14](secure-windows/run-1/14.json.gz) | A | 64 | 1 | 0 | 1 | 3 | PASS | 26 / 41 | 0 / 0 | 1200 / 960 |
| [15](secure-windows/run-1/15.json.gz) | D | 64 | 1 | 0 | 0 | 1 | PASS | 61 / 78 | 0 / 0 | 972 / 964 |
| [16](secure-windows/run-1/16.json.gz) | C | 64 | 0 | 0 | 0 | 0 | PASS | 29 / 43 | 0 / 0 | 1196 / 960 |
| [17](secure-windows/run-1/17.json.gz) | D | 64 | 79 | 48 | 4 | 87 | FAIL | 35 / 41 | 0 / 0 | 976 / 952 |
| [18](secure-windows/run-1/18.json.gz) | B | 64 | 49 | 26 | 1 | 55 | PASS | 23 / 28 | 0 / 0 | 996 / 960 |
| [20](secure-windows/run-1/20.json.gz) | C | 4096 | 82 | 56 | 10 | 108 | FAIL | 85 / 95 | 0 / 0 | 1208 / 972 |
| [21](secure-windows/run-1/21.json.gz) | D | 4096 | 1 | 0 | 0 | 3 | PASS | 133 / 171 | 0 / 0 | 996 / 972 |
| [22](secure-windows/run-1/22.json.gz) | B | 4096 | 5 | 0 | 2 | 25 | PASS | 189 / 229 | 0 / 0 | 996 / 968 |
| [23](secure-windows/run-1/23.json.gz) | A | 4096 | 0 | 0 | 0 | 2 | PASS | 112 / 116 | 0 / 0 | 1220 / 992 |
| [24](secure-windows/run-1/24.json.gz) | D | 4096 | 2 | 0 | 0 | 5 | PASS | 171 / 204 | 0 / 0 | 988 / 984 |
| [25](secure-windows/run-1/25.json.gz) | A | 4096 | 1242 | 802 | 47 | 1394 | FAIL | 123 / 136 | 0 / 0 | 1216 / 976 |
| [26](secure-windows/run-1/26.json.gz) | C | 4096 | 1211 | 765 | 18 | 1337 | FAIL | 100 / 109 | 0 / 0 | 1176 / 936 |
| [27](secure-windows/run-1/27.json.gz) | B | 4096 | 434 | 278 | 21 | 517 | FAIL | 127 / 143 | 0 / 0 | 992 / 968 |
| [28](secure-windows/run-1/28.json.gz) | D | 64 | 2106 | 1346 | 16 | 2185 | FAIL | 67 / 72 | 0 / 0 | 976 / 960 |
| [29](secure-windows/run-1/29.json.gz) | A | 64 | 0 | 0 | 0 | 1 | PASS | 22 / 32 | 0 / 0 | 1196 / 976 |
| [30](secure-windows/run-1/30.json.gz) | C | 64 | 0 | 0 | 0 | 0 | PASS | 17 / 29 | 0 / 0 | 1180 / 968 |
| [31](secure-windows/run-1/31.json.gz) | B | 64 | 843 | 525 | 4 | 877 | FAIL | 57 / 75 | 0 / 0 | 980 / 956 |

**[Window 19](secure-windows/run-1/19.incomplete.json.gz) · A · 64 B · BLOCKED**. The Coaptic server exited before client startup with Windows 10048 (address in use). No measured work or CPU grade. No substitute attempt.

### [Earlier four-window pilot, excluded](secure-windows/pilot-1/campaign.json)

| Window | Arm | Bytes | Late starts | Forced | Service ≥2.5 ms | Scheduled misses | Timing | Server/client ticks | Idle ticks | Server/client private KiB after |
|---|---|---:|---:|---:|---:|---:|---|---:|---:|---:|
| [0](secure-windows/pilot-1/00.json.gz) | A | 64 | 2201 | 1243 | 25 | 2311 | FAIL | 33 / 38 | 0 / 0 | 1244 / 1004 |
| [1](secure-windows/pilot-1/01.json.gz) | B | 64 | 3165 | 1989 | 129 | 3433 | FAIL | 45 / 58 | 0 / 0 | 940 / 928 |
| [2](secure-windows/pilot-1/02.json.gz) | A | 4096 | 9 | 7 | 1 | 12 | PASS | 125 / 160 | 0 / 0 | 1168 / 992 |
| [3](secure-windows/pilot-1/03.json.gz) | B | 4096 | 4333 | 3805 | 159 | 4521 | FAIL | 152 / 170 | 0 / 0 | 992 / 992 |
