# Established OSCORE on Windows loopback

Native build 822ad6426b5fcd7069495e7c5594e541c50a942c. Coaptic 2bcc976d29f089107fd540587a6a479b10e6a3cb. libcoap 851533c3cf63d16984d370ce39d586ecb3694971. See [procedure and exclusions](../../../SECURE.md).

Volatile established OSCORE AES-CCM-16-64-128, HKDF SHA256, replay 32. One outstanding CON GET /bench, empty ACK, separate CON, final ACK. 64 B control or 4096 B via four 1024 B blocks. Same native spin client.

Check every response code, complete byte pattern, format and ETag outside the server. One bootstrap, optional authenticated C Echo retry, 32 warmups and 1 s idle precede each fresh timed window. No setup cost mixed into measured work.

Same Coaptic client and security lineage. An independent relay checks separate samples. No per-packet independent witness during timing. Different cache retention and runtime reservations preclude capacity, memory and product ranking. Idle is OS-accounted, not sub-tick precision. The phase timer combines setup and warmup.

Assess payloads separately. Require all verified windows, both endpoints >=20 CPU ticks, durations within 1%, starts and completions missing one 2.5 ms period each below 1%, maximum scheduled time under 1 s. Compare paired four-label round means. Require all four signed server CPU differences to clear both the largest absolute same-binary repeat difference and two clock ticks per window, with cycle sign agreement. Keep every round and every failed window. Diagnostic direction only.

Positive deltas mean Coaptic used more server CPU than libcoap. Per-stack values give the median [minimum, maximum] across completed windows only. Paired changes use complete four-arm rounds only. An interrupted attempt vetoes direction. No pooling between payload sizes.

The repeat used passive UDP ownership checks. Run 1 retained the original bind probe. Each campaign has separate arms, controls and decisions. See the trial ledger for the interrupted attempt.

## Passive owner check · [0a8f1ff3005ad969d419787cb02a9f5ea8578634](secure-windows/run-2/campaign.json)

| Bytes | Server | Verified | Deadline misses | Timing eligible | Both CPU floors | Useful/s | Service p99 ms | Scheduled p99 ms | Scheduled jitter ms | Server µs/GET | Client µs/GET |
|---:|---|---:|---:|---:|---:|---|---|---|---|---|---|
| 64 | coaptic-async | 51200 | 2839 | 7/8 | 8/8 | 400.05 [400.04, 400.05] | 0.13 [0.13, 2.43] | 0.85 [0.83, 13.12] | 0.40 [0.38, 11.02] | 97.66 [73.24, 119.63] | 100.10 [63.48, 134.28] |
| 64 | libcoap | 51200 | 3172 | 6/8 | 7/8 | 400.05 [399.98, 400.06] | 0.31 [0.22, 2.73] | 0.90 [0.89, 14.66] | 0.38 [0.36, 13.33] | 106.20 [46.39, 136.72] | 133.06 [61.04, 175.78] |
| 4096 | coaptic-async | 51200 | 119 | 7/8 | 8/8 | 400.04 [400.04, 400.05] | 0.50 [0.45, 0.54] | 1.08 [1.06, 5.17] | 0.41 [0.40, 4.50] | 233.15 [175.78, 332.03] | 267.33 [166.02, 344.24] |
| 4096 | libcoap | 51200 | 3094 | 6/8 | 8/8 | 400.04 [399.77, 400.05] | 0.72 [0.67, 4.18] | 1.26 [1.22, 14.92] | 0.48 [0.45, 13.05] | 374.76 [324.71, 546.88] | 451.66 [368.65, 646.97] |

| Bytes | Paired Δ µs | Paired Δ % | Largest repeat gap µs | Guard µs | Server CPU direction | Unmet conditions |
|---:|---|---|---:|---:|---|---|
| 64 | -3.05 [-29.30, 10.99] | -0.95 [-23.30, 12.86] | 68.36 | 68.36 | Inconclusive | timing, CPU resolution, repeat variability or cycle agreement |
| 4096 | -150.76 [-230.71, -118.41] | -36.29 [-50.27, -34.77] | 175.78 | 175.78 | Inconclusive | timing, repeat variability or cycle agreement |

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

| Bytes | Server | Verified | Deadline misses | Timing eligible | Both CPU floors | Useful/s | Service p99 ms | Scheduled p99 ms | Scheduled jitter ms | Server µs/GET | Client µs/GET |
|---:|---|---:|---:|---:|---:|---|---|---|---|---|---|
| 64 | coaptic-async | 44800 | 242 | 6/8 | 5/8 | 400.05 [400.02, 400.06] | 0.15 [0.13, 0.25] | 0.86 [0.85, 7.31] | 0.41 [0.40, 6.83] | 63.48 [41.50, 126.95] | 100.10 [70.80, 192.87] |
| 64 | libcoap | 51200 | 4165 | 4/8 | 8/8 | 400.05 [400.05, 400.05] | 0.34 [0.28, 0.47] | 3.03 [0.92, 15.68] | 2.55 [0.38, 14.88] | 142.82 [56.15, 163.57] | 179.44 [68.36, 219.73] |
| 4096 | coaptic-async | 51200 | 10904 | 1/8 | 8/8 | 400.04 [399.83, 400.05] | 1.49 [0.52, 5.27] | 13.42 [1.11, 17.78] | 11.85 [0.49, 16.50] | 275.88 [207.52, 332.03] | 280.76 [205.08, 332.03] |
| 4096 | libcoap | 51200 | 7337 | 3/8 | 8/8 | 400.04 [400.01, 400.05] | 2.01 [0.73, 4.97] | 9.58 [1.28, 23.97] | 8.64 [0.50, 22.82] | 429.69 [310.06, 529.79] | 501.71 [349.12, 612.79] |

| Bytes | Paired Δ µs | Paired Δ % | Largest repeat gap µs | Guard µs | Server CPU direction | Unmet conditions |
|---:|---|---|---:|---:|---|---|
| 64 | -92.77 [-103.76, -36.62] | -60.32 [-68.55, -27.78] | 63.48 | 63.48 | Inconclusive | interrupted window, timing, CPU resolution, repeat variability or cycle agreement |
| 4096 | -158.69 [-175.78, -91.55] | -36.94 [-40.79, -25.17] | 197.75 | 197.75 | Inconclusive | timing, repeat variability or cycle agreement |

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


## Separate authenticated wire control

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

A and C repeat the same Coaptic binary. B and D repeat the same libcoap binary. Each complete window contains 6,400 verified responses. A late start is forced when the prior completion has already consumed the entire release period. Other late starts may include scheduling, driver or runtime delays. The 2.5 ms scheduled deadline and the 1 s operation timeout are distinct. See each compressed receipt for the original per-operation arrays and both endpoint snapshots.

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
