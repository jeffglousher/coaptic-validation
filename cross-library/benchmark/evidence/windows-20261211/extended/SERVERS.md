# Five-server controls by workload

Windows IPv4 UDP loopback, unprotected. Validation 6527df9c87dfbe10876e4ad4138dcb0b336ee958 and Coaptic 72ef786a9b5ef310c33806b33c8f20236cb66834. [Source record](../results.json) at /five_server. The 200 indexed windows in [progress.json](progress.json) under /servers/rows are replayed from that record. The controls overlap 30 server obligations. They cannot upgrade protocol grades.

Fresh server per window. Idle then warm up. Send each group on distinct sockets before collecting replies. Block2 advances in lockstep at 64 B. Replay identical CON once for duplicate. Equal nominal rates for the same profile. Rotate slot and workload.

Cost of adapter and stack together. One-second offered load, not saturation. CPU time quantized. Process memory includes runtime. Distinct metadata, storage and service guarantees prevent ranking. Receiver clock includes Python verification and barriers for other sockets. No setup, client library or security qualification.

Each line totals verified completions and late finishes across five rotations. Other columns show medians of the five window estimates. Brackets span min to max. The last column counts windows with at least 20 CPU ticks for the server and driver respectively. All five windows must reach the floor. Numbers below the floor are raw diagnostics only. The driver is the Python reference. Private memory and working set overlap.

## P-GET / GET /test

1 socket(s), 200 groups/s. 13-byte representation. Content-Format varies.

| Server | Verified | Late | /s | Scheduled p99 ms | Service p99 ms | Jitter ms | Server CPU us/work | Driver CPU us/work | Private MiB | CPU floor / 5 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| coaptic 72ef786 | 1000 | 0 | 200.0 | 0.618 [0.597, 0.845] | 0.099 | 0.029 | Unresolved (0/5) / raw 0.000 [0.000, 78.125] | Unresolved (0/5) / raw 78.125 [0.000, 156.250] | 0.83 | 0 and 0 |
| libcoap 4.3.5 | 1000 | 0 | 200.0 | 0.607 [0.605, 0.619] | 0.103 | 0.030 | Unresolved (0/5) / raw 0.000 [0.000, 0.000] | Unresolved (0/5) / raw 78.125 [0.000, 156.250] | 0.88 | 0 and 0 |
| go-coap 3.6.0 | 1000 | 0 | 200.0 | 0.635 [0.630, 0.647] | 0.135 | 0.029 | Unresolved (0/5) / raw 0.000 [0.000, 78.125] | Unresolved (0/5) / raw 78.125 [0.000, 234.375] | 45.86 | 0 and 0 |
| coap-rs 0.29.0 | 1000 | 0 | 199.9 | 0.630 [0.612, 1.047] | 0.129 | 0.035 | Unresolved (0/5) / raw 78.125 [0.000, 234.375] | Unresolved (0/5) / raw 78.125 [0.000, 156.250] | 0.92 | 0 and 0 |
| aiocoap 0.4.16 | 1000 | 1 | 200.0 | 0.897 [0.810, 0.995] | 0.459 | 0.208 | Unresolved (0/5) / raw 234.375 [156.250, 390.625] | Unresolved (0/5) / raw 156.250 [0.000, 156.250] | 19.93 | 0 and 0 |

## P-PATH / Nested GET

1 socket(s), 200 groups/s. Two path segments and a 6-byte body.

| Server | Verified | Late | /s | Scheduled p99 ms | Service p99 ms | Jitter ms | Server CPU us/work | Driver CPU us/work | Private MiB | CPU floor / 5 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| coaptic 72ef786 | 1000 | 0 | 200.0 | 0.589 [0.584, 0.629] | 0.093 | 0.022 | Unresolved (0/5) / raw 0.000 [0.000, 78.125] | Unresolved (0/5) / raw 78.125 [0.000, 156.250] | 0.83 | 0 and 0 |
| libcoap 4.3.5 | 1000 | 0 | 200.0 | 0.621 [0.604, 1.058] | 0.107 | 0.028 | Unresolved (0/5) / raw 0.000 [0.000, 78.125] | Unresolved (0/5) / raw 0.000 [0.000, 156.250] | 0.88 | 0 and 0 |
| go-coap 3.6.0 | 1000 | 0 | 200.0 | 0.640 [0.637, 0.655] | 0.142 | 0.035 | Unresolved (0/5) / raw 78.125 [0.000, 234.375] | Unresolved (0/5) / raw 78.125 [78.125, 156.250] | 45.88 | 0 and 0 |
| coap-rs 0.29.0 | 1000 | 0 | 199.9 | 0.654 [0.618, 0.897] | 0.204 | 0.098 | Unresolved (0/5) / raw 0.000 [0.000, 78.125] | Unresolved (0/5) / raw 0.000 [0.000, 156.250] | 0.92 | 0 and 0 |
| aiocoap 0.4.16 | 1000 | 0 | 199.9 | 0.860 [0.831, 1.047] | 0.515 | 0.218 | Unresolved (0/5) / raw 156.250 [0.000, 312.500] | Unresolved (0/5) / raw 78.125 [0.000, 156.250] | 20.03 | 0 and 0 |

## P-MISSING / 4.04 reply

1 socket(s), 200 groups/s. 4.04 required. Error formats and diagnostic bodies vary.

| Server | Verified | Late | /s | Scheduled p99 ms | Service p99 ms | Jitter ms | Server CPU us/work | Driver CPU us/work | Private MiB | CPU floor / 5 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| coaptic 72ef786 | 1000 | 0 | 199.9 | 0.622 [0.606, 0.634] | 0.104 | 0.030 | Unresolved (0/5) / raw 0.000 [0.000, 78.125] | Unresolved (0/5) / raw 0.000 [0.000, 156.250] | 0.83 | 0 and 0 |
| libcoap 4.3.5 | 1000 | 0 | 199.9 | 0.599 [0.577, 0.618] | 0.100 | 0.025 | Unresolved (0/5) / raw 78.125 [0.000, 78.125] | Unresolved (0/5) / raw 0.000 [0.000, 156.250] | 0.88 | 0 and 0 |
| go-coap 3.6.0 | 1000 | 0 | 200.0 | 0.625 [0.614, 0.652] | 0.125 | 0.032 | Unresolved (0/5) / raw 0.000 [0.000, 234.375] | Unresolved (0/5) / raw 0.000 [0.000, 78.125] | 45.25 | 0 and 0 |
| coap-rs 0.29.0 | 1000 | 0 | 199.9 | 0.630 [0.617, 0.726] | 0.137 | 0.044 | Unresolved (0/5) / raw 78.125 [0.000, 156.250] | Unresolved (0/5) / raw 78.125 [0.000, 234.375] | 0.92 | 0 and 0 |
| aiocoap 0.4.16 | 1000 | 1 | 199.9 | 0.843 [0.773, 1.006] | 0.470 | 0.249 | Unresolved (0/5) / raw 156.250 [78.125, 312.500] | Unresolved (0/5) / raw 78.125 [0.000, 78.125] | 19.77 | 0 and 0 |

## P-DISCOVERY / Discovery

1 socket(s), 100 groups/s. Three required links. Directory construction and metadata vary.

| Server | Verified | Late | /s | Scheduled p99 ms | Service p99 ms | Jitter ms | Server CPU us/work | Driver CPU us/work | Private MiB | CPU floor / 5 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| coaptic 72ef786 | 500 | 0 | 100.0 | 1.051 [0.621, 1.128] | 0.193 | 0.093 | Unresolved (0/5) / raw 156.250 [0.000, 156.250] | Unresolved (0/5) / raw 0.000 [0.000, 312.500] | 0.83 | 0 and 0 |
| libcoap 4.3.5 | 500 | 0 | 100.0 | 1.002 [0.618, 1.081] | 0.199 | 0.097 | Unresolved (0/5) / raw 156.250 [0.000, 156.250] | Unresolved (0/5) / raw 0.000 [0.000, 156.250] | 0.88 | 0 and 0 |
| go-coap 3.6.0 | 500 | 0 | 100.0 | 0.664 [0.641, 0.969] | 0.159 | 0.032 | Unresolved (0/5) / raw 0.000 [0.000, 0.000] | Unresolved (0/5) / raw 0.000 [0.000, 156.250] | 45.32 | 0 and 0 |
| coap-rs 0.29.0 | 500 | 0 | 100.0 | 1.044 [0.655, 1.106] | 0.304 | 0.184 | Unresolved (0/5) / raw 156.250 [0.000, 312.500] | Unresolved (0/5) / raw 156.250 [0.000, 156.250] | 0.87 | 0 and 0 |
| aiocoap 0.4.16 | 500 | 0 | 100.0 | 1.070 [0.973, 1.479] | 0.604 | 0.259 | Unresolved (0/5) / raw 312.500 [156.250, 312.500] | Unresolved (0/5) / raw 156.250 [0.000, 468.750] | 19.86 | 0 and 0 |

## R-DUPLICATE / Duplicate

1 socket(s), 100 groups/s. Two identical requests and matching replies count once. No proof of handler suppression.

| Server | Verified | Late | /s | Scheduled p99 ms | Service p99 ms | Jitter ms | Server CPU us/work | Driver CPU us/work | Private MiB | CPU floor / 5 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| coaptic 72ef786 | 500 | 0 | 100.0 | 1.089 [0.649, 1.151] | 0.255 | 0.112 | Unresolved (0/5) / raw 0.000 [0.000, 156.250] | Unresolved (0/5) / raw 0.000 [0.000, 312.500] | 0.83 | 0 and 0 |
| libcoap 4.3.5 | 500 | 0 | 100.0 | 0.758 [0.654, 1.145] | 0.256 | 0.101 | Unresolved (0/5) / raw 0.000 [0.000, 312.500] | Unresolved (0/5) / raw 156.250 [0.000, 312.500] | 0.88 | 0 and 0 |
| go-coap 3.6.0 | 500 | 0 | 100.0 | 0.757 [0.733, 0.847] | 0.258 | 0.048 | Unresolved (0/5) / raw 156.250 [156.250, 468.750] | Unresolved (0/5) / raw 156.250 [0.000, 312.500] | 45.51 | 0 and 0 |
| coap-rs 0.29.0 | 500 | 0 | 100.0 | 0.723 [0.705, 1.161] | 0.246 | 0.071 | Unresolved (0/5) / raw 156.250 [0.000, 312.500] | Unresolved (0/5) / raw 156.250 [0.000, 468.750] | 0.92 | 0 and 0 |
| aiocoap 0.4.16 | 500 | 0 | 100.0 | 1.292 [0.934, 1.530] | 0.725 | 0.318 | Unresolved (0/5) / raw 312.500 [156.250, 468.750] | Unresolved (0/5) / raw 0.000 [0.000, 156.250] | 19.86 | 0 and 0 |

## P-GET / GET burst

4 socket(s), 50 groups/s. Four client sockets per group. The server may process them serially.

| Server | Verified | Late | /s | Scheduled p99 ms | Service p99 ms | Jitter ms | Server CPU us/work | Driver CPU us/work | Private MiB | CPU floor / 5 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| coaptic 72ef786 | 1000 | 0 | 199.9 | 1.072 [0.770, 7.259] | 0.173 | 0.085 | Unresolved (0/5) / raw 0.000 [0.000, 78.125] | Unresolved (0/5) / raw 0.000 [0.000, 78.125] | 0.83 | 0 and 0 |
| libcoap 4.3.5 | 1000 | 0 | 199.9 | 1.065 [0.721, 1.117] | 0.182 | 0.090 | Unresolved (0/5) / raw 0.000 [0.000, 78.125] | Unresolved (0/5) / raw 0.000 [0.000, 78.125] | 0.89 | 0 and 0 |
| go-coap 3.6.0 | 1000 | 0 | 200.0 | 1.236 [0.880, 1.538] | 0.431 | 0.264 | Unresolved (0/5) / raw 78.125 [0.000, 156.250] | Unresolved (0/5) / raw 78.125 [78.125, 78.125] | 46.59 | 0 and 0 |
| coap-rs 0.29.0 | 1000 | 0 | 199.9 | 1.160 [0.661, 1.214] | 0.294 | 0.106 | Unresolved (0/5) / raw 0.000 [0.000, 156.250] | Unresolved (0/5) / raw 0.000 [0.000, 234.375] | 0.88 | 0 and 0 |
| aiocoap 0.4.16 | 1000 | 0 | 199.9 | 1.906 [1.547, 2.793] | 1.277 | 0.634 | Unresolved (0/5) / raw 156.250 [156.250, 234.375] | Unresolved (0/5) / raw 0.000 [0.000, 156.250] | 19.89 | 0 and 0 |

## P-BLOCK2 / Block2

1 socket(s), 40 groups/s. One complete 1 KiB body. 16 sequential 64-byte blocks.

| Server | Verified | Late | /s | Scheduled p99 ms | Service p99 ms | Jitter ms | Server CPU us/work | Driver CPU us/work | Private MiB | CPU floor / 5 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| coaptic 72ef786 | 200 | 0 | 40.0 | 2.175 [1.649, 2.361] | 1.345 | 0.343 | Unresolved (0/5) / raw 0.000 [0.000, 781.250] | Unresolved (0/5) / raw 390.625 [0.000, 2734.375] | 0.83 | 0 and 0 |
| libcoap 4.3.5 | 200 | 0 | 40.0 | 2.163 [2.017, 2.194] | 1.467 | 0.400 | Unresolved (0/5) / raw 0.000 [0.000, 781.250] | Unresolved (0/5) / raw 0.000 [0.000, 2343.750] | 0.88 | 0 and 0 |
| go-coap 3.6.0 | 200 | 0 | 40.0 | 3.030 [2.737, 3.207] | 2.455 | 0.629 | Unresolved (0/5) / raw 390.625 [0.000, 2734.375] | Unresolved (0/5) / raw 390.625 [0.000, 1562.500] | 49.63 | 0 and 0 |
| coap-rs 0.29.0 | 200 | 0 | 40.0 | 2.191 [1.967, 2.813] | 1.562 | 0.290 | Unresolved (0/5) / raw 390.625 [0.000, 1562.500] | Unresolved (0/5) / raw 1562.500 [0.000, 2343.750] | 0.86 | 0 and 0 |
| aiocoap 0.4.16 | 200 | 0 | 40.0 | 6.513 [5.915, 7.232] | 6.154 | 2.019 | Unresolved (0/5) / raw 3125.000 [2343.750, 4687.500] | Unresolved (0/5) / raw 390.625 [0.000, 1562.500] | 21.77 | 0 and 0 |

## P-BLOCK2 / Block2 pair

2 socket(s), 20 groups/s. Two 1 KiB bodies per group. A barrier separates successive block numbers.

| Server | Verified | Late | /s | Scheduled p99 ms | Service p99 ms | Jitter ms | Server CPU us/work | Driver CPU us/work | Private MiB | CPU floor / 5 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| coaptic 72ef786 | 200 | 0 | 40.0 | 2.101 [1.718, 2.207] | 1.467 | 0.270 | Unresolved (0/5) / raw 1171.875 [0.000, 1171.875] | Unresolved (0/5) / raw 1562.500 [0.000, 1562.500] | 0.83 | 0 and 0 |
| libcoap 4.3.5 | 200 | 0 | 40.0 | 2.434 [2.167, 2.718] | 1.816 | 0.417 | Unresolved (0/5) / raw 0.000 [0.000, 390.625] | Unresolved (0/5) / raw 1171.875 [0.000, 1562.500] | 0.89 | 0 and 0 |
| go-coap 3.6.0 | 200 | 0 | 40.0 | 3.427 [3.408, 3.805] | 2.896 | 0.636 | Unresolved (0/5) / raw 1171.875 [0.000, 1953.125] | Unresolved (0/5) / raw 781.250 [390.625, 1171.875] | 50.00 | 0 and 0 |
| coap-rs 0.29.0 | 200 | 0 | 40.0 | 3.011 [2.545, 3.361] | 2.460 | 0.751 | Unresolved (0/5) / raw 390.625 [390.625, 781.250] | Unresolved (0/5) / raw 781.250 [390.625, 1171.875] | 0.93 | 0 and 0 |
| aiocoap 0.4.16 | 200 | 0 | 40.0 | 9.772 [9.515, 12.277] | 9.454 | 2.039 | Unresolved (0/5) / raw 3125.000 [2734.375, 4296.875] | Unresolved (0/5) / raw 1171.875 [0.000, 1562.500] | 22.87 | 0 and 0 |
