# Two clients across five servers

HOST-FIVE-C1-200 · [Procedure](../../../FIVE-NATIVE.md) · [Plan](five-native/plan.json) · [Receipts](five-native/campaign.json) · [Matrix](index.html) · [Earlier two-server run](TWO-PEER.md)

Validation 398cc8055e537a47adff810723941e66f2ba5db8. Coaptic 1cb9dfc9f31354cb34c130694131c815645267b3, checkout 7e4d9e80293ac0705c3b05f156041c79edb284f9.

[RFC 7252 §4.7](https://www.rfc-editor.org/rfc/rfc7252.html#section-4.7) · [RFC 7252 §5.2.1](https://www.rfc-editor.org/rfc/rfc7252.html#section-5.2.1) · [RFC 7252 §5.3](https://www.rfc-editor.org/rfc/rfc7252.html#section-5.3) · [RFC 7959 §2.4](https://www.rfc-editor.org/rfc/rfc7959.html#section-2.4)

Coaptic async 1cb9dfc · stock libcoap 4.3.5b 851533c3 · plgd/go-coap 3.6.0 · coap-rs 0.29.0, Tokio two workers · aiocoap 0.4.16, simplesocketserver

Windows IPv4 UDP loopback. One unprotected server and two copies of the same native client on distinct ports. CON GET /bench, one outstanding per client, piggybacked 2.05, octet-stream, ETag fixture. 64 B or four 1 KiB Block2 fragments.

Ten relay checks before 80 fresh direct windows. Two native Coaptic clients, one bootstrap and 32 warmup GETs each, one second idle, 3,200 reads each at 200/s. Verify complete payloads. Four rounds per size with each ordering followed by its reverse. Alternate size order. Reverse signal order for each repeat.

Earliest client origin immediately before its run signal, latest at observed measured gate less elapsed. No simultaneous call or clock synchronization claim.

Every read must complete correctly within the 1 s client timeout. No extra datagrams. Keep incomplete attempts and veto ranking. A wire control failure stops acquisition.

Each client separately needs fewer than 1% starts and completions at least 5 ms late, maximum scheduled time below 1 s and elapsed time within 1% of 16 s. Require at least 15.84 s conservative common overlap. Host and CPU spans at most 16.16 s.

Same 20-tick floor per process. Show all four paired differences against every peer. Require every timing and CPU floor, unanimous direction beyond the largest absolute same-binary gap and two ticks per window, and cycle agreement. A missing window vetoes that comparison. Unmatched capacities prevent an overall CPU or memory ranking.

Whole processes. Different cache and body retention. Stock C and Go add Size2 on Block2. Setup and warmup share a gate. Loopback only. A common time interval does not prove simultaneous transfers or retained bodies. No ranking across payloads, client implementations or memory guarantees. No security or qualification credit. No matching storage ledger for Go, coap-rs or aiocoap. Runtime and retention differ. The coap-rs handler serves every request without path or method selection and copies the full body. Only the specified successful GETs are comparable. Counter limits cover up to 16 processors for Go and three for coap-rs. CPU costs are whole-process totals without division by worker count.

## Completion and timing

Of 80 planned 16 s windows, 79 completed. 68 met timing. 505,600 GETs were verified, including 8,475 late completions. A blocked attempt contributes no timed samples.

[aiocoap · 4096 B · slot 27](five-native/37.json.gz) was BLOCKED after 1.029 s by the server bind deadline. This attempt supplies no evidence of an application failure or CPU cost.

Scheduled completion includes start delay and service. A scheduled time of one second or more fails the timing limit even when service finishes within its own timeout. The two percentiles use separate distributions. No delay is assigned to a particular component from these observations.

[go-coap · 4096 B · slot 24 · left](five-native/34.json.gz) had 1,217 scheduled times of at least one second. The direct window spanned 20.230 s. Maximum start delay was 4,178.681 ms. Scheduled p99 was 4,141.662 ms and service p99 was 17.475 ms.

[go-coap · 4096 B · slot 24 · right](five-native/34.json.gz) had 1,306 scheduled times of at least one second. The direct window spanned 20.230 s. Maximum start delay was 4,237.632 ms. Scheduled p99 was 4,219.867 ms and service p99 was 17.269 ms.

## Separate wire checks

Both requests were present before either was forwarded. Counts include bootstrap and warmup. Timed traffic went directly to the server.

| Server | Body B | Packets | Evidence |
|---|---:|---:|---|
| coaptic-async | 64 | 28 | [Wire](five-native/00.json.gz) |
| coaptic-async | 4096 | 112 | [Wire](five-native/01.json.gz) |
| libcoap | 64 | 28 | [Wire](five-native/02.json.gz) |
| libcoap | 4096 | 112 | [Wire](five-native/03.json.gz) |
| go-coap | 64 | 28 | [Wire](five-native/04.json.gz) |
| go-coap | 4096 | 112 | [Wire](five-native/05.json.gz) |
| coap-rs | 64 | 28 | [Wire](five-native/06.json.gz) |
| coap-rs | 4096 | 112 | [Wire](five-native/07.json.gz) |
| aiocoap | 64 | 28 | [Wire](five-native/08.json.gz) |
| aiocoap | 4096 | 112 | [Wire](five-native/09.json.gz) |

## Direct timing

One row per server and size. Each scheduled p99 and jitter entry uses the worse client per window. Jitter is scheduled p99 minus median. Counts are totals. Other values are median [min, max] across eight trials. One timing failure fails the cell. The CPU floor column counts windows with all three processes at 20 ticks or more. A missing attempt prevents an eight-window estimate. Partial counts include completed windows only. Any observed timing failure remains a failure.

| Body B | Server | Timing | Passed | Verified | Late | Starts missed | CPU floor | GET/s | Scheduled p99 ms | Jitter ms |
|---:|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 64 | coaptic-async | PASS | 8/8 | 51,200 | 0 | 0 | 2/8 | 400.105 [400.100, 400.110] | 0.654 [0.599, 1.871] | 0.343 [0.279, 1.485] |
| 64 | libcoap | PASS | 8/8 | 51,200 | 0 | 0 | 0/8 | 400.105 [400.044, 400.111] | 0.771 [0.593, 2.288] | 0.389 [0.274, 1.698] |
| 64 | go-coap | FAIL | 7/8 | 51,200 | 148 | 5 | 6/8 | 400.103 [400.026, 400.109] | 0.847 [0.793, 5.885] | 0.426 [0.358, 4.061] |
| 64 | coap-rs | PASS | 8/8 | 51,200 | 9 | 0 | 3/8 | 400.104 [400.090, 400.110] | 1.514 [0.629, 2.792] | 1.084 [0.265, 2.062] |
| 64 | aiocoap | PASS | 8/8 | 51,200 | 103 | 33 | 8/8 | 400.093 [399.999, 400.102] | 1.825 [1.134, 3.544] | 1.138 [0.469, 2.264] |
| 4096 | coaptic-async | PASS | 8/8 | 51,200 | 24 | 4 | 8/8 | 400.104 [399.904, 400.111] | 0.810 [0.727, 4.442] | 0.355 [0.291, 3.076] |
| 4096 | libcoap | PASS | 8/8 | 51,200 | 0 | 0 | 8/8 | 400.102 [400.090, 400.107] | 0.779 [0.732, 1.312] | 0.345 [0.241, 0.798] |
| 4096 | go-coap | FAIL | 6/8 | 51,200 | 6,522 | 5,807 | 8/8 | 400.021 [316.367, 400.051] | 4.435 [3.968, 4,219.867] | 2.279 [1.874, 3,657.254] |
| 4096 | coap-rs | FAIL | 7/8 | 51,200 | 84 | 52 | 8/8 | 400.104 [400.088, 400.108] | 0.890 [0.838, 6.591] | 0.360 [0.261, 5.854] |
| 4096 | aiocoap | FAIL · incomplete | 0/7 observed | 44,800 | 1,585 | 1,187 | 7/7 observed | — | — | — |

## Startup outside the timed interval

These observations use the existing controller timestamps. Server launch starts before fixture setup and ends after UDP ownership and any startup ledger are checked. Only Coaptic and libcoap emit that ledger. The next interval includes both client launches, bootstrap and warmup. The idle second starts later. These are harness intervals. They do not isolate stack initialization or handshake costs.

The [UDP ownership check](../../../../../tools/benchmark/udp_readiness.py) allows one second after process launch. A timeout has no observed readiness timestamp. Only completed launches contribute to these descriptive median [min, max] values. The total is computed per window before summarizing.

| Body B | Server | Completed setups | Server launch ms | Clients through warmup ms | Total setup ms |
|---:|---|---:|---:|---:|---:|
| 64 | coaptic-async | 8/8 | 17.845 [12.939, 33.101] | 17.965 [15.538, 29.214] | 36.239 [28.656, 62.316] |
| 64 | libcoap | 8/8 | 17.355 [12.502, 47.035] | 17.333 [16.062, 29.812] | 35.794 [28.564, 76.847] |
| 64 | go-coap | 8/8 | 24.902 [14.876, 28.610] | 19.438 [18.012, 22.531] | 43.790 [32.888, 51.141] |
| 64 | coap-rs | 8/8 | 16.006 [12.405, 32.436] | 19.321 [16.359, 30.175] | 35.327 [28.764, 61.639] |
| 64 | aiocoap | 8/8 | 636.394 [457.695, 982.014] | 27.647 [25.339, 55.202] | 662.799 [484.595, 1,027.716] |
| 4096 | coaptic-async | 8/8 | 16.829 [13.339, 26.483] | 20.165 [14.231, 26.119] | 37.393 [27.570, 46.417] |
| 4096 | libcoap | 8/8 | 14.264 [13.279, 30.415] | 21.157 [17.084, 29.116] | 35.647 [30.669, 59.531] |
| 4096 | go-coap | 8/8 | 24.121 [14.352, 42.919] | 26.553 [22.148, 83.408] | 48.261 [39.311, 126.327] |
| 4096 | coap-rs | 8/8 | 15.793 [11.869, 30.214] | 24.224 [20.070, 42.675] | 40.659 [31.939, 72.889] |
| 4096 | aiocoap | 7/8 | 622.946 [501.408, 753.950] | 91.471 [82.248, 108.579] | 705.937 [592.617, 845.421] |

## Process costs

Left and right always run Coaptic. Each client uses its own verified GETs. The server uses both clients’ completions. Idle CPU is measured separately in the idle interval. A below-floor value in any window leaves that estimate unresolved. Private and peak working set overlap and include the runtime. Do not add these or infer retained body size. Incomplete rows summarize the stated number of observed windows only and are ineligible for comparisons.

| Body B | Server | Process | CPU µs/GET | Ticks | Idle CPU ms | Private after MiB | Peak MiB |
|---:|---|---|---:|---:|---:|---:|---:|
| 64 | coaptic-async | server | Unresolved | 16.000 [1.000, 22.000] | Unresolved | 1.154 [1.109, 1.188] | 6.057 [6.027, 6.082] |
| 64 | coaptic-async | left | Unresolved | 13.500 [1.000, 25.000] | Unresolved | 0.883 [0.844, 0.914] | 5.016 [4.992, 5.051] |
| 64 | coaptic-async | right | Unresolved | 18.500 [1.000, 26.000] | Unresolved | 0.875 [0.871, 0.906] | 5.012 [5.008, 5.043] |
| 64 | libcoap | server | Unresolved | 11.000 [0.000, 15.000] | Unresolved | 0.926 [0.895, 0.938] | 5.426 [5.402, 5.426] |
| 64 | libcoap | left | Unresolved | 10.500 [0.000, 24.000] | Unresolved | 0.875 [0.832, 0.887] | 5.012 [4.992, 5.023] |
| 64 | libcoap | right | Unresolved | 16.000 [0.000, 21.000] | Unresolved | 0.871 [0.836, 0.879] | 5.008 [4.988, 5.016] |
| 64 | go-coap | server | 115.967 [83.008, 168.457] | 47.500 [34.000, 69.000] | Unresolved | 52.482 [51.441, 52.648] | 16.074 [15.965, 16.293] |
| 64 | go-coap | left | Unresolved | 32.000 [19.000, 213.000] | Unresolved | 0.877 [0.867, 0.883] | 5.014 [5.008, 5.023] |
| 64 | go-coap | right | Unresolved | 37.500 [15.000, 154.000] | Unresolved | 0.871 [0.859, 0.883] | 5.006 [5.004, 5.023] |
| 64 | coap-rs | server | Unresolved | 26.500 [7.000, 44.000] | Unresolved | 1.375 [1.363, 1.434] | 6.002 [5.984, 6.008] |
| 64 | coap-rs | left | Unresolved | 19.500 [9.000, 27.000] | Unresolved | 0.875 [0.840, 0.891] | 5.016 [4.992, 5.023] |
| 64 | coap-rs | right | Unresolved | 21.500 [7.000, 30.000] | Unresolved | 0.871 [0.840, 0.879] | 5.008 [4.992, 5.020] |
| 64 | aiocoap | server | 303.955 [229.492, 344.238] | 124.500 [94.000, 141.000] | Unresolved | 38.369 [38.023, 38.785] | 46.455 [46.281, 46.961] |
| 64 | aiocoap | left | 390.625 [258.789, 566.406] | 80.000 [53.000, 116.000] | Unresolved | 0.867 [0.828, 0.891] | 5.008 [4.984, 5.020] |
| 64 | aiocoap | right | 412.598 [273.438, 537.109] | 84.500 [56.000, 110.000] | Unresolved | 0.871 [0.836, 0.883] | 5.008 [4.988, 5.012] |
| 4096 | coaptic-async | server | 112.305 [73.242, 139.160] | 46.000 [30.000, 57.000] | Unresolved | 1.164 [1.160, 1.180] | 6.098 [6.094, 6.105] |
| 4096 | coaptic-async | left | 180.664 [131.836, 263.672] | 37.000 [27.000, 54.000] | Unresolved | 0.891 [0.879, 0.902] | 5.053 [5.047, 5.066] |
| 4096 | coaptic-async | right | 190.430 [107.422, 273.438] | 39.000 [22.000, 56.000] | Unresolved | 0.885 [0.879, 0.910] | 5.051 [5.047, 5.070] |
| 4096 | libcoap | server | 73.242 [53.711, 119.629] | 30.000 [22.000, 49.000] | Unresolved | 0.959 [0.949, 0.969] | 5.465 [5.457, 5.469] |
| 4096 | libcoap | left | 178.223 [166.016, 258.789] | 36.500 [34.000, 53.000] | Unresolved | 0.893 [0.883, 0.902] | 5.053 [5.051, 5.066] |
| 4096 | libcoap | right | 178.223 [146.484, 249.023] | 36.500 [30.000, 51.000] | Unresolved | 0.889 [0.871, 0.898] | 5.051 [5.047, 5.059] |
| 4096 | go-coap | server | 1,169.434 [1,101.074, 1,352.539] | 479.000 [451.000, 554.000] | Unresolved | 103.365 [99.707, 105.180] | 66.354 [62.855, 67.773] |
| 4096 | go-coap | left | 1,843.262 [1,728.516, 4,448.242] | 377.500 [354.000, 911.000] | Unresolved | 0.883 [0.852, 0.898] | 5.051 [5.031, 5.059] |
| 4096 | go-coap | right | 1,894.531 [1,723.633, 4,379.883] | 388.000 [353.000, 897.000] | Unresolved | 0.887 [0.863, 0.902] | 5.053 [5.039, 5.062] |
| 4096 | coap-rs | server | 192.871 [146.484, 292.969] | 79.000 [60.000, 120.000] | Unresolved | 1.527 [1.504, 1.590] | 6.141 [6.125, 6.168] |
| 4096 | coap-rs | left | 292.969 [214.844, 332.031] | 60.000 [44.000, 68.000] | Unresolved | 0.887 [0.848, 0.898] | 5.051 [5.031, 5.059] |
| 4096 | coap-rs | right | 292.969 [219.727, 351.562] | 60.000 [45.000, 72.000] | Unresolved | 0.885 [0.852, 0.898] | 5.051 [5.039, 5.062] |
| 4096 | aiocoap · incomplete (7/8 observed) | server | 1,271.973 [1,252.441, 1,330.566] | 521.000 [513.000, 545.000] | Unresolved | 134.117 [133.203, 135.254] | 141.961 [141.020, 142.219] |
| 4096 | aiocoap · incomplete (7/8 observed) | left | 2,421.875 [2,294.922, 2,651.367] | 496.000 [470.000, 543.000] | Unresolved | 0.898 [0.887, 0.906] | 5.059 [5.051, 5.066] |
| 4096 | aiocoap · incomplete (7/8 observed) | right | 2,382.812 [2,324.219, 2,568.359] | 488.000 [476.000, 526.000] | Unresolved | 0.887 [0.879, 0.898] | 5.055 [5.047, 5.059] |

## Paired server CPU

Positive differences mean Coaptic used more CPU per GET. Each round takes the mean of the forward and reverse visits to each server. The noise threshold is the larger of the maximum absolute repeat gap and two clock ticks per window divided by 6,400. Cycle counts are a separate cross-check. These are workload observations only.

### 64 B · Coaptic minus libcoap · Inconclusive

CPU resolution, repeat gap or inconsistent direction, cycle agreement

Paired difference 12.817 [-12.207, 42.725] µs. Threshold 51.270 µs.

| Round | Coaptic µs | Peer µs | Coaptic repeat Δ µs | Peer repeat Δ µs | Paired Δ µs | Paired Δ cycles |
|---:|---:|---:|---:|---:|---:|---:|
| 1 | 19.531 | 31.738 | 29.297 | -9.766 | -12.207 | 14148.3 |
| 2 | 46.387 | 3.662 | -4.883 | -7.324 | 42.725 | 11861.1 |
| 3 | 28.076 | 13.428 | -51.270 | 26.855 | 14.648 | 21781.8 |
| 4 | 42.725 | 31.738 | -17.090 | -9.766 | 10.986 | 21633.1 |

### 64 B · Coaptic minus go-coap · Inconclusive

timing or overlap, CPU resolution

Paired difference -82.397 [-106.201, -57.373] µs. Threshold 51.270 µs.

| Round | Coaptic µs | Peer µs | Coaptic repeat Δ µs | Peer repeat Δ µs | Paired Δ µs | Paired Δ cycles |
|---:|---:|---:|---:|---:|---:|---:|
| 1 | 19.531 | 111.084 | 29.297 | 41.504 | -91.553 | -355356.0 |
| 2 | 46.387 | 103.760 | -4.883 | -41.504 | -57.373 | -353649.9 |
| 3 | 28.076 | 101.318 | -51.270 | 12.207 | -73.242 | -352422.4 |
| 4 | 42.725 | 148.926 | -17.090 | -39.062 | -106.201 | -359016.3 |

### 64 B · Coaptic minus coap-rs · Inconclusive

CPU resolution, repeat gap or inconsistent direction, cycle agreement

Paired difference -36.011 [-74.463, 19.531] µs. Threshold 51.270 µs.

| Round | Coaptic µs | Peer µs | Coaptic repeat Δ µs | Peer repeat Δ µs | Paired Δ µs | Paired Δ cycles |
|---:|---:|---:|---:|---:|---:|---:|
| 1 | 19.531 | 93.994 | 29.297 | 26.855 | -74.463 | -148464.1 |
| 2 | 46.387 | 26.855 | -4.883 | -19.531 | 19.531 | -125270.7 |
| 3 | 28.076 | 64.697 | -51.270 | -2.441 | -36.621 | -110555.5 |
| 4 | 42.725 | 78.125 | -17.090 | -43.945 | -35.400 | -99957.4 |

### 64 B · Coaptic minus aiocoap · Inconclusive

CPU resolution

Paired difference -260.620 [-310.059, -202.637] µs. Threshold 61.035 µs.

| Round | Coaptic µs | Peer µs | Coaptic repeat Δ µs | Peer repeat Δ µs | Paired Δ µs | Paired Δ cycles |
|---:|---:|---:|---:|---:|---:|---:|
| 1 | 19.531 | 329.590 | 29.297 | -29.297 | -310.059 | -970604.7 |
| 2 | 46.387 | 303.955 | -4.883 | 17.090 | -257.568 | -854366.2 |
| 3 | 28.076 | 291.748 | -51.270 | -61.035 | -263.672 | -836781.1 |
| 4 | 42.725 | 245.361 | -17.090 | -31.738 | -202.637 | -820623.6 |

### 4096 B · Coaptic minus libcoap · Inconclusive

repeat gap or inconsistent direction, cycle agreement

Paired difference 26.245 [0.000, 64.697] µs. Threshold 31.738 µs.

| Round | Coaptic µs | Peer µs | Coaptic repeat Δ µs | Peer repeat Δ µs | Paired Δ µs | Paired Δ cycles |
|---:|---:|---:|---:|---:|---:|---:|
| 1 | 112.305 | 112.305 | 0.000 | -14.648 | 0.000 | -11153.0 |
| 2 | 136.719 | 72.021 | 4.883 | -7.324 | 64.697 | 110529.2 |
| 3 | 123.291 | 83.008 | -31.738 | 24.414 | 40.283 | 3454.9 |
| 4 | 74.463 | 62.256 | 2.441 | -17.090 | 12.207 | -4219.5 |

### 4096 B · Coaptic minus go-coap · Inconclusive

timing or overlap

Paired difference -1,082.153 [-1,125.488, -1,010.742] µs. Threshold 180.664 µs.

| Round | Coaptic µs | Peer µs | Coaptic repeat Δ µs | Peer repeat Δ µs | Paired Δ µs | Paired Δ cycles |
|---:|---:|---:|---:|---:|---:|---:|
| 1 | 112.305 | 1193.848 | 0.000 | 9.766 | -1081.543 | -3768157.8 |
| 2 | 136.719 | 1262.207 | 4.883 | -180.664 | -1125.488 | -3900468.7 |
| 3 | 123.291 | 1134.033 | -31.738 | 65.918 | -1010.742 | -3610431.4 |
| 4 | 74.463 | 1157.227 | 2.441 | 0.000 | -1082.764 | -3614882.4 |

### 4096 B · Coaptic minus coap-rs · Inconclusive

timing or overlap, repeat gap or inconsistent direction

Paired difference -89.111 [-130.615, -51.270] µs. Threshold 104.980 µs.

| Round | Coaptic µs | Peer µs | Coaptic repeat Δ µs | Peer repeat Δ µs | Paired Δ µs | Paired Δ cycles |
|---:|---:|---:|---:|---:|---:|---:|
| 1 | 112.305 | 163.574 | 0.000 | -34.180 | -51.270 | -362259.6 |
| 2 | 136.719 | 240.479 | 4.883 | 104.980 | -103.760 | -334259.9 |
| 3 | 123.291 | 197.754 | -31.738 | -34.180 | -74.463 | -402912.1 |
| 4 | 74.463 | 205.078 | 2.441 | -14.648 | -130.615 | -383930.3 |

### 4096 B · Coaptic minus aiocoap · Inconclusive

interrupted attempt

## All direct windows

The first column opens the raw receipt. Client values are left / right. CPU ticks are server / left / right. Startup includes bootstrap and warmup. The overlap estimate is a lower bound.

| Slot | Body B | Server | Round | Visit | Startup ms | Overlap s | Missed starts | Late finishes | Scheduled p99 ms | CPU ticks | Timing |
|---:|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| [0](five-native/10.json.gz) | 64 | coaptic-async | 1 | 1 | 28.656 | 15.9952 | 0 / 0 | 0 / 0 | 0.6153 / 0.7805 | 2 / 1 / 1 | PASS |
| [1](five-native/11.json.gz) | 64 | libcoap | 1 | 1 | 28.564 | 15.9949 | 0 / 0 | 0 / 0 | 0.7587 / 0.6648 | 15 / 24 / 21 | PASS |
| [2](five-native/12.json.gz) | 64 | go-coap | 1 | 1 | 46.760 | 15.9953 | 0 / 0 | 0 / 0 | 0.8105 / 0.8019 | 37 / 38 / 41 | PASS |
| [3](five-native/13.json.gz) | 64 | coap-rs | 1 | 1 | 36.031 | 15.9951 | 0 / 0 | 0 / 1 | 2.3627 / 2.4633 | 33 / 20 / 19 | PASS |
| [4](five-native/14.json.gz) | 64 | aiocoap | 1 | 1 | 856.488 | 15.9919 | 7 / 5 | 15 / 11 | 3.5444 / 3.0968 | 141 / 71 / 73 | PASS |
| [5](five-native/15.json.gz) | 64 | aiocoap | 1 | 2 | 1027.716 | 15.9948 | 5 / 4 | 9 / 11 | 2.8386 / 2.5464 | 129 / 53 / 56 | PASS |
| [6](five-native/16.json.gz) | 64 | coap-rs | 1 | 2 | 59.400 | 15.9949 | 0 / 0 | 2 / 2 | 2.7916 / 2.4898 | 44 / 27 / 25 | PASS |
| [7](five-native/17.json.gz) | 64 | go-coap | 1 | 2 | 51.141 | 15.9971 | 2 / 0 | 79 / 59 | 5.7957 / 5.8854 | 54 / 213 / 154 | FAIL |
| [8](five-native/18.json.gz) | 64 | libcoap | 1 | 2 | 76.847 | 15.9946 | 0 / 0 | 0 / 0 | 2.2875 / 2.1764 | 11 / 12 / 7 | PASS |
| [9](five-native/19.json.gz) | 64 | coaptic-async | 1 | 2 | 62.316 | 15.9949 | 0 / 0 | 0 / 0 | 1.7546 / 1.8708 | 14 / 21 / 21 | PASS |
| [10](five-native/20.json.gz) | 4096 | coaptic-async | 1 | 1 | 37.418 | 15.9950 | 0 / 0 | 0 / 0 | 0.8192 / 0.8234 | 46 / 49 / 49 | PASS |
| [11](five-native/21.json.gz) | 4096 | libcoap | 1 | 1 | 32.181 | 15.9950 | 0 / 0 | 0 / 0 | 0.7287 / 0.7318 | 49 / 53 / 51 | PASS |
| [12](five-native/22.json.gz) | 4096 | go-coap | 1 | 1 | 39.311 | 15.9991 | 0 / 0 | 0 / 1 | 4.3532 / 4.4525 | 487 / 370 / 402 | PASS |
| [13](five-native/23.json.gz) | 4096 | coap-rs | 1 | 1 | 36.023 | 15.9949 | 0 / 0 | 0 / 0 | 0.8381 / 0.8293 | 74 / 61 / 59 | PASS |
| [14](five-native/24.json.gz) | 4096 | aiocoap | 1 | 1 | 845.421 | 15.9973 | 74 / 74 | 105 / 104 | 23.8150 / 23.4547 | 545 / 543 / 526 | FAIL |
| [15](five-native/25.json.gz) | 4096 | aiocoap | 1 | 2 | 592.617 | 15.9969 | 83 / 86 | 109 / 109 | 29.7384 / 29.9643 | 513 / 476 / 488 | FAIL |
| [16](five-native/26.json.gz) | 4096 | coap-rs | 1 | 2 | 31.939 | 15.9953 | 0 / 0 | 0 / 0 | 0.8583 / 0.8538 | 60 / 44 / 45 | PASS |
| [17](five-native/27.json.gz) | 4096 | go-coap | 1 | 2 | 46.167 | 15.9985 | 9 / 7 | 17 / 16 | 4.4489 / 4.3353 | 491 / 423 / 402 | PASS |
| [18](five-native/28.json.gz) | 4096 | libcoap | 1 | 2 | 30.842 | 15.9956 | 0 / 0 | 0 / 0 | 0.9215 / 0.9167 | 43 / 41 / 41 | PASS |
| [19](five-native/29.json.gz) | 4096 | coaptic-async | 1 | 2 | 27.570 | 15.9949 | 0 / 0 | 0 / 0 | 0.8975 / 0.9089 | 46 / 44 / 45 | PASS |
| [20](five-native/30.json.gz) | 4096 | libcoap | 2 | 1 | 30.669 | 15.9952 | 0 / 0 | 0 / 0 | 0.9178 / 0.9179 | 31 / 35 / 38 | PASS |
| [21](five-native/31.json.gz) | 4096 | coap-rs | 2 | 1 | 43.567 | 15.9949 | 0 / 0 | 0 / 0 | 0.8873 / 0.9041 | 77 / 68 / 72 | PASS |
| [22](five-native/32.json.gz) | 4096 | aiocoap | 2 | 1 | 762.071 | 15.9972 | 86 / 88 | 115 / 117 | 27.7529 / 28.0607 | 521 / 496 / 491 | FAIL |
| [23](five-native/33.json.gz) | 4096 | coaptic-async | 2 | 1 | 34.027 | 15.9955 | 0 / 0 | 0 / 0 | 0.7279 / 0.7405 | 55 / 54 / 51 | PASS |
| [24](five-native/34.json.gz) | 4096 | go-coap | 2 | 1 | 68.233 | 20.1789 | 2853 / 2826 | 3029 / 3021 | 4141.6623 / 4219.8668 | 554 / 911 / 897 | FAIL |
| [25](five-native/35.json.gz) | 4096 | go-coap | 2 | 2 | 126.327 | 15.9973 | 48 / 58 | 201 / 209 | 10.7618 / 12.0611 | 480 / 467 / 457 | FAIL |
| [26](five-native/36.json.gz) | 4096 | coaptic-async | 2 | 2 | 46.285 | 15.9891 | 3 / 1 | 12 / 12 | 4.4416 / 4.1628 | 57 / 31 / 25 | PASS |
| [27](five-native/37.json.gz) | 4096 | aiocoap | 2 | 2 | — | — | — | — | — | — | BLOCKED · server bind deadline |
| [28](five-native/38.json.gz) | 4096 | coap-rs | 2 | 2 | 72.889 | 15.9957 | 32 / 20 | 46 / 36 | 6.5906 / 5.3809 | 120 / 54 / 69 | FAIL |
| [29](five-native/39.json.gz) | 4096 | libcoap | 2 | 2 | 59.531 | 15.9952 | 0 / 0 | 0 / 0 | 1.1810 / 1.3119 | 28 / 37 / 31 | PASS |
| [30](five-native/40.json.gz) | 64 | libcoap | 2 | 1 | 36.145 | 15.9929 | 0 / 0 | 0 / 0 | 1.1624 / 0.9427 | 3 / 4 / 2 | PASS |
| [31](five-native/41.json.gz) | 64 | coap-rs | 2 | 1 | 61.639 | 15.9944 | 0 / 0 | 0 / 0 | 1.8633 / 2.0811 | 15 / 18 / 14 | PASS |
| [32](five-native/42.json.gz) | 64 | aiocoap | 2 | 1 | 1018.302 | 15.9956 | 4 / 4 | 10 / 9 | 2.3672 / 1.9957 | 121 / 93 / 97 | PASS |
| [33](five-native/43.json.gz) | 64 | coaptic-async | 2 | 1 | 36.230 | 15.9950 | 0 / 0 | 0 / 0 | 0.6295 / 0.6250 | 20 / 25 / 23 | PASS |
| [34](five-native/44.json.gz) | 64 | go-coap | 2 | 1 | 43.221 | 15.9952 | 0 / 0 | 0 / 0 | 0.7932 / 0.7923 | 51 / 35 / 34 | PASS |
| [35](five-native/45.json.gz) | 64 | go-coap | 2 | 2 | 40.187 | 15.9947 | 0 / 1 | 4 / 4 | 1.1267 / 1.2052 | 34 / 22 / 15 | PASS |
| [36](five-native/46.json.gz) | 64 | coaptic-async | 2 | 2 | 42.299 | 15.9948 | 0 / 0 | 0 / 0 | 0.6272 / 0.6319 | 18 / 16 / 18 | PASS |
| [37](five-native/47.json.gz) | 64 | aiocoap | 2 | 2 | 644.039 | 15.9951 | 0 / 0 | 3 / 3 | 1.4944 / 1.8040 | 128 / 116 / 110 | PASS |
| [38](five-native/48.json.gz) | 64 | coap-rs | 2 | 2 | 35.496 | 15.9951 | 0 / 0 | 0 / 0 | 0.9474 / 0.9257 | 7 / 9 / 7 | PASS |
| [39](five-native/49.json.gz) | 64 | libcoap | 2 | 2 | 44.055 | 15.9950 | 0 / 0 | 0 / 0 | 0.7510 / 0.8017 | 0 / 3 / 17 | PASS |
| [40](five-native/50.json.gz) | 64 | go-coap | 3 | 1 | 44.360 | 15.9951 | 0 / 0 | 0 / 0 | 0.7777 / 0.8315 | 39 / 29 / 31 | PASS |
| [41](five-native/51.json.gz) | 64 | aiocoap | 3 | 1 | 484.595 | 15.9951 | 1 / 1 | 4 / 4 | 1.5784 / 1.8463 | 132 / 100 / 95 | PASS |
| [42](five-native/52.json.gz) | 64 | coaptic-async | 3 | 1 | 36.248 | 15.9951 | 0 / 0 | 0 / 0 | 0.5988 / 0.5986 | 22 / 25 / 26 | PASS |
| [43](five-native/53.json.gz) | 64 | libcoap | 3 | 1 | 30.040 | 15.9947 | 0 / 0 | 0 / 0 | 0.5934 / 0.5891 | 0 / 0 / 0 | PASS |
| [44](five-native/54.json.gz) | 64 | coap-rs | 3 | 1 | 35.159 | 15.9948 | 0 / 0 | 2 / 2 | 2.4202 / 2.3422 | 27 / 24 / 24 | PASS |
| [45](five-native/55.json.gz) | 64 | coap-rs | 3 | 2 | 31.691 | 15.9949 | 0 / 0 | 0 / 0 | 0.6229 / 0.6322 | 26 / 25 / 25 | PASS |
| [46](five-native/56.json.gz) | 64 | libcoap | 3 | 2 | 37.444 | 15.9951 | 0 / 0 | 0 / 0 | 0.6793 / 0.6584 | 11 / 9 / 15 | PASS |
| [47](five-native/57.json.gz) | 64 | coaptic-async | 3 | 2 | 32.023 | 15.9948 | 0 / 0 | 0 / 0 | 0.6118 / 0.5998 | 1 / 5 / 16 | PASS |
| [48](five-native/58.json.gz) | 64 | aiocoap | 3 | 2 | 660.042 | 15.9953 | 0 / 0 | 3 / 4 | 1.1576 / 1.1491 | 107 / 79 / 86 | PASS |
| [49](five-native/59.json.gz) | 64 | go-coap | 3 | 2 | 45.145 | 15.9950 | 1 / 1 | 1 / 1 | 0.8377 / 0.8549 | 44 / 21 / 20 | PASS |
| [50](five-native/60.json.gz) | 4096 | go-coap | 3 | 1 | 50.355 | 15.9984 | 0 / 0 | 0 / 1 | 3.7963 / 3.9682 | 451 / 354 / 353 | PASS |
| [51](five-native/61.json.gz) | 4096 | aiocoap | 3 | 1 | 612.103 | 15.9974 | 95 / 94 | 124 / 126 | 29.7161 / 30.1069 | 518 / 504 / 476 | FAIL |
| [52](five-native/62.json.gz) | 4096 | coaptic-async | 3 | 1 | 37.368 | 15.9950 | 0 / 0 | 0 / 0 | 0.7648 / 0.8343 | 57 / 29 / 56 | PASS |
| [53](five-native/63.json.gz) | 4096 | libcoap | 3 | 1 | 39.444 | 15.9946 | 0 / 0 | 0 / 0 | 0.7704 / 0.7467 | 29 / 35 / 35 | PASS |
| [54](five-native/64.json.gz) | 4096 | coap-rs | 3 | 1 | 44.749 | 15.9949 | 0 / 0 | 2 / 0 | 1.0617 / 1.0243 | 88 / 60 / 61 | PASS |
| [55](five-native/65.json.gz) | 4096 | coap-rs | 3 | 2 | 37.161 | 15.9951 | 0 / 0 | 0 / 0 | 0.8469 / 0.8770 | 74 / 48 / 45 | PASS |
| [56](five-native/66.json.gz) | 4096 | libcoap | 3 | 2 | 34.731 | 15.9952 | 0 / 0 | 0 / 0 | 0.7625 / 0.7873 | 39 / 44 / 47 | PASS |
| [57](five-native/67.json.gz) | 4096 | coaptic-async | 3 | 2 | 40.657 | 15.9948 | 0 / 0 | 0 / 0 | 0.7699 / 0.7959 | 44 / 37 / 30 | PASS |
| [58](five-native/68.json.gz) | 4096 | aiocoap | 3 | 2 | 705.937 | 15.9978 | 95 / 97 | 125 / 126 | 33.8126 / 33.8469 | 513 / 470 / 490 | FAIL |
| [59](five-native/69.json.gz) | 4096 | go-coap | 3 | 2 | 53.702 | 15.9974 | 0 / 0 | 5 / 3 | 4.4210 / 4.2651 | 478 / 377 / 364 | PASS |
| [60](five-native/70.json.gz) | 4096 | coap-rs | 4 | 1 | 39.954 | 15.9949 | 0 / 0 | 0 / 0 | 0.9025 / 0.9031 | 87 / 60 / 56 | PASS |
| [61](five-native/71.json.gz) | 4096 | go-coap | 4 | 1 | 40.845 | 15.9969 | 0 / 0 | 1 / 2 | 4.2379 / 4.1936 | 474 / 375 / 364 | PASS |
| [62](five-native/72.json.gz) | 4096 | libcoap | 4 | 1 | 36.563 | 15.9951 | 0 / 0 | 0 / 0 | 0.7547 / 0.7717 | 29 / 36 / 34 | PASS |
| [63](five-native/73.json.gz) | 4096 | aiocoap | 4 | 1 | 697.712 | 15.9962 | 78 / 77 | 104 / 104 | 24.8969 / 25.2066 | 528 / 505 / 486 | FAIL |
| [64](five-native/74.json.gz) | 4096 | coaptic-async | 4 | 1 | 46.417 | 15.9948 | 0 / 0 | 0 / 0 | 0.7059 / 0.7268 | 30 / 37 / 22 | PASS |
| [65](five-native/75.json.gz) | 4096 | coaptic-async | 4 | 2 | 32.245 | 15.9948 | 0 / 0 | 0 / 0 | 0.7525 / 0.7210 | 31 / 27 / 33 | PASS |
| [66](five-native/76.json.gz) | 4096 | aiocoap | 4 | 2 | 720.340 | 15.9973 | 79 / 81 | 109 / 108 | 25.9305 / 25.6764 | 523 / 470 / 478 | FAIL |
| [67](five-native/77.json.gz) | 4096 | libcoap | 4 | 2 | 39.385 | 15.9949 | 0 / 0 | 0 / 0 | 0.7536 / 0.7514 | 22 / 34 / 30 | PASS |
| [68](five-native/78.json.gz) | 4096 | go-coap | 4 | 2 | 41.851 | 15.9971 | 4 / 2 | 8 / 8 | 4.1143 / 4.3497 | 474 / 378 / 374 | PASS |
| [69](five-native/79.json.gz) | 4096 | coap-rs | 4 | 2 | 41.365 | 15.9950 | 0 / 0 | 0 / 0 | 0.8445 / 0.8512 | 81 / 67 / 65 | PASS |
| [70](five-native/80.json.gz) | 64 | coap-rs | 4 | 1 | 35.011 | 15.9950 | 0 / 0 | 0 / 0 | 0.6267 / 0.6289 | 41 / 16 / 30 | PASS |
| [71](five-native/81.json.gz) | 64 | go-coap | 4 | 1 | 37.105 | 15.9954 | 0 / 0 | 0 / 0 | 0.8197 / 0.8383 | 69 / 49 / 50 | PASS |
| [72](five-native/82.json.gz) | 64 | libcoap | 4 | 1 | 35.442 | 15.9950 | 0 / 0 | 0 / 0 | 0.6202 / 0.6279 | 15 / 17 / 18 | PASS |
| [73](five-native/83.json.gz) | 64 | aiocoap | 4 | 1 | 665.556 | 15.9952 | 1 / 1 | 4 / 4 | 1.1896 / 1.1699 | 107 / 81 / 83 | PASS |
| [74](five-native/84.json.gz) | 64 | coaptic-async | 4 | 1 | 36.566 | 15.9951 | 0 / 0 | 0 / 0 | 0.6435 / 0.7773 | 21 / 8 / 19 | PASS |
| [75](five-native/85.json.gz) | 64 | coaptic-async | 4 | 2 | 35.348 | 15.9949 | 0 / 0 | 0 / 0 | 0.6763 / 0.6686 | 14 / 11 / 13 | PASS |
| [76](five-native/86.json.gz) | 64 | aiocoap | 4 | 2 | 492.350 | 15.9953 | 0 / 0 | 4 / 5 | 1.1339 / 1.1178 | 94 / 73 / 76 | PASS |
| [77](five-native/87.json.gz) | 64 | libcoap | 4 | 2 | 31.251 | 15.9949 | 0 / 0 | 0 / 0 | 0.7840 / 0.6061 | 11 / 16 / 17 | PASS |
| [78](five-native/88.json.gz) | 64 | go-coap | 4 | 2 | 32.888 | 15.9951 | 0 / 0 | 0 / 0 | 0.7882 / 0.9367 | 53 / 19 / 62 | PASS |
| [79](five-native/89.json.gz) | 64 | coap-rs | 4 | 2 | 28.764 | 15.9948 | 0 / 0 | 0 / 0 | 0.7994 / 0.6747 | 23 / 19 / 16 | PASS |
