# Paired Block1 uploads

Windows UDP loopback. Six windows per arm for capacity, eight for polling. Each window offered 18 unprotected atomic 1 KiB PUTs using 64-byte blocks. Start and finish with one sender. Between them, offer eight groups of two uploads. A third port checks the count before and after each final block.

Confirmed counts require the group effect delta and matching receipts. Atomic also requires M set on each Continue. A shared body and aggregate counter cannot attribute writes per client. The first port sends first and performs both single uploads. Final reuse covers that port only. The capacity runs sleep 1 ms between Coaptic polls. Work, capacities and poll policies differ. Short windows include counter GETs and often record zero CPU ticks. No CPU or memory ranking.

Each group has a 125 ms deadline, measured from scheduled release to verified readback. The first includes the initial count. The latency distribution includes refused groups. Jitter is p99 minus p50. CPU per confirmed effect includes rejected requests and probes. Zero-tick windows indicate limited resolution. Read the cycle counters separately.

The control comparison varies the fixed incoming body count in the same executable. Each body is 4,096 bytes. Both modes retain two 1,152-byte RX and TX datagram slots each, one 4,096-byte TX body, four duplicate entries and two Observe entries. App size includes the nested adapter. Process memory overlaps those bytes.

## Original campaign

[Plan, build identities and wire data](block1-original.json) at dbdb6f99aa613bac320763324517a430a1f83909, Coaptic e07fcaddd5ba6526990d974eeef7570d9b73759a. Each arm represents 6 windows and 108 planned uploads. A pass requires 108 atomic uploads. A 4.08 response alone does not identify the reason for a refusal.

| Arm | Atomic verdict | Confirmed | Atomic | 4.xx/5.xx | M clear | Misses / 60 | p50 ms | p99 ms | Jitter ms | Confirmed/s | App B |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Coaptic · 1 slot | FAIL | 60 | 60 | 48 | 0 | 0 | 28.593 | 51.041 | 22.448 | 7.998 | — |
| libcoap 4.3.5 | PASS | 108 | 108 | 0 | 0 | 0 | 2.503 | 3.732 | 1.228 | 14.396 | — |
| Go 3.6.0 | PASS | 108 | 108 | 0 | 0 | 0 | 3.277 | 3.767 | 0.490 | 14.396 | — |
| coap-rs 0.29.0 | FAIL | 108 | 0 | 0 | 1620 | 0 | 2.831 | 4.384 | 1.553 | 14.397 | — |
| aiocoap 0.4.16 | PASS | 108 | 108 | 0 | 0 | 0 | 11.684 | 14.440 | 2.756 | 14.398 | — |
| Coaptic repeat · 1 slot | FAIL | 60 | 60 | 48 | 0 | 0 | 28.556 | 33.827 | 5.271 | 7.998 | — |

| Arm | CPU role | µs per effect | CPU ms range | Zero ticks / 6 | Idle CPU ms | Active cycles |
|---|---|---:|---:|---:|---:|---:|
| Coaptic · 1 slot | server | 1041.667 | 0.000–31.250 | 3 | 46.875 | 292400340 |
| Coaptic · 1 slot | driver | 1041.667 | 0.000–31.250 | 3 | 0.000 | 312273000 |
| libcoap 4.3.5 | server | 868.056 | 0.000–62.500 | 4 | 0.000 | 203387660 |
| libcoap 4.3.5 | driver | 1446.759 | 0.000–156.250 | 5 | 0.000 | 407868420 |
| Go 3.6.0 | server | 2314.815 | 0.000–93.750 | 2 | 0.000 | 464364520 |
| Go 3.6.0 | driver | 3472.222 | 0.000–125.000 | 2 | 0.000 | 445536340 |
| coap-rs 0.29.0 | server | 723.38 | 0.000–78.125 | 5 | 0.000 | 301443660 |
| coap-rs 0.29.0 | driver | 289.352 | 0.000–31.250 | 5 | 0.000 | 414400500 |
| aiocoap 0.4.16 | server | 5787.037 | 15.625–140.625 | 0 | 0.000 | 2023197200 |
| aiocoap 0.4.16 | driver | 1302.083 | 0.000–62.500 | 2 | 0.000 | 505285560 |
| Coaptic repeat · 1 slot | server | 1041.667 | 0.000–46.875 | 4 | 15.625 | 291619360 |
| Coaptic repeat · 1 slot | driver | 1822.917 | 0.000–62.500 | 2 | 0.000 | 320659100 |

| Window | Round | Arm | Requests | Confirmed | Atomic | Misses | Worst group ms | Server CPU ms | Driver CPU ms |
|---:|---:|---|---:|---:|---:|---:|---:|---:|---:|
| 0 | 0 | coaptic | 189 | 10 | 10 | 0 | 30.114 | 15.625 | 15.625 |
| 1 | 0 | libcoap | 309 | 18 | 18 | 0 | 3.712 | 62.500 | 156.250 |
| 2 | 0 | repeat | 189 | 10 | 10 | 0 | 29.197 | 15.625 | 0.000 |
| 3 | 0 | go-coap | 309 | 18 | 18 | 0 | 3.425 | 62.500 | 109.375 |
| 4 | 0 | aiocoap | 309 | 18 | 18 | 0 | 13.687 | 140.625 | 0.000 |
| 5 | 0 | coap-rs | 309 | 18 | 0 | 0 | 3.896 | 0.000 | 0.000 |
| 6 | 1 | libcoap | 309 | 18 | 18 | 0 | 3.224 | 0.000 | 0.000 |
| 7 | 1 | go-coap | 309 | 18 | 18 | 0 | 3.767 | 93.750 | 93.750 |
| 8 | 1 | coaptic | 189 | 10 | 10 | 0 | 51.041 | 0.000 | 0.000 |
| 9 | 1 | coap-rs | 309 | 18 | 0 | 0 | 4.384 | 0.000 | 0.000 |
| 10 | 1 | repeat | 189 | 10 | 10 | 0 | 33.827 | 0.000 | 15.625 |
| 11 | 1 | aiocoap | 309 | 18 | 18 | 0 | 13.269 | 125.000 | 31.250 |
| 12 | 2 | go-coap | 309 | 18 | 18 | 0 | 3.628 | 0.000 | 0.000 |
| 13 | 2 | coap-rs | 309 | 18 | 0 | 0 | 3.629 | 78.125 | 31.250 |
| 14 | 2 | libcoap | 309 | 18 | 18 | 0 | 3.048 | 31.250 | 0.000 |
| 15 | 2 | aiocoap | 309 | 18 | 18 | 0 | 12.380 | 109.375 | 31.250 |
| 16 | 2 | coaptic | 189 | 10 | 10 | 0 | 29.579 | 0.000 | 0.000 |
| 17 | 2 | repeat | 189 | 10 | 10 | 0 | 32.394 | 46.875 | 15.625 |
| 18 | 3 | coap-rs | 309 | 18 | 0 | 0 | 3.535 | 0.000 | 0.000 |
| 19 | 3 | aiocoap | 309 | 18 | 18 | 0 | 13.376 | 109.375 | 15.625 |
| 20 | 3 | go-coap | 309 | 18 | 18 | 0 | 3.659 | 78.125 | 125.000 |
| 21 | 3 | repeat | 189 | 10 | 10 | 0 | 29.113 | 0.000 | 0.000 |
| 22 | 3 | libcoap | 309 | 18 | 18 | 0 | 2.880 | 0.000 | 0.000 |
| 23 | 3 | coaptic | 189 | 10 | 10 | 0 | 31.902 | 0.000 | 0.000 |
| 24 | 4 | aiocoap | 309 | 18 | 18 | 0 | 14.440 | 125.000 | 62.500 |
| 25 | 4 | repeat | 189 | 10 | 10 | 0 | 30.005 | 0.000 | 62.500 |
| 26 | 4 | coap-rs | 309 | 18 | 0 | 0 | 3.553 | 0.000 | 0.000 |
| 27 | 4 | coaptic | 189 | 10 | 10 | 0 | 29.545 | 31.250 | 31.250 |
| 28 | 4 | go-coap | 309 | 18 | 18 | 0 | 3.379 | 15.625 | 46.875 |
| 29 | 4 | libcoap | 309 | 18 | 18 | 0 | 3.293 | 0.000 | 0.000 |
| 30 | 5 | repeat | 189 | 10 | 10 | 0 | 29.377 | 0.000 | 15.625 |
| 31 | 5 | coaptic | 189 | 10 | 10 | 0 | 30.193 | 15.625 | 15.625 |
| 32 | 5 | aiocoap | 309 | 18 | 18 | 0 | 13.980 | 15.625 | 0.000 |
| 33 | 5 | libcoap | 309 | 18 | 18 | 0 | 3.732 | 0.000 | 0.000 |
| 34 | 5 | coap-rs | 309 | 18 | 0 | 0 | 3.448 | 0.000 | 0.000 |
| 35 | 5 | go-coap | 309 | 18 | 18 | 0 | 3.654 | 0.000 | 0.000 |

## Current campaign

[Plan, build identities and wire data](block1-current.json) at 268e6bf6e4cb7334159e0865e47cf33aa624db80, Coaptic 801e306e0c4ba5284e9d20ea8aabd92db6838a23. Each arm represents 6 windows and 108 planned uploads. A pass requires 108 atomic uploads. A 4.08 response alone does not identify the reason for a refusal.

| Arm | Atomic verdict | Confirmed | Atomic | 4.xx/5.xx | M clear | Misses / 60 | p50 ms | p99 ms | Jitter ms | Confirmed/s | App B |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Coaptic control · 1 slot | FAIL | 60 | 60 | 48 | 0 | 0 | 28.457 | 47.628 | 19.171 | 7.998 | 30760 |
| Coaptic · 2 slots | PASS | 108 | 108 | 0 | 0 | 0 | 51.031 | 53.242 | 2.212 | 14.396 | 35552 |
| libcoap 4.3.5 | PASS | 108 | 108 | 0 | 0 | 0 | 2.574 | 3.721 | 1.147 | 14.397 | — |
| Go 3.6.0 | PASS | 108 | 108 | 0 | 0 | 0 | 3.495 | 4.347 | 0.851 | 14.395 | — |
| coap-rs 0.29.0 | FAIL | 108 | 0 | 0 | 1620 | 0 | 3.152 | 4.121 | 0.969 | 14.396 | — |
| aiocoap 0.4.16 | PASS | 108 | 108 | 0 | 0 | 0 | 12.531 | 14.538 | 2.007 | 14.397 | — |
| Coaptic repeat · 2 slots | PASS | 108 | 108 | 0 | 0 | 0 | 50.980 | 77.808 | 26.828 | 14.397 | 35552 |

| Arm | CPU role | µs per effect | CPU ms range | Zero ticks / 6 | Idle CPU ms | Active cycles |
|---|---|---:|---:|---:|---:|---:|
| Coaptic control · 1 slot | server | 2343.75 | 0.000–46.875 | 1 | 46.875 | 309280320 |
| Coaptic control · 1 slot | driver | 1562.5 | 0.000–31.250 | 3 | 0.000 | 330576560 |
| Coaptic · 2 slots | server | 1591.435 | 15.625–46.875 | 0 | 0.000 | 363093820 |
| Coaptic · 2 slots | driver | 1302.083 | 0.000–46.875 | 1 | 0.000 | 482823120 |
| libcoap 4.3.5 | server | 289.352 | 0.000–31.250 | 5 | 0.000 | 210555880 |
| libcoap 4.3.5 | driver | 1302.083 | 0.000–140.625 | 5 | 31.250 | 407240100 |
| Go 3.6.0 | server | 1880.787 | 0.000–140.625 | 4 | 0.000 | 494947520 |
| Go 3.6.0 | driver | 2025.463 | 0.000–125.000 | 4 | 0.000 | 467261320 |
| coap-rs 0.29.0 | server | 144.676 | 0.000–15.625 | 5 | 0.000 | 325944740 |
| coap-rs 0.29.0 | driver | 144.676 | 0.000–15.625 | 5 | 0.000 | 435968400 |
| aiocoap 0.4.16 | server | 5642.361 | 0.000–156.250 | 1 | 0.000 | 2095329900 |
| aiocoap 0.4.16 | driver | 1736.111 | 0.000–78.125 | 2 | 0.000 | 515361460 |
| Coaptic repeat · 2 slots | server | 578.704 | 0.000–31.250 | 3 | 0.000 | 368975480 |
| Coaptic repeat · 2 slots | driver | 1591.435 | 0.000–62.500 | 2 | 31.250 | 473446260 |

| Window | Round | Arm | Requests | Confirmed | Atomic | Misses | Worst group ms | Server CPU ms | Driver CPU ms |
|---:|---:|---|---:|---:|---:|---:|---:|---:|---:|
| 0 | 0 | one | 189 | 10 | 10 | 0 | 29.128 | 15.625 | 0.000 |
| 1 | 0 | coaptic | 309 | 18 | 18 | 0 | 52.734 | 15.625 | 15.625 |
| 2 | 0 | libcoap | 309 | 18 | 18 | 0 | 3.481 | 0.000 | 0.000 |
| 3 | 0 | repeat | 309 | 18 | 18 | 0 | 52.953 | 15.625 | 62.500 |
| 4 | 0 | go-coap | 309 | 18 | 18 | 0 | 4.066 | 0.000 | 0.000 |
| 5 | 0 | aiocoap | 309 | 18 | 18 | 0 | 14.538 | 125.000 | 15.625 |
| 6 | 0 | coap-rs | 309 | 18 | 0 | 0 | 3.591 | 0.000 | 0.000 |
| 7 | 1 | libcoap | 309 | 18 | 18 | 0 | 3.313 | 0.000 | 0.000 |
| 8 | 1 | go-coap | 309 | 18 | 18 | 0 | 4.347 | 62.500 | 125.000 |
| 9 | 1 | coaptic | 309 | 18 | 18 | 0 | 52.578 | 46.875 | 46.875 |
| 10 | 1 | coap-rs | 309 | 18 | 0 | 0 | 3.399 | 15.625 | 15.625 |
| 11 | 1 | repeat | 309 | 18 | 18 | 0 | 51.596 | 0.000 | 46.875 |
| 12 | 1 | aiocoap | 309 | 18 | 18 | 0 | 14.015 | 140.625 | 31.250 |
| 13 | 1 | one | 189 | 10 | 10 | 0 | 47.628 | 31.250 | 0.000 |
| 14 | 2 | one | 189 | 10 | 10 | 0 | 29.273 | 46.875 | 31.250 |
| 15 | 2 | go-coap | 309 | 18 | 18 | 0 | 3.787 | 140.625 | 93.750 |
| 16 | 2 | coap-rs | 309 | 18 | 0 | 0 | 3.365 | 0.000 | 0.000 |
| 17 | 2 | libcoap | 309 | 18 | 18 | 0 | 3.721 | 31.250 | 140.625 |
| 18 | 2 | aiocoap | 309 | 18 | 18 | 0 | 14.514 | 109.375 | 78.125 |
| 19 | 2 | coaptic | 309 | 18 | 18 | 0 | 51.257 | 15.625 | 0.000 |
| 20 | 2 | repeat | 309 | 18 | 18 | 0 | 52.435 | 0.000 | 0.000 |
| 21 | 3 | coap-rs | 309 | 18 | 0 | 0 | 4.121 | 0.000 | 0.000 |
| 22 | 3 | aiocoap | 309 | 18 | 18 | 0 | 13.349 | 78.125 | 62.500 |
| 23 | 3 | go-coap | 309 | 18 | 18 | 0 | 3.990 | 0.000 | 0.000 |
| 24 | 3 | repeat | 309 | 18 | 18 | 0 | 51.807 | 31.250 | 46.875 |
| 25 | 3 | libcoap | 309 | 18 | 18 | 0 | 3.428 | 0.000 | 0.000 |
| 26 | 3 | coaptic | 309 | 18 | 18 | 0 | 52.898 | 15.625 | 31.250 |
| 27 | 3 | one | 189 | 10 | 10 | 0 | 29.751 | 15.625 | 31.250 |
| 28 | 4 | one | 189 | 10 | 10 | 0 | 29.604 | 31.250 | 0.000 |
| 29 | 4 | aiocoap | 309 | 18 | 18 | 0 | 13.016 | 0.000 | 0.000 |
| 30 | 4 | repeat | 309 | 18 | 18 | 0 | 52.543 | 15.625 | 15.625 |
| 31 | 4 | coap-rs | 309 | 18 | 0 | 0 | 3.726 | 0.000 | 0.000 |
| 32 | 4 | coaptic | 309 | 18 | 18 | 0 | 52.892 | 31.250 | 15.625 |
| 33 | 4 | go-coap | 309 | 18 | 18 | 0 | 3.874 | 0.000 | 0.000 |
| 34 | 4 | libcoap | 309 | 18 | 18 | 0 | 2.837 | 0.000 | 0.000 |
| 35 | 5 | repeat | 309 | 18 | 18 | 0 | 77.808 | 0.000 | 0.000 |
| 36 | 5 | coaptic | 309 | 18 | 18 | 0 | 53.242 | 46.875 | 31.250 |
| 37 | 5 | aiocoap | 309 | 18 | 18 | 0 | 13.347 | 156.250 | 0.000 |
| 38 | 5 | libcoap | 309 | 18 | 18 | 0 | 3.226 | 0.000 | 0.000 |
| 39 | 5 | coap-rs | 309 | 18 | 0 | 0 | 3.520 | 0.000 | 0.000 |
| 40 | 5 | go-coap | 309 | 18 | 18 | 0 | 3.743 | 0.000 | 0.000 |
| 41 | 5 | one | 189 | 10 | 10 | 0 | 29.956 | 0.000 | 31.250 |

## Fixed-capacity timing control

Readiness vs 1 ms sleep at two slots. Worst group time per window was lower. Paired median change -95.24% (-95.75% to -94.49%). Maximum identical-mode difference 2.649 ms. No CPU rank.

Validation b565bb6 built Coaptic 801e306 for collection at 46722ef. Within this campaign all four Coaptic arms use one two-slot executable and the same schedule. The paired result describes the wait policy within that executable only. Readiness uses the Coaptic UDP wait helper. Linux and devices are outside this comparison. Each arm has eight windows. Compare the maximum delay over ten scheduled groups per window. The repeat bound is the largest absolute difference from an identical-mode control in either mode. A direction requires all eight signed differences to clear this bound on the same side of zero. All four Coaptic arms must complete every upload with correct signaling and no deadline miss.

| Round | Ready ms | Sleep ms | Ready repeat ms | Sleep repeat ms | Change ms | Change % | Repeat spread ms |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 0 | 2.505 | 52.819 | 2.569 | 52.982 | -50.314 | -95.26 | 0.163 |
| 1 | 2.452 | 53.354 | 2.886 | 53.041 | -50.902 | -95.40 | 0.434 |
| 2 | 2.941 | 53.389 | 2.846 | 52.910 | -50.448 | -94.49 | 0.479 |
| 3 | 2.230 | 52.426 | 2.876 | 51.876 | -50.196 | -95.75 | 0.646 |
| 4 | 2.326 | 54.127 | 2.728 | 51.478 | -51.800 | -95.70 | 2.649 |
| 5 | 2.927 | 53.555 | 2.783 | 51.885 | -50.628 | -94.53 | 1.670 |
| 6 | 2.556 | 53.517 | 2.863 | 53.053 | -50.961 | -95.22 | 0.464 |
| 7 | 2.725 | 53.456 | 2.235 | 53.452 | -50.731 | -94.90 | 0.491 |

## Polling campaign

[Plan, build identities and wire data](block1-wait.json.gz) at 46722eff5497862b78560ce325ab55232e9839ce, Coaptic 801e306e0c4ba5284e9d20ea8aabd92db6838a23. Each arm represents 8 windows and 144 planned uploads. A pass requires 144 atomic uploads. A 4.08 response alone does not identify the reason for a refusal.

| Arm | Atomic verdict | Confirmed | Atomic | 4.xx/5.xx | M clear | Misses / 80 | p50 ms | p99 ms | Jitter ms | Confirmed/s | App B |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Coaptic ready · 2 slots | PASS | 144 | 144 | 0 | 0 | 0 | 2.188 | 2.941 | 0.753 | 14.397 | 35552 |
| libcoap 4.3.5 | PASS | 144 | 144 | 0 | 0 | 0 | 2.260 | 3.524 | 1.264 | 14.396 | — |
| Go 3.6.0 | PASS | 144 | 144 | 0 | 0 | 0 | 3.074 | 3.898 | 0.824 | 14.397 | — |
| Coaptic sleep · 2 slots | PASS | 144 | 144 | 0 | 0 | 0 | 51.403 | 54.127 | 2.724 | 14.396 | 35552 |
| aiocoap 0.4.16 | PASS | 144 | 144 | 0 | 0 | 0 | 10.502 | 14.092 | 3.590 | 14.396 | — |
| coap-rs 0.29.0 | FAIL | 144 | 0 | 0 | 2160 | 0 | 2.847 | 3.870 | 1.024 | 14.396 | — |
| Coaptic ready repeat · 2 slots | PASS | 144 | 144 | 0 | 0 | 0 | 2.231 | 2.886 | 0.655 | 14.397 | 35552 |
| Coaptic sleep repeat · 2 slots | PASS | 144 | 144 | 0 | 0 | 0 | 51.196 | 53.452 | 2.256 | 14.398 | 35552 |

| Arm | CPU role | µs per effect | CPU ms range | Zero ticks / 8 | Idle CPU ms | Active cycles |
|---|---|---:|---:|---:|---:|---:|
| Coaptic ready · 2 slots | server | 0.0 | 0.000–0.000 | 8 | 0.000 | 201181060 |
| Coaptic ready · 2 slots | driver | 108.507 | 0.000–15.625 | 7 | 15.625 | 481533500 |
| libcoap 4.3.5 | server | 434.028 | 0.000–62.500 | 7 | 0.000 | 261829580 |
| libcoap 4.3.5 | driver | 759.549 | 0.000–109.375 | 7 | 15.625 | 489082520 |
| Go 3.6.0 | server | 2170.139 | 0.000–125.000 | 5 | 0.000 | 597810100 |
| Go 3.6.0 | driver | 1953.125 | 0.000–140.625 | 4 | 0.000 | 554977240 |
| Coaptic sleep · 2 slots | server | 2061.632 | 0.000–62.500 | 1 | 31.250 | 440786540 |
| Coaptic sleep · 2 slots | driver | 868.056 | 0.000–46.875 | 4 | 0.000 | 584000660 |
| aiocoap 0.4.16 | server | 5859.375 | 0.000–156.250 | 1 | 0.000 | 2456743440 |
| aiocoap 0.4.16 | driver | 1302.083 | 0.000–62.500 | 2 | 15.625 | 632059660 |
| coap-rs 0.29.0 | server | 1627.604 | 0.000–93.750 | 5 | 0.000 | 403390960 |
| coap-rs 0.29.0 | driver | 2278.646 | 0.000–140.625 | 5 | 0.000 | 534028480 |
| Coaptic ready repeat · 2 slots | server | 868.056 | 0.000–62.500 | 4 | 0.000 | 209730700 |
| Coaptic ready repeat · 2 slots | driver | 1953.125 | 0.000–125.000 | 5 | 0.000 | 513888580 |
| Coaptic sleep repeat · 2 slots | server | 651.042 | 0.000–46.875 | 4 | 31.250 | 437686080 |
| Coaptic sleep repeat · 2 slots | driver | 651.042 | 0.000–31.250 | 3 | 0.000 | 590705120 |

| Window | Round | Arm | Requests | Confirmed | Atomic | Misses | Worst group ms | Server CPU ms | Driver CPU ms |
|---:|---:|---|---:|---:|---:|---:|---:|---:|---:|
| 0 | 0 | coaptic | 309 | 18 | 18 | 0 | 2.505 | 0.000 | 0.000 |
| 1 | 0 | libcoap | 309 | 18 | 18 | 0 | 2.932 | 62.500 | 109.375 |
| 2 | 0 | sleep-repeat | 309 | 18 | 18 | 0 | 52.982 | 0.000 | 0.000 |
| 3 | 0 | go-coap | 309 | 18 | 18 | 0 | 3.264 | 78.125 | 31.250 |
| 4 | 0 | repeat | 309 | 18 | 18 | 0 | 2.569 | 15.625 | 78.125 |
| 5 | 0 | sleep | 309 | 18 | 18 | 0 | 52.819 | 46.875 | 0.000 |
| 6 | 0 | coap-rs | 309 | 18 | 0 | 0 | 2.966 | 93.750 | 140.625 |
| 7 | 0 | aiocoap | 309 | 18 | 18 | 0 | 11.259 | 140.625 | 31.250 |
| 8 | 1 | libcoap | 309 | 18 | 18 | 0 | 3.118 | 0.000 | 0.000 |
| 9 | 1 | go-coap | 309 | 18 | 18 | 0 | 3.827 | 0.000 | 0.000 |
| 10 | 1 | coaptic | 309 | 18 | 18 | 0 | 2.452 | 0.000 | 0.000 |
| 11 | 1 | sleep | 309 | 18 | 18 | 0 | 53.354 | 46.875 | 0.000 |
| 12 | 1 | sleep-repeat | 309 | 18 | 18 | 0 | 53.041 | 15.625 | 15.625 |
| 13 | 1 | aiocoap | 309 | 18 | 18 | 0 | 13.384 | 109.375 | 62.500 |
| 14 | 1 | repeat | 309 | 18 | 18 | 0 | 2.886 | 62.500 | 78.125 |
| 15 | 1 | coap-rs | 309 | 18 | 0 | 0 | 3.870 | 0.000 | 0.000 |
| 16 | 2 | go-coap | 309 | 18 | 18 | 0 | 3.898 | 0.000 | 0.000 |
| 17 | 2 | sleep | 309 | 18 | 18 | 0 | 53.389 | 46.875 | 0.000 |
| 18 | 2 | libcoap | 309 | 18 | 18 | 0 | 2.937 | 0.000 | 0.000 |
| 19 | 2 | aiocoap | 309 | 18 | 18 | 0 | 13.205 | 156.250 | 15.625 |
| 20 | 2 | coaptic | 309 | 18 | 18 | 0 | 2.941 | 0.000 | 0.000 |
| 21 | 2 | coap-rs | 309 | 18 | 0 | 0 | 3.567 | 0.000 | 0.000 |
| 22 | 2 | sleep-repeat | 309 | 18 | 18 | 0 | 52.910 | 0.000 | 15.625 |
| 23 | 2 | repeat | 309 | 18 | 18 | 0 | 2.846 | 0.000 | 0.000 |
| 24 | 3 | sleep | 309 | 18 | 18 | 0 | 52.426 | 31.250 | 31.250 |
| 25 | 3 | aiocoap | 309 | 18 | 18 | 0 | 13.165 | 93.750 | 31.250 |
| 26 | 3 | go-coap | 309 | 18 | 18 | 0 | 3.470 | 0.000 | 0.000 |
| 27 | 3 | coap-rs | 309 | 18 | 0 | 0 | 2.986 | 0.000 | 0.000 |
| 28 | 3 | libcoap | 309 | 18 | 18 | 0 | 3.354 | 0.000 | 0.000 |
| 29 | 3 | repeat | 309 | 18 | 18 | 0 | 2.876 | 0.000 | 0.000 |
| 30 | 3 | coaptic | 309 | 18 | 18 | 0 | 2.230 | 0.000 | 0.000 |
| 31 | 3 | sleep-repeat | 309 | 18 | 18 | 0 | 51.876 | 0.000 | 0.000 |
| 32 | 4 | aiocoap | 309 | 18 | 18 | 0 | 10.581 | 109.375 | 15.625 |
| 33 | 4 | coap-rs | 309 | 18 | 0 | 0 | 3.497 | 0.000 | 0.000 |
| 34 | 4 | sleep | 309 | 18 | 18 | 0 | 54.127 | 0.000 | 0.000 |
| 35 | 4 | repeat | 309 | 18 | 18 | 0 | 2.728 | 15.625 | 0.000 |
| 36 | 4 | go-coap | 309 | 18 | 18 | 0 | 3.409 | 0.000 | 0.000 |
| 37 | 4 | sleep-repeat | 309 | 18 | 18 | 0 | 51.478 | 15.625 | 31.250 |
| 38 | 4 | libcoap | 309 | 18 | 18 | 0 | 2.937 | 0.000 | 0.000 |
| 39 | 4 | coaptic | 309 | 18 | 18 | 0 | 2.326 | 0.000 | 0.000 |
| 40 | 5 | coap-rs | 309 | 18 | 0 | 0 | 3.283 | 62.500 | 78.125 |
| 41 | 5 | repeat | 309 | 18 | 18 | 0 | 2.783 | 0.000 | 0.000 |
| 42 | 5 | aiocoap | 309 | 18 | 18 | 0 | 13.201 | 0.000 | 0.000 |
| 43 | 5 | sleep-repeat | 309 | 18 | 18 | 0 | 51.885 | 0.000 | 15.625 |
| 44 | 5 | sleep | 309 | 18 | 18 | 0 | 53.555 | 62.500 | 31.250 |
| 45 | 5 | coaptic | 309 | 18 | 18 | 0 | 2.927 | 0.000 | 0.000 |
| 46 | 5 | go-coap | 309 | 18 | 18 | 0 | 3.465 | 109.375 | 140.625 |
| 47 | 5 | libcoap | 309 | 18 | 18 | 0 | 2.710 | 0.000 | 0.000 |
| 48 | 6 | repeat | 309 | 18 | 18 | 0 | 2.863 | 0.000 | 0.000 |
| 49 | 6 | sleep-repeat | 309 | 18 | 18 | 0 | 53.053 | 15.625 | 0.000 |
| 50 | 6 | coap-rs | 309 | 18 | 0 | 0 | 3.285 | 78.125 | 109.375 |
| 51 | 6 | coaptic | 309 | 18 | 18 | 0 | 2.556 | 0.000 | 15.625 |
| 52 | 6 | aiocoap | 309 | 18 | 18 | 0 | 13.554 | 78.125 | 31.250 |
| 53 | 6 | libcoap | 309 | 18 | 18 | 0 | 3.524 | 0.000 | 0.000 |
| 54 | 6 | sleep | 309 | 18 | 18 | 0 | 53.517 | 46.875 | 46.875 |
| 55 | 6 | go-coap | 309 | 18 | 18 | 0 | 3.516 | 125.000 | 93.750 |
| 56 | 7 | sleep-repeat | 309 | 18 | 18 | 0 | 53.452 | 46.875 | 15.625 |
| 57 | 7 | coaptic | 309 | 18 | 18 | 0 | 2.725 | 0.000 | 0.000 |
| 58 | 7 | repeat | 309 | 18 | 18 | 0 | 2.235 | 31.250 | 125.000 |
| 59 | 7 | libcoap | 309 | 18 | 18 | 0 | 2.911 | 0.000 | 0.000 |
| 60 | 7 | coap-rs | 309 | 18 | 0 | 0 | 3.364 | 0.000 | 0.000 |
| 61 | 7 | go-coap | 309 | 18 | 18 | 0 | 3.456 | 0.000 | 15.625 |
| 62 | 7 | aiocoap | 309 | 18 | 18 | 0 | 14.092 | 156.250 | 0.000 |
| 63 | 7 | sleep | 309 | 18 | 18 | 0 | 53.456 | 15.625 | 15.625 |

## Candidate timing repeat

Readiness vs 1 ms sleep at two slots. Worst group time per window was lower. Paired median change -95.26% (-95.67% to -94.87%). Maximum identical-mode difference 1.177 ms. No CPU rank.

Validation 9753e19 built Coaptic 61683af for collection at 43c4b68. Within this campaign all four Coaptic arms use one two-slot executable and the same schedule. The paired result describes the wait policy within that executable only. Readiness uses the Coaptic UDP wait helper. Linux and devices are outside this comparison. Each arm has eight windows. Compare the maximum delay over ten scheduled groups per window. The repeat bound is the largest absolute difference from an identical-mode control in either mode. A direction requires all eight signed differences to clear this bound on the same side of zero. All four Coaptic arms must complete every upload with correct signaling and no deadline miss.

| Round | Ready ms | Sleep ms | Ready repeat ms | Sleep repeat ms | Change ms | Change % | Repeat spread ms |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 0 | 2.566 | 52.806 | 2.509 | 51.629 | -50.239 | -95.14 | 1.177 |
| 1 | 2.390 | 53.246 | 2.095 | 53.370 | -50.855 | -95.51 | 0.295 |
| 2 | 2.715 | 52.924 | 2.217 | 51.804 | -50.209 | -94.87 | 1.120 |
| 3 | 2.680 | 52.930 | 2.755 | 52.934 | -50.250 | -94.94 | 0.075 |
| 4 | 2.540 | 52.896 | 2.094 | 52.843 | -50.356 | -95.20 | 0.446 |
| 5 | 2.343 | 52.009 | 2.265 | 51.946 | -49.666 | -95.49 | 0.078 |
| 6 | 2.247 | 51.919 | 2.428 | 53.019 | -49.672 | -95.67 | 1.099 |
| 7 | 2.428 | 51.994 | 2.447 | 52.795 | -49.566 | -95.33 | 0.801 |

## Candidate campaign

[Plan, build identities and wire data](block1-wait-candidate.json.gz) at 43c4b68e9c009160028fd1f708bade728dbb0709, Coaptic 61683afd2e171b957d1a195318e07c648a43079c. Each arm represents 8 windows and 144 planned uploads. A pass requires 144 atomic uploads. A 4.08 response alone does not identify the reason for a refusal.

| Arm | Atomic verdict | Confirmed | Atomic | 4.xx/5.xx | M clear | Misses / 80 | p50 ms | p99 ms | Jitter ms | Confirmed/s | App B |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Coaptic ready · 2 slots | PASS | 144 | 144 | 0 | 0 | 0 | 2.142 | 2.715 | 0.573 | 14.398 | 35552 |
| libcoap 4.3.5 | PASS | 144 | 144 | 0 | 0 | 0 | 2.203 | 3.144 | 0.941 | 14.397 | — |
| Go 3.6.0 | PASS | 144 | 144 | 0 | 0 | 0 | 3.030 | 3.482 | 0.453 | 14.396 | — |
| Coaptic sleep · 2 slots | PASS | 144 | 144 | 0 | 0 | 0 | 50.657 | 53.246 | 2.588 | 14.397 | 35552 |
| aiocoap 0.4.16 | PASS | 144 | 144 | 0 | 0 | 0 | 10.006 | 13.210 | 3.204 | 14.397 | — |
| coap-rs 0.29.0 | FAIL | 144 | 0 | 0 | 2160 | 0 | 2.942 | 3.993 | 1.052 | 14.397 | — |
| Coaptic ready repeat · 2 slots | PASS | 144 | 144 | 0 | 0 | 0 | 2.119 | 2.755 | 0.635 | 14.395 | 35552 |
| Coaptic sleep repeat · 2 slots | PASS | 144 | 144 | 0 | 0 | 0 | 50.926 | 53.370 | 2.444 | 14.396 | 35552 |

| Arm | CPU role | µs per effect | CPU ms range | Zero ticks / 8 | Idle CPU ms | Active cycles |
|---|---|---:|---:|---:|---:|---:|
| Coaptic ready · 2 slots | server | 434.028 | 0.000–62.500 | 7 | 0.000 | 207076660 |
| Coaptic ready · 2 slots | driver | 976.562 | 0.000–140.625 | 7 | 0.000 | 466644560 |
| libcoap 4.3.5 | server | 217.014 | 0.000–31.250 | 7 | 0.000 | 269009700 |
| libcoap 4.3.5 | driver | 434.028 | 0.000–62.500 | 7 | 0.000 | 494400120 |
| Go 3.6.0 | server | 0.0 | 0.000–0.000 | 8 | 0.000 | 580514980 |
| Go 3.6.0 | driver | 108.507 | 0.000–15.625 | 7 | 0.000 | 531538660 |
| Coaptic sleep · 2 slots | server | 976.562 | 0.000–46.875 | 2 | 31.250 | 411916120 |
| Coaptic sleep · 2 slots | driver | 976.562 | 0.000–62.500 | 3 | 0.000 | 576933420 |
| aiocoap 0.4.16 | server | 3363.715 | 0.000–156.250 | 4 | 0.000 | 2282086460 |
| aiocoap 0.4.16 | driver | 434.028 | 0.000–31.250 | 5 | 46.875 | 613043460 |
| coap-rs 0.29.0 | server | 1085.069 | 0.000–93.750 | 6 | 0.000 | 441183660 |
| coap-rs 0.29.0 | driver | 1736.111 | 0.000–140.625 | 6 | 0.000 | 550355280 |
| Coaptic ready repeat · 2 slots | server | 759.549 | 0.000–78.125 | 6 | 0.000 | 199875120 |
| Coaptic ready repeat · 2 slots | driver | 1953.125 | 0.000–156.250 | 6 | 0.000 | 452021160 |
| Coaptic sleep repeat · 2 slots | server | 759.549 | 0.000–46.875 | 4 | 78.125 | 416489460 |
| Coaptic sleep repeat · 2 slots | driver | 868.056 | 0.000–46.875 | 3 | 15.625 | 577327820 |

| Window | Round | Arm | Requests | Confirmed | Atomic | Misses | Worst group ms | Server CPU ms | Driver CPU ms |
|---:|---:|---|---:|---:|---:|---:|---:|---:|---:|
| 0 | 0 | coaptic | 309 | 18 | 18 | 0 | 2.566 | 0.000 | 0.000 |
| 1 | 0 | libcoap | 309 | 18 | 18 | 0 | 2.981 | 0.000 | 0.000 |
| 2 | 0 | sleep-repeat | 309 | 18 | 18 | 0 | 51.629 | 0.000 | 31.250 |
| 3 | 0 | go-coap | 309 | 18 | 18 | 0 | 3.482 | 0.000 | 0.000 |
| 4 | 0 | repeat | 309 | 18 | 18 | 0 | 2.509 | 0.000 | 0.000 |
| 5 | 0 | sleep | 309 | 18 | 18 | 0 | 52.806 | 31.250 | 62.500 |
| 6 | 0 | coap-rs | 309 | 18 | 0 | 0 | 3.652 | 0.000 | 0.000 |
| 7 | 0 | aiocoap | 309 | 18 | 18 | 0 | 10.612 | 125.000 | 31.250 |
| 8 | 1 | libcoap | 309 | 18 | 18 | 0 | 2.594 | 0.000 | 0.000 |
| 9 | 1 | go-coap | 309 | 18 | 18 | 0 | 3.375 | 0.000 | 0.000 |
| 10 | 1 | coaptic | 309 | 18 | 18 | 0 | 2.390 | 0.000 | 0.000 |
| 11 | 1 | sleep | 309 | 18 | 18 | 0 | 53.246 | 15.625 | 0.000 |
| 12 | 1 | sleep-repeat | 309 | 18 | 18 | 0 | 53.370 | 15.625 | 0.000 |
| 13 | 1 | aiocoap | 309 | 18 | 18 | 0 | 10.331 | 0.000 | 0.000 |
| 14 | 1 | repeat | 309 | 18 | 18 | 0 | 2.095 | 0.000 | 0.000 |
| 15 | 1 | coap-rs | 309 | 18 | 0 | 0 | 3.023 | 93.750 | 109.375 |
| 16 | 2 | go-coap | 309 | 18 | 18 | 0 | 3.419 | 0.000 | 0.000 |
| 17 | 2 | sleep | 309 | 18 | 18 | 0 | 52.924 | 15.625 | 0.000 |
| 18 | 2 | libcoap | 309 | 18 | 18 | 0 | 2.900 | 0.000 | 0.000 |
| 19 | 2 | aiocoap | 309 | 18 | 18 | 0 | 10.484 | 0.000 | 0.000 |
| 20 | 2 | coaptic | 309 | 18 | 18 | 0 | 2.715 | 0.000 | 0.000 |
| 21 | 2 | coap-rs | 309 | 18 | 0 | 0 | 3.590 | 0.000 | 0.000 |
| 22 | 2 | sleep-repeat | 309 | 18 | 18 | 0 | 51.804 | 46.875 | 0.000 |
| 23 | 2 | repeat | 309 | 18 | 18 | 0 | 2.217 | 0.000 | 0.000 |
| 24 | 3 | sleep | 309 | 18 | 18 | 0 | 52.930 | 0.000 | 0.000 |
| 25 | 3 | aiocoap | 309 | 18 | 18 | 0 | 13.210 | 0.000 | 0.000 |
| 26 | 3 | go-coap | 309 | 18 | 18 | 0 | 3.215 | 0.000 | 0.000 |
| 27 | 3 | coap-rs | 309 | 18 | 0 | 0 | 3.112 | 0.000 | 0.000 |
| 28 | 3 | libcoap | 309 | 18 | 18 | 0 | 3.008 | 0.000 | 0.000 |
| 29 | 3 | repeat | 309 | 18 | 18 | 0 | 2.755 | 78.125 | 156.250 |
| 30 | 3 | coaptic | 309 | 18 | 18 | 0 | 2.680 | 62.500 | 140.625 |
| 31 | 3 | sleep-repeat | 309 | 18 | 18 | 0 | 52.934 | 15.625 | 15.625 |
| 32 | 4 | aiocoap | 309 | 18 | 18 | 0 | 10.697 | 156.250 | 0.000 |
| 33 | 4 | coap-rs | 309 | 18 | 0 | 0 | 3.072 | 0.000 | 0.000 |
| 34 | 4 | sleep | 309 | 18 | 18 | 0 | 52.896 | 46.875 | 15.625 |
| 35 | 4 | repeat | 309 | 18 | 18 | 0 | 2.094 | 0.000 | 0.000 |
| 36 | 4 | go-coap | 309 | 18 | 18 | 0 | 3.151 | 0.000 | 0.000 |
| 37 | 4 | sleep-repeat | 309 | 18 | 18 | 0 | 52.843 | 31.250 | 0.000 |
| 38 | 4 | libcoap | 309 | 18 | 18 | 0 | 3.144 | 0.000 | 0.000 |
| 39 | 4 | coaptic | 309 | 18 | 18 | 0 | 2.540 | 0.000 | 0.000 |
| 40 | 5 | coap-rs | 309 | 18 | 0 | 0 | 3.993 | 0.000 | 0.000 |
| 41 | 5 | repeat | 309 | 18 | 18 | 0 | 2.265 | 31.250 | 125.000 |
| 42 | 5 | aiocoap | 309 | 18 | 18 | 0 | 12.752 | 156.250 | 15.625 |
| 43 | 5 | sleep-repeat | 309 | 18 | 18 | 0 | 51.946 | 0.000 | 15.625 |
| 44 | 5 | sleep | 309 | 18 | 18 | 0 | 52.009 | 15.625 | 31.250 |
| 45 | 5 | coaptic | 309 | 18 | 18 | 0 | 2.343 | 0.000 | 0.000 |
| 46 | 5 | go-coap | 309 | 18 | 18 | 0 | 3.352 | 0.000 | 15.625 |
| 47 | 5 | libcoap | 309 | 18 | 18 | 0 | 3.051 | 31.250 | 62.500 |
| 48 | 6 | repeat | 309 | 18 | 18 | 0 | 2.428 | 0.000 | 0.000 |
| 49 | 6 | sleep-repeat | 309 | 18 | 18 | 0 | 53.019 | 0.000 | 15.625 |
| 50 | 6 | coap-rs | 309 | 18 | 0 | 0 | 3.693 | 0.000 | 0.000 |
| 51 | 6 | coaptic | 309 | 18 | 18 | 0 | 2.247 | 0.000 | 0.000 |
| 52 | 6 | aiocoap | 309 | 18 | 18 | 0 | 11.788 | 46.875 | 15.625 |
| 53 | 6 | libcoap | 309 | 18 | 18 | 0 | 2.737 | 0.000 | 0.000 |
| 54 | 6 | sleep | 309 | 18 | 18 | 0 | 51.919 | 0.000 | 15.625 |
| 55 | 6 | go-coap | 309 | 18 | 18 | 0 | 3.454 | 0.000 | 0.000 |
| 56 | 7 | sleep-repeat | 309 | 18 | 18 | 0 | 52.795 | 0.000 | 46.875 |
| 57 | 7 | coaptic | 309 | 18 | 18 | 0 | 2.428 | 0.000 | 0.000 |
| 58 | 7 | repeat | 309 | 18 | 18 | 0 | 2.447 | 0.000 | 0.000 |
| 59 | 7 | libcoap | 309 | 18 | 18 | 0 | 2.719 | 0.000 | 0.000 |
| 60 | 7 | coap-rs | 309 | 18 | 0 | 0 | 3.615 | 62.500 | 140.625 |
| 61 | 7 | go-coap | 309 | 18 | 18 | 0 | 3.238 | 0.000 | 0.000 |
| 62 | 7 | aiocoap | 309 | 18 | 18 | 0 | 10.381 | 0.000 | 0.000 |
| 63 | 7 | sleep | 309 | 18 | 18 | 0 | 51.994 | 15.625 | 15.625 |

## Recovery build timing repeat

Readiness vs 1 ms sleep at two slots. Worst group time per window was lower. Paired median change -96.02% (-96.53% to -95.16%). Maximum identical-mode difference 31.100 ms. No CPU rank.

Validation 7a02baf built Coaptic 472b188 for collection at c827021. Within this campaign all four Coaptic arms use one two-slot executable and the same schedule. The paired result describes the wait policy within that executable only. Readiness uses the Coaptic UDP wait helper. Linux and devices are outside this comparison. Each arm has eight windows. Compare the maximum delay over ten scheduled groups per window. The repeat bound is the largest absolute difference from an identical-mode control in either mode. A direction requires all eight signed differences to clear this bound on the same side of zero. All four Coaptic arms must complete every upload with correct signaling and no deadline miss.

| Round | Ready ms | Sleep ms | Ready repeat ms | Sleep repeat ms | Change ms | Change % | Repeat spread ms |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 0 | 1.833 | 52.861 | 2.172 | 52.126 | -51.028 | -96.53 | 0.736 |
| 1 | 2.123 | 52.729 | 1.925 | 53.231 | -50.606 | -95.97 | 0.502 |
| 2 | 1.958 | 52.447 | 2.648 | 83.546 | -50.489 | -96.27 | 31.100 |
| 3 | 1.943 | 53.040 | 2.482 | 53.292 | -51.098 | -96.34 | 0.540 |
| 4 | 2.546 | 52.615 | 1.836 | 52.828 | -50.068 | -95.16 | 0.710 |
| 5 | 2.392 | 53.049 | 3.014 | 52.913 | -50.657 | -95.49 | 0.622 |
| 6 | 2.093 | 52.320 | 2.141 | 52.711 | -50.227 | -96.00 | 0.391 |
| 7 | 2.102 | 52.990 | 2.330 | 52.423 | -50.889 | -96.03 | 0.567 |

## Recovered campaign

[Plan, build identities and wire data](block1-wait-reuse.json.gz) at c827021392c79d100e4c53f0ef55b5762e8a198f, Coaptic 472b188423d3aec5b510cfb6684d13092f706a49. Each arm represents 8 windows and 144 planned uploads. A pass requires 144 atomic uploads. A 4.08 response alone does not identify the reason for a refusal.

| Arm | Atomic verdict | Confirmed | Atomic | 4.xx/5.xx | M clear | Misses / 80 | p50 ms | p99 ms | Jitter ms | Confirmed/s | App B |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Coaptic ready · 2 slots | PASS | 144 | 144 | 0 | 0 | 0 | 1.738 | 2.546 | 0.808 | 14.397 | 35552 |
| libcoap 4.3.5 | PASS | 144 | 144 | 0 | 0 | 0 | 1.965 | 13.743 | 11.778 | 14.397 | — |
| Go 3.6.0 | PASS | 144 | 144 | 0 | 0 | 0 | 2.674 | 12.473 | 9.800 | 14.397 | — |
| Coaptic sleep · 2 slots | PASS | 144 | 144 | 0 | 0 | 0 | 51.350 | 53.049 | 1.699 | 14.397 | 35552 |
| aiocoap 0.4.16 | PASS | 144 | 144 | 0 | 0 | 0 | 9.418 | 17.113 | 7.694 | 14.397 | — |
| coap-rs 0.29.0 | FAIL | 144 | 0 | 0 | 2160 | 0 | 2.275 | 3.599 | 1.323 | 14.397 | — |
| Coaptic ready repeat · 2 slots | PASS | 144 | 144 | 0 | 0 | 0 | 1.796 | 3.014 | 1.218 | 14.396 | 35552 |
| Coaptic sleep repeat · 2 slots | PASS | 144 | 144 | 0 | 0 | 0 | 51.516 | 83.546 | 32.031 | 14.397 | 35552 |

| Arm | CPU role | µs per effect | CPU ms range | Zero ticks / 8 | Idle CPU ms | Active cycles |
|---|---|---:|---:|---:|---:|---:|
| Coaptic ready · 2 slots | server | 651.042 | 0.000–93.750 | 7 | 0.000 | 145780440 |
| Coaptic ready · 2 slots | driver | 976.562 | 0.000–140.625 | 7 | 0.000 | 379177520 |
| libcoap 4.3.5 | server | 325.521 | 0.000–46.875 | 7 | 0.000 | 208920480 |
| libcoap 4.3.5 | driver | 1085.069 | 0.000–140.625 | 6 | 0.000 | 408687140 |
| Go 3.6.0 | server | 868.056 | 0.000–93.750 | 6 | 0.000 | 472623120 |
| Go 3.6.0 | driver | 1085.069 | 0.000–125.000 | 6 | 15.625 | 484511560 |
| Coaptic sleep · 2 slots | server | 868.056 | 0.000–46.875 | 3 | 15.625 | 392875100 |
| Coaptic sleep · 2 slots | driver | 1519.097 | 0.000–78.125 | 3 | 15.625 | 557910760 |
| aiocoap 0.4.16 | server | 2929.688 | 0.000–156.250 | 4 | 0.000 | 2228011160 |
| aiocoap 0.4.16 | driver | 542.535 | 0.000–46.875 | 5 | 31.250 | 526543380 |
| coap-rs 0.29.0 | server | 542.535 | 0.000–78.125 | 7 | 0.000 | 281735560 |
| coap-rs 0.29.0 | driver | 651.042 | 0.000–93.750 | 7 | 15.625 | 392943440 |
| Coaptic ready repeat · 2 slots | server | 325.521 | 0.000–46.875 | 7 | 0.000 | 155989620 |
| Coaptic ready repeat · 2 slots | driver | 1193.576 | 0.000–156.250 | 6 | 0.000 | 394174920 |
| Coaptic sleep repeat · 2 slots | server | 542.535 | 0.000–31.250 | 5 | 31.250 | 407665780 |
| Coaptic sleep repeat · 2 slots | driver | 1085.069 | 0.000–46.875 | 2 | 0.000 | 583882000 |

| Window | Round | Arm | Requests | Confirmed | Atomic | Misses | Worst group ms | Server CPU ms | Driver CPU ms |
|---:|---:|---|---:|---:|---:|---:|---:|---:|---:|
| 0 | 0 | coaptic | 309 | 18 | 18 | 0 | 1.833 | 93.750 | 140.625 |
| 1 | 0 | libcoap | 309 | 18 | 18 | 0 | 2.428 | 46.875 | 140.625 |
| 2 | 0 | sleep-repeat | 309 | 18 | 18 | 0 | 52.126 | 0.000 | 15.625 |
| 3 | 0 | go-coap | 309 | 18 | 18 | 0 | 3.352 | 93.750 | 125.000 |
| 4 | 0 | repeat | 309 | 18 | 18 | 0 | 2.172 | 0.000 | 15.625 |
| 5 | 0 | sleep | 309 | 18 | 18 | 0 | 52.861 | 15.625 | 0.000 |
| 6 | 0 | coap-rs | 309 | 18 | 0 | 0 | 2.507 | 0.000 | 0.000 |
| 7 | 0 | aiocoap | 309 | 18 | 18 | 0 | 17.113 | 156.250 | 15.625 |
| 8 | 1 | libcoap | 309 | 18 | 18 | 0 | 3.335 | 0.000 | 0.000 |
| 9 | 1 | go-coap | 309 | 18 | 18 | 0 | 12.473 | 0.000 | 0.000 |
| 10 | 1 | coaptic | 309 | 18 | 18 | 0 | 2.123 | 0.000 | 0.000 |
| 11 | 1 | sleep | 309 | 18 | 18 | 0 | 52.729 | 0.000 | 78.125 |
| 12 | 1 | sleep-repeat | 309 | 18 | 18 | 0 | 53.231 | 0.000 | 46.875 |
| 13 | 1 | aiocoap | 309 | 18 | 18 | 0 | 10.247 | 0.000 | 0.000 |
| 14 | 1 | repeat | 309 | 18 | 18 | 0 | 1.925 | 0.000 | 0.000 |
| 15 | 1 | coap-rs | 309 | 18 | 0 | 0 | 2.339 | 78.125 | 93.750 |
| 16 | 2 | go-coap | 309 | 18 | 18 | 0 | 3.361 | 0.000 | 0.000 |
| 17 | 2 | sleep | 309 | 18 | 18 | 0 | 52.447 | 0.000 | 0.000 |
| 18 | 2 | libcoap | 309 | 18 | 18 | 0 | 13.743 | 0.000 | 0.000 |
| 19 | 2 | aiocoap | 309 | 18 | 18 | 0 | 13.265 | 31.250 | 15.625 |
| 20 | 2 | coaptic | 309 | 18 | 18 | 0 | 1.958 | 0.000 | 0.000 |
| 21 | 2 | coap-rs | 309 | 18 | 0 | 0 | 2.720 | 0.000 | 0.000 |
| 22 | 2 | sleep-repeat | 309 | 18 | 18 | 0 | 83.546 | 15.625 | 15.625 |
| 23 | 2 | repeat | 309 | 18 | 18 | 0 | 2.648 | 0.000 | 0.000 |
| 24 | 3 | sleep | 309 | 18 | 18 | 0 | 53.040 | 46.875 | 46.875 |
| 25 | 3 | aiocoap | 309 | 18 | 18 | 0 | 9.776 | 0.000 | 0.000 |
| 26 | 3 | go-coap | 309 | 18 | 18 | 0 | 4.046 | 0.000 | 0.000 |
| 27 | 3 | coap-rs | 309 | 18 | 0 | 0 | 2.920 | 0.000 | 0.000 |
| 28 | 3 | libcoap | 309 | 18 | 18 | 0 | 2.488 | 0.000 | 0.000 |
| 29 | 3 | repeat | 309 | 18 | 18 | 0 | 2.482 | 0.000 | 0.000 |
| 30 | 3 | coaptic | 309 | 18 | 18 | 0 | 1.943 | 0.000 | 0.000 |
| 31 | 3 | sleep-repeat | 309 | 18 | 18 | 0 | 53.292 | 0.000 | 15.625 |
| 32 | 4 | aiocoap | 309 | 18 | 18 | 0 | 11.718 | 0.000 | 0.000 |
| 33 | 4 | coap-rs | 309 | 18 | 0 | 0 | 2.405 | 0.000 | 0.000 |
| 34 | 4 | sleep | 309 | 18 | 18 | 0 | 52.615 | 31.250 | 0.000 |
| 35 | 4 | repeat | 309 | 18 | 18 | 0 | 1.836 | 0.000 | 0.000 |
| 36 | 4 | go-coap | 309 | 18 | 18 | 0 | 2.706 | 0.000 | 0.000 |
| 37 | 4 | sleep-repeat | 309 | 18 | 18 | 0 | 52.828 | 31.250 | 31.250 |
| 38 | 4 | libcoap | 309 | 18 | 18 | 0 | 2.659 | 0.000 | 0.000 |
| 39 | 4 | coaptic | 309 | 18 | 18 | 0 | 2.546 | 0.000 | 0.000 |
| 40 | 5 | coap-rs | 309 | 18 | 0 | 0 | 2.889 | 0.000 | 0.000 |
| 41 | 5 | repeat | 309 | 18 | 18 | 0 | 3.014 | 46.875 | 156.250 |
| 42 | 5 | aiocoap | 309 | 18 | 18 | 0 | 15.800 | 125.000 | 0.000 |
| 43 | 5 | sleep-repeat | 309 | 18 | 18 | 0 | 52.913 | 31.250 | 0.000 |
| 44 | 5 | sleep | 309 | 18 | 18 | 0 | 53.049 | 15.625 | 15.625 |
| 45 | 5 | coaptic | 309 | 18 | 18 | 0 | 2.392 | 0.000 | 0.000 |
| 46 | 5 | go-coap | 309 | 18 | 18 | 0 | 2.824 | 0.000 | 0.000 |
| 47 | 5 | libcoap | 309 | 18 | 18 | 0 | 2.773 | 0.000 | 0.000 |
| 48 | 6 | repeat | 309 | 18 | 18 | 0 | 2.141 | 0.000 | 0.000 |
| 49 | 6 | sleep-repeat | 309 | 18 | 18 | 0 | 52.711 | 0.000 | 31.250 |
| 50 | 6 | coap-rs | 309 | 18 | 0 | 0 | 3.599 | 0.000 | 0.000 |
| 51 | 6 | coaptic | 309 | 18 | 18 | 0 | 2.093 | 0.000 | 0.000 |
| 52 | 6 | aiocoap | 309 | 18 | 18 | 0 | 9.074 | 0.000 | 0.000 |
| 53 | 6 | libcoap | 309 | 18 | 18 | 0 | 2.523 | 0.000 | 15.625 |
| 54 | 6 | sleep | 309 | 18 | 18 | 0 | 52.320 | 0.000 | 15.625 |
| 55 | 6 | go-coap | 309 | 18 | 18 | 0 | 2.696 | 0.000 | 0.000 |
| 56 | 7 | sleep-repeat | 309 | 18 | 18 | 0 | 52.423 | 0.000 | 0.000 |
| 57 | 7 | coaptic | 309 | 18 | 18 | 0 | 2.102 | 0.000 | 0.000 |
| 58 | 7 | repeat | 309 | 18 | 18 | 0 | 2.330 | 0.000 | 0.000 |
| 59 | 7 | libcoap | 309 | 18 | 18 | 0 | 2.674 | 0.000 | 0.000 |
| 60 | 7 | coap-rs | 309 | 18 | 0 | 0 | 2.768 | 0.000 | 0.000 |
| 61 | 7 | go-coap | 309 | 18 | 18 | 0 | 3.037 | 31.250 | 31.250 |
| 62 | 7 | aiocoap | 309 | 18 | 18 | 0 | 11.110 | 109.375 | 46.875 |
| 63 | 7 | sleep | 309 | 18 | 18 | 0 | 52.990 | 15.625 | 62.500 |

## Storage refusal and reuse

[Raw comparison](block1-return.json.gz) at validation 451e3bebd56b354d402a124139eef192ec31388d. Old Coaptic 801e306e0c4ba5284e9d20ea8aabd92db6838a23. New Coaptic 61683afd2e171b957d1a195318e07c648a43079c.

Control and candidate use identical capacities per mode. A 4.13 without a Block1 hint is the selected response to exhausted atomic storage. It is a permitted policy. Both one-slot versions fail the two-upload service. The return check starts a fresh operation on the competing sender port after release. Shared data gives only aggregate effect counts.

Two windows of 18 attempted uploads per arm. Reuse and overflow are separate. The refusal counts include both fresh return trials. Reuse requires the expected aggregate effect counts in both orders. A refusal policy grade applies only when the competing request is refused. Overflow requires a final 4.13 without an M=1 signal or an application effect on a 4,160-byte request. An optional Block1 response must match the requested block exactly. No CPU or timing claim.

| Arm | Atomic service | Confirmed | Atomic | Refusal | Code | Refused | Echoed | Port reuse | Overflow |
|---|---|---:|---:|---|---|---:|---:|---|---|
| Old Coaptic · 1 slot | FAIL | 20/36 | 20/36 | FAIL | 4.08 | 18 | 18 | PASS | PASS |
| New Coaptic · 2 slots | PASS | 36/36 | 36/36 | NOT APPLICABLE | — | 0 | 0 | PASS | — |
| libcoap 4.3.5 | PASS | 36/36 | 36/36 | NOT APPLICABLE | — | 0 | 0 | PASS | — |
| Go 3.6.0 | PASS | 36/36 | 36/36 | NOT APPLICABLE | — | 0 | 0 | PASS | — |
| Old Coaptic · 2 slots | PASS | 36/36 | 36/36 | NOT APPLICABLE | — | 0 | 0 | PASS | — |
| New Coaptic · 1 slot | FAIL | 20/36 | 20/36 | PASS | 4.13 | 18 | 0 | PASS | PASS |
| aiocoap 0.4.16 | PASS | 36/36 | 36/36 | NOT APPLICABLE | — | 0 | 0 | PASS | — |
| coap-rs 0.29.0 | FAIL | 36/36 | 0/36 | NOT APPLICABLE | — | 0 | 0 | PASS | — |

The old overflow reply echoed NUM 64, M=0, SZX 2. The new one omitted that option.

## Fixed byte limit and reuse

[Raw comparison](block1-size1.json.gz) at validation a790b3e4f5488c06f5ce1a922d555c96ef4c8879. Old Coaptic 61683afd2e171b957d1a195318e07c648a43079c. New Coaptic 802ad69b4cec055a34b4c960735f91ce8eedc051.

Control and candidate use identical capacities per mode. A 4.13 without a Block1 hint is the selected response to exhausted atomic storage. It is a permitted policy. Both one-slot versions fail the two-upload service. The return check starts a fresh operation on the competing sender port after release. Shared data gives only aggregate effect counts.

Two windows of 18 attempted uploads per arm. Reuse and overflow are separate. The refusal counts include both fresh return trials. Reuse requires the expected aggregate effect counts in both orders. A refusal policy grade applies only when the competing request is refused. Overflow requires a final 4.13 without an M=1 signal or an application effect on a 4,160-byte request. An optional Block1 response must match the requested block exactly. No CPU or timing claim.

| Arm | Atomic service | Confirmed | Atomic | Refusal | Code | Refused | Echoed | Port reuse | Overflow |
|---|---|---:|---:|---|---|---:|---:|---|---|
| Old Coaptic · 1 slot | FAIL | 20/36 | 20/36 | PASS | 4.13 | 18 | 0 | PASS | PASS |
| New Coaptic · 2 slots | PASS | 36/36 | 36/36 | NOT APPLICABLE | — | 0 | 0 | PASS | — |
| libcoap 4.3.5 | PASS | 36/36 | 36/36 | NOT APPLICABLE | — | 0 | 0 | PASS | — |
| Go 3.6.0 | PASS | 36/36 | 36/36 | NOT APPLICABLE | — | 0 | 0 | PASS | — |
| Old Coaptic · 2 slots | PASS | 36/36 | 36/36 | NOT APPLICABLE | — | 0 | 0 | PASS | — |
| New Coaptic · 1 slot | FAIL | 20/36 | 20/36 | PASS | 4.13 | 18 | 0 | PASS | PASS |
| aiocoap 0.4.16 | PASS | 36/36 | 36/36 | NOT APPLICABLE | — | 0 | 0 | PASS | — |
| coap-rs 0.29.0 | FAIL | 36/36 | 0/36 | NOT APPLICABLE | — | 0 | 0 | PASS | — |

RFC 7252 sections 5.9.2.9 and 5.10.9. Conditional SHOULD when a maximum is available. Only the two one-slot Coaptic instances in the fixed byte control declare this limit. No Size1 requirement on competing senders or unknown peer limits.

Size1 here is the maximum reassembly capacity. The synthetic application only stores its exact 1024-byte fixture. It can reject smaller or different data.

Immediately after the rejection and counter read, require a new 1 KiB operation from the other port to finish in the same one-slot process. Require 15 valid atomic Continue replies, one receipt, then one increment. Separate local recovery target. No timeout or automatic retry credit.

No upper bound on a successful restart was set in this first run.

| Coaptic build | Expected bytes | Size1 bytes | Limit verdict | Next sender | Last response | Final count | From refusal ms | From counter ms | Raw trial |
|---|---:|---:|---|---|---|---:|---:|---:|---:|
| 61683afd2e171b957d1a195318e07c648a43079c | 4096 | Absent | FAIL | FAIL | 4.13 | 0 | 1.5717 | 0.0284 | 24 |
| 802ad69b4cec055a34b4c960735f91ce8eedc051 | 4096 | 4096 | PASS | FAIL | 4.13 | 0 | 1.5622 | 0.0270 | 25 |

## Recovery after overflow

[Raw comparison](block1-reuse.json.gz) at validation e775493eb4b35f5fa70ea55cafbfe7fb3bc216ea. Old Coaptic 802ad69b4cec055a34b4c960735f91ce8eedc051. New Coaptic 472b188423d3aec5b510cfb6684d13092f706a49.

Control and candidate use identical capacities per mode. A 4.13 without a Block1 hint is the selected response to exhausted atomic storage. It is a permitted policy. Both one-slot versions fail the two-upload service. The return check starts a fresh operation on the competing sender port after release. Shared data gives only aggregate effect counts.

Two windows of 18 attempted uploads per arm. Reuse and overflow are separate. The refusal counts include both fresh return trials. Reuse requires the expected aggregate effect counts in both orders. A refusal policy grade applies only when the competing request is refused. Overflow requires a final 4.13 without an M=1 signal or an application effect on a 4,160-byte request. An optional Block1 response must match the requested block exactly. No CPU or timing claim.

| Arm | Atomic service | Confirmed | Atomic | Refusal | Code | Refused | Echoed | Port reuse | Overflow |
|---|---|---:|---:|---|---|---:|---:|---|---|
| Old Coaptic · 1 slot | FAIL | 20/36 | 20/36 | PASS | 4.13 | 18 | 0 | PASS | PASS |
| New Coaptic · 2 slots | PASS | 36/36 | 36/36 | NOT APPLICABLE | — | 0 | 0 | PASS | — |
| libcoap 4.3.5 | PASS | 36/36 | 36/36 | NOT APPLICABLE | — | 0 | 0 | PASS | — |
| Go 3.6.0 | PASS | 36/36 | 36/36 | NOT APPLICABLE | — | 0 | 0 | PASS | — |
| Old Coaptic · 2 slots | PASS | 36/36 | 36/36 | NOT APPLICABLE | — | 0 | 0 | PASS | — |
| New Coaptic · 1 slot | FAIL | 20/36 | 20/36 | PASS | 4.13 | 18 | 0 | PASS | PASS |
| aiocoap 0.4.16 | PASS | 36/36 | 36/36 | NOT APPLICABLE | — | 0 | 0 | PASS | — |
| coap-rs 0.29.0 | FAIL | 36/36 | 0/36 | NOT APPLICABLE | — | 0 | 0 | PASS | — |

RFC 7252 sections 5.9.2.9 and 5.10.9. Conditional SHOULD when a maximum is available. Only the two one-slot Coaptic instances in the fixed byte control declare this limit. No Size1 requirement on competing senders or unknown peer limits.

Size1 here is the maximum reassembly capacity. The synthetic application only stores its exact 1024-byte fixture. It can reject smaller or different data.

Immediately after the rejection and counter read, require a new 1 KiB operation from the other port to finish in the same one-slot process. Require 15 valid atomic Continue replies, one receipt, then one increment. Separate local recovery target. No timeout or automatic retry credit.

Time from receiving the fixed-size refusal through sending the fresh NUM 0 must be at most 500 ms, including the intervening counter read. A later success is partial.

| Coaptic build | Expected bytes | Size1 bytes | Limit verdict | Next sender | Last response | Final count | From refusal ms | From counter ms | Raw trial |
|---|---:|---:|---|---|---|---:|---:|---:|---:|
| 802ad69b4cec055a34b4c960735f91ce8eedc051 | 4096 | 4096 | PASS | FAIL | 4.13 | 0 | 1.3250 | 0.0269 | 24 |
| 472b188423d3aec5b510cfb6684d13092f706a49 | 4096 | 4096 | PASS | PASS | stored | 1 | 1.5521 | 0.0234 | 25 |

## Candidate Engine and fixed-storage checks

[Named test outcomes](block1-core-472b188.txt) for 472b188423d3aec5b510cfb6684d13092f706a49. Rust test functions only. 6LoWPAN and Engine DTLS remain skipped. The earlier network App directions keep their original revisions.

- block_sweep passed 12 tests.
- plugtest passed 8 tests.
- std_fixed_storage passed 2 tests.

`cargo +1.99.0 test --offline --locked --test plugtest --test block_sweep -- --test-threads=1`
`cargo +1.99.0 test --offline --locked --features std --test std_fixed_storage -- --test-threads=1`

## CPU accounting control

Validation eff59417a2496f94f11d7e1f8962be9fb044b0bf. Coaptic 472b188423d3aec5b510cfb6684d13092f706a49 and libcoap 4.3.5. [Raw windows](block1-phase.json.gz). Duration 64.278 seconds.

Does spreading eight paired releases over one observed 15.625 ms accounting increment reduce zero CPU readings on identical servers? One of each phase and server in the pilot. Four balanced rounds per server in the calibration, alternating the leading server. Each configuration has an identical repeat. Same two single releases and 1.25 s observation interval.

Deadlines remain 125 ms from each intended release. Report dispatch slip, scheduled group jitter and all misses. Record idle and active process CPU and cycles separately for driver and server. No subtraction or conversion. Require 309 exchanges, 18 confirmed atomic effects, no late groups and all 8 paired dispatches within half a phase bin of the target in every window for a controlled observation. Compare zero counts per process. Declare fewer zeros only with a strict reduction on both primary and repeat sets. Report all differences, even if unresolved.

Diagnostic only. Short sample. No claim about the clock mechanism. Require 20 ticks per window on each process even to consider CPU resolution. Service guarantees and retention differ. No cross-library rank.

Release offsets in nanoseconds for the spread schedule are 0, 976562, 2929687, 4882812, 6835937, 8789062, 10742187, 12695312, 14648437, 0. The fixed offsets are zero. Offsets are relative to each window. No alignment with the OS accounting clock was measured. Slip uses both timestamps immediately before sendto. These are not wire times. A single dispatch outside the tolerance blocks a controlled result for the experiment. The driver is the reference sender. Its work, timing and effects refer to the same uploads as the server row.

| Server | Process | Schedule | Zeros primary + repeat | ≥20 ticks / 8 | Raw CPU ms | Idle CPU ms | Raw µs / effect | Dispatch outside / 64 | Atomic / 144 | p99 ms | Jitter ms |
|---|---|---|---|---|---|---|---|---|---|---|---|
| Coaptic ready | server | fixed | 3 + 4 | 0 | 62.500 | 0.000 | 434.028 | 1 | 144 | 4.848 | 2.687 |
| Coaptic ready | server | spread | 0 + 3 | 0 | 78.125 | 0.000 | 542.535 | 1 | 144 | 9.955 | 7.632 |
| Coaptic ready | driver | fixed | 3 + 3 | 0 | 93.750 | 0.000 | 651.042 | 1 | 144 | 4.848 | 2.687 |
| Coaptic ready | driver | spread | 1 + 1 | 0 | 125.000 | 0.000 | 868.056 | 1 | 144 | 9.955 | 7.632 |
| libcoap 4.3.5 | server | fixed | 4 + 3 | 0 | 31.250 | 0.000 | 217.014 | 0 | 144 | 4.103 | 1.888 |
| libcoap 4.3.5 | server | spread | 2 + 3 | 0 | 62.500 | 0.000 | 434.028 | 0 | 144 | 4.242 | 2.069 |
| libcoap 4.3.5 | driver | fixed | 4 + 3 | 0 | 93.750 | 0.000 | 651.042 | 0 | 144 | 4.103 | 1.888 |
| libcoap 4.3.5 | driver | spread | 1 + 0 | 0 | 140.625 | 15.625 | 976.562 | 0 | 144 | 4.242 | 2.069 |

Spread minus fixed zero counts, primary and repeat windows separately.

- Coaptic ready server -3 and -1. Unresolved dispatch or workload.
- Coaptic ready driver -2 and -2. Unresolved dispatch or workload.
- libcoap 4.3.5 server -2 and +0. Unresolved dispatch or workload.
- libcoap 4.3.5 driver -3 and -3. Unresolved dispatch or workload.

### Individual calibration windows

| Index | Server | Schedule | Round | Copy | Atomic | Late | Max paired slip ms | p99 ms | Server ticks | Driver ticks | Server cycles | Driver cycles |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| [0](block1-phase.json.gz#/windows/0) | Coaptic ready | fixed | 0 | 1 | 18 | 0 | 0.6319 | 2.2349 | 0 | 0 | 17665040 | 48083480 |
| [1](block1-phase.json.gz#/windows/1) | Coaptic ready | spread | 0 | 1 | 18 | 0 | 0.8162 | 2.3719 | 1 | 1 | 19551700 | 49990540 |
| [2](block1-phase.json.gz#/windows/2) | Coaptic ready | spread | 0 | 2 | 18 | 0 | 0.5739 | 2.1805 | 0 | 0 | 20413600 | 50910240 |
| [3](block1-phase.json.gz#/windows/3) | Coaptic ready | fixed | 0 | 2 | 18 | 0 | 0.5263 | 2.6365 | 0 | 1 | 20867500 | 51235280 |
| [4](block1-phase.json.gz#/windows/4) | libcoap 4.3.5 | fixed | 0 | 1 | 18 | 0 | 0.7729 | 2.7905 | 0 | 0 | 30783600 | 57091100 |
| [5](block1-phase.json.gz#/windows/5) | libcoap 4.3.5 | spread | 0 | 1 | 18 | 0 | 0.5978 | 2.5758 | 2 | 2 | 25484020 | 50219360 |
| [6](block1-phase.json.gz#/windows/6) | libcoap 4.3.5 | spread | 0 | 2 | 18 | 0 | 0.6036 | 2.4920 | 1 | 2 | 24963820 | 50275800 |
| [7](block1-phase.json.gz#/windows/7) | libcoap 4.3.5 | fixed | 0 | 2 | 18 | 0 | 0.5836 | 2.6765 | 0 | 0 | 23603480 | 51567460 |
| [8](block1-phase.json.gz#/windows/8) | libcoap 4.3.5 | spread | 1 | 1 | 18 | 0 | 0.7744 | 2.6691 | 0 | 1 | 24544600 | 50257440 |
| [9](block1-phase.json.gz#/windows/9) | libcoap 4.3.5 | fixed | 1 | 2 | 18 | 0 | 0.5836 | 2.9329 | 0 | 0 | 24776820 | 49809320 |
| [10](block1-phase.json.gz#/windows/10) | libcoap 4.3.5 | fixed | 1 | 1 | 18 | 0 | 0.4759 | 2.5896 | 0 | 0 | 26367000 | 48987540 |
| [11](block1-phase.json.gz#/windows/11) | libcoap 4.3.5 | spread | 1 | 2 | 18 | 0 | 0.5645 | 2.6465 | 0 | 1 | 26289820 | 50544740 |
| [12](block1-phase.json.gz#/windows/12) | Coaptic ready | spread | 1 | 1 | 18 | 0 | 0.4810 | 2.3712 | 1 | 0 | 18571140 | 50443420 |
| [13](block1-phase.json.gz#/windows/13) | Coaptic ready | fixed | 1 | 2 | 18 | 0 | 0.5429 | 1.9418 | 0 | 0 | 17537540 | 48115100 |
| [14](block1-phase.json.gz#/windows/14) | Coaptic ready | fixed | 1 | 1 | 18 | 0 | 0.7065 | 2.7547 | 0 | 0 | 25928400 | 61948000 |
| [15](block1-phase.json.gz#/windows/15) | Coaptic ready | spread | 1 | 2 | 18 | 0 | 0.5916 | 3.4985 | 1 | 1 | 33145580 | 77921880 |
| [16](block1-phase.json.gz#/windows/16) | Coaptic ready | fixed | 2 | 2 | 18 | 0 | 1.6378 | 4.8481 | 0 | 0 | 33798720 | 79040480 |
| [17](block1-phase.json.gz#/windows/17) | Coaptic ready | spread | 2 | 2 | 18 | 0 | 0.7767 | 3.6526 | 0 | 2 | 29410000 | 78452620 |
| [18](block1-phase.json.gz#/windows/18) | Coaptic ready | spread | 2 | 1 | 18 | 0 | 2.8696 | 9.9550 | 1 | 2 | 30285160 | 80010160 |
| [19](block1-phase.json.gz#/windows/19) | Coaptic ready | fixed | 2 | 1 | 18 | 0 | 0.6294 | 3.6260 | 4 | 5 | 30967880 | 82820260 |
| [20](block1-phase.json.gz#/windows/20) | libcoap 4.3.5 | fixed | 2 | 2 | 18 | 0 | 0.5863 | 4.0682 | 0 | 0 | 37234420 | 78075900 |
| [21](block1-phase.json.gz#/windows/21) | libcoap 4.3.5 | spread | 2 | 2 | 18 | 0 | 0.7537 | 4.2418 | 0 | 1 | 41353520 | 82353440 |
| [22](block1-phase.json.gz#/windows/22) | libcoap 4.3.5 | spread | 2 | 1 | 18 | 0 | 0.6529 | 4.1211 | 0 | 1 | 39763340 | 82820260 |
| [23](block1-phase.json.gz#/windows/23) | libcoap 4.3.5 | fixed | 2 | 1 | 18 | 0 | 0.6196 | 4.1032 | 0 | 0 | 35414060 | 63033280 |
| [24](block1-phase.json.gz#/windows/24) | libcoap 4.3.5 | spread | 3 | 2 | 18 | 0 | 0.5853 | 2.8768 | 0 | 1 | 27627380 | 55513160 |
| [25](block1-phase.json.gz#/windows/25) | libcoap 4.3.5 | fixed | 3 | 1 | 18 | 0 | 0.8249 | 3.1054 | 0 | 0 | 33874880 | 63113520 |
| [26](block1-phase.json.gz#/windows/26) | libcoap 4.3.5 | fixed | 3 | 2 | 18 | 0 | 0.5350 | 3.6868 | 2 | 6 | 33530460 | 67250640 |
| [27](block1-phase.json.gz#/windows/27) | libcoap 4.3.5 | spread | 3 | 1 | 18 | 0 | 0.7348 | 3.6480 | 1 | 0 | 33652180 | 66448920 |
| [28](block1-phase.json.gz#/windows/28) | Coaptic ready | spread | 3 | 2 | 18 | 0 | 0.5437 | 2.9741 | 0 | 1 | 26898420 | 62494380 |
| [29](block1-phase.json.gz#/windows/29) | Coaptic ready | fixed | 3 | 1 | 18 | 0 | 0.4745 | 3.3658 | 0 | 0 | 30467060 | 73758580 |
| [30](block1-phase.json.gz#/windows/30) | Coaptic ready | fixed | 3 | 2 | 18 | 0 | 0.6181 | 2.9988 | 0 | 0 | 26042300 | 60505720 |
| [31](block1-phase.json.gz#/windows/31) | Coaptic ready | spread | 3 | 1 | 18 | 0 | 0.8689 | 3.3713 | 1 | 1 | 26501980 | 72367300 |

## Three overlapping Block1 uploads

Validation d4c85fa1e853cf954808c24a17136451388a7e0f. Coaptic 472b188423d3aec5b510cfb6684d13092f706a49. [Full trace and memory samples](block1-hold.json.gz). Duration 3.566 seconds.

Selected two-upload service with atomic Block1. Third admission is an observation. No RFC requirement for a particular number of slots.

Unprotected IPv4 UDP loopback. Original five upload server images except for the verified Coaptic 472b188 two-slot readiness build. A fresh worker in each direction. One outstanding CON. Distinct sender ports and Request-Tags. A fourth port reads effects.

Take the first 15 blocks of three 1 KiB PUTs in turn, suspending each at 960 bytes. Count effects after every prefix. Then finish admitted operations in reverse and read the count after every final block. Reuse the third sender for a fresh PUT. Reverse server and sender order in the second round. Finish with 120 ms quiet.

Zero early effects. First two prefixes must continue. Third may continue or receive 4.13 or 5.03 without a Block1 option at block zero. Require a stored receipt and exactly one effect for each admitted operation and for the fresh third sender. Any M clear on Continue fails atomic service even if the counter advances.

Sample Windows server private and peak working-set bytes immediately after the initial counter, each prefix readback, all original final readbacks and the reuse readback. Report the readings separately. Do not add or subtract the overlapping measurements.

Three accepted prefixes give a lower bound. No inference about exact allocation, retention timeout, larger bodies, CPU rank or memory parity. Equal bodies and aggregate effects cannot prove attribution. Two orders only. Outside the original schedule.

Prefixes acknowledged counts full 15-block prefixes. A cleared M bit fails the selected atomic policy. No inference about retained bytes follows.

Server private KiB is shown at the initial counter, with two offers, with all three offers and after reuse. Peak working set is the final high-water mark.

| Server | Port order | Prefixes acknowledged | Confirmed | Refusals | M clear | Fresh write | Service | Private KiB | Peak KiB |
|---|---|---:|---:|---|---:|---|---|---|---:|
| [coaptic 472b188](block1-hold.json.gz#/windows/0) | [0, 1, 2] | 2 | 2 | 4.13 NUM 0 | 0 | yes | PASS | 804 / 804 / 804 / 804 | 4896 |
| [libcoap 4.3.5](block1-hold.json.gz#/windows/1) | [0, 1, 2] | 3 | 3 | none | 0 | yes | PASS | 896 / 900 / 912 / 912 | 5340 |
| [go-coap 3.6.0](block1-hold.json.gz#/windows/2) | [0, 1, 2] | 3 | 3 | none | 0 | yes | PASS | 45996 / 46448 / 46488 / 46568 | 8936 |
| [coap-rs 0.29.0](block1-hold.json.gz#/windows/3) | [0, 1, 2] | 3 | 3 | none | 60 | yes | FAIL | 944 / 944 / 892 / 892 | 5216 |
| [aiocoap 0.4.16](block1-hold.json.gz#/windows/4) | [0, 1, 2] | 3 | 3 | none | 0 | yes | PASS | 19248 / 20536 / 20536 / 20536 | 28660 |
| [aiocoap 0.4.16](block1-hold.json.gz#/windows/5) | [2, 1, 0] | 3 | 3 | none | 0 | yes | PASS | 19200 / 20228 / 20228 / 20228 | 28716 |
| [coap-rs 0.29.0](block1-hold.json.gz#/windows/6) | [2, 1, 0] | 3 | 3 | none | 60 | yes | FAIL | 932 / 932 / 936 / 948 | 5216 |
| [go-coap 3.6.0](block1-hold.json.gz#/windows/7) | [2, 1, 0] | 3 | 3 | none | 0 | yes | PASS | 46096 / 46244 / 46292 / 46380 | 8972 |
| [libcoap 4.3.5](block1-hold.json.gz#/windows/8) | [2, 1, 0] | 3 | 3 | none | 0 | yes | PASS | 904 / 920 / 920 / 920 | 5340 |
| [coaptic 472b188](block1-hold.json.gz#/windows/9) | [2, 1, 0] | 2 | 2 | 4.13 NUM 0 | 0 | yes | PASS | 804 / 804 / 804 / 804 | 4900 |

## Two and three upload service

Validation b71ef1156846069b613b08d213a873c46c1c6af9. Build 3e17f098254d5b2347572b302dfb1ec0a4af96ef. Coaptic 9b7fe6d1a7f095d54e0193eec460dae75a122636. [Wire trace, build and both memory counters](block1-depth.json.gz). Duration 4.532 seconds.

The only core change after 472b188 was PLAN.md. Both compiled library file hashes matched the verified release build. Separate worker for each row. Units for the bound App are bytes. The handler accepts only the exact 1 KiB body. The larger configured limit does not demonstrate a 4 KiB service. Server private KiB is sampled after the third offer. Final peak working set is in KiB.

Grade both two and three concurrent 1 KiB operations. Each requires strict atomic responses and successful reuse on the third socket. A permitted third refusal can pass two but fails the three-operation target.

Same unprotected IPv4 loopback driver and four original peers. One Coaptic example with two 4096 B slots, three 4096 B slots or three 1024 B slots. Readiness throughout.

Take the first 15 blocks of three 1 KiB PUTs in turn, suspending each at 960 bytes. Count effects after every prefix. Then finish admitted operations in reverse and read the count after every final block. Reuse the third sender for a fresh PUT. Reverse server and sender order in the second round. Finish with 120 ms quiet.

Zero early effects. First two prefixes must continue. Third may continue or receive 4.13 or 5.03 without a Block1 option at block zero. Require a stored receipt and exactly one effect for each admitted operation and for the fresh third sender. Any M clear on Continue fails atomic service even if the counter advances.

Sample Windows server private and peak working-set bytes immediately after the initial counter, each prefix readback, all original final readbacks and the reuse readback. Report the readings separately. Do not add or subtract the overlapping measurements.

The short treatment lowers a configured capacity. It is a separate service profile. Report inline bound App size including storage, separate from both process readings. Equal count of completed 1 KiB requests cannot establish equivalent retention limits, per-client attribution, platform costs, CPU or memory superiority.

| Server | Port order | Prefixes acknowledged | Confirmed | Fresh write | M clear | Two | Three | App B | Private KiB | Peak KiB |
|---|---|---:|---:|---|---:|---|---|---:|---:|---:|
| [Coaptic 2 x 4096 B](block1-depth.json.gz#/windows/0) | [0, 1, 2] | 2 | 2 | yes | 0 | PASS | FAIL | 35552 | 816 | 4948 |
| [libcoap 4.3.5](block1-depth.json.gz#/windows/1) | [0, 1, 2] | 3 | 3 | yes | 0 | PASS | PASS | — | 924 | 5356 |
| [Coaptic 3 x 4096 B](block1-depth.json.gz#/windows/2) | [0, 1, 2] | 3 | 3 | yes | 0 | PASS | PASS | 40344 | 824 | 4952 |
| [go-coap 3.6.0](block1-depth.json.gz#/windows/3) | [0, 1, 2] | 3 | 3 | yes | 0 | PASS | PASS | — | 46552 | 9032 |
| [Coaptic 3 x 1024 B](block1-depth.json.gz#/windows/4) | [0, 1, 2] | 3 | 3 | yes | 0 | PASS | PASS | 31128 | 824 | 4952 |
| [coap-rs 0.29.0](block1-depth.json.gz#/windows/5) | [0, 1, 2] | 3 | 3 | yes | 60 | FAIL | FAIL | — | 952 | 5216 |
| [aiocoap 0.4.16](block1-depth.json.gz#/windows/6) | [0, 1, 2] | 3 | 3 | yes | 0 | PASS | PASS | — | 20484 | 28704 |
| [aiocoap 0.4.16](block1-depth.json.gz#/windows/7) | [2, 1, 0] | 3 | 3 | yes | 0 | PASS | PASS | — | 20172 | 28564 |
| [coap-rs 0.29.0](block1-depth.json.gz#/windows/8) | [2, 1, 0] | 3 | 3 | yes | 60 | FAIL | FAIL | — | 880 | 5212 |
| [Coaptic 3 x 1024 B](block1-depth.json.gz#/windows/9) | [2, 1, 0] | 3 | 3 | yes | 0 | PASS | PASS | 31128 | 824 | 4956 |
| [go-coap 3.6.0](block1-depth.json.gz#/windows/10) | [2, 1, 0] | 3 | 3 | yes | 0 | PASS | PASS | — | 46480 | 8976 |
| [Coaptic 3 x 4096 B](block1-depth.json.gz#/windows/11) | [2, 1, 0] | 3 | 3 | yes | 0 | PASS | PASS | 40344 | 820 | 4948 |
| [libcoap 4.3.5](block1-depth.json.gz#/windows/12) | [2, 1, 0] | 3 | 3 | yes | 0 | PASS | PASS | — | 916 | 5344 |
| [Coaptic 2 x 4096 B](block1-depth.json.gz#/windows/13) | [2, 1, 0] | 2 | 2 | yes | 0 | PASS | FAIL | 35552 | 824 | 4952 |

## Longer Block1 CPU windows

Validation 9227c159ae4965c4f359ab329852061f20ab7576. Pilot 62e1c99a4fadf37d19cbd79773ddfd3a5495fb68. Coaptic 9b7fe6d1a7f095d54e0193eec460dae75a122636. [Pilot data](block1-pace-pilot.json.gz) and [all observations](block1-pace.json.gz).

Do longer paired windows clear the same 20-tick process CPU resolution floor?

Unprotected Windows UDP loopback. Same Coaptic three by 4096 B and libcoap 4.3.5 programs from the depth trial. Both passed the three-sender atomic test. Two active sockets for PUT, third for GET, one outstanding per socket. 1536 groups at 97 Hz, each two 1024 B PUTs with 64 B blocks. Fresh worker and one second idle observation per arm. No warm-up. Include initial counter in active cost.

Pilot one window per binary, then four balanced rotations including identical repeats. Fixed intended releases, no skipped work. Probe effects before and after each pair of final blocks. Count a pair only after the independent post-final counter. Measure p50, p99, jitter and deadline misses from the intended releases. Late at the next intended release. Also retain misses at the earlier 125 ms threshold.

Independent deterministic byte transcript, including the two observed permitted 2.04 forms. Strict M=1 Continue, counter follows 0,0,2,2,...,3072. Stop on any other wire result and preserve completed groups and failure evidence. Exact receipt form is a build control, not a general RFC mandate.

Report counts above 20 observed 15.625 ms increments on each endpoint. Require every active reading at or above that floor for resolution. Freeze one pilot per image. Only start full rotations after both pilots confirm all work. Measure absolute identical-process CPU variation per round. Report any late groups. No CPU qualification or speed rank regardless of direction.

Two selected servers, fixed load and new driver. The original short and long rates, work and observation intervals differ. The driver includes independent checking. No CPU subtraction, conversion from cycles, per-client effect attribution, retention parity or inference about other peers or protected traffic.

### Full observations by server

Eight windows per server including four repeats. Values are the median [minimum, maximum] of the window statistics. CPU direction is unresolved. No timing or product qualification follows.

| Server | Verified PUTs | Late groups | Worst ms | Scheduled p99 ms | Jitter ms | Server µs per PUT | Driver µs per PUT |
|---|---:|---:|---:|---|---|---|---|
| coaptic | 24576 | 0 / 12288 | 9.574 | 2.693 [1.943, 2.913] | 0.853 [0.545, 1.051] | 378.927 [213.623, 508.626] | 640.869 [417.074, 803.630] |
| libcoap | 24576 | 0 / 12288 | 9.085 | 2.951 [2.370, 3.131] | 0.927 [0.713, 1.357] | 384.013 [330.607, 600.179] | 666.300 [539.144, 879.924] |

### All windows

Each group requires two final receipts and an independent counter increase of two. Active times are user plus kernel CPU over the entire window. Scheduled times start at the intended release and finish at the counter verification. Jitter is p99 minus p50. The last column counts late groups at 125 ms. Separate pilot and main windows have distinct indices.

| Run | Arm | PUTs | PUT/s | CPU ms server / driver | µs per PUT server / driver | Scheduled p50 / p99 ms | Jitter ms | Worst ms | Late / 1536 | ≥125 ms |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| [pilot 0](block1-pace-pilot.json.gz#/windows/0) | three | 3072 | 193.997 | 1187.500 / 1875.000 | 386.556 / 610.352 | 1.865 / 2.498 | 0.633 | 2.707 | 0 | 0 |
| [pilot 1](block1-pace-pilot.json.gz#/windows/1) | libcoap | 3072 | 193.998 | 875.000 / 1453.125 | 284.831 / 473.022 | 1.497 / 2.415 | 0.918 | 3.268 | 0 | 0 |
| [full 0](block1-pace.json.gz#/windows/0) | three | 3072 | 193.997 | 656.250 / 1531.250 | 213.623 / 498.454 | 1.398 / 1.943 | 0.545 | 2.278 | 0 | 0 |
| [full 1](block1-pace.json.gz#/windows/1) | libcoap | 3072 | 193.997 | 1218.750 / 2109.375 | 396.729 / 686.646 | 1.919 / 2.909 | 0.990 | 9.085 | 0 | 0 |
| [full 2](block1-pace.json.gz#/windows/2) | libcoap-repeat | 3072 | 193.996 | 1031.250 / 1656.250 | 335.693 / 539.144 | 1.506 / 2.370 | 0.864 | 2.979 | 0 | 0 |
| [full 3](block1-pace.json.gz#/windows/3) | three-repeat | 3072 | 193.998 | 1281.250 / 2000.000 | 417.074 / 651.042 | 1.872 / 2.741 | 0.868 | 3.221 | 0 | 0 |
| [full 4](block1-pace.json.gz#/windows/4) | libcoap | 3072 | 193.999 | 1015.625 / 1984.375 | 330.607 / 645.955 | 1.606 / 2.833 | 1.227 | 3.994 | 0 | 0 |
| [full 5](block1-pace.json.gz#/windows/5) | three-repeat | 3072 | 193.999 | 1453.125 / 2156.250 | 473.022 / 701.904 | 2.068 / 2.906 | 0.837 | 9.574 | 0 | 0 |
| [full 6](block1-pace.json.gz#/windows/6) | three | 3072 | 193.999 | 1562.500 / 2359.375 | 508.626 / 768.026 | 2.200 / 2.891 | 0.690 | 8.179 | 0 | 0 |
| [full 7](block1-pace.json.gz#/windows/7) | libcoap-repeat | 3072 | 193.995 | 1687.500 / 2593.750 | 549.316 / 844.32 | 2.272 / 2.985 | 0.713 | 6.047 | 0 | 0 |
| [full 8](block1-pace.json.gz#/windows/8) | three-repeat | 3072 | 193.998 | 1203.125 / 2468.750 | 391.642 / 803.63 | 2.212 / 2.913 | 0.700 | 4.060 | 0 | 0 |
| [full 9](block1-pace.json.gz#/windows/9) | libcoap-repeat | 3072 | 193.995 | 1843.750 / 2703.125 | 600.179 / 879.924 | 2.306 / 3.050 | 0.744 | 4.482 | 0 | 0 |
| [full 10](block1-pace.json.gz#/windows/10) | libcoap | 3072 | 193.997 | 1125.000 / 1968.750 | 366.211 / 640.869 | 1.774 / 3.131 | 1.357 | 5.602 | 0 | 0 |
| [full 11](block1-pace.json.gz#/windows/11) | three | 3072 | 193.996 | 984.375 / 1281.250 | 320.435 / 417.074 | 1.513 / 2.462 | 0.949 | 3.006 | 0 | 0 |
| [full 12](block1-pace.json.gz#/windows/12) | libcoap-repeat | 3072 | 193.999 | 1140.625 / 1875.000 | 371.297 / 610.352 | 1.704 / 2.917 | 1.213 | 4.778 | 0 | 0 |
| [full 13](block1-pace.json.gz#/windows/13) | three | 3072 | 193.997 | 1062.500 / 1796.875 | 345.866 / 584.92 | 1.615 / 2.501 | 0.885 | 3.048 | 0 | 0 |
| [full 14](block1-pace.json.gz#/windows/14) | three-repeat | 3072 | 193.997 | 1125.000 / 1937.500 | 366.211 / 630.697 | 1.594 / 2.644 | 1.051 | 3.143 | 0 | 0 |
| [full 15](block1-pace.json.gz#/windows/15) | libcoap | 3072 | 193.995 | 1562.500 / 2640.625 | 508.626 / 859.578 | 2.273 / 3.121 | 0.848 | 6.605 | 0 | 0 |

### Repeat variability

Full rotations only. Positive differences mean more total CPU in the Coaptic window. The server and driver process costs both refer to the same work. The resolution threshold says nothing about separation from repeat noise.

| Process | Round | Primary delta ms | Primary delta % | Repeat delta ms | Coaptic repeat gap ms | C repeat gap ms |
|---|---:|---:|---:|---:|---:|---:|
| server | 0 | -562.500 | -46.154 | 250.000 | 625.000 | 187.500 |
| server | 1 | 546.875 | 53.846 | -234.375 | 109.375 | 671.875 |
| server | 2 | -140.625 | -12.5 | -640.625 | 218.750 | 718.750 |
| server | 3 | -500.000 | -32.0 | -15.625 | 62.500 | 421.875 |
| driver | 0 | -578.125 | -27.407 | 343.750 | 468.750 | 453.125 |
| driver | 1 | 375.000 | 18.898 | -437.500 | 203.125 | 609.375 |
| driver | 2 | -687.500 | -34.921 | -234.375 | 1187.500 | 734.375 |
| driver | 3 | -843.750 | -31.953 | 62.500 | 140.625 | 765.625 |

Server cleared the floor in 16/16 windows. Primary median delta -320.312 ms. Largest same-image difference 718.750 ms.

Driver cleared the floor in 16/16 windows. Primary median delta -632.812 ms. Largest same-image difference 1187.500 ms.

### Repeat sensitivity by process

Retrospective control on all 16 full windows. Pair Coaptic with libcoap twice per round, first the primary builds and then the same-image repeats. Show both signed differences per verified PUT. A sign change requires two nonzero differences with opposite signs. Compare each absolute difference with the largest same-image gap for that process and counter across all four rounds. Exact ties stay separate. CPU time and cycle counts use different units. No conversion, statistical significance, speed rank or new acceptance rule.

| Process | Per PUT | Primary vs repeat sign changes / 4 | Ties / 8 | Beyond repeat gap / 8 | Largest gap |
|---|---|---:|---:|---:|---:|
| server | ns | 2 | 0 | 0 | 233968.099 |
| server | cycles | 2 | 0 | 0 | 571235.638 |
| driver | ns | 3 | 0 | 0 | 386555.990 |
| driver | cycles | 2 | 0 | 0 | 949497.480 |

Window order in the last column is Coaptic, libcoap, Coaptic repeat, libcoap repeat.

| Process | Round | Unit / PUT | Primary | Repeat | Coaptic gap | libcoap gap | Windows |
|---|---:|---|---:|---:|---:|---:|---|
| server | 0 | ns | -183105.469 | 81380.208 | 203450.521 | 61035.156 | 0, 1, 3, 2 |
| server | 1 | ns | 178019.206 | -76293.945 | 35603.841 | 218709.310 | 6, 4, 5, 7 |
| server | 2 | ns | -45776.367 | -208536.784 | 71207.682 | 233968.099 | 11, 10, 8, 9 |
| server | 3 | ns | -162760.417 | -5086.263 | 20345.052 | 137329.102 | 13, 15, 14, 12 |
| server | 0 | cycles | -466572.526 | 271514.238 | 433101.009 | 304985.755 | 0, 1, 3, 2 |
| server | 1 | cycles | 318494.336 | -281602.454 | 168689.694 | 431407.096 | 6, 4, 5, 7 |
| server | 2 | cycles | -276496.589 | -117417.760 | 571235.638 | 412156.810 | 11, 10, 8, 9 |
| server | 3 | cycles | -553237.552 | -140744.727 | 13165.039 | 425657.865 | 13, 15, 14, 12 |
| driver | 0 | ns | -188191.732 | 111897.786 | 152587.891 | 147501.628 | 0, 1, 3, 2 |
| driver | 1 | ns | 122070.312 | -142415.365 | 66121.419 | 198364.258 | 6, 4, 5, 7 |
| driver | 2 | ns | -223795.573 | -76293.945 | 386555.990 | 239054.362 | 11, 10, 8, 9 |
| driver | 3 | ns | -274658.203 | 20345.052 | 45776.367 | 249226.888 | 13, 15, 14, 12 |
| driver | 0 | cycles | -634837.441 | 493062.975 | 594063.229 | 533837.188 | 0, 1, 3, 2 |
| driver | 1 | cycles | 689938.027 | -263382.240 | 272719.180 | 680601.087 | 6, 4, 5, 7 |
| driver | 2 | cycles | -367163.698 | -72573.288 | 949497.480 | 654907.070 | 11, 10, 8, 9 |
| driver | 3 | cycles | -861133.893 | -134161.211 | 3591.139 | 730563.822 | 13, 15, 14, 12 |

Server CPU time and cycles gave opposite signs in 0 of 8 pairings.

Driver CPU time and cycles gave opposite signs in 1 of 8 pairings.

## Current Block1 timing against stock C

Full windows only. The timing target requires both uploads and the counter check before the next scheduled release in every group. A late group stays late even if it clears the secondary 125 ms threshold. A start is late here only if the first send timestamp is already at or past the next release. All other misses include work by both processes and scheduling. Group zero includes the initial counter read. This split does not establish cause.

| Server | Timing target | Late groups | Already late at first send | Late afterward | Verified uploads |
|---|---|---:|---:|---:|---:|
| coaptic | PASS | 0 / 12288 | 0 | 0 | 24576 |
| libcoap | PASS | 0 / 12288 | 0 | 0 | 24576 |

Scheduled p99 in milliseconds. Signed columns subtract libcoap from Coaptic. Gaps are absolute differences between runs of the same binary. Window numbers identify Coaptic, libcoap and their respective repeats.

| Round | Primary | Repeat | Coaptic gap | libcoap gap | Windows |
|---|---:|---:|---:|---:|---|
| 0 | -0.0327 | -0.0474 | 0.0758 | 0.0612 | 0, 1, 3, 2 |
| 1 | -0.0475 | -0.3126 | 0.0761 | 0.1890 | 6, 4, 5, 7 |
| 2 | -0.1438 | -0.0228 | 0.0408 | 0.0802 | 11, 10, 8, 9 |
| 3 | -0.2296 | -0.1184 | 0.0575 | 0.0537 | 13, 15, 14, 12 |


## Windows and CPU at 18909fa

Validation 94497f36144498c9281d2a7926be0061707b8568. Pilot 94497f36144498c9281d2a7926be0061707b8568. Coaptic 18909fa73a92b9ee328a08359ddd6bb5708e8f4f. [Pilot data](block1-repeat-pilot.json.gz) and [all observations](block1-repeat.json.gz).

Does the smaller three-slot release meet the original 97 Hz workload against the same C peer, and how large is the spread between identical binaries?

Unprotected Windows UDP loopback. Coaptic 18909fa three by 4096 B from the window trial and original libcoap 4.3.5. Both passed the three-sender atomic test. Two active sockets for PUT, third for GET, one outstanding per socket. 1536 groups at 97 Hz, each two 1024 B PUTs with 64 B blocks. Fresh worker and one second idle observation per arm. No warm-up. Include initial counter in active cost.

Pilot one window per binary, then four balanced rotations including identical repeats. Fixed intended releases, no skipped work. Probe effects before and after each pair of final blocks. Count a pair only after the independent post-final counter. Measure p50, p99, jitter and deadline misses from the intended releases. Late at the next intended release. Also retain misses at the earlier 125 ms threshold.

Independent deterministic byte transcript, including the two observed permitted 2.04 forms. Strict M=1 Continue, counter follows 0,0,2,2,...,3072. Stop on any other wire result and preserve completed groups and failure evidence. Exact receipt form is a build control, not a general RFC mandate.

Report counts above 20 observed 15.625 ms increments on each endpoint. Require every active reading at or above that floor for resolution. Freeze one pilot per image. Only start full rotations after both pilots confirm all work. Measure absolute identical-process CPU variation per round. Report any late groups. No CPU qualification or speed rank regardless of direction. Keep every loss. Timing requires all scheduled pairs to finish before the next release in every full window. Show each round's CPU and p99 change against C, plus identical-image spread. A single miss fails that server's timing target. This diagnostic cannot qualify a profile.

Two selected servers, fixed load and new driver. The original short and long rates, work and observation intervals differ. The driver includes independent checking. No CPU subtraction, conversion from cycles, per-client effect attribution, retention parity or inference about other peers or protected traffic. The historical comparison is unpaired. No inference of causation from different collection times. No claims about native library clients.

### Full observations by server

Eight windows per server including four repeats. Values are the median [minimum, maximum] of the window statistics. CPU direction is unresolved. No timing or product qualification follows.

| Server | Verified PUTs | Late groups | Worst ms | Scheduled p99 ms | Jitter ms | Server µs per PUT | Driver µs per PUT |
|---|---:|---:|---:|---|---|---|---|
| coaptic | 24576 | 0 / 12288 | 4.428 | 2.406 [2.332, 2.465] | 0.694 [0.603, 0.738] | 419.617 [381.470, 462.850] | 666.300 [635.783, 747.681] |
| libcoap | 24576 | 0 / 12288 | 3.975 | 2.523 [2.437, 2.644] | 0.679 [0.631, 0.782] | 450.134 [371.297, 503.540] | 696.818 [656.128, 747.681] |

### All windows

Each group requires two final receipts and an independent counter increase of two. Active times are user plus kernel CPU over the entire window. Scheduled times start at the intended release and finish at the counter verification. Jitter is p99 minus p50. The last column counts late groups at 125 ms. Separate pilot and main windows have distinct indices.

| Run | Arm | PUTs | PUT/s | CPU ms server / driver | µs per PUT server / driver | Scheduled p50 / p99 ms | Jitter ms | Worst ms | Late / 1536 | ≥125 ms |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| [pilot 0](block1-repeat-pilot.json.gz#/windows/0) | three | 3072 | 194.0 | 1031.250 / 2093.750 | 335.693 / 681.559 | 1.803 / 2.561 | 0.757 | 3.495 | 0 | 0 |
| [pilot 1](block1-repeat-pilot.json.gz#/windows/1) | libcoap | 3072 | 193.994 | 1484.375 / 2250.000 | 483.195 / 732.422 | 1.881 / 2.657 | 0.776 | 3.443 | 0 | 0 |
| [full 0](block1-repeat.json.gz#/windows/0) | three | 3072 | 194.0 | 1171.875 / 2046.875 | 381.47 / 666.3 | 1.727 / 2.465 | 0.738 | 4.428 | 0 | 0 |
| [full 1](block1-repeat.json.gz#/windows/1) | libcoap | 3072 | 193.994 | 1375.000 / 2296.875 | 447.591 / 747.681 | 1.818 / 2.498 | 0.680 | 3.026 | 0 | 0 |
| [full 2](block1-repeat.json.gz#/windows/2) | libcoap-repeat | 3072 | 193.996 | 1328.125 / 2156.250 | 432.332 / 701.904 | 1.797 / 2.437 | 0.640 | 3.975 | 0 | 0 |
| [full 3](block1-repeat.json.gz#/windows/3) | three-repeat | 3072 | 193.996 | 1281.250 / 2046.875 | 417.074 / 666.3 | 1.704 / 2.389 | 0.685 | 3.384 | 0 | 0 |
| [full 4](block1-repeat.json.gz#/windows/4) | libcoap | 3072 | 193.997 | 1546.875 / 2062.500 | 503.54 / 671.387 | 1.802 / 2.455 | 0.653 | 3.335 | 0 | 0 |
| [full 5](block1-repeat.json.gz#/windows/5) | three-repeat | 3072 | 193.999 | 1171.875 / 2125.000 | 381.47 / 691.732 | 1.728 / 2.332 | 0.603 | 2.521 | 0 | 0 |
| [full 6](block1-repeat.json.gz#/windows/6) | three | 3072 | 193.998 | 1312.500 / 2078.125 | 427.246 / 676.473 | 1.713 / 2.408 | 0.694 | 3.627 | 0 | 0 |
| [full 7](block1-repeat.json.gz#/windows/7) | libcoap-repeat | 3072 | 193.997 | 1203.125 / 2015.625 | 391.642 / 656.128 | 1.863 / 2.644 | 0.782 | 3.394 | 0 | 0 |
| [full 8](block1-repeat.json.gz#/windows/8) | three-repeat | 3072 | 193.994 | 1171.875 / 2015.625 | 381.47 / 656.128 | 1.734 / 2.445 | 0.711 | 3.437 | 0 | 0 |
| [full 9](block1-repeat.json.gz#/windows/9) | libcoap-repeat | 3072 | 193.999 | 1140.625 / 2171.875 | 371.297 / 706.991 | 1.837 / 2.468 | 0.631 | 3.131 | 0 | 0 |
| [full 10](block1-repeat.json.gz#/windows/10) | libcoap | 3072 | 193.999 | 1390.625 / 2125.000 | 452.677 / 691.732 | 1.855 / 2.548 | 0.692 | 3.295 | 0 | 0 |
| [full 11](block1-repeat.json.gz#/windows/11) | three | 3072 | 193.996 | 1296.875 / 2296.875 | 422.16 / 747.681 | 1.711 / 2.404 | 0.693 | 3.531 | 0 | 0 |
| [full 12](block1-repeat.json.gz#/windows/12) | libcoap-repeat | 3072 | 193.994 | 1531.250 / 2093.750 | 498.454 / 681.559 | 1.886 / 2.563 | 0.678 | 3.402 | 0 | 0 |
| [full 13](block1-repeat.json.gz#/windows/13) | three | 3072 | 193.999 | 1421.875 / 1968.750 | 462.85 / 640.869 | 1.719 / 2.387 | 0.668 | 2.937 | 0 | 0 |
| [full 14](block1-repeat.json.gz#/windows/14) | three-repeat | 3072 | 193.998 | 1328.125 / 1953.125 | 432.332 / 635.783 | 1.745 / 2.445 | 0.700 | 2.960 | 0 | 0 |
| [full 15](block1-repeat.json.gz#/windows/15) | libcoap | 3072 | 193.998 | 1406.250 / 2250.000 | 457.764 / 732.422 | 1.862 / 2.617 | 0.755 | 3.330 | 0 | 0 |

### Repeat variability

Full rotations only. Positive differences mean more total CPU in the Coaptic window. The server and driver process costs both refer to the same work. The resolution threshold says nothing about separation from repeat noise.

| Process | Round | Primary delta ms | Primary delta % | Repeat delta ms | Coaptic repeat gap ms | C repeat gap ms |
|---|---:|---:|---:|---:|---:|---:|
| server | 0 | -203.125 | -14.773 | -46.875 | 109.375 | 46.875 |
| server | 1 | -234.375 | -15.152 | -31.250 | 140.625 | 343.750 |
| server | 2 | -93.750 | -6.742 | 31.250 | 125.000 | 250.000 |
| server | 3 | 15.625 | 1.111 | -203.125 | 93.750 | 125.000 |
| driver | 0 | -250.000 | -10.884 | -109.375 | 0.000 | 140.625 |
| driver | 1 | 15.625 | 0.758 | 109.375 | 46.875 | 46.875 |
| driver | 2 | 171.875 | 8.088 | -156.250 | 281.250 | 46.875 |
| driver | 3 | -281.250 | -12.5 | -140.625 | 15.625 | 156.250 |

Server cleared the floor in 16/16 windows. Primary median delta -148.438 ms. Largest same-image difference 343.750 ms.

Driver cleared the floor in 16/16 windows. Primary median delta -117.188 ms. Largest same-image difference 281.250 ms.

### Repeat sensitivity by process

Same-image control on all 16 full windows. Pair Coaptic with libcoap twice per round, first the primary builds and then the same-image repeats. Show both signed differences per verified PUT. A sign change requires two nonzero differences with opposite signs. Compare each absolute difference with the largest same-image gap for that process and counter across all four rounds. Exact ties stay separate. CPU time and cycle counts use different units. No conversion, statistical significance, speed rank or new acceptance rule.

| Process | Per PUT | Primary vs repeat sign changes / 4 | Ties / 8 | Beyond repeat gap / 8 | Largest gap |
|---|---|---:|---:|---:|---:|
| server | ns | 2 | 0 | 0 | 111897.786 |
| server | cycles | 0 | 0 | 8 | 80000.716 |
| driver | ns | 1 | 0 | 0 | 91552.734 |
| driver | cycles | 0 | 0 | 3 | 62413.021 |

Window order in the last column is Coaptic, libcoap, Coaptic repeat, libcoap repeat.

| Process | Round | Unit / PUT | Primary | Repeat | Coaptic gap | libcoap gap | Windows |
|---|---:|---|---:|---:|---:|---:|---|
| server | 0 | ns | -66121.419 | -15258.789 | 35603.841 | 15258.789 | 0, 1, 3, 2 |
| server | 1 | ns | -76293.945 | -10172.526 | 45776.367 | 111897.786 | 6, 4, 5, 7 |
| server | 2 | ns | -30517.578 | 10172.526 | 40690.104 | 81380.208 | 11, 10, 8, 9 |
| server | 3 | ns | 5086.263 | -66121.419 | 30517.578 | 40690.104 | 13, 15, 14, 12 |
| server | 0 | cycles | -194522.721 | -114548.125 | 31335.228 | 48639.368 | 0, 1, 3, 2 |
| server | 1 | cycles | -226063.587 | -86696.348 | 80000.716 | 59366.523 | 6, 4, 5, 7 |
| server | 2 | cycles | -112003.438 | -138965.814 | 14983.021 | 11979.355 | 11, 10, 8, 9 |
| server | 3 | cycles | -202569.609 | -189350.007 | 33466.758 | 20247.155 | 13, 15, 14, 12 |
| driver | 0 | ns | -81380.208 | -35603.841 | 0.000 | 45776.367 | 0, 1, 3, 2 |
| driver | 1 | ns | 5086.263 | 35603.841 | 15258.789 | 15258.789 | 6, 4, 5, 7 |
| driver | 2 | ns | 55948.893 | -50862.630 | 91552.734 | 15258.789 | 11, 10, 8, 9 |
| driver | 3 | ns | -91552.734 | -45776.367 | 5086.263 | 50862.630 | 13, 15, 14, 12 |
| driver | 0 | cycles | -48930.007 | -9397.591 | 29362.298 | 10170.117 | 0, 1, 3, 2 |
| driver | 1 | cycles | -85376.855 | -23241.302 | 62413.021 | 277.467 | 6, 4, 5, 7 |
| driver | 2 | cycles | -23710.573 | -72637.148 | 40039.870 | 8886.706 | 11, 10, 8, 9 |
| driver | 3 | cycles | -103830.599 | -59966.061 | 43067.884 | 796.654 | 13, 15, 14, 12 |

Server CPU time and cycles gave opposite signs in 2 of 8 pairings.

Driver CPU time and cycles gave opposite signs in 3 of 8 pairings.

## Simultaneous uploads across the five servers

Validation 9e9d615a00a10e6c4b75352cbe1bd048cbb0b2c8. Coaptic 18909fa73a92b9ee328a08359ddd6bb5708e8f4f. [Raw observations](block1-field.json.gz).

Two concurrent atomic uploads. Require M on every Continue, one verified receipt per final and an observed increase of two after each pair.

Unprotected Windows UDP loopback, Python verification driver with two senders and independent counter socket. Same three by 4096 B release and original four peers as the depth control. Separate process per window. No warm-up.

One pilot per image. Retain any failed pilot and exclude that arm from full timing. Five rotations of primary and reverse-order identical-image repeats. Each stack occupies every position once per half. Work does not skip late starts. 512 groups of two 1024 B PUTs in 64 B blocks at 97 groups/s. One initial GET plus two GETs per pair. Include the initial GET in active cost.

First 512 pairs of WIN-BLOCK1-PACE. Distinct tags 1..1024. Token equals MID. PUT IDs 1..16384. Counter IDs 49153..50177. Original i+53*floor(i/256) modulo 256.

Exact datagram, sender and counter verification at runtime. Replay raw process readings, timing, transcript digests and socket ownership against frozen controls.

Require 1024 verified PUTs and zero groups reaching the next scheduled release in each full window. Never award timing credit when strict atomic M fails. Compare server worker and verification driver separately. For descriptive CPU separation require all 20 readings from both servers to clear 20 increments, the same sign in all ten pairs and each gap larger than any same-image gap from either server. Check cycles separately. Never rank a failed workload. Report every gap, no qualification.

Aggregate effects. Distinct tags and identical payloads. No causal attribution, same-source change estimate, native client or capacity parity. Process snapshots include platform costs. The Python launcher is recorded separately. Shorter than WIN-BLOCK1-18909FA and independently collected. No cross-campaign pooling.

One fresh server per window. All totals exclude pilots. A group counts as late when its independent post-final count reaches the next release or later. Each window has 512 pairs. The ranges show the median, minimum and maximum of ten window statistics. Jitter is the difference between scheduled p99 and p50. Timed service requires valid atomic replies and no late groups.

| Server | Atomic | Timed service | Effects | M clear | Late / 5120 | Late by first stamp including previous pair | Scheduled p99 ms | Worst ms | Jitter ms | PUT/s |
|---|---|---|---:|---:|---:|---:|---|---:|---|---|
| coaptic 0.0.10 | PASS | PASS | 10240 | 0 | 0 | 0 | 2.592 [2.458, 2.779] | 3.454 | 0.692 [0.581, 0.808] | 193.988 [193.983, 193.993] |
| libcoap 4.3.5 | PASS | PASS | 10240 | 0 | 0 | 0 | 2.723 [2.635, 3.102] | 4.082 | 0.734 [0.647, 0.931] | 193.991 [193.982, 193.998] |
| go-coap 3.6.0 | PASS | FAIL | 10240 | 0 | 536 | 207 | 24.604 [10.810, 72.765] | 75.354 | 18.564 [3.994, 66.471] | 193.268 [191.642, 193.997] |
| coap-rs 0.29.0 | FAIL | FAIL | 10240 | 153600 | 0 | 0 | 3.174 [3.136, 3.263] | 4.127 | 0.808 [0.737, 0.891] | 193.990 [193.982, 193.999] |
| aiocoap 0.4.16 | PASS | FAIL | 10240 | 0 | 4865 | 4525 | 546.222 [56.262, 784.466] | 786.222 | 230.271 [44.968, 423.974] | 176.175 [169.404, 193.985] |

### Where the deadline was reached

Retrospective timing breakdown. Count each missed pair once from left to right. The preceding pair can finish at or beyond the current deadline. Next check the two timestamps just before the socket calls. If both are early, compare the interval from the first stamp through counter verification with that pair's scheduled slot. Deadlines use successive integer releases at 97 Hz. Equality counts as late. The longest streak resets each window and shows median [min, max]. These times include the driver and cannot assign blame or change a verdict.

| Server | Previous pair | First stamp | Second stamp | Both early, full slot or longer | Both early, shorter | Longest streak |
|---|---:|---:|---:|---:|---:|---|
| coaptic | 0 | 0 | 0 | 0 | 0 | 0 [0, 0] |
| libcoap | 0 | 0 | 0 | 0 | 0 | 0 [0, 0] |
| go-coap | 206 | 1 | 0 | 199 | 130 | 31 [3, 78] |
| coap-rs | 0 | 0 | 0 | 0 | 0 | 0 [0, 0] |
| aiocoap | 4525 | 0 | 1 | 169 | 170 | 511.5 [74, 512] |

### Dispatch and process memory

Send-to-counter includes both sockets and verification after the first send timestamp. It excludes earlier backlog. The scheduled deadline remains unchanged. Private change is the worker process at the end minus its reading before the initial GET. These observations cannot establish a leak or retained-body equivalence.

| Server | Send-to-counter p99 ms | Worker private change KiB |
|---|---|---|
| coaptic | 2.210 [2.099, 2.484] | 0.000 [0.000, 0.000] |
| libcoap | 2.310 [2.202, 2.659] | 180.000 [176.000, 288.000] |
| go-coap | 11.788 [10.373, 12.514] | 9754.000 [9244.000, 10504.000] |
| coap-rs | 2.789 [2.702, 2.889] | 178.000 [176.000, 204.000] |
| aiocoap | 25.149 [20.727, 28.468] | 73986.000 [73452.000, 74264.000] |

### Endpoint costs

The timing driver includes verification. All CPU figures include the counter probes. A measured zero is unresolved. Private bytes at end and peak working set overlap. The baseline capacity, memory and full qualification gates remain open.

| Server | Process | Windows at floor / 10 | CPU µs / PUT | Cycles / PUT | Private KiB | Peak working KiB |
|---|---|---:|---|---|---|---|
| coaptic | server | 10 | 396.729 [335.693, 442.505] | 1401327.266 [1343305.801, 1497527.012] | 824.000 [816.000, 832.000] | 4934.000 [4924.000, 4944.000] |
| coaptic | driver | 10 | 717.163 [686.646, 793.457] | 2494853.428 [2362424.922, 2587739.004] | 34998.000 [34148.000, 35708.000] | 65048.000 [65048.000, 65048.000] |
| libcoap | server | 10 | 480.652 [442.505, 564.575] | 1538987.090 [1495032.461, 1648763.594] | 908.000 [900.000, 1020.000] | 5336.000 [5328.000, 5440.000] |
| libcoap | driver | 10 | 747.681 [564.575, 793.457] | 2537296.650 [2488261.777, 2706243.281] | 34780.000 [34568.000, 35708.000] | 65048.000 [65048.000, 65048.000] |
| go-coap | server | 10 | 3250.122 [3112.793, 3356.934] | 10693463.682 [10191243.672, 11784222.363] | 55230.000 [54668.000, 56180.000] | 17050.000 [16732.000, 17324.000] |
| go-coap | driver | 10 | 831.604 [640.869, 976.562] | 3035558.682 [2754066.738, 3188818.496] | 35194.000 [34568.000, 35708.000] | 65048.000 [65048.000, 65048.000] |
| coap-rs | server | 10 | 694.275 [503.540, 747.681] | 2267960.371 [2170123.379, 2289048.672] | 1064.000 [1048.000, 1080.000] | 5256.000 [5248.000, 5260.000] |
| coap-rs | driver | 10 | 747.681 [686.646, 976.562] | 2621196.133 [2547797.637, 2692290.332] | 34942.000 [34176.000, 35708.000] | 65048.000 [65048.000, 65048.000] |
| aiocoap | server | 10 | 5310.059 [4623.413, 5538.940] | 18080044.199 [15812468.652, 18893053.926] | 93102.000 [92672.000, 93392.000] | 101304.000 [100816.000, 101760.000] |
| aiocoap | driver | 10 | 938.416 [656.128, 1007.080] | 3135650.000 [2947412.520, 3229193.164] | 35582.000 [34504.000, 35708.000] | 65048.000 [65048.000, 65048.000] |

### Paired observations

Each of the ten differences subtracts the named peer from Coaptic in the same rotation and half. The largest gap is the maximum absolute difference within a rotation between identical images of either implementation. Time is in ns per confirmed PUT. Cycles remain cycles. Losing and ineligible pairs stay visible.

| Peer | Server CPU comparison | Process | Counter | Median [min, max] | Lower / higher | Largest gap | Beyond gap / 10 |
|---|---|---|---|---|---|---:|---:|
| libcoap | UNRESOLVED | server | cpu_ns | -99182.129 [-137329.102, -15258.789] | 10 / 0 | 91552.734 | 5 |
| libcoap | UNRESOLVED | server | cycles | -152160.127 [-250116.152, -36829.902] | 10 / 0 | 139230.996 | 6 |
| libcoap | UNRESOLVED | driver | cpu_ns | -15258.789 [-106811.523, 137329.102] | 5 / 4 | 167846.680 | 0 |
| libcoap | UNRESOLVED | driver | cycles | -51089.980 [-181950.801, 59755.332] | 7 / 3 | 203740.352 | 0 |
| go-coap | INELIGIBLE | server | cpu_ns | -2861022.949 [-2975463.867, -2731323.242] | 10 / 0 | 198364.258 | 10 |
| go-coap | INELIGIBLE | server | cycles | -9337232.070 [-10372697.422, -8843778.516] | 10 / 0 | 1249187.559 | 10 |
| go-coap | INELIGIBLE | driver | cpu_ns | -129699.707 [-274658.203, 122070.312] | 7 / 3 | 198364.258 | 1 |
| go-coap | INELIGIBLE | driver | cycles | -536661.279 [-685961.621, -367582.168] | 10 / 0 | 156008.203 | 10 |
| coap-rs | INELIGIBLE | server | cpu_ns | -274658.203 [-381469.727, -106811.523] | 10 / 0 | 198364.258 | 7 |
| coap-rs | INELIGIBLE | server | cycles | -862690.732 [-945742.871, -680390.137] | 10 / 0 | 139230.996 | 10 |
| coap-rs | INELIGIBLE | driver | cpu_ns | -30517.578 [-213623.047, 45776.367] | 7 / 2 | 228881.836 | 0 |
| coap-rs | INELIGIBLE | driver | cycles | -145086.201 [-241084.238, 39941.367] | 9 / 1 | 117315.938 | 6 |
| aiocoap | INELIGIBLE | server | cpu_ns | -4936218.262 [-5126953.125, -4180908.203] | 10 / 0 | 396728.516 | 10 |
| aiocoap | INELIGIBLE | server | cycles | -16688079.385 [-17446256.641, -14322735.410] | 10 / 0 | 1143801.504 | 10 |
| aiocoap | INELIGIBLE | driver | cpu_ns | -175476.074 [-305175.781, 137329.102] | 9 / 1 | 167846.680 | 5 |
| aiocoap | INELIGIBLE | driver | cycles | -658385.264 [-730642.734, -421525.625] | 10 / 0 | 114178.574 | 10 |

### Every five-server window

Each evidence pointer indexes the uncompressed JSON. An idle reading spans the measured idle interval before the active window. The Python launcher is outside the worker cost. Its active and idle counters are retained separately.

| ID | Server | Round | Phase | Effects | Late | p50 / p99 ms | Server / driver µs per PUT | Server / driver idle ms | Launcher active ms |
|---|---|---:|---|---:|---:|---|---|---|---:|
| [0](block1-field.json.gz#/windows/0) | coaptic | -1 | pilot | 1024 | 0 | 1.858 / 2.636 | 320.435 / 732.422 | 0.000 / 0.000 | — |
| [1](block1-field.json.gz#/windows/1) | libcoap | -1 | pilot | 1024 | 0 | 1.958 / 2.780 | 396.729 / 656.128 | 0.000 / 0.000 | — |
| [2](block1-field.json.gz#/windows/2) | go-coap | -1 | pilot | 1024 | 134 | 7.083 / 38.332 | 3524.780 / 869.751 | 0.000 / 0.000 | — |
| [3](block1-field.json.gz#/windows/3) | coap-rs | -1 | pilot | 1024 | 0 | 2.527 / 3.372 | 793.457 / 839.233 | 0.000 / 15.625 | — |
| [4](block1-field.json.gz#/windows/4) | aiocoap | -1 | pilot | 1024 | 512 | 357.512 / 600.906 | 5554.199 / 900.269 | 0.000 / 0.000 | 0.000 |
| [5](block1-field.json.gz#/windows/5) | coaptic | 0 | primary | 1024 | 0 | 1.962 / 2.636 | 442.505 / 793.457 | 0.000 / 0.000 | — |
| [6](block1-field.json.gz#/windows/6) | libcoap | 0 | primary | 1024 | 0 | 1.933 / 2.635 | 503.540 / 732.422 | 0.000 / 0.000 | — |
| [7](block1-field.json.gz#/windows/7) | go-coap | 0 | primary | 1024 | 70 | 6.799 / 34.622 | 3234.863 / 778.198 | 0.000 / 15.625 | — |
| [8](block1-field.json.gz#/windows/8) | coap-rs | 0 | primary | 1024 | 0 | 2.399 / 3.151 | 717.163 / 762.939 | 0.000 / 0.000 | — |
| [9](block1-field.json.gz#/windows/9) | aiocoap | 0 | primary | 1024 | 511 | 70.613 / 176.936 | 5020.142 / 656.128 | 0.000 / 15.625 | 0.000 |
| [10](block1-field.json.gz#/windows/10) | aiocoap | 0 | repeat | 1024 | 313 | 11.294 / 56.262 | 4623.413 / 778.198 | 0.000 / 15.625 | 0.000 |
| [11](block1-field.json.gz#/windows/11) | coap-rs | 0 | repeat | 1024 | 0 | 2.340 / 3.153 | 656.128 / 686.646 | 0.000 / 0.000 | — |
| [12](block1-field.json.gz#/windows/12) | go-coap | 0 | repeat | 1024 | 46 | 6.425 / 35.048 | 3265.381 / 701.904 | 0.000 / 0.000 | — |
| [13](block1-field.json.gz#/windows/13) | libcoap | 0 | repeat | 1024 | 0 | 2.046 / 2.873 | 564.575 / 793.457 | 0.000 / 0.000 | — |
| [14](block1-field.json.gz#/windows/14) | coaptic | 0 | repeat | 1024 | 0 | 2.018 / 2.779 | 442.505 / 686.646 | 0.000 / 0.000 | — |
| [15](block1-field.json.gz#/windows/15) | libcoap | 1 | primary | 1024 | 0 | 1.991 / 2.758 | 457.764 / 747.681 | 0.000 / 0.000 | — |
| [16](block1-field.json.gz#/windows/16) | go-coap | 1 | primary | 1024 | 11 | 6.816 / 10.810 | 3112.793 / 823.975 | 0.000 / 0.000 | — |
| [17](block1-field.json.gz#/windows/17) | coap-rs | 1 | primary | 1024 | 0 | 2.318 / 3.209 | 503.540 / 747.681 | 0.000 / 0.000 | — |
| [18](block1-field.json.gz#/windows/18) | aiocoap | 1 | primary | 1024 | 508 | 154.895 / 354.883 | 5218.506 / 946.045 | 0.000 / 0.000 | 0.000 |
| [19](block1-field.json.gz#/windows/19) | coaptic | 1 | primary | 1024 | 0 | 1.787 / 2.492 | 381.470 / 686.646 | 0.000 / 0.000 | — |
| [20](block1-field.json.gz#/windows/20) | coaptic | 1 | repeat | 1024 | 0 | 1.779 / 2.458 | 381.470 / 762.939 | 0.000 / 0.000 | — |
| [21](block1-field.json.gz#/windows/21) | aiocoap | 1 | repeat | 1024 | 507 | 256.772 / 432.241 | 5325.317 / 793.457 | 0.000 / 0.000 | 0.000 |
| [22](block1-field.json.gz#/windows/22) | coap-rs | 1 | repeat | 1024 | 0 | 2.362 / 3.187 | 701.904 / 976.562 | 0.000 / 0.000 | — |
| [23](block1-field.json.gz#/windows/23) | go-coap | 1 | repeat | 1024 | 31 | 5.810 / 22.486 | 3311.157 / 640.869 | 0.000 / 0.000 | — |
| [24](block1-field.json.gz#/windows/24) | libcoap | 1 | repeat | 1024 | 0 | 2.013 / 2.660 | 488.281 / 762.939 | 0.000 / 0.000 | — |
| [25](block1-field.json.gz#/windows/25) | go-coap | 2 | primary | 1024 | 23 | 6.442 / 13.260 | 3311.157 / 839.233 | 0.000 / 0.000 | — |
| [26](block1-field.json.gz#/windows/26) | coap-rs | 2 | primary | 1024 | 0 | 2.399 / 3.136 | 747.681 / 732.422 | 0.000 / 0.000 | — |
| [27](block1-field.json.gz#/windows/27) | aiocoap | 2 | primary | 1024 | 466 | 168.242 / 592.216 | 5294.800 / 839.233 | 0.000 / 0.000 | 0.000 |
| [28](block1-field.json.gz#/windows/28) | coaptic | 2 | primary | 1024 | 0 | 1.879 / 2.686 | 366.211 / 686.646 | 0.000 / 0.000 | — |
| [29](block1-field.json.gz#/windows/29) | libcoap | 2 | primary | 1024 | 0 | 2.016 / 2.754 | 457.764 / 564.575 | 0.000 / 0.000 | — |
| [30](block1-field.json.gz#/windows/30) | libcoap | 2 | repeat | 1024 | 0 | 2.002 / 2.712 | 549.316 / 732.422 | 0.000 / 0.000 | — |
| [31](block1-field.json.gz#/windows/31) | coaptic | 2 | repeat | 1024 | 0 | 1.932 / 2.529 | 442.505 / 701.904 | 0.000 / 0.000 | — |
| [32](block1-field.json.gz#/windows/32) | aiocoap | 2 | repeat | 1024 | 512 | 343.753 / 620.300 | 5416.870 / 1007.080 | 0.000 / 0.000 | 0.000 |
| [33](block1-field.json.gz#/windows/33) | coap-rs | 2 | repeat | 1024 | 0 | 2.359 / 3.176 | 549.316 / 717.163 | 0.000 / 0.000 | — |
| [34](block1-field.json.gz#/windows/34) | go-coap | 2 | repeat | 1024 | 74 | 7.442 / 20.884 | 3356.934 / 976.562 | 0.000 / 0.000 | — |
| [35](block1-field.json.gz#/windows/35) | coap-rs | 3 | primary | 1024 | 0 | 2.367 / 3.172 | 686.646 / 839.233 | 0.000 / 0.000 | — |
| [36](block1-field.json.gz#/windows/36) | aiocoap | 3 | primary | 1024 | 512 | 306.094 / 500.228 | 5233.765 / 1007.080 | 0.000 / 0.000 | 0.000 |
| [37](block1-field.json.gz#/windows/37) | coaptic | 3 | primary | 1024 | 0 | 1.903 / 2.484 | 335.693 / 762.939 | 0.000 / 0.000 | — |
| [38](block1-field.json.gz#/windows/38) | libcoap | 3 | primary | 1024 | 0 | 1.979 / 2.708 | 473.022 / 625.610 | 0.000 / 0.000 | — |
| [39](block1-field.json.gz#/windows/39) | go-coap | 3 | primary | 1024 | 102 | 6.202 / 57.147 | 3234.863 / 885.010 | 0.000 / 0.000 | — |
| [40](block1-field.json.gz#/windows/40) | go-coap | 3 | repeat | 1024 | 89 | 6.294 / 72.765 | 3326.416 / 686.646 | 0.000 / 0.000 | — |
| [41](block1-field.json.gz#/windows/41) | libcoap | 3 | repeat | 1024 | 0 | 2.171 / 3.102 | 457.764 / 778.198 | 0.000 / 0.000 | — |
| [42](block1-field.json.gz#/windows/42) | coaptic | 3 | repeat | 1024 | 0 | 1.939 / 2.650 | 350.952 / 732.422 | 0.000 / 15.625 | — |
| [43](block1-field.json.gz#/windows/43) | aiocoap | 3 | repeat | 1024 | 512 | 320.053 / 693.975 | 5477.905 / 930.786 | 0.000 / 0.000 | 0.000 |
| [44](block1-field.json.gz#/windows/44) | coap-rs | 3 | repeat | 1024 | 0 | 2.409 / 3.167 | 701.904 / 747.681 | 0.000 / 0.000 | — |
| [45](block1-field.json.gz#/windows/45) | aiocoap | 4 | primary | 1024 | 512 | 523.911 / 784.466 | 5508.423 / 976.562 | 0.000 / 0.000 | 0.000 |
| [46](block1-field.json.gz#/windows/46) | coaptic | 4 | primary | 1024 | 0 | 2.005 / 2.754 | 411.987 / 701.904 | 0.000 / 0.000 | — |
| [47](block1-field.json.gz#/windows/47) | libcoap | 4 | primary | 1024 | 0 | 1.994 / 2.734 | 488.281 / 762.939 | 0.000 / 0.000 | — |
| [48](block1-field.json.gz#/windows/48) | go-coap | 4 | primary | 1024 | 22 | 6.168 / 15.140 | 3219.604 / 885.010 | 0.000 / 0.000 | — |
| [49](block1-field.json.gz#/windows/49) | coap-rs | 4 | primary | 1024 | 0 | 2.383 / 3.263 | 579.834 / 808.716 | 0.000 / 0.000 | — |
| [50](block1-field.json.gz#/windows/50) | coap-rs | 4 | repeat | 1024 | 0 | 2.480 / 3.221 | 701.904 / 747.681 | 0.000 / 0.000 | — |
| [51](block1-field.json.gz#/windows/51) | go-coap | 4 | repeat | 1024 | 68 | 6.270 / 26.722 | 3189.087 / 976.562 | 0.000 / 0.000 | — |
| [52](block1-field.json.gz#/windows/52) | libcoap | 4 | repeat | 1024 | 0 | 2.004 / 2.673 | 442.505 / 747.681 | 0.000 / 0.000 | — |
| [53](block1-field.json.gz#/windows/53) | coaptic | 4 | repeat | 1024 | 0 | 1.901 / 2.548 | 427.246 / 793.457 | 0.000 / 0.000 | — |
| [54](block1-field.json.gz#/windows/54) | aiocoap | 4 | repeat | 1024 | 512 | 330.018 / 722.638 | 5538.940 / 946.045 | 0.000 / 0.000 | 0.000 |

## Five-server repeat with shared metadata

Validation 3997e2365094458d8da94473460f5f0f711f13ed. Coaptic 1efed8b86be1bf9380de3fc3862292826501db95. [Raw observations](block1-meta-field.json.gz).

Two concurrent atomic uploads. Require M on every Continue, one verified receipt per final and an observed increase of two after each pair.

Unprotected Windows UDP loopback, Python verification driver with two senders and independent counter socket. Same three by 4096 B release and original four peers as the depth control. Separate process per window. No warm-up. Coaptic 1efed8b. Retain the same three-slot mode verified in the metadata depth series. All four peer images stay fixed.

One pilot per image. Retain any failed pilot and exclude that arm from full timing. Five rotations of primary and reverse-order identical-image repeats. Each stack occupies every position once per half. Work does not skip late starts. 512 groups of two 1024 B PUTs in 64 B blocks at 97 groups/s. One initial GET plus two GETs per pair. Include the initial GET in active cost.

First 512 pairs of WIN-BLOCK1-PACE. Distinct tags 1..1024. Token equals MID. PUT IDs 1..16384. Counter IDs 49153..50177. Original i+53*floor(i/256) modulo 256.

Exact datagram, sender and counter verification at runtime. Replay raw process readings, timing, transcript digests and socket ownership against frozen controls.

Require 1024 verified PUTs and zero groups reaching the next scheduled release in each full window. Never award timing credit when strict atomic M fails. Compare server worker and verification driver separately. For descriptive CPU separation require all 20 readings from both servers to clear 20 increments, the same sign in all ten pairs and each gap larger than any same-image gap from either server. Check cycles separately. Never rank a failed workload. Report every gap, no qualification.

Aggregate effects. Distinct tags and identical payloads. No causal attribution, same-source change estimate, native client or capacity parity. Process snapshots include platform costs. The Python launcher is recorded separately. Shorter than WIN-BLOCK1-18909FA and independently collected. No cross-campaign pooling. Report the original five-server timings separately. Different host load and run times preclude attributing a speed difference to storage.

One fresh server per window. All totals exclude pilots. A group counts as late when its independent post-final count reaches the next release or later. Each window has 512 pairs. The ranges show the median, minimum and maximum of ten window statistics. Jitter is the difference between scheduled p99 and p50. Timed service requires valid atomic replies and no late groups.

| Server | Atomic | Timed service | Effects | M clear | Late / 5120 | Late by first stamp including previous pair | Scheduled p99 ms | Worst ms | Jitter ms | PUT/s |
|---|---|---|---:|---:|---:|---:|---|---:|---|---|
| coaptic 0.0.10 | PASS | PASS | 10240 | 0 | 0 | 0 | 4.018 [3.343, 5.934] | 8.521 | 1.720 [1.216, 3.328] | 193.992 [193.975, 193.998] |
| libcoap 4.3.5 | PASS | PASS | 10240 | 0 | 0 | 0 | 3.830 [3.468, 5.160] | 9.184 | 1.587 [1.239, 2.773] | 193.990 [193.979, 193.999] |
| go-coap 3.6.0 | PASS | FAIL | 10240 | 0 | 1794 | 1058 | 138.744 [31.029, 712.329] | 781.109 | 129.461 [22.492, 702.867] | 191.211 [169.280, 193.567] |
| coap-rs 0.29.0 | FAIL | FAIL | 10240 | 153600 | 0 | 0 | 4.755 [3.569, 6.100] | 8.211 | 1.912 [0.906, 2.991] | 193.986 [193.979, 193.997] |
| aiocoap 0.4.16 | PASS | FAIL | 10240 | 0 | 5120 | 5087 | 1961.167 [1467.086, 3014.925] | 3056.114 | 1004.685 [547.904, 1841.498] | 141.470 [123.015, 151.883] |

### Where the deadline was reached

Retrospective timing breakdown. Count each missed pair once from left to right. The preceding pair can finish at or beyond the current deadline. Next check the two timestamps just before the socket calls. If both are early, compare the interval from the first stamp through counter verification with that pair's scheduled slot. Deadlines use successive integer releases at 97 Hz. Equality counts as late. The longest streak resets each window and shows median [min, max]. These times include the driver and cannot assign blame or change a verdict.

| Server | Previous pair | First stamp | Second stamp | Both early, full slot or longer | Both early, shorter | Longest streak |
|---|---:|---:|---:|---:|---:|---|
| coaptic | 0 | 0 | 0 | 0 | 0 | 0 [0, 0] |
| libcoap | 0 | 0 | 0 | 0 | 0 | 0 [0, 0] |
| go-coap | 1058 | 0 | 1 | 415 | 320 | 78 [42, 217] |
| coap-rs | 0 | 0 | 0 | 0 | 0 | 0 [0, 0] |
| aiocoap | 5087 | 0 | 0 | 32 | 1 | 512 [512, 512] |

### Dispatch and process memory

Send-to-counter includes both sockets and verification after the first send timestamp. It excludes earlier backlog. The scheduled deadline remains unchanged. Private change is the worker process at the end minus its reading before the initial GET. These observations cannot establish a leak or retained-body equivalence.

| Server | Send-to-counter p99 ms | Worker private change KiB |
|---|---|---|
| coaptic | 3.620 [2.860, 5.596] | 0.000 [0.000, 0.000] |
| libcoap | 3.493 [3.076, 4.702] | 284.000 [180.000, 288.000] |
| go-coap | 15.786 [11.881, 31.315] | 9630.000 [9440.000, 10320.000] |
| coap-rs | 4.347 [3.097, 5.601] | 204.000 [180.000, 204.000] |
| aiocoap | 31.309 [29.116, 37.848] | 73990.000 [73612.000, 74592.000] |

### Endpoint costs

The timing driver includes verification. All CPU figures include the counter probes. A measured zero is unresolved. Private bytes at end and peak working set overlap. The baseline capacity, memory and full qualification gates remain open.

| Server | Process | Windows at floor / 10 | CPU µs / PUT | Cycles / PUT | Private KiB | Peak working KiB |
|---|---|---:|---|---|---|---|
| coaptic | server | 10 | 465.393 [350.952, 579.834] | 1613468.174 [1527862.715, 1714054.219] | 816.000 [812.000, 824.000] | 4924.000 [4912.000, 4924.000] |
| coaptic | driver | 10 | 785.828 [701.904, 900.269] | 2783583.154 [2626947.246, 3012943.203] | 40582.000 [39552.000, 41824.000] | 67920.000 [67920.000, 67920.000] |
| libcoap | server | 10 | 518.799 [396.729, 640.869] | 1710858.086 [1689707.363, 1918765.762] | 1004.000 [912.000, 1024.000] | 5436.000 [5340.000, 5440.000] |
| libcoap | driver | 10 | 831.604 [717.163, 1083.374] | 2746549.219 [2675605.430, 3165655.664] | 40800.000 [39828.000, 42540.000] | 67920.000 [67920.000, 67920.000] |
| go-coap | server | 10 | 3715.515 [3356.934, 4440.308] | 12285969.395 [11239413.203, 13913922.266] | 55356.000 [54788.000, 55756.000] | 17082.000 [16616.000, 17372.000] |
| go-coap | driver | 10 | 968.933 [778.198, 1159.668] | 3359836.504 [3051517.266, 3594389.688] | 40370.000 [39828.000, 42540.000] | 67920.000 [67920.000, 67920.000] |
| coap-rs | server | 10 | 755.310 [640.869, 915.527] | 2565766.836 [2446655.938, 2748746.602] | 1072.000 [1044.000, 1080.000] | 5254.000 [5244.000, 5260.000] |
| coap-rs | driver | 10 | 915.527 [686.646, 1037.598] | 2965738.320 [2772844.434, 3189987.910] | 40528.000 [39564.000, 42620.000] | 67920.000 [67920.000, 67920.000] |
| aiocoap | server | 10 | 6149.292 [5676.270, 6546.021] | 20734505.547 [19494625.488, 22776545.215] | 93164.000 [92808.000, 93672.000] | 101430.000 [101152.000, 101860.000] |
| aiocoap | driver | 10 | 1029.968 [900.269, 1296.997] | 3546127.949 [3461501.484, 3802783.789] | 42056.000 [40564.000, 42632.000] | 67920.000 [67920.000, 67920.000] |

### Paired observations

Each of the ten differences subtracts the named peer from Coaptic in the same rotation and half. The largest gap is the maximum absolute difference within a rotation between identical images of either implementation. Time is in ns per confirmed PUT. Cycles remain cycles. Losing and ineligible pairs stay visible.

| Peer | Server CPU comparison | Process | Counter | Median [min, max] | Lower / higher | Largest gap | Beyond gap / 10 |
|---|---|---|---|---|---|---:|---:|
| libcoap | UNRESOLVED | server | cpu_ns | -53405.762 [-228881.836, 152587.891] | 8 / 2 | 228881.836 | 0 |
| libcoap | UNRESOLVED | server | cycles | -98827.275 [-323435.625, 15122.363] | 8 / 2 | 206926.523 | 2 |
| libcoap | UNRESOLVED | driver | cpu_ns | -30517.578 [-305175.781, 122070.312] | 5 / 5 | 259399.414 | 1 |
| libcoap | UNRESOLVED | driver | cycles | -21324.375 [-408231.758, 299113.340] | 5 / 5 | 421807.852 | 0 |
| go-coap | INELIGIBLE | server | cpu_ns | -3189086.914 [-3997802.734, -2838134.766] | 10 / 0 | 457763.672 | 10 |
| go-coap | INELIGIBLE | server | cycles | -10655281.416 [-12282316.055, -9644083.066] | 10 / 0 | 1294836.543 | 10 |
| go-coap | INELIGIBLE | driver | cpu_ns | -122070.312 [-457763.672, 61035.156] | 8 / 2 | 122070.312 | 4 |
| go-coap | INELIGIBLE | driver | cycles | -527343.652 [-967442.441, -242831.055] | 10 / 0 | 350975.625 | 7 |
| coap-rs | INELIGIBLE | server | cpu_ns | -259399.414 [-442504.883, -137329.102] | 10 / 0 | 137329.102 | 8 |
| coap-rs | INELIGIBLE | server | cycles | -1004170.410 [-1179858.770, -780644.980] | 10 / 0 | 242082.988 | 10 |
| coap-rs | INELIGIBLE | driver | cpu_ns | -114440.918 [-335693.359, 183105.469] | 8 / 1 | 213623.047 | 1 |
| coap-rs | INELIGIBLE | driver | cycles | -266560.664 [-500469.707, 187238.730] | 8 / 2 | 351830.605 | 2 |
| aiocoap | INELIGIBLE | server | cpu_ns | -5722045.898 [-5966186.523, -5172729.492] | 10 / 0 | 442504.883 | 10 |
| aiocoap | INELIGIBLE | server | cycles | -19117968.076 [-21084560.781, -17927440.977] | 10 / 0 | 2345777.871 | 10 |
| aiocoap | INELIGIBLE | driver | cpu_ns | -251770.020 [-595092.773, -15258.789] | 10 / 0 | 320434.570 | 3 |
| aiocoap | INELIGIBLE | driver | cycles | -813418.291 [-1009213.965, -448558.281] | 10 / 0 | 313756.250 | 10 |

### Every five-server window

Each evidence pointer indexes the uncompressed JSON. An idle reading spans the measured idle interval before the active window. The Python launcher is outside the worker cost. Its active and idle counters are retained separately.

| ID | Server | Round | Phase | Effects | Late | p50 / p99 ms | Server / driver µs per PUT | Server / driver idle ms | Launcher active ms |
|---|---|---:|---|---:|---:|---|---|---|---:|
| [0](block1-meta-field.json.gz#/windows/0) | coaptic | -1 | pilot | 1024 | 0 | 2.230 / 4.753 | 473.022 / 793.457 | 0.000 / 0.000 | — |
| [1](block1-meta-field.json.gz#/windows/1) | libcoap | -1 | pilot | 1024 | 0 | 2.232 / 3.998 | 411.987 / 717.163 | 0.000 / 0.000 | — |
| [2](block1-meta-field.json.gz#/windows/2) | go-coap | -1 | pilot | 1024 | 171 | 8.401 / 425.218 | 3677.368 / 991.821 | 0.000 / 0.000 | — |
| [3](block1-meta-field.json.gz#/windows/3) | coap-rs | -1 | pilot | 1024 | 0 | 2.744 / 4.232 | 732.422 / 1037.598 | 0.000 / 0.000 | — |
| [4](block1-meta-field.json.gz#/windows/4) | aiocoap | -1 | pilot | 1024 | 512 | 929.436 / 1954.268 | 6042.480 / 1113.892 | 0.000 / 15.625 | 0.000 |
| [5](block1-meta-field.json.gz#/windows/5) | coaptic | 0 | primary | 1024 | 0 | 2.346 / 4.069 | 350.952 / 793.457 | 0.000 / 0.000 | — |
| [6](block1-meta-field.json.gz#/windows/6) | libcoap | 0 | primary | 1024 | 0 | 2.259 / 3.902 | 411.987 / 717.163 | 0.000 / 0.000 | — |
| [7](block1-meta-field.json.gz#/windows/7) | go-coap | 0 | primary | 1024 | 298 | 13.909 / 419.478 | 4119.873 / 915.527 | 0.000 / 0.000 | — |
| [8](block1-meta-field.json.gz#/windows/8) | coap-rs | 0 | primary | 1024 | 0 | 3.109 / 6.100 | 793.457 / 900.269 | 0.000 / 0.000 | — |
| [9](block1-meta-field.json.gz#/windows/9) | aiocoap | 0 | primary | 1024 | 512 | 1039.835 / 2105.525 | 6103.516 / 900.269 | 0.000 / 0.000 | 0.000 |
| [10](block1-meta-field.json.gz#/windows/10) | aiocoap | 0 | repeat | 1024 | 512 | 973.498 / 1521.402 | 5859.375 / 976.562 | 0.000 / 0.000 | 0.000 |
| [11](block1-meta-field.json.gz#/windows/11) | coap-rs | 0 | repeat | 1024 | 0 | 2.663 / 3.569 | 747.681 / 930.786 | 0.000 / 0.000 | — |
| [12](block1-meta-field.json.gz#/windows/12) | go-coap | 0 | repeat | 1024 | 197 | 9.376 / 167.445 | 3952.026 / 991.821 | 0.000 / 0.000 | — |
| [13](block1-meta-field.json.gz#/windows/13) | libcoap | 0 | repeat | 1024 | 0 | 2.277 / 4.074 | 640.869 / 900.269 | 0.000 / 0.000 | — |
| [14](block1-meta-field.json.gz#/windows/14) | coaptic | 0 | repeat | 1024 | 0 | 2.292 / 4.356 | 411.987 / 717.163 | 0.000 / 0.000 | — |
| [15](block1-meta-field.json.gz#/windows/15) | libcoap | 1 | primary | 1024 | 0 | 2.294 / 3.533 | 457.764 / 839.233 | 0.000 / 0.000 | — |
| [16](block1-meta-field.json.gz#/windows/16) | go-coap | 1 | primary | 1024 | 166 | 8.626 / 261.726 | 3402.710 / 976.562 | 0.000 / 0.000 | — |
| [17](block1-meta-field.json.gz#/windows/17) | coap-rs | 1 | primary | 1024 | 0 | 2.708 / 3.941 | 686.646 / 686.646 | 0.000 / 0.000 | — |
| [18](block1-meta-field.json.gz#/windows/18) | aiocoap | 1 | primary | 1024 | 512 | 915.644 / 1467.086 | 5676.270 / 1235.962 | 0.000 / 0.000 | 0.000 |
| [19](block1-meta-field.json.gz#/windows/19) | coaptic | 1 | primary | 1024 | 0 | 2.231 / 3.628 | 503.540 / 869.751 | 0.000 / 0.000 | — |
| [20](block1-meta-field.json.gz#/windows/20) | coaptic | 1 | repeat | 1024 | 0 | 2.606 / 5.934 | 549.316 / 900.269 | 0.000 / 0.000 | — |
| [21](block1-meta-field.json.gz#/windows/21) | aiocoap | 1 | repeat | 1024 | 512 | 545.724 / 1548.212 | 5950.928 / 915.527 | 0.000 / 0.000 | 0.000 |
| [22](block1-meta-field.json.gz#/windows/22) | coap-rs | 1 | repeat | 1024 | 0 | 2.692 / 4.079 | 686.646 / 900.269 | 0.000 / 0.000 | — |
| [23](block1-meta-field.json.gz#/windows/23) | go-coap | 1 | repeat | 1024 | 125 | 8.537 / 31.029 | 3448.486 / 1022.339 | 0.000 / 0.000 | — |
| [24](block1-meta-field.json.gz#/windows/24) | libcoap | 1 | repeat | 1024 | 0 | 2.227 / 3.758 | 396.729 / 778.198 | 0.000 / 0.000 | — |
| [25](block1-meta-field.json.gz#/windows/25) | go-coap | 2 | primary | 1024 | 73 | 7.493 / 46.113 | 3372.192 / 778.198 | 0.000 / 15.625 | — |
| [26](block1-meta-field.json.gz#/windows/26) | coap-rs | 2 | primary | 1024 | 0 | 2.909 / 5.063 | 671.387 / 961.304 | 0.000 / 0.000 | — |
| [27](block1-meta-field.json.gz#/windows/27) | aiocoap | 2 | primary | 1024 | 512 | 981.063 / 1816.809 | 6225.586 / 1052.856 | 0.000 / 0.000 | 0.000 |
| [28](block1-meta-field.json.gz#/windows/28) | coaptic | 2 | primary | 1024 | 0 | 2.147 / 3.491 | 534.058 / 839.233 | 0.000 / 0.000 | — |
| [29](block1-meta-field.json.gz#/windows/29) | libcoap | 2 | primary | 1024 | 0 | 2.219 / 3.468 | 549.316 / 778.198 | 0.000 / 0.000 | — |
| [30](block1-meta-field.json.gz#/windows/30) | libcoap | 2 | repeat | 1024 | 0 | 2.208 / 3.723 | 625.610 / 778.198 | 0.000 / 0.000 | — |
| [31](block1-meta-field.json.gz#/windows/31) | coaptic | 2 | repeat | 1024 | 0 | 2.499 / 4.688 | 579.834 / 869.751 | 0.000 / 0.000 | — |
| [32](block1-meta-field.json.gz#/windows/32) | aiocoap | 2 | repeat | 1024 | 512 | 1173.427 / 3014.925 | 6546.021 / 1113.892 | 0.000 / 0.000 | 0.000 |
| [33](block1-meta-field.json.gz#/windows/33) | coap-rs | 2 | repeat | 1024 | 0 | 3.219 / 5.556 | 762.939 / 930.786 | 0.000 / 0.000 | — |
| [34](block1-meta-field.json.gz#/windows/34) | go-coap | 2 | repeat | 1024 | 202 | 9.190 / 110.043 | 3616.333 / 808.716 | 0.000 / 0.000 | — |
| [35](block1-meta-field.json.gz#/windows/35) | coap-rs | 3 | primary | 1024 | 0 | 3.126 / 5.808 | 915.527 / 930.786 | 0.000 / 0.000 | — |
| [36](block1-meta-field.json.gz#/windows/36) | aiocoap | 3 | primary | 1024 | 512 | 545.437 / 1552.320 | 5905.151 / 915.527 | 0.000 / 0.000 | 0.000 |
| [37](block1-meta-field.json.gz#/windows/37) | coaptic | 3 | primary | 1024 | 0 | 2.142 / 3.530 | 473.022 / 717.163 | 0.000 / 0.000 | — |
| [38](block1-meta-field.json.gz#/windows/38) | libcoap | 3 | primary | 1024 | 0 | 2.286 / 3.704 | 564.575 / 823.975 | 0.000 / 0.000 | — |
| [39](block1-meta-field.json.gz#/windows/39) | go-coap | 3 | primary | 1024 | 183 | 8.862 / 83.779 | 3814.697 / 961.304 | 0.000 / 0.000 | — |
| [40](block1-meta-field.json.gz#/windows/40) | go-coap | 3 | repeat | 1024 | 73 | 7.570 / 38.980 | 3356.934 / 839.233 | 0.000 / 0.000 | — |
| [41](block1-meta-field.json.gz#/windows/41) | libcoap | 3 | repeat | 1024 | 0 | 2.845 / 4.947 | 625.610 / 1083.374 | 0.000 / 0.000 | — |
| [42](block1-meta-field.json.gz#/windows/42) | coaptic | 3 | repeat | 1024 | 0 | 2.249 / 3.966 | 457.764 / 778.198 | 0.000 / 0.000 | — |
| [43](block1-meta-field.json.gz#/windows/43) | aiocoap | 3 | repeat | 1024 | 512 | 1170.512 / 2649.194 | 6347.656 / 1129.150 | 0.000 / 0.000 | 0.000 |
| [44](block1-meta-field.json.gz#/windows/44) | coap-rs | 3 | repeat | 1024 | 0 | 2.962 / 5.181 | 778.198 / 823.975 | 0.000 / 0.000 | — |
| [45](block1-meta-field.json.gz#/windows/45) | aiocoap | 4 | primary | 1024 | 512 | 945.214 / 2166.419 | 6195.068 / 1296.997 | 0.000 / 0.000 | 0.000 |
| [46](block1-meta-field.json.gz#/windows/46) | coaptic | 4 | primary | 1024 | 0 | 2.127 / 3.343 | 411.987 / 701.904 | 0.000 / 0.000 | — |
| [47](block1-meta-field.json.gz#/windows/47) | libcoap | 4 | primary | 1024 | 0 | 2.387 / 5.160 | 488.281 / 839.233 | 0.000 / 0.000 | — |
| [48](block1-meta-field.json.gz#/windows/48) | go-coap | 4 | primary | 1024 | 249 | 10.114 / 489.560 | 3997.803 / 1159.668 | 0.000 / 0.000 | — |
| [49](block1-meta-field.json.gz#/windows/49) | coap-rs | 4 | primary | 1024 | 0 | 2.854 / 4.333 | 762.939 / 1037.598 | 0.000 / 0.000 | — |
| [50](block1-meta-field.json.gz#/windows/50) | coap-rs | 4 | repeat | 1024 | 0 | 2.776 / 4.447 | 640.869 / 885.010 | 0.000 / 0.000 | — |
| [51](block1-meta-field.json.gz#/windows/51) | go-coap | 4 | repeat | 1024 | 228 | 9.462 / 712.329 | 4440.308 / 1037.598 | 0.000 / 0.000 | — |
| [52](block1-meta-field.json.gz#/windows/52) | libcoap | 4 | repeat | 1024 | 0 | 2.292 / 4.150 | 473.022 / 839.233 | 0.000 / 0.000 | — |
| [53](block1-meta-field.json.gz#/windows/53) | coaptic | 4 | repeat | 1024 | 0 | 2.364 / 5.269 | 442.505 / 747.681 | 0.000 / 0.000 | — |
| [54](block1-meta-field.json.gz#/windows/54) | aiocoap | 4 | repeat | 1024 | 512 | 1322.070 / 2214.665 | 6301.880 / 1007.080 | 0.000 / 0.000 | 0.000 |

## Private memory after a quiet interval

WIN-BLOCK1-AIO-REST at validation 751cd811c7b03a88014d6986fae11eef9f449030. How much of the active private-byte increase persists without further work?

One aiocoap 0.4.16 worker, original five-server profile, no warm-up or retries. Sample the same process after 5, 60, 120, 180, 235, 248 and 260 seconds of silence. Then complete one fresh pair on the original sockets with unused MIDs and tags.

Report process private bytes at every point. Compare the 260 s change relative to the active increase. No memory pass or failure threshold. Grade reuse separately.

| Sample | From quiet start, s | Private KiB | Change from before, KiB |
|---|---:|---:|---:|
| [Before](block1-rest.json.gz#/trial/before/server) | — | 19,220 | +0 |
| [After uploads](block1-rest.json.gz#/trial/after/server) | — | 92,680 | +73,460 |
| [5 s](block1-rest.json.gz#/trial/samples/0) | 5.0133 | 92,680 | +73,460 |
| [60 s](block1-rest.json.gz#/trial/samples/1) | 60.0056 | 92,564 | +73,344 |
| [120 s](block1-rest.json.gz#/trial/samples/2) | 120.0104 | 92,564 | +73,344 |
| [180 s](block1-rest.json.gz#/trial/samples/3) | 180.0035 | 92,564 | +73,344 |
| [235 s](block1-rest.json.gz#/trial/samples/4) | 235.0085 | 92,032 | +72,812 |
| [248 s](block1-rest.json.gz#/trial/samples/5) | 248.0070 | 92,076 | +72,856 |
| [260 s](block1-rest.json.gz#/trial/samples/6) | 260.0077 | 92,076 | +72,856 |
| [After reuse](block1-rest.json.gz#/trial/samples/7) | 260.1659 | 92,076 | +72,856 |

At 260 s the net increase was 99.18% of the active increase. The initial window missed 510 of 512 pair deadlines. Reuse **PASS**. The counters moved from 1024 to 1026 during the fresh pair. This observation does not change the timed service result.

One run, no allocator instrumentation, no comparison or leak inference. RFC 7252 gives a default exchange lifetime of 247 seconds. This is a sampling landmark, not a memory release requirement or proof of a particular cache.

## Reuse after a single release

WIN-BLOCK1-RECLAIM at validation 3dbb676c14425e7da63cceedbee2deba6e70c04f. Coaptic 18909fa73a92b9ee328a08359ddd6bb5708e8f4f.

Can the same worker use one released slot while the other admitted bodies remain?

Measure separate two, three and four operation targets. A smaller capacity can meet its own target. A refusal is a service observation, not an RFC violation.

Unprotected Windows IPv4 UDP loopback. The same five images as the 97 Hz comparison. Three Coaptic modes at 18909fa. Each directed order starts a new worker. Four distinct PUT ports. Counter GETs always use port index 3, including when that port holds a PUT. One outstanding CON in total. Reverse opening order and server order together.

Hold up to four 960-byte prefixes. Finish only the most recent admission. On the last offered port start and finish a new 1024-byte body with a new tag, even after refusal. Then finish every remaining original in reverse admission order. Probe initially, after every prefix and after each final. Observe 120 ms of final silence.

First d admissions uninterrupted for depth d. Any remaining refusals must be contiguous at block zero with 4.13 or 5.03 and no Block1 option. No earlier effects. All Continue replies must carry M. Every admitted final needs 2.04 stored and exactly one new effect. The fresh PUT must succeed before finishing the other prefixes.

Record worker private and peak working set after initial GET, each original prefix check, single release, new prefix, fresh completion and drain. Inline App bytes already include configured storage. Keep all three memory measures separate.

An observed depth is a lower bound on that fixture. Identical bodies and aggregate effects do not establish per-body identity, equal configured maxima or allocation parity. No timing, CPU, leak, independent client, security or device grade.

Two, three and four grade the requested number of unfinished bodies. Survivors count previous admissions confirmed after fresh work. Read each pressure point in the original window under memory.

| Server | Ports | Held | Refused | New effect | Survivors | M clear | Two | Three | Four | App B | Private KiB at fourth | Peak KiB at drain |
|---|---|---:|---|---|---:|---:|---|---|---|---:|---:|---:|
| [Coaptic two](block1-reclaim.json.gz#/windows/0) | 0123 | 2 | 4.13, 4.13 | yes | 1 | 0 | PASS | FAIL | FAIL | 35504 | 820 | 4932 |
| [libcoap](block1-reclaim.json.gz#/windows/1) | 0123 | 4 | — | yes | 3 | 0 | PASS | PASS | PASS | — | 916 | 5340 |
| [Coaptic three](block1-reclaim.json.gz#/windows/2) | 0123 | 3 | 4.13 | yes | 2 | 0 | PASS | PASS | FAIL | 40280 | 816 | 4936 |
| [go-coap](block1-reclaim.json.gz#/windows/3) | 0123 | 4 | — | yes | 3 | 0 | PASS | PASS | PASS | — | 46524 | 9008 |
| [Coaptic short](block1-reclaim.json.gz#/windows/4) | 0123 | 3 | 4.13 | yes | 2 | 0 | PASS | PASS | FAIL | 31064 | 812 | 4928 |
| [coap-rs](block1-reclaim.json.gz#/windows/5) | 0123 | 4 | — | yes | 3 | 75 | FAIL | FAIL | FAIL | — | 948 | 5228 |
| [aiocoap](block1-reclaim.json.gz#/windows/6) | 0123 | 4 | — | yes | 3 | 0 | PASS | PASS | PASS | — | 20108 | 28656 |
| [aiocoap](block1-reclaim.json.gz#/windows/7) | 3210 | 4 | — | yes | 3 | 0 | PASS | PASS | PASS | — | 20024 | 28624 |
| [coap-rs](block1-reclaim.json.gz#/windows/8) | 3210 | 4 | — | yes | 3 | 75 | FAIL | FAIL | FAIL | — | 960 | 5220 |
| [Coaptic short](block1-reclaim.json.gz#/windows/9) | 3210 | 3 | 4.13 | yes | 2 | 0 | PASS | PASS | FAIL | 31064 | 820 | 4928 |
| [go-coap](block1-reclaim.json.gz#/windows/10) | 3210 | 4 | — | yes | 3 | 0 | PASS | PASS | PASS | — | 46536 | 8932 |
| [Coaptic three](block1-reclaim.json.gz#/windows/11) | 3210 | 3 | 4.13 | yes | 2 | 0 | PASS | PASS | FAIL | 40280 | 820 | 4940 |
| [libcoap](block1-reclaim.json.gz#/windows/12) | 3210 | 4 | — | yes | 3 | 0 | PASS | PASS | PASS | — | 912 | 5340 |
| [Coaptic two](block1-reclaim.json.gz#/windows/13) | 3210 | 2 | 4.13, 4.13 | yes | 1 | 0 | PASS | FAIL | FAIL | 35504 | 816 | 4932 |

## Explicit four-slot profiles

WIN-BLOCK1-FOUR at validation 9ca2ef96ee9320dfccc12923855ef80f34ad7d7e. Coaptic 18909fa73a92b9ee328a08359ddd6bb5708e8f4f.

Can four fixed slots satisfy the four-upload target and what is the App size?

Measure separate two, three and four operation targets. A smaller capacity can meet its own target. A refusal is a service observation, not an RFC violation.

Unprotected Windows IPv4 UDP loopback. The same four independent images as the 97 Hz comparison. Three Coaptic modes at 18909fa. Each directed order starts a new worker. Four distinct PUT ports. Counter GETs always use port index 3, including when that port holds a PUT. One outstanding CON in total. Reverse opening order and server order together. A new example links the same verified library. Keep the original three-slot 4096-byte setting and add two four-slot settings. No changes to other pools.

Hold up to four 960-byte prefixes. Finish only the most recent admission. On the last offered port start and finish a new 1024-byte body with a new tag, even after refusal. Then finish every remaining original in reverse admission order. Probe initially, after every prefix and after each final. Observe 120 ms of final silence.

First d admissions uninterrupted for depth d. Any remaining refusals must be contiguous at block zero with 4.13 or 5.03 and no Block1 option. No earlier effects. All Continue replies must carry M. Every admitted final needs 2.04 stored and exactly one new effect. The fresh PUT must succeed before finishing the other prefixes.

Record worker private and peak working set after initial GET, each original prefix check, single release, new prefix, fresh completion and drain. Inline App bytes already include configured storage. Keep all three memory measures separate.

An observed depth is a lower bound on that fixture. Identical bodies and aggregate effects do not establish per-body identity, equal configured maxima or allocation parity. No timing, CPU, leak, independent client, security or device grade.

Two, three and four grade the requested number of unfinished bodies. Survivors count previous admissions confirmed after fresh work. Read each pressure point in the original window under memory.

| Server | Ports | Held | Refused | New effect | Survivors | M clear | Two | Three | Four | App B | Private KiB at fourth | Peak KiB at drain |
|---|---|---:|---|---|---:|---:|---|---|---|---:|---:|---:|
| [Coaptic four](block1-four.json.gz#/windows/0) | 0123 | 4 | — | yes | 3 | 0 | PASS | PASS | PASS | 45056 | 824 | 4936 |
| [libcoap](block1-four.json.gz#/windows/1) | 0123 | 4 | — | yes | 3 | 0 | PASS | PASS | PASS | — | 920 | 5344 |
| [Coaptic three](block1-four.json.gz#/windows/2) | 0123 | 3 | 4.13 | yes | 2 | 0 | PASS | PASS | FAIL | 40280 | 828 | 4932 |
| [go-coap](block1-four.json.gz#/windows/3) | 0123 | 4 | — | yes | 3 | 0 | PASS | PASS | PASS | — | 46528 | 8996 |
| [Coaptic short4](block1-four.json.gz#/windows/4) | 0123 | 4 | — | yes | 3 | 0 | PASS | PASS | PASS | 32768 | 824 | 4948 |
| [coap-rs](block1-four.json.gz#/windows/5) | 0123 | 4 | — | yes | 3 | 75 | FAIL | FAIL | FAIL | — | 888 | 5216 |
| [aiocoap](block1-four.json.gz#/windows/6) | 0123 | 4 | — | yes | 3 | 0 | PASS | PASS | PASS | — | 20084 | 28672 |
| [aiocoap](block1-four.json.gz#/windows/7) | 3210 | 4 | — | yes | 3 | 0 | PASS | PASS | PASS | — | 20352 | 28600 |
| [coap-rs](block1-four.json.gz#/windows/8) | 3210 | 4 | — | yes | 3 | 75 | FAIL | FAIL | FAIL | — | 944 | 5224 |
| [Coaptic short4](block1-four.json.gz#/windows/9) | 3210 | 4 | — | yes | 3 | 0 | PASS | PASS | PASS | 32768 | 836 | 4956 |
| [go-coap](block1-four.json.gz#/windows/10) | 3210 | 4 | — | yes | 3 | 0 | PASS | PASS | PASS | — | 46536 | 9000 |
| [Coaptic three](block1-four.json.gz#/windows/11) | 3210 | 3 | 4.13 | yes | 2 | 0 | PASS | PASS | FAIL | 40280 | 832 | 4940 |
| [libcoap](block1-four.json.gz#/windows/12) | 3210 | 4 | — | yes | 3 | 0 | PASS | PASS | PASS | — | 916 | 5344 |
| [Coaptic four](block1-four.json.gz#/windows/13) | 3210 | 4 | — | yes | 3 | 0 | PASS | PASS | PASS | 45056 | 820 | 4924 |

Apply each original depth grade. Compare the four-slot Apps separately to their own three-slot baselines. No pressure relief by narrowing a 4096 B slot. Keep the three by 4096 B control and independent peer request and response bytes identical across both orders. Preserve all mismatches and refusals.

10 of 10 repeated controls matched all exchanges (878 in matching windows of 878 observed). A fourth 4096-byte slot changed the bound App by +4,776 bytes. A fourth 1024-byte slot changed it by +1,704 bytes. Compare these deltas separately. Process readings include shared runtime costs. A fresh success while three older requests remain does not prove saturation or the identity of an internal slot.

## Retained metadata across both builds

Both rotations of both series must preserve every request, response, admission, effect and service grade against 18909fa. Each fixed App must save at least eight bytes per configured receive and transmit slot at the same capacities. Keep losses in each arm. The repeated three-slot control is not an extra profile.

Each configuration includes one transmit slot. App savings include the slot savings. The two three-slot controls at 4,096 B describe the same profile.

| Schedule | RX slots × B | Before B | After B | Saved B | Required B |
|---|---:|---:|---:|---:|---:|
| depth | 3 × 1024 | 31064 | 31032 | 32 | 32 |
| depth | 3 × 4096 | 40280 | 40248 | 32 | 32 |
| depth | 2 × 4096 | 35504 | 35480 | 24 | 24 |
| four | 4 × 4096 | 45056 | 45016 | 40 | 40 |
| four | 4 × 1024 | 32768 | 32728 | 40 | 40 |
| four | 3 × 4096 | 40280 | 40248 | 32 | 32 |

**depth · PASS** for the change. 14/14 matching trials. 1146 of 1146 exchanges in matching trials. The service grades below include unchanged failures.

### Candidate schedule depth

WIN-BLOCK1-METADATA at validation 1b806014d49e7de0240c8c45ad269c55c412b82d. Coaptic 1efed8b86be1bf9380de3fc3862292826501db95.

Does sharing the receive hint and outgoing snapshot reduce every fixed App?

Measure separate two, three and four operation targets. A smaller capacity can meet its own target. A refusal is a service observation, not an RFC violation.

Windows IPv4 UDP loopback. Repeat WIN-BLOCK1-RECLAIM then WIN-BLOCK1-FOUR with one freshly compiled library and the same four independent images. One worker per trial. Four sender ports. Index 3 also probes the counter. One outstanding CON. Reverse both opening and server order.

Hold up to four 960-byte prefixes. Finish only the most recent admission. On the last offered port start and finish a new 1024-byte body with a new tag, even after refusal. Then finish every remaining original in reverse admission order. Probe initially, after every prefix and after each final. Observe 120 ms of final silence.

First d admissions uninterrupted for depth d. Any remaining refusals must be contiguous at block zero with 4.13 or 5.03 and no Block1 option. No earlier effects. All Continue replies must carry M. Every admitted final needs 2.04 stored and exactly one new effect. The fresh PUT must succeed before finishing the other prefixes.

Record worker private and peak working set after initial GET, each original prefix check, single release, new prefix, fresh completion and drain. Inline App bytes already include configured storage. Keep all three memory measures separate.

An observed depth is a lower bound on that fixture. Identical bodies and aggregate effects do not establish per-body identity, equal configured maxima or allocation parity. No timing, CPU, leak, independent client, security or device grade.

Two, three and four grade the requested number of unfinished bodies. Survivors count previous admissions confirmed after fresh work. Read each pressure point in the original window under memory.

| Server | Ports | Held | Refused | New effect | Survivors | M clear | Two | Three | Four | App B | Private KiB at fourth | Peak KiB at drain |
|---|---|---:|---|---|---:|---:|---|---|---|---:|---:|---:|
| [Coaptic two](block1-meta-depth.json.gz#/windows/0) | 0123 | 2 | 4.13, 4.13 | yes | 1 | 0 | PASS | FAIL | FAIL | 35480 | 804 | 4932 |
| [libcoap](block1-meta-depth.json.gz#/windows/1) | 0123 | 4 | — | yes | 3 | 0 | PASS | PASS | PASS | — | 908 | 5336 |
| [Coaptic three](block1-meta-depth.json.gz#/windows/2) | 0123 | 3 | 4.13 | yes | 2 | 0 | PASS | PASS | FAIL | 40248 | 832 | 4932 |
| [go-coap](block1-meta-depth.json.gz#/windows/3) | 0123 | 4 | — | yes | 3 | 0 | PASS | PASS | PASS | — | 46504 | 9008 |
| [Coaptic short](block1-meta-depth.json.gz#/windows/4) | 0123 | 3 | 4.13 | yes | 2 | 0 | PASS | PASS | FAIL | 31032 | 808 | 4924 |
| [coap-rs](block1-meta-depth.json.gz#/windows/5) | 0123 | 4 | — | yes | 3 | 75 | FAIL | FAIL | FAIL | — | 956 | 5212 |
| [aiocoap](block1-meta-depth.json.gz#/windows/6) | 0123 | 4 | — | yes | 3 | 0 | PASS | PASS | PASS | — | 20184 | 28744 |
| [aiocoap](block1-meta-depth.json.gz#/windows/7) | 3210 | 4 | — | yes | 3 | 0 | PASS | PASS | PASS | — | 20288 | 28592 |
| [coap-rs](block1-meta-depth.json.gz#/windows/8) | 3210 | 4 | — | yes | 3 | 75 | FAIL | FAIL | FAIL | — | 956 | 5216 |
| [Coaptic short](block1-meta-depth.json.gz#/windows/9) | 3210 | 3 | 4.13 | yes | 2 | 0 | PASS | PASS | FAIL | 31032 | 816 | 4932 |
| [go-coap](block1-meta-depth.json.gz#/windows/10) | 3210 | 4 | — | yes | 3 | 0 | PASS | PASS | PASS | — | 46536 | 9000 |
| [Coaptic three](block1-meta-depth.json.gz#/windows/11) | 3210 | 3 | 4.13 | yes | 2 | 0 | PASS | PASS | FAIL | 40248 | 816 | 4924 |
| [libcoap](block1-meta-depth.json.gz#/windows/12) | 3210 | 4 | — | yes | 3 | 0 | PASS | PASS | PASS | — | 916 | 5344 |
| [Coaptic two](block1-meta-depth.json.gz#/windows/13) | 3210 | 2 | 4.13, 4.13 | yes | 1 | 0 | PASS | FAIL | FAIL | 35480 | 824 | 4944 |


**four · PASS** for the change. 14/14 matching trials. 1242 of 1242 exchanges in matching trials. The service grades below include unchanged failures.

### Candidate schedule four

WIN-BLOCK1-METADATA at validation 1b806014d49e7de0240c8c45ad269c55c412b82d. Coaptic 1efed8b86be1bf9380de3fc3862292826501db95.

Does sharing the receive hint and outgoing snapshot reduce every fixed App?

Measure separate two, three and four operation targets. A smaller capacity can meet its own target. A refusal is a service observation, not an RFC violation.

Windows IPv4 UDP loopback. Repeat WIN-BLOCK1-RECLAIM then WIN-BLOCK1-FOUR with one freshly compiled library and the same four independent images. One worker per trial. Four sender ports. Index 3 also probes the counter. One outstanding CON. Reverse both opening and server order.

Hold up to four 960-byte prefixes. Finish only the most recent admission. On the last offered port start and finish a new 1024-byte body with a new tag, even after refusal. Then finish every remaining original in reverse admission order. Probe initially, after every prefix and after each final. Observe 120 ms of final silence.

First d admissions uninterrupted for depth d. Any remaining refusals must be contiguous at block zero with 4.13 or 5.03 and no Block1 option. No earlier effects. All Continue replies must carry M. Every admitted final needs 2.04 stored and exactly one new effect. The fresh PUT must succeed before finishing the other prefixes.

Record worker private and peak working set after initial GET, each original prefix check, single release, new prefix, fresh completion and drain. Inline App bytes already include configured storage. Keep all three memory measures separate.

An observed depth is a lower bound on that fixture. Identical bodies and aggregate effects do not establish per-body identity, equal configured maxima or allocation parity. No timing, CPU, leak, independent client, security or device grade.

Two, three and four grade the requested number of unfinished bodies. Survivors count previous admissions confirmed after fresh work. Read each pressure point in the original window under memory.

| Server | Ports | Held | Refused | New effect | Survivors | M clear | Two | Three | Four | App B | Private KiB at fourth | Peak KiB at drain |
|---|---|---:|---|---|---:|---:|---|---|---|---:|---:|---:|
| [Coaptic four](block1-meta-four.json.gz#/windows/0) | 0123 | 4 | — | yes | 3 | 0 | PASS | PASS | PASS | 45016 | 828 | 4932 |
| [libcoap](block1-meta-four.json.gz#/windows/1) | 0123 | 4 | — | yes | 3 | 0 | PASS | PASS | PASS | — | 920 | 5344 |
| [Coaptic three](block1-meta-four.json.gz#/windows/2) | 0123 | 3 | 4.13 | yes | 2 | 0 | PASS | PASS | FAIL | 40248 | 828 | 4956 |
| [go-coap](block1-meta-four.json.gz#/windows/3) | 0123 | 4 | — | yes | 3 | 0 | PASS | PASS | PASS | — | 46476 | 8912 |
| [Coaptic short4](block1-meta-four.json.gz#/windows/4) | 0123 | 4 | — | yes | 3 | 0 | PASS | PASS | PASS | 32728 | 824 | 4940 |
| [coap-rs](block1-meta-four.json.gz#/windows/5) | 0123 | 4 | — | yes | 3 | 75 | FAIL | FAIL | FAIL | — | 884 | 5212 |
| [aiocoap](block1-meta-four.json.gz#/windows/6) | 0123 | 4 | — | yes | 3 | 0 | PASS | PASS | PASS | — | 19796 | 28320 |
| [aiocoap](block1-meta-four.json.gz#/windows/7) | 3210 | 4 | — | yes | 3 | 0 | PASS | PASS | PASS | — | 20224 | 28536 |
| [coap-rs](block1-meta-four.json.gz#/windows/8) | 3210 | 4 | — | yes | 3 | 75 | FAIL | FAIL | FAIL | — | 948 | 5224 |
| [Coaptic short4](block1-meta-four.json.gz#/windows/9) | 3210 | 4 | — | yes | 3 | 0 | PASS | PASS | PASS | 32728 | 828 | 4936 |
| [go-coap](block1-meta-four.json.gz#/windows/10) | 3210 | 4 | — | yes | 3 | 0 | PASS | PASS | PASS | — | 46528 | 8964 |
| [Coaptic three](block1-meta-four.json.gz#/windows/11) | 3210 | 3 | 4.13 | yes | 2 | 0 | PASS | PASS | FAIL | 40248 | 824 | 4956 |
| [libcoap](block1-meta-four.json.gz#/windows/12) | 3210 | 4 | — | yes | 3 | 0 | PASS | PASS | PASS | — | 920 | 5344 |
| [Coaptic four](block1-meta-four.json.gz#/windows/13) | 3210 | 4 | — | yes | 3 | 0 | PASS | PASS | PASS | 45016 | 808 | 4924 |

## Initial Size1 estimates

WIN-BLOCK1-SIZE1 at validation 0a456bf88edc3dd871cdf71f583ef3919a089e62. Coaptic 1efed8b86be1bf9380de3fc3862292826501db95.

What changes when the first block carries an accurate Size1 estimate?

Measure separate two, three and four operation targets. A smaller capacity can meet its own target. A refusal is a service observation, not an RFC violation.

Windows IPv4 UDP loopback. Repeat the four-slot series of WIN-BLOCK1-METADATA. Match images, sender roles, sampling points, block size, capacities and rotations. Processes, ports and readings vary by trial.

Include Size1 1024 in each initial request only. Hold up to four 960-byte prefixes. Finish only the most recent admission. On the last offered port start and finish a new 1024-byte body with a new tag, even after refusal. Then finish every remaining original in reverse admission order. Probe initially, after every prefix and after each final. Observe 120 ms of final silence.

First d admissions uninterrupted for depth d. Any remaining refusals must be contiguous at block zero with 4.13 or 5.03 and no Block1 option. No earlier effects. All Continue replies must carry M. Every admitted final needs 2.04 stored and exactly one new effect. The fresh PUT must succeed before finishing the other prefixes.

Record worker private and peak working set after initial GET, each original prefix check, single release, new prefix, fresh completion and drain. Inline App bytes already include configured storage. Keep all three memory measures separate.

An observed depth is a lower bound on that fixture. Identical bodies and aggregate effects do not establish per-body identity, equal configured maxima or allocation parity. No timing, CPU, leak, independent client, security or device grade.

Two, three and four grade the requested number of unfinished bodies. Survivors count previous admissions confirmed after fresh work. Read each pressure point in the original window under memory.

| Server | Ports | Held | Refused | New effect | Survivors | M clear | Two | Three | Four | App B | Private KiB at fourth | Peak KiB at drain |
|---|---|---:|---|---|---:|---:|---|---|---|---:|---:|---:|
| [Coaptic four](block1-size.json.gz#/windows/0) | 0123 | 4 | — | yes | 3 | 0 | PASS | PASS | PASS | 45016 | 832 | 4936 |
| [libcoap](block1-size.json.gz#/windows/1) | 0123 | 4 | — | yes | 3 | 0 | PASS | PASS | PASS | — | 916 | 5340 |
| [Coaptic three](block1-size.json.gz#/windows/2) | 0123 | 3 | 4.13 | yes | 2 | 0 | PASS | PASS | FAIL | 40248 | 828 | 4952 |
| [go-coap](block1-size.json.gz#/windows/3) | 0123 | 4 | — | yes | 3 | 0 | PASS | PASS | PASS | — | 46632 | 9084 |
| [Coaptic short4](block1-size.json.gz#/windows/4) | 0123 | 4 | — | yes | 3 | 0 | PASS | PASS | PASS | 32728 | 816 | 4936 |
| [coap-rs](block1-size.json.gz#/windows/5) | 0123 | 4 | — | yes | 3 | 75 | FAIL | FAIL | FAIL | — | 892 | 5216 |
| [aiocoap](block1-size.json.gz#/windows/6) | 0123 | 4 | — | yes | 3 | 0 | PASS | PASS | PASS | — | 20072 | 28548 |
| [aiocoap](block1-size.json.gz#/windows/7) | 3210 | 4 | — | yes | 3 | 0 | PASS | PASS | PASS | — | 20144 | 28720 |
| [coap-rs](block1-size.json.gz#/windows/8) | 3210 | 4 | — | yes | 3 | 75 | FAIL | FAIL | FAIL | — | 888 | 5216 |
| [Coaptic short4](block1-size.json.gz#/windows/9) | 3210 | 4 | — | yes | 3 | 0 | PASS | PASS | PASS | 32728 | 824 | 4936 |
| [go-coap](block1-size.json.gz#/windows/10) | 3210 | 4 | — | yes | 3 | 0 | PASS | PASS | PASS | — | 46496 | 8988 |
| [Coaptic three](block1-size.json.gz#/windows/11) | 3210 | 3 | 4.13 | yes | 2 | 0 | PASS | PASS | FAIL | 40248 | 820 | 4952 |
| [libcoap](block1-size.json.gz#/windows/12) | 3210 | 4 | — | yes | 3 | 0 | PASS | PASS | PASS | — | 912 | 5340 |
| [Coaptic four](block1-size.json.gz#/windows/13) | 3210 | 4 | — | yes | 3 | 0 | PASS | PASS | PASS | 45016 | 832 | 4932 |

Compare each service verdict, counter, admission, refusal and response with the no-estimate trial in the same order. Require the same outcome for this fixture. Differences require inspection. Size1 is elective. M determines completion. Acceptance of the transfer cannot demonstrate that a peer consumed the estimate.

**PASS** for parity with the no-estimate control. 14/14 matching trials across 1242 exchanges. Verified 70 Size1 options, four additional bytes each. See RFC 7959 section 4. The service failures above remain failures.

## Standalone Rust regressions

Standalone Rust checks. Includes integration tests and doctests. Both feature runs skip the idle test. The separate optimized NullIo run checks for nonzero elapsed time only. It cannot establish idle CPU, timing stability or peer rank.

[Test records](metadata-tests.json.gz) at 1efed8b86be1bf9380de3fc3862292826501db95.

- `cargo test --locked --offline --all-features` passed 1785 and skipped 1.
- `cargo test --locked --offline --no-default-features` passed 1106 and skipped 1.
- `cargo test --release --locked --offline --test idle_poll_bench -- --ignored --nocapture` passed 1 and skipped 0.

## Compact Q-Block receipt storage with the same classic upload workload

Validation 63d9c4cf18816a9eae39d9f59a02cae41bd0cfa8. Coaptic 1e43e5129076c8dc650d0ac5868d9eacc092ea2b against 9b7fe6d1a7f095d54e0193eec460dae75a122636. [Complete build and wire observations](block1-q-receipt.json.gz).

Same two and three service verdicts, admitted prefixes, confirmed effects, refusal types, atomic handling and reuse as the original for each arm and lane order. Whole bound App must shrink with identical body and exchange capacities. Retain all peer losses. No CPU ranking. Separate private allocation and peak working set.

Storage regression target **PASS**. 14 of 14 service results matched. 990 of 990 request and response pairs matched byte for byte in the same lane and position. The build field identifies the new producer. The reference field points to earlier controls. A matching product failure stays a failure. The App owns one transmit slot in addition to the listed receive slots. Slot and pool savings are already included. This measures a classic Block1 workload using shared storage. No Q-Block wire, peak memory, embedded target or CPU comparison follows.

| Receive slots | Earlier App B | Current App B | Saved B |
|---|---:|---:|---:|
| 2 × 4096 | 35552 | 35528 | 24 |
| 3 × 4096 | 40344 | 40312 | 32 |
| 3 × 1024 | 31128 | 31096 | 32 |

| Server | Port order | Prefixes acknowledged | Confirmed | Fresh write | M clear | Two | Three | App B | Private KiB | Peak KiB |
|---|---|---:|---:|---|---:|---|---|---:|---:|---:|
| [Coaptic 2 x 4096 B](block1-q-receipt.json.gz#/windows/0) | [0, 1, 2] | 2 | 2 | yes | 0 | PASS | FAIL | 35528 | 816 | 4936 |
| [libcoap 4.3.5](block1-q-receipt.json.gz#/windows/1) | [0, 1, 2] | 3 | 3 | yes | 0 | PASS | PASS | — | 912 | 5336 |
| [Coaptic 3 x 4096 B](block1-q-receipt.json.gz#/windows/2) | [0, 1, 2] | 3 | 3 | yes | 0 | PASS | PASS | 40312 | 824 | 4952 |
| [go-coap 3.6.0](block1-q-receipt.json.gz#/windows/3) | [0, 1, 2] | 3 | 3 | yes | 0 | PASS | PASS | — | 46512 | 8980 |
| [Coaptic 3 x 1024 B](block1-q-receipt.json.gz#/windows/4) | [0, 1, 2] | 3 | 3 | yes | 0 | PASS | PASS | 31096 | 816 | 4944 |
| [coap-rs 0.29.0](block1-q-receipt.json.gz#/windows/5) | [0, 1, 2] | 3 | 3 | yes | 60 | FAIL | FAIL | — | 956 | 5212 |
| [aiocoap 0.4.16](block1-q-receipt.json.gz#/windows/6) | [0, 1, 2] | 3 | 3 | yes | 0 | PASS | PASS | — | 20276 | 28556 |
| [aiocoap 0.4.16](block1-q-receipt.json.gz#/windows/7) | [2, 1, 0] | 3 | 3 | yes | 0 | PASS | PASS | — | 20072 | 28472 |
| [coap-rs 0.29.0](block1-q-receipt.json.gz#/windows/8) | [2, 1, 0] | 3 | 3 | yes | 60 | FAIL | FAIL | — | 952 | 5208 |
| [Coaptic 3 x 1024 B](block1-q-receipt.json.gz#/windows/9) | [2, 1, 0] | 3 | 3 | yes | 0 | PASS | PASS | 31096 | 812 | 4940 |
| [go-coap 3.6.0](block1-q-receipt.json.gz#/windows/10) | [2, 1, 0] | 3 | 3 | yes | 0 | PASS | PASS | — | 46572 | 8960 |
| [Coaptic 3 x 4096 B](block1-q-receipt.json.gz#/windows/11) | [2, 1, 0] | 3 | 3 | yes | 0 | PASS | PASS | 40312 | 824 | 4952 |
| [libcoap 4.3.5](block1-q-receipt.json.gz#/windows/12) | [2, 1, 0] | 3 | 3 | yes | 0 | PASS | PASS | — | 928 | 5344 |
| [Coaptic 2 x 4096 B](block1-q-receipt.json.gz#/windows/13) | [2, 1, 0] | 2 | 2 | yes | 0 | PASS | FAIL | 35528 | 816 | 4936 |

## Window-relative Q-Block metadata on the classic Block1 workload

Validation b1b9b9f94de4941b90899dd8c57aa1737c17d8e1. Coaptic 18909fa73a92b9ee328a08359ddd6bb5708e8f4f against 1e43e5129076c8dc650d0ac5868d9eacc092ea2b. [Current build and trials](block1-window.json.gz) · [earlier build and trials](block1-q-receipt.json.gz).

All 14 ordered service results and all request and reply bytes must match the 1e43e51 control. The fixed App must save at least eight bytes per configured transmit and receive slot in all three profiles without changing capacities or features. Do not offset a loss with another arm. All original product failures remain visible. This checks shared storage on classic Block1. No Q-Block wire result or CPU rank.

Storage regression target **PASS**. 14 of 14 service results matched. 990 of 990 request and response pairs matched. The bound App includes one transmit slot and all receive slots. The change in transfer size is included in this total.

| Receive slots | Earlier App B | Current App B | Saved B | Minimum B |
|---|---:|---:|---:|---:|
| 2 × 4096 | 35528 | 35504 | 24 | 24 |
| 3 × 4096 | 40312 | 40280 | 32 | 32 |
| 3 × 1024 | 31096 | 31064 | 32 | 32 |

| Server | Port order | Prefixes acknowledged | Confirmed | Fresh write | M clear | Two | Three | App B | Private KiB | Peak KiB |
|---|---|---:|---:|---|---:|---|---|---:|---:|---:|
| [Coaptic 2 x 4096 B](block1-window.json.gz#/windows/0) | [0, 1, 2] | 2 | 2 | yes | 0 | PASS | FAIL | 35504 | 812 | 4928 |
| [libcoap 4.3.5](block1-window.json.gz#/windows/1) | [0, 1, 2] | 3 | 3 | yes | 0 | PASS | PASS | — | 916 | 5344 |
| [Coaptic 3 x 4096 B](block1-window.json.gz#/windows/2) | [0, 1, 2] | 3 | 3 | yes | 0 | PASS | PASS | 40280 | 832 | 4940 |
| [go-coap 3.6.0](block1-window.json.gz#/windows/3) | [0, 1, 2] | 3 | 3 | yes | 0 | PASS | PASS | — | 46524 | 8932 |
| [Coaptic 3 x 1024 B](block1-window.json.gz#/windows/4) | [0, 1, 2] | 3 | 3 | yes | 0 | PASS | PASS | 31064 | 820 | 4928 |
| [coap-rs 0.29.0](block1-window.json.gz#/windows/5) | [0, 1, 2] | 3 | 3 | yes | 60 | FAIL | FAIL | — | 952 | 5212 |
| [aiocoap 0.4.16](block1-window.json.gz#/windows/6) | [0, 1, 2] | 3 | 3 | yes | 0 | PASS | PASS | — | 20036 | 28848 |
| [aiocoap 0.4.16](block1-window.json.gz#/windows/7) | [2, 1, 0] | 3 | 3 | yes | 0 | PASS | PASS | — | 20228 | 28652 |
| [coap-rs 0.29.0](block1-window.json.gz#/windows/8) | [2, 1, 0] | 3 | 3 | yes | 60 | FAIL | FAIL | — | 944 | 5220 |
| [Coaptic 3 x 1024 B](block1-window.json.gz#/windows/9) | [2, 1, 0] | 3 | 3 | yes | 0 | PASS | PASS | 31064 | 820 | 4928 |
| [go-coap 3.6.0](block1-window.json.gz#/windows/10) | [2, 1, 0] | 3 | 3 | yes | 0 | PASS | PASS | — | 46404 | 8852 |
| [Coaptic 3 x 4096 B](block1-window.json.gz#/windows/11) | [2, 1, 0] | 3 | 3 | yes | 0 | PASS | PASS | 40280 | 824 | 4936 |
| [libcoap 4.3.5](block1-window.json.gz#/windows/12) | [2, 1, 0] | 3 | 3 | yes | 0 | PASS | PASS | — | 912 | 5340 |
| [Coaptic 2 x 4096 B](block1-window.json.gz#/windows/13) | [2, 1, 0] | 2 | 2 | yes | 0 | PASS | FAIL | 35504 | 824 | 4936 |

## Which concurrent PUT advanced the application counter? · distinct ports and tags

Coaptic 1e43e5129076c8dc650d0ac5868d9eacc092ea2b · validation 0d9b2f41994a2c7da231d734d1930b7ff0037476 · [receipts](block1-marked.json.gz).

Same five server images as the compact upload control. Unprotected Windows IPv4 UDP loopback. Coaptic has three 4096 B RX body slots. Four driver ports. One CON at a time.

Start a fresh server. Hold three 1 KiB PUTs at 960 B each using 64 B blocks and independent ports, Request-Tags, tokens and MIDs. Rotate the recognized prefix among ports. The two other representations differ by XOR 1 and 2 throughout their prefixes. All final 64-byte payloads are identical. Finish in reverse. Probe after each prefix and final. Reuse the last opened sender with a new tag and recognized body. Reverse server and port order. Finish with a 120 ms quiet interval.

Atomic service profile. The exact 4.00 fixture response is an application contract.

All 45 prefix blocks must return 2.31 with M set. No early effect. Only the recognized body receives 2.04 stored and advances the counter by one. Other bodies require 4.00 and no effect. Reuse must produce one more 2.04 stored and one effect.

Six trials per stack. A matching response and a separate count change can locate the recognized body among three lanes. Rejection cannot distinguish the other two bodies from one another or prove their internal bytes. No process, capacity ceiling, CPU ranking, client stack, retransmission, protected or device claim.

The port and Request-Tag both differ. This cannot isolate either one. The all-lane checks are additional server controls outside the 370 scheduled cells.

Observed cost 8.857 s total including startup and quiet intervals. Median window 182.137 ms [173.209, 443.746]. Replies follow reverse opening order, then reuse.

| Window | Server | Open order | Recognized lane | Replies | Counts | Correct lane | Reuse | M clear | Atomic |
|---:|---|---|---:|---|---|---|---|---:|---|
| 0 | coaptic | [0, 1, 2] | 0 | ['4.00', '4.00', 'stored', 'stored'] | [0, 0, 0, 0, 0, 0, 1, 1, 2] | True | True | 0 | PASS |
| 1 | libcoap | [0, 1, 2] | 0 | ['4.00', '4.00', 'stored', 'stored'] | [0, 0, 0, 0, 0, 0, 1, 1, 2] | True | True | 0 | PASS |
| 2 | go-coap | [0, 1, 2] | 0 | ['4.00', '4.00', 'stored', 'stored'] | [0, 0, 0, 0, 0, 0, 1, 1, 2] | True | True | 0 | PASS |
| 3 | coap-rs | [0, 1, 2] | 0 | ['4.00', '4.00', 'stored', 'stored'] | [0, 0, 0, 0, 0, 0, 1, 1, 2] | True | True | 60 | FAIL |
| 4 | aiocoap | [0, 1, 2] | 0 | ['4.00', '4.00', 'stored', 'stored'] | [0, 0, 0, 0, 0, 0, 1, 1, 2] | True | True | 0 | PASS |
| 5 | coaptic | [0, 1, 2] | 1 | ['4.00', 'stored', '4.00', 'stored'] | [0, 0, 0, 0, 0, 1, 1, 1, 2] | True | True | 0 | PASS |
| 6 | libcoap | [0, 1, 2] | 1 | ['4.00', 'stored', '4.00', 'stored'] | [0, 0, 0, 0, 0, 1, 1, 1, 2] | True | True | 0 | PASS |
| 7 | go-coap | [0, 1, 2] | 1 | ['4.00', 'stored', '4.00', 'stored'] | [0, 0, 0, 0, 0, 1, 1, 1, 2] | True | True | 0 | PASS |
| 8 | coap-rs | [0, 1, 2] | 1 | ['4.00', 'stored', '4.00', 'stored'] | [0, 0, 0, 0, 0, 1, 1, 1, 2] | True | True | 60 | FAIL |
| 9 | aiocoap | [0, 1, 2] | 1 | ['4.00', 'stored', '4.00', 'stored'] | [0, 0, 0, 0, 0, 1, 1, 1, 2] | True | True | 0 | PASS |
| 10 | coaptic | [0, 1, 2] | 2 | ['stored', '4.00', '4.00', 'stored'] | [0, 0, 0, 0, 1, 1, 1, 1, 2] | True | True | 0 | PASS |
| 11 | libcoap | [0, 1, 2] | 2 | ['stored', '4.00', '4.00', 'stored'] | [0, 0, 0, 0, 1, 1, 1, 1, 2] | True | True | 0 | PASS |
| 12 | go-coap | [0, 1, 2] | 2 | ['stored', '4.00', '4.00', 'stored'] | [0, 0, 0, 0, 1, 1, 1, 1, 2] | True | True | 0 | PASS |
| 13 | coap-rs | [0, 1, 2] | 2 | ['stored', '4.00', '4.00', 'stored'] | [0, 0, 0, 0, 1, 1, 1, 1, 2] | True | True | 60 | FAIL |
| 14 | aiocoap | [0, 1, 2] | 2 | ['stored', '4.00', '4.00', 'stored'] | [0, 0, 0, 0, 1, 1, 1, 1, 2] | True | True | 0 | PASS |
| 15 | aiocoap | [2, 1, 0] | 0 | ['stored', '4.00', '4.00', 'stored'] | [0, 0, 0, 0, 1, 1, 1, 1, 2] | True | True | 0 | PASS |
| 16 | coap-rs | [2, 1, 0] | 0 | ['stored', '4.00', '4.00', 'stored'] | [0, 0, 0, 0, 1, 1, 1, 1, 2] | True | True | 60 | FAIL |
| 17 | go-coap | [2, 1, 0] | 0 | ['stored', '4.00', '4.00', 'stored'] | [0, 0, 0, 0, 1, 1, 1, 1, 2] | True | True | 0 | PASS |
| 18 | libcoap | [2, 1, 0] | 0 | ['stored', '4.00', '4.00', 'stored'] | [0, 0, 0, 0, 1, 1, 1, 1, 2] | True | True | 0 | PASS |
| 19 | coaptic | [2, 1, 0] | 0 | ['stored', '4.00', '4.00', 'stored'] | [0, 0, 0, 0, 1, 1, 1, 1, 2] | True | True | 0 | PASS |
| 20 | aiocoap | [2, 1, 0] | 1 | ['4.00', 'stored', '4.00', 'stored'] | [0, 0, 0, 0, 0, 1, 1, 1, 2] | True | True | 0 | PASS |
| 21 | coap-rs | [2, 1, 0] | 1 | ['4.00', 'stored', '4.00', 'stored'] | [0, 0, 0, 0, 0, 1, 1, 1, 2] | True | True | 60 | FAIL |
| 22 | go-coap | [2, 1, 0] | 1 | ['4.00', 'stored', '4.00', 'stored'] | [0, 0, 0, 0, 0, 1, 1, 1, 2] | True | True | 0 | PASS |
| 23 | libcoap | [2, 1, 0] | 1 | ['4.00', 'stored', '4.00', 'stored'] | [0, 0, 0, 0, 0, 1, 1, 1, 2] | True | True | 0 | PASS |
| 24 | coaptic | [2, 1, 0] | 1 | ['4.00', 'stored', '4.00', 'stored'] | [0, 0, 0, 0, 0, 1, 1, 1, 2] | True | True | 0 | PASS |
| 25 | aiocoap | [2, 1, 0] | 2 | ['4.00', '4.00', 'stored', 'stored'] | [0, 0, 0, 0, 0, 0, 1, 1, 2] | True | True | 0 | PASS |
| 26 | coap-rs | [2, 1, 0] | 2 | ['4.00', '4.00', 'stored', 'stored'] | [0, 0, 0, 0, 0, 0, 1, 1, 2] | True | True | 60 | FAIL |
| 27 | go-coap | [2, 1, 0] | 2 | ['4.00', '4.00', 'stored', 'stored'] | [0, 0, 0, 0, 0, 0, 1, 1, 2] | True | True | 0 | PASS |
| 28 | libcoap | [2, 1, 0] | 2 | ['4.00', '4.00', 'stored', 'stored'] | [0, 0, 0, 0, 0, 0, 1, 1, 2] | True | True | 0 | PASS |
| 29 | coaptic | [2, 1, 0] | 2 | ['4.00', '4.00', 'stored', 'stored'] | [0, 0, 0, 0, 0, 0, 1, 1, 2] | True | True | 0 | PASS |

## Which concurrent PUT advanced the application counter? · shared-port

Coaptic 1e43e5129076c8dc650d0ac5868d9eacc092ea2b · validation 87e49eb86d219fef09565e6a9c9bddbc32c9f617 · [receipts](block1-shared-port.json.gz).

Fresh window and same pinned unprotected server per trial. Windows UDP IPv4 loopback. Three logical transfers and one probe. One CON at a time. All four driver ports remain bound. Send every PUT from socket 0 with distinct tags. The probe socket is unchanged.

Start a fresh server. Hold three 1 KiB PUTs at 960 B each using 64 B blocks and fresh tokens and MIDs per request. Rotate the recognized prefix among logical uploads. The two other representations differ by XOR 1 and 2 throughout their prefixes. All final 64-byte payloads are identical. Finish in reverse. Probe after each prefix and final. Reuse the last opened lane with a new tag and recognized body. Reverse server and lane opening order. Finish with a 120 ms quiet interval. Send every PUT from socket 0 with distinct tags. The probe socket is unchanged. A separate socket carries all counter probes.

Profile offers three overlapping transfers. 4.00 is a fixture choice. Record capacity refusal and incomplete assembly as service losses. They do not alone establish a protocol violation or incorrect effect.

All 45 prefix blocks must return 2.31 with M set. No early effect. Only the recognized body receives 2.04 stored and advances the counter by one. Other bodies require 4.00 and no effect. Reuse must produce one more 2.04 stored and one effect.

Six trials per stack. A matching response and a separate count change can locate the recognized body among three lanes. Rejection cannot distinguish the other two bodies from one another or prove their internal bytes. No process, capacity ceiling, CPU ranking, client stack, retransmission, protected or device claim. A single identity change does not reveal internal lookup keys. A refusal stops that prefix. Keep each observed failure. No schedule upgrade.

Each row is an application observation with three logical uploads. The lane is the operation index. The same port carries all three in shared-port. In shared-tag three separate ports use tag 01. The fourth PUT always uses a fresh tag. A reuse pass requires a fresh 2.04 stored and one more effect relative to the preceding count. It cannot repair an earlier loss. Current observations do not identify an internal cause.

Observed cost 8.996 s total including startup and quiet intervals. Median window 181.894 ms [175.646, 445.618]. Replies follow reverse opening order, then reuse.

| Window | Server | Open order | Recognized lane | Replies | Counts | Correct lane | Reuse | M clear | Atomic |
|---:|---|---|---:|---|---|---|---|---:|---|
| 0 | coaptic | [0, 1, 2] | 0 | ['4.00', '4.00', 'stored', 'stored'] | [0, 0, 0, 0, 0, 0, 1, 1, 2] | True | True | 0 | PASS |
| 1 | libcoap | [0, 1, 2] | 0 | ['4.00', '4.00', 'stored', 'stored'] | [0, 0, 0, 0, 0, 0, 1, 1, 2] | True | True | 0 | PASS |
| 2 | go-coap | [0, 1, 2] | 0 | ['4.00', '4.00', 'stored', 'stored'] | [0, 0, 0, 0, 0, 0, 1, 1, 2] | True | True | 0 | PASS |
| 3 | coap-rs | [0, 1, 2] | 0 | ['4.00', '4.00', '4.00', 'stored'] | [0, 0, 0, 0, 0, 0, 0, 0, 1] | False | True | 60 | FAIL |
| 4 | aiocoap | [0, 1, 2] | 0 | ['4.00', '4.00', 'stored', 'stored'] | [0, 0, 0, 0, 0, 0, 1, 1, 2] | True | True | 0 | PASS |
| 5 | coaptic | [0, 1, 2] | 1 | ['4.00', 'stored', '4.00', 'stored'] | [0, 0, 0, 0, 0, 1, 1, 1, 2] | True | True | 0 | PASS |
| 6 | libcoap | [0, 1, 2] | 1 | ['4.00', 'stored', '4.00', 'stored'] | [0, 0, 0, 0, 0, 1, 1, 1, 2] | True | True | 0 | PASS |
| 7 | go-coap | [0, 1, 2] | 1 | ['4.00', 'stored', '4.00', 'stored'] | [0, 0, 0, 0, 0, 1, 1, 1, 2] | True | True | 0 | PASS |
| 8 | coap-rs | [0, 1, 2] | 1 | ['4.00', '4.00', '4.00', 'stored'] | [0, 0, 0, 0, 0, 0, 0, 0, 1] | False | True | 60 | FAIL |
| 9 | aiocoap | [0, 1, 2] | 1 | ['4.00', 'stored', '4.00', 'stored'] | [0, 0, 0, 0, 0, 1, 1, 1, 2] | True | True | 0 | PASS |
| 10 | coaptic | [0, 1, 2] | 2 | ['stored', '4.00', '4.00', 'stored'] | [0, 0, 0, 0, 1, 1, 1, 1, 2] | True | True | 0 | PASS |
| 11 | libcoap | [0, 1, 2] | 2 | ['stored', '4.00', '4.00', 'stored'] | [0, 0, 0, 0, 1, 1, 1, 1, 2] | True | True | 0 | PASS |
| 12 | go-coap | [0, 1, 2] | 2 | ['stored', '4.00', '4.00', 'stored'] | [0, 0, 0, 0, 1, 1, 1, 1, 2] | True | True | 0 | PASS |
| 13 | coap-rs | [0, 1, 2] | 2 | ['stored', '4.00', '4.00', 'stored'] | [0, 0, 0, 0, 1, 1, 1, 1, 2] | True | True | 60 | FAIL |
| 14 | aiocoap | [0, 1, 2] | 2 | ['stored', '4.00', '4.00', 'stored'] | [0, 0, 0, 0, 1, 1, 1, 1, 2] | True | True | 0 | PASS |
| 15 | aiocoap | [2, 1, 0] | 0 | ['stored', '4.00', '4.00', 'stored'] | [0, 0, 0, 0, 1, 1, 1, 1, 2] | True | True | 0 | PASS |
| 16 | coap-rs | [2, 1, 0] | 0 | ['stored', '4.00', '4.00', 'stored'] | [0, 0, 0, 0, 1, 1, 1, 1, 2] | True | True | 60 | FAIL |
| 17 | go-coap | [2, 1, 0] | 0 | ['stored', '4.00', '4.00', 'stored'] | [0, 0, 0, 0, 1, 1, 1, 1, 2] | True | True | 0 | PASS |
| 18 | libcoap | [2, 1, 0] | 0 | ['stored', '4.00', '4.00', 'stored'] | [0, 0, 0, 0, 1, 1, 1, 1, 2] | True | True | 0 | PASS |
| 19 | coaptic | [2, 1, 0] | 0 | ['stored', '4.00', '4.00', 'stored'] | [0, 0, 0, 0, 1, 1, 1, 1, 2] | True | True | 0 | PASS |
| 20 | aiocoap | [2, 1, 0] | 1 | ['4.00', 'stored', '4.00', 'stored'] | [0, 0, 0, 0, 0, 1, 1, 1, 2] | True | True | 0 | PASS |
| 21 | coap-rs | [2, 1, 0] | 1 | ['4.00', '4.00', '4.00', 'stored'] | [0, 0, 0, 0, 0, 0, 0, 0, 1] | False | True | 60 | FAIL |
| 22 | go-coap | [2, 1, 0] | 1 | ['4.00', 'stored', '4.00', 'stored'] | [0, 0, 0, 0, 0, 1, 1, 1, 2] | True | True | 0 | PASS |
| 23 | libcoap | [2, 1, 0] | 1 | ['4.00', 'stored', '4.00', 'stored'] | [0, 0, 0, 0, 0, 1, 1, 1, 2] | True | True | 0 | PASS |
| 24 | coaptic | [2, 1, 0] | 1 | ['4.00', 'stored', '4.00', 'stored'] | [0, 0, 0, 0, 0, 1, 1, 1, 2] | True | True | 0 | PASS |
| 25 | aiocoap | [2, 1, 0] | 2 | ['4.00', '4.00', 'stored', 'stored'] | [0, 0, 0, 0, 0, 0, 1, 1, 2] | True | True | 0 | PASS |
| 26 | coap-rs | [2, 1, 0] | 2 | ['4.00', '4.00', '4.00', 'stored'] | [0, 0, 0, 0, 0, 0, 0, 0, 1] | False | True | 60 | FAIL |
| 27 | go-coap | [2, 1, 0] | 2 | ['4.00', '4.00', 'stored', 'stored'] | [0, 0, 0, 0, 0, 0, 1, 1, 2] | True | True | 0 | PASS |
| 28 | libcoap | [2, 1, 0] | 2 | ['4.00', '4.00', 'stored', 'stored'] | [0, 0, 0, 0, 0, 0, 1, 1, 2] | True | True | 0 | PASS |
| 29 | coaptic | [2, 1, 0] | 2 | ['4.00', '4.00', 'stored', 'stored'] | [0, 0, 0, 0, 0, 0, 1, 1, 2] | True | True | 0 | PASS |

## Which concurrent PUT advanced the application counter? · shared-tag

Coaptic 1e43e5129076c8dc650d0ac5868d9eacc092ea2b · validation 87e49eb86d219fef09565e6a9c9bddbc32c9f617 · [receipts](block1-shared-tag.json.gz).

Fresh window and same pinned unprotected server per trial. Windows UDP IPv4 loopback. Three logical transfers and one probe. One CON at a time. All four driver ports remain bound. Use tag 01 for the first three PUTs from distinct sockets. Reuse has a new tag.

Start a fresh server. Hold three 1 KiB PUTs at 960 B each using 64 B blocks and fresh tokens and MIDs per request. Rotate the recognized prefix among ports. The two other representations differ by XOR 1 and 2 throughout their prefixes. All final 64-byte payloads are identical. Finish in reverse. Probe after each prefix and final. Reuse the last opened sender with a new tag and recognized body. Reverse server and port order. Finish with a 120 ms quiet interval. Use tag 01 for the first three PUTs from distinct sockets. Reuse has a new tag.

Profile offers three overlapping transfers. 4.00 is a fixture choice. Record capacity refusal and incomplete assembly as service losses. They do not alone establish a protocol violation or incorrect effect.

All 45 prefix blocks must return 2.31 with M set. No early effect. Only the recognized body receives 2.04 stored and advances the counter by one. Other bodies require 4.00 and no effect. Reuse must produce one more 2.04 stored and one effect.

Six trials per stack. A matching response and a separate count change can locate the recognized body among three lanes. Rejection cannot distinguish the other two bodies from one another or prove their internal bytes. No process, capacity ceiling, CPU ranking, client stack, retransmission, protected or device claim. A single identity change does not reveal internal lookup keys. A refusal stops that prefix. Keep each observed failure. No schedule upgrade.

Each row is an application observation with three logical uploads. The lane is the operation index. The same port carries all three in shared-port. In shared-tag three separate ports use tag 01. The fourth PUT always uses a fresh tag. A reuse pass requires a fresh 2.04 stored and one more effect relative to the preceding count. It cannot repair an earlier loss. Current observations do not identify an internal cause.

Observed cost 9.018 s total including startup and quiet intervals. Median window 187.762 ms [175.000, 456.396]. Replies follow reverse opening order, then reuse.

| Window | Server | Open order | Recognized lane | Replies | Counts | Correct lane | Reuse | M clear | Atomic |
|---:|---|---|---:|---|---|---|---|---:|---|
| 0 | coaptic | [0, 1, 2] | 0 | ['4.00', '4.00', 'stored', 'stored'] | [0, 0, 0, 0, 0, 0, 1, 1, 2] | True | True | 0 | PASS |
| 1 | libcoap | [0, 1, 2] | 0 | ['4.00', '4.00', 'stored', 'stored'] | [0, 0, 0, 0, 0, 0, 1, 1, 2] | True | True | 0 | PASS |
| 2 | go-coap | [0, 1, 2] | 0 | ['4.00', '4.00', 'stored', 'stored'] | [0, 0, 0, 0, 0, 0, 1, 1, 2] | True | True | 0 | PASS |
| 3 | coap-rs | [0, 1, 2] | 0 | ['4.00', '4.00', 'stored', 'stored'] | [0, 0, 0, 0, 0, 0, 1, 1, 2] | True | True | 60 | FAIL |
| 4 | aiocoap | [0, 1, 2] | 0 | ['4.00', '4.00', 'stored', 'stored'] | [0, 0, 0, 0, 0, 0, 1, 1, 2] | True | True | 0 | PASS |
| 5 | coaptic | [0, 1, 2] | 1 | ['4.00', 'stored', '4.00', 'stored'] | [0, 0, 0, 0, 0, 1, 1, 1, 2] | True | True | 0 | PASS |
| 6 | libcoap | [0, 1, 2] | 1 | ['4.00', 'stored', '4.00', 'stored'] | [0, 0, 0, 0, 0, 1, 1, 1, 2] | True | True | 0 | PASS |
| 7 | go-coap | [0, 1, 2] | 1 | ['4.00', 'stored', '4.00', 'stored'] | [0, 0, 0, 0, 0, 1, 1, 1, 2] | True | True | 0 | PASS |
| 8 | coap-rs | [0, 1, 2] | 1 | ['4.00', 'stored', '4.00', 'stored'] | [0, 0, 0, 0, 0, 1, 1, 1, 2] | True | True | 60 | FAIL |
| 9 | aiocoap | [0, 1, 2] | 1 | ['4.00', 'stored', '4.00', 'stored'] | [0, 0, 0, 0, 0, 1, 1, 1, 2] | True | True | 0 | PASS |
| 10 | coaptic | [0, 1, 2] | 2 | ['stored', '4.00', '4.00', 'stored'] | [0, 0, 0, 0, 1, 1, 1, 1, 2] | True | True | 0 | PASS |
| 11 | libcoap | [0, 1, 2] | 2 | ['stored', '4.00', '4.00', 'stored'] | [0, 0, 0, 0, 1, 1, 1, 1, 2] | True | True | 0 | PASS |
| 12 | go-coap | [0, 1, 2] | 2 | ['stored', '4.00', '4.00', 'stored'] | [0, 0, 0, 0, 1, 1, 1, 1, 2] | True | True | 0 | PASS |
| 13 | coap-rs | [0, 1, 2] | 2 | ['stored', '4.00', '4.00', 'stored'] | [0, 0, 0, 0, 1, 1, 1, 1, 2] | True | True | 60 | FAIL |
| 14 | aiocoap | [0, 1, 2] | 2 | ['stored', '4.00', '4.00', 'stored'] | [0, 0, 0, 0, 1, 1, 1, 1, 2] | True | True | 0 | PASS |
| 15 | aiocoap | [2, 1, 0] | 0 | ['stored', '4.00', '4.00', 'stored'] | [0, 0, 0, 0, 1, 1, 1, 1, 2] | True | True | 0 | PASS |
| 16 | coap-rs | [2, 1, 0] | 0 | ['stored', '4.00', '4.00', 'stored'] | [0, 0, 0, 0, 1, 1, 1, 1, 2] | True | True | 60 | FAIL |
| 17 | go-coap | [2, 1, 0] | 0 | ['stored', '4.00', '4.00', 'stored'] | [0, 0, 0, 0, 1, 1, 1, 1, 2] | True | True | 0 | PASS |
| 18 | libcoap | [2, 1, 0] | 0 | ['stored', '4.00', '4.00', 'stored'] | [0, 0, 0, 0, 1, 1, 1, 1, 2] | True | True | 0 | PASS |
| 19 | coaptic | [2, 1, 0] | 0 | ['stored', '4.00', '4.00', 'stored'] | [0, 0, 0, 0, 1, 1, 1, 1, 2] | True | True | 0 | PASS |
| 20 | aiocoap | [2, 1, 0] | 1 | ['4.00', 'stored', '4.00', 'stored'] | [0, 0, 0, 0, 0, 1, 1, 1, 2] | True | True | 0 | PASS |
| 21 | coap-rs | [2, 1, 0] | 1 | ['4.00', 'stored', '4.00', 'stored'] | [0, 0, 0, 0, 0, 1, 1, 1, 2] | True | True | 60 | FAIL |
| 22 | go-coap | [2, 1, 0] | 1 | ['4.00', 'stored', '4.00', 'stored'] | [0, 0, 0, 0, 0, 1, 1, 1, 2] | True | True | 0 | PASS |
| 23 | libcoap | [2, 1, 0] | 1 | ['4.00', 'stored', '4.00', 'stored'] | [0, 0, 0, 0, 0, 1, 1, 1, 2] | True | True | 0 | PASS |
| 24 | coaptic | [2, 1, 0] | 1 | ['4.00', 'stored', '4.00', 'stored'] | [0, 0, 0, 0, 0, 1, 1, 1, 2] | True | True | 0 | PASS |
| 25 | aiocoap | [2, 1, 0] | 2 | ['4.00', '4.00', 'stored', 'stored'] | [0, 0, 0, 0, 0, 0, 1, 1, 2] | True | True | 0 | PASS |
| 26 | coap-rs | [2, 1, 0] | 2 | ['4.00', '4.00', 'stored', 'stored'] | [0, 0, 0, 0, 0, 0, 1, 1, 2] | True | True | 60 | FAIL |
| 27 | go-coap | [2, 1, 0] | 2 | ['4.00', '4.00', 'stored', 'stored'] | [0, 0, 0, 0, 0, 0, 1, 1, 2] | True | True | 0 | PASS |
| 28 | libcoap | [2, 1, 0] | 2 | ['4.00', '4.00', 'stored', 'stored'] | [0, 0, 0, 0, 0, 0, 1, 1, 2] | True | True | 0 | PASS |
| 29 | coaptic | [2, 1, 0] | 2 | ['4.00', '4.00', 'stored', 'stored'] | [0, 0, 0, 0, 0, 0, 1, 1, 2] | True | True | 0 | PASS |

## Does the order of completion change which PUT succeeds?

One UDP sender, three Request-Tags and three unfinished PUTs. Only one prefix belongs to the accepted body. Each cell shows how often that PUT alone received 2.04 stored and advanced the counter. Each opening and finishing pair occurs twice. Wrong lane means another final received the sole success and effect. The counter does not reveal the bytes inside the server. Reuse and atomic service are separate. Atomic service also requires M set on Continue and successful reuse. The first 30 windows also appear under Upload identity. No release credit or CPU rank.

Positions in the table start at 1. Receipt indices and lane IDs start at 0. Replies are in completion order, then reuse. Counts include all nine probes.

**WIN-BLOCK1-SHARED-PORT** · validation 87e49eb86d219fef09565e6a9c9bddbc32c9f617 · Coaptic 1e43e5129076c8dc650d0ac5868d9eacc092ea2b · [receipts](block1-shared-port.json.gz) · 8.996 s including startup and quiet intervals.

Start a fresh server. Hold three 1 KiB PUTs at 960 B each using 64 B blocks and fresh tokens and MIDs per request. Rotate the recognized prefix among logical uploads. The two other representations differ by XOR 1 and 2 throughout their prefixes. All final 64-byte payloads are identical. Finish in reverse. Probe after each prefix and final. Reuse the last opened lane with a new tag and recognized body. Reverse server and lane opening order. Finish with a 120 ms quiet interval. Send every PUT from socket 0 with distinct tags. The probe socket is unchanged. A separate socket carries all counter probes.

**WIN-BLOCK1-ORDER-MIDDLE-FIRST** · validation 67648e7130063b929563fe62d379698bc81b3795 · Coaptic 1e43e5129076c8dc650d0ac5868d9eacc092ea2b · [receipts](block1-middle-first.json.gz) · 8.932 s including startup and quiet intervals.

Start a fresh server. Hold three 1 KiB PUTs at 960 B each using 64 B blocks and fresh tokens and MIDs per request. Rotate the recognized prefix among logical uploads. The two other representations differ by XOR 1 and 2 throughout their prefixes. All final 64-byte payloads are identical. Finish in zero-based opening positions [1, 0, 2]. Probe after each prefix and final. Reuse the last opened lane with a new tag and recognized body. Reverse server and lane opening order. Finish with a 120 ms quiet interval. Send every PUT from socket 0 with distinct tags. The probe socket is unchanged. A separate socket carries all counter probes.

**WIN-BLOCK1-ORDER-FIRST-FIRST** · validation 67648e7130063b929563fe62d379698bc81b3795 · Coaptic 1e43e5129076c8dc650d0ac5868d9eacc092ea2b · [receipts](block1-first-first.json.gz) · 9.039 s including startup and quiet intervals.

Start a fresh server. Hold three 1 KiB PUTs at 960 B each using 64 B blocks and fresh tokens and MIDs per request. Rotate the recognized prefix among logical uploads. The two other representations differ by XOR 1 and 2 throughout their prefixes. All final 64-byte payloads are identical. Finish in zero-based opening positions [0, 2, 1]. Probe after each prefix and final. Reuse the last opened lane with a new tag and recognized body. Reverse server and lane opening order. Finish with a 120 ms quiet interval. Send every PUT from socket 0 with distinct tags. The probe socket is unchanged. A separate socket carries all counter probes.

| Server | Opened | Finished | Outcome | File | Window | Open lanes | Final lanes | Expected lane | Replies | Counts | Reuse | M clear | Atomic |
|---|---:|---:|---|---|---:|---|---|---:|---|---|---|---:|---|
| aiocoap | 1 | 1 | correct | block1-first-first.json.gz | 4 | [0, 1, 2] | [0, 2, 1] | 0 | ['stored', '4.00', '4.00', 'stored'] | [0, 0, 0, 0, 1, 1, 1, 1, 2] | True | 0 | PASS |
| aiocoap | 1 | 1 | correct | block1-first-first.json.gz | 25 | [2, 1, 0] | [2, 0, 1] | 2 | ['stored', '4.00', '4.00', 'stored'] | [0, 0, 0, 0, 1, 1, 1, 1, 2] | True | 0 | PASS |
| aiocoap | 1 | 2 | correct | block1-middle-first.json.gz | 4 | [0, 1, 2] | [1, 0, 2] | 0 | ['4.00', 'stored', '4.00', 'stored'] | [0, 0, 0, 0, 0, 1, 1, 1, 2] | True | 0 | PASS |
| aiocoap | 1 | 2 | correct | block1-middle-first.json.gz | 25 | [2, 1, 0] | [1, 2, 0] | 2 | ['4.00', 'stored', '4.00', 'stored'] | [0, 0, 0, 0, 0, 1, 1, 1, 2] | True | 0 | PASS |
| aiocoap | 1 | 3 | correct | block1-shared-port.json.gz | 4 | [0, 1, 2] | [2, 1, 0] | 0 | ['4.00', '4.00', 'stored', 'stored'] | [0, 0, 0, 0, 0, 0, 1, 1, 2] | True | 0 | PASS |
| aiocoap | 1 | 3 | correct | block1-shared-port.json.gz | 25 | [2, 1, 0] | [0, 1, 2] | 2 | ['4.00', '4.00', 'stored', 'stored'] | [0, 0, 0, 0, 0, 0, 1, 1, 2] | True | 0 | PASS |
| aiocoap | 2 | 1 | correct | block1-middle-first.json.gz | 9 | [0, 1, 2] | [1, 0, 2] | 1 | ['stored', '4.00', '4.00', 'stored'] | [0, 0, 0, 0, 1, 1, 1, 1, 2] | True | 0 | PASS |
| aiocoap | 2 | 1 | correct | block1-middle-first.json.gz | 20 | [2, 1, 0] | [1, 2, 0] | 1 | ['stored', '4.00', '4.00', 'stored'] | [0, 0, 0, 0, 1, 1, 1, 1, 2] | True | 0 | PASS |
| aiocoap | 2 | 2 | correct | block1-shared-port.json.gz | 9 | [0, 1, 2] | [2, 1, 0] | 1 | ['4.00', 'stored', '4.00', 'stored'] | [0, 0, 0, 0, 0, 1, 1, 1, 2] | True | 0 | PASS |
| aiocoap | 2 | 2 | correct | block1-shared-port.json.gz | 20 | [2, 1, 0] | [0, 1, 2] | 1 | ['4.00', 'stored', '4.00', 'stored'] | [0, 0, 0, 0, 0, 1, 1, 1, 2] | True | 0 | PASS |
| aiocoap | 2 | 3 | correct | block1-first-first.json.gz | 9 | [0, 1, 2] | [0, 2, 1] | 1 | ['4.00', '4.00', 'stored', 'stored'] | [0, 0, 0, 0, 0, 0, 1, 1, 2] | True | 0 | PASS |
| aiocoap | 2 | 3 | correct | block1-first-first.json.gz | 20 | [2, 1, 0] | [2, 0, 1] | 1 | ['4.00', '4.00', 'stored', 'stored'] | [0, 0, 0, 0, 0, 0, 1, 1, 2] | True | 0 | PASS |
| aiocoap | 3 | 1 | correct | block1-shared-port.json.gz | 14 | [0, 1, 2] | [2, 1, 0] | 2 | ['stored', '4.00', '4.00', 'stored'] | [0, 0, 0, 0, 1, 1, 1, 1, 2] | True | 0 | PASS |
| aiocoap | 3 | 1 | correct | block1-shared-port.json.gz | 15 | [2, 1, 0] | [0, 1, 2] | 0 | ['stored', '4.00', '4.00', 'stored'] | [0, 0, 0, 0, 1, 1, 1, 1, 2] | True | 0 | PASS |
| aiocoap | 3 | 2 | correct | block1-first-first.json.gz | 14 | [0, 1, 2] | [0, 2, 1] | 2 | ['4.00', 'stored', '4.00', 'stored'] | [0, 0, 0, 0, 0, 1, 1, 1, 2] | True | 0 | PASS |
| aiocoap | 3 | 2 | correct | block1-first-first.json.gz | 15 | [2, 1, 0] | [2, 0, 1] | 0 | ['4.00', 'stored', '4.00', 'stored'] | [0, 0, 0, 0, 0, 1, 1, 1, 2] | True | 0 | PASS |
| aiocoap | 3 | 3 | correct | block1-middle-first.json.gz | 14 | [0, 1, 2] | [1, 0, 2] | 2 | ['4.00', '4.00', 'stored', 'stored'] | [0, 0, 0, 0, 0, 0, 1, 1, 2] | True | 0 | PASS |
| aiocoap | 3 | 3 | correct | block1-middle-first.json.gz | 15 | [2, 1, 0] | [1, 2, 0] | 0 | ['4.00', '4.00', 'stored', 'stored'] | [0, 0, 0, 0, 0, 0, 1, 1, 2] | True | 0 | PASS |
| coap-rs | 1 | 1 | no effect | block1-first-first.json.gz | 3 | [0, 1, 2] | [0, 2, 1] | 0 | ['4.00', '4.00', '4.00', 'stored'] | [0, 0, 0, 0, 0, 0, 0, 0, 1] | True | 60 | FAIL |
| coap-rs | 1 | 1 | no effect | block1-first-first.json.gz | 26 | [2, 1, 0] | [2, 0, 1] | 2 | ['4.00', '4.00', '4.00', 'stored'] | [0, 0, 0, 0, 0, 0, 0, 0, 1] | True | 60 | FAIL |
| coap-rs | 1 | 2 | no effect | block1-middle-first.json.gz | 3 | [0, 1, 2] | [1, 0, 2] | 0 | ['4.00', '4.00', '4.00', 'stored'] | [0, 0, 0, 0, 0, 0, 0, 0, 1] | True | 60 | FAIL |
| coap-rs | 1 | 2 | no effect | block1-middle-first.json.gz | 26 | [2, 1, 0] | [1, 2, 0] | 2 | ['4.00', '4.00', '4.00', 'stored'] | [0, 0, 0, 0, 0, 0, 0, 0, 1] | True | 60 | FAIL |
| coap-rs | 1 | 3 | no effect | block1-shared-port.json.gz | 3 | [0, 1, 2] | [2, 1, 0] | 0 | ['4.00', '4.00', '4.00', 'stored'] | [0, 0, 0, 0, 0, 0, 0, 0, 1] | True | 60 | FAIL |
| coap-rs | 1 | 3 | no effect | block1-shared-port.json.gz | 26 | [2, 1, 0] | [0, 1, 2] | 2 | ['4.00', '4.00', '4.00', 'stored'] | [0, 0, 0, 0, 0, 0, 0, 0, 1] | True | 60 | FAIL |
| coap-rs | 2 | 1 | no effect | block1-middle-first.json.gz | 8 | [0, 1, 2] | [1, 0, 2] | 1 | ['4.00', '4.00', '4.00', 'stored'] | [0, 0, 0, 0, 0, 0, 0, 0, 1] | True | 60 | FAIL |
| coap-rs | 2 | 1 | no effect | block1-middle-first.json.gz | 21 | [2, 1, 0] | [1, 2, 0] | 1 | ['4.00', '4.00', '4.00', 'stored'] | [0, 0, 0, 0, 0, 0, 0, 0, 1] | True | 60 | FAIL |
| coap-rs | 2 | 2 | no effect | block1-shared-port.json.gz | 8 | [0, 1, 2] | [2, 1, 0] | 1 | ['4.00', '4.00', '4.00', 'stored'] | [0, 0, 0, 0, 0, 0, 0, 0, 1] | True | 60 | FAIL |
| coap-rs | 2 | 2 | no effect | block1-shared-port.json.gz | 21 | [2, 1, 0] | [0, 1, 2] | 1 | ['4.00', '4.00', '4.00', 'stored'] | [0, 0, 0, 0, 0, 0, 0, 0, 1] | True | 60 | FAIL |
| coap-rs | 2 | 3 | no effect | block1-first-first.json.gz | 8 | [0, 1, 2] | [0, 2, 1] | 1 | ['4.00', '4.00', '4.00', 'stored'] | [0, 0, 0, 0, 0, 0, 0, 0, 1] | True | 60 | FAIL |
| coap-rs | 2 | 3 | no effect | block1-first-first.json.gz | 21 | [2, 1, 0] | [2, 0, 1] | 1 | ['4.00', '4.00', '4.00', 'stored'] | [0, 0, 0, 0, 0, 0, 0, 0, 1] | True | 60 | FAIL |
| coap-rs | 3 | 1 | correct | block1-shared-port.json.gz | 13 | [0, 1, 2] | [2, 1, 0] | 2 | ['stored', '4.00', '4.00', 'stored'] | [0, 0, 0, 0, 1, 1, 1, 1, 2] | True | 60 | FAIL |
| coap-rs | 3 | 1 | correct | block1-shared-port.json.gz | 16 | [2, 1, 0] | [0, 1, 2] | 0 | ['stored', '4.00', '4.00', 'stored'] | [0, 0, 0, 0, 1, 1, 1, 1, 2] | True | 60 | FAIL |
| coap-rs | 3 | 2 | wrong lane | block1-first-first.json.gz | 13 | [0, 1, 2] | [0, 2, 1] | 2 | ['stored', '4.00', '4.00', 'stored'] | [0, 0, 0, 0, 1, 1, 1, 1, 2] | True | 60 | FAIL |
| coap-rs | 3 | 2 | wrong lane | block1-first-first.json.gz | 16 | [2, 1, 0] | [2, 0, 1] | 0 | ['stored', '4.00', '4.00', 'stored'] | [0, 0, 0, 0, 1, 1, 1, 1, 2] | True | 60 | FAIL |
| coap-rs | 3 | 3 | wrong lane | block1-middle-first.json.gz | 13 | [0, 1, 2] | [1, 0, 2] | 2 | ['stored', '4.00', '4.00', 'stored'] | [0, 0, 0, 0, 1, 1, 1, 1, 2] | True | 60 | FAIL |
| coap-rs | 3 | 3 | wrong lane | block1-middle-first.json.gz | 16 | [2, 1, 0] | [1, 2, 0] | 0 | ['stored', '4.00', '4.00', 'stored'] | [0, 0, 0, 0, 1, 1, 1, 1, 2] | True | 60 | FAIL |
| coaptic | 1 | 1 | correct | block1-first-first.json.gz | 0 | [0, 1, 2] | [0, 2, 1] | 0 | ['stored', '4.00', '4.00', 'stored'] | [0, 0, 0, 0, 1, 1, 1, 1, 2] | True | 0 | PASS |
| coaptic | 1 | 1 | correct | block1-first-first.json.gz | 29 | [2, 1, 0] | [2, 0, 1] | 2 | ['stored', '4.00', '4.00', 'stored'] | [0, 0, 0, 0, 1, 1, 1, 1, 2] | True | 0 | PASS |
| coaptic | 1 | 2 | correct | block1-middle-first.json.gz | 0 | [0, 1, 2] | [1, 0, 2] | 0 | ['4.00', 'stored', '4.00', 'stored'] | [0, 0, 0, 0, 0, 1, 1, 1, 2] | True | 0 | PASS |
| coaptic | 1 | 2 | correct | block1-middle-first.json.gz | 29 | [2, 1, 0] | [1, 2, 0] | 2 | ['4.00', 'stored', '4.00', 'stored'] | [0, 0, 0, 0, 0, 1, 1, 1, 2] | True | 0 | PASS |
| coaptic | 1 | 3 | correct | block1-shared-port.json.gz | 0 | [0, 1, 2] | [2, 1, 0] | 0 | ['4.00', '4.00', 'stored', 'stored'] | [0, 0, 0, 0, 0, 0, 1, 1, 2] | True | 0 | PASS |
| coaptic | 1 | 3 | correct | block1-shared-port.json.gz | 29 | [2, 1, 0] | [0, 1, 2] | 2 | ['4.00', '4.00', 'stored', 'stored'] | [0, 0, 0, 0, 0, 0, 1, 1, 2] | True | 0 | PASS |
| coaptic | 2 | 1 | correct | block1-middle-first.json.gz | 5 | [0, 1, 2] | [1, 0, 2] | 1 | ['stored', '4.00', '4.00', 'stored'] | [0, 0, 0, 0, 1, 1, 1, 1, 2] | True | 0 | PASS |
| coaptic | 2 | 1 | correct | block1-middle-first.json.gz | 24 | [2, 1, 0] | [1, 2, 0] | 1 | ['stored', '4.00', '4.00', 'stored'] | [0, 0, 0, 0, 1, 1, 1, 1, 2] | True | 0 | PASS |
| coaptic | 2 | 2 | correct | block1-shared-port.json.gz | 5 | [0, 1, 2] | [2, 1, 0] | 1 | ['4.00', 'stored', '4.00', 'stored'] | [0, 0, 0, 0, 0, 1, 1, 1, 2] | True | 0 | PASS |
| coaptic | 2 | 2 | correct | block1-shared-port.json.gz | 24 | [2, 1, 0] | [0, 1, 2] | 1 | ['4.00', 'stored', '4.00', 'stored'] | [0, 0, 0, 0, 0, 1, 1, 1, 2] | True | 0 | PASS |
| coaptic | 2 | 3 | correct | block1-first-first.json.gz | 5 | [0, 1, 2] | [0, 2, 1] | 1 | ['4.00', '4.00', 'stored', 'stored'] | [0, 0, 0, 0, 0, 0, 1, 1, 2] | True | 0 | PASS |
| coaptic | 2 | 3 | correct | block1-first-first.json.gz | 24 | [2, 1, 0] | [2, 0, 1] | 1 | ['4.00', '4.00', 'stored', 'stored'] | [0, 0, 0, 0, 0, 0, 1, 1, 2] | True | 0 | PASS |
| coaptic | 3 | 1 | correct | block1-shared-port.json.gz | 10 | [0, 1, 2] | [2, 1, 0] | 2 | ['stored', '4.00', '4.00', 'stored'] | [0, 0, 0, 0, 1, 1, 1, 1, 2] | True | 0 | PASS |
| coaptic | 3 | 1 | correct | block1-shared-port.json.gz | 19 | [2, 1, 0] | [0, 1, 2] | 0 | ['stored', '4.00', '4.00', 'stored'] | [0, 0, 0, 0, 1, 1, 1, 1, 2] | True | 0 | PASS |
| coaptic | 3 | 2 | correct | block1-first-first.json.gz | 10 | [0, 1, 2] | [0, 2, 1] | 2 | ['4.00', 'stored', '4.00', 'stored'] | [0, 0, 0, 0, 0, 1, 1, 1, 2] | True | 0 | PASS |
| coaptic | 3 | 2 | correct | block1-first-first.json.gz | 19 | [2, 1, 0] | [2, 0, 1] | 0 | ['4.00', 'stored', '4.00', 'stored'] | [0, 0, 0, 0, 0, 1, 1, 1, 2] | True | 0 | PASS |
| coaptic | 3 | 3 | correct | block1-middle-first.json.gz | 10 | [0, 1, 2] | [1, 0, 2] | 2 | ['4.00', '4.00', 'stored', 'stored'] | [0, 0, 0, 0, 0, 0, 1, 1, 2] | True | 0 | PASS |
| coaptic | 3 | 3 | correct | block1-middle-first.json.gz | 19 | [2, 1, 0] | [1, 2, 0] | 0 | ['4.00', '4.00', 'stored', 'stored'] | [0, 0, 0, 0, 0, 0, 1, 1, 2] | True | 0 | PASS |
| go-coap | 1 | 1 | correct | block1-first-first.json.gz | 2 | [0, 1, 2] | [0, 2, 1] | 0 | ['stored', '4.00', '4.00', 'stored'] | [0, 0, 0, 0, 1, 1, 1, 1, 2] | True | 0 | PASS |
| go-coap | 1 | 1 | correct | block1-first-first.json.gz | 27 | [2, 1, 0] | [2, 0, 1] | 2 | ['stored', '4.00', '4.00', 'stored'] | [0, 0, 0, 0, 1, 1, 1, 1, 2] | True | 0 | PASS |
| go-coap | 1 | 2 | correct | block1-middle-first.json.gz | 2 | [0, 1, 2] | [1, 0, 2] | 0 | ['4.00', 'stored', '4.00', 'stored'] | [0, 0, 0, 0, 0, 1, 1, 1, 2] | True | 0 | PASS |
| go-coap | 1 | 2 | correct | block1-middle-first.json.gz | 27 | [2, 1, 0] | [1, 2, 0] | 2 | ['4.00', 'stored', '4.00', 'stored'] | [0, 0, 0, 0, 0, 1, 1, 1, 2] | True | 0 | PASS |
| go-coap | 1 | 3 | correct | block1-shared-port.json.gz | 2 | [0, 1, 2] | [2, 1, 0] | 0 | ['4.00', '4.00', 'stored', 'stored'] | [0, 0, 0, 0, 0, 0, 1, 1, 2] | True | 0 | PASS |
| go-coap | 1 | 3 | correct | block1-shared-port.json.gz | 27 | [2, 1, 0] | [0, 1, 2] | 2 | ['4.00', '4.00', 'stored', 'stored'] | [0, 0, 0, 0, 0, 0, 1, 1, 2] | True | 0 | PASS |
| go-coap | 2 | 1 | correct | block1-middle-first.json.gz | 7 | [0, 1, 2] | [1, 0, 2] | 1 | ['stored', '4.00', '4.00', 'stored'] | [0, 0, 0, 0, 1, 1, 1, 1, 2] | True | 0 | PASS |
| go-coap | 2 | 1 | correct | block1-middle-first.json.gz | 22 | [2, 1, 0] | [1, 2, 0] | 1 | ['stored', '4.00', '4.00', 'stored'] | [0, 0, 0, 0, 1, 1, 1, 1, 2] | True | 0 | PASS |
| go-coap | 2 | 2 | correct | block1-shared-port.json.gz | 7 | [0, 1, 2] | [2, 1, 0] | 1 | ['4.00', 'stored', '4.00', 'stored'] | [0, 0, 0, 0, 0, 1, 1, 1, 2] | True | 0 | PASS |
| go-coap | 2 | 2 | correct | block1-shared-port.json.gz | 22 | [2, 1, 0] | [0, 1, 2] | 1 | ['4.00', 'stored', '4.00', 'stored'] | [0, 0, 0, 0, 0, 1, 1, 1, 2] | True | 0 | PASS |
| go-coap | 2 | 3 | correct | block1-first-first.json.gz | 7 | [0, 1, 2] | [0, 2, 1] | 1 | ['4.00', '4.00', 'stored', 'stored'] | [0, 0, 0, 0, 0, 0, 1, 1, 2] | True | 0 | PASS |
| go-coap | 2 | 3 | correct | block1-first-first.json.gz | 22 | [2, 1, 0] | [2, 0, 1] | 1 | ['4.00', '4.00', 'stored', 'stored'] | [0, 0, 0, 0, 0, 0, 1, 1, 2] | True | 0 | PASS |
| go-coap | 3 | 1 | correct | block1-shared-port.json.gz | 12 | [0, 1, 2] | [2, 1, 0] | 2 | ['stored', '4.00', '4.00', 'stored'] | [0, 0, 0, 0, 1, 1, 1, 1, 2] | True | 0 | PASS |
| go-coap | 3 | 1 | correct | block1-shared-port.json.gz | 17 | [2, 1, 0] | [0, 1, 2] | 0 | ['stored', '4.00', '4.00', 'stored'] | [0, 0, 0, 0, 1, 1, 1, 1, 2] | True | 0 | PASS |
| go-coap | 3 | 2 | correct | block1-first-first.json.gz | 12 | [0, 1, 2] | [0, 2, 1] | 2 | ['4.00', 'stored', '4.00', 'stored'] | [0, 0, 0, 0, 0, 1, 1, 1, 2] | True | 0 | PASS |
| go-coap | 3 | 2 | correct | block1-first-first.json.gz | 17 | [2, 1, 0] | [2, 0, 1] | 0 | ['4.00', 'stored', '4.00', 'stored'] | [0, 0, 0, 0, 0, 1, 1, 1, 2] | True | 0 | PASS |
| go-coap | 3 | 3 | correct | block1-middle-first.json.gz | 12 | [0, 1, 2] | [1, 0, 2] | 2 | ['4.00', '4.00', 'stored', 'stored'] | [0, 0, 0, 0, 0, 0, 1, 1, 2] | True | 0 | PASS |
| go-coap | 3 | 3 | correct | block1-middle-first.json.gz | 17 | [2, 1, 0] | [1, 2, 0] | 0 | ['4.00', '4.00', 'stored', 'stored'] | [0, 0, 0, 0, 0, 0, 1, 1, 2] | True | 0 | PASS |
| libcoap | 1 | 1 | correct | block1-first-first.json.gz | 1 | [0, 1, 2] | [0, 2, 1] | 0 | ['stored', '4.00', '4.00', 'stored'] | [0, 0, 0, 0, 1, 1, 1, 1, 2] | True | 0 | PASS |
| libcoap | 1 | 1 | correct | block1-first-first.json.gz | 28 | [2, 1, 0] | [2, 0, 1] | 2 | ['stored', '4.00', '4.00', 'stored'] | [0, 0, 0, 0, 1, 1, 1, 1, 2] | True | 0 | PASS |
| libcoap | 1 | 2 | correct | block1-middle-first.json.gz | 1 | [0, 1, 2] | [1, 0, 2] | 0 | ['4.00', 'stored', '4.00', 'stored'] | [0, 0, 0, 0, 0, 1, 1, 1, 2] | True | 0 | PASS |
| libcoap | 1 | 2 | correct | block1-middle-first.json.gz | 28 | [2, 1, 0] | [1, 2, 0] | 2 | ['4.00', 'stored', '4.00', 'stored'] | [0, 0, 0, 0, 0, 1, 1, 1, 2] | True | 0 | PASS |
| libcoap | 1 | 3 | correct | block1-shared-port.json.gz | 1 | [0, 1, 2] | [2, 1, 0] | 0 | ['4.00', '4.00', 'stored', 'stored'] | [0, 0, 0, 0, 0, 0, 1, 1, 2] | True | 0 | PASS |
| libcoap | 1 | 3 | correct | block1-shared-port.json.gz | 28 | [2, 1, 0] | [0, 1, 2] | 2 | ['4.00', '4.00', 'stored', 'stored'] | [0, 0, 0, 0, 0, 0, 1, 1, 2] | True | 0 | PASS |
| libcoap | 2 | 1 | correct | block1-middle-first.json.gz | 6 | [0, 1, 2] | [1, 0, 2] | 1 | ['stored', '4.00', '4.00', 'stored'] | [0, 0, 0, 0, 1, 1, 1, 1, 2] | True | 0 | PASS |
| libcoap | 2 | 1 | correct | block1-middle-first.json.gz | 23 | [2, 1, 0] | [1, 2, 0] | 1 | ['stored', '4.00', '4.00', 'stored'] | [0, 0, 0, 0, 1, 1, 1, 1, 2] | True | 0 | PASS |
| libcoap | 2 | 2 | correct | block1-shared-port.json.gz | 6 | [0, 1, 2] | [2, 1, 0] | 1 | ['4.00', 'stored', '4.00', 'stored'] | [0, 0, 0, 0, 0, 1, 1, 1, 2] | True | 0 | PASS |
| libcoap | 2 | 2 | correct | block1-shared-port.json.gz | 23 | [2, 1, 0] | [0, 1, 2] | 1 | ['4.00', 'stored', '4.00', 'stored'] | [0, 0, 0, 0, 0, 1, 1, 1, 2] | True | 0 | PASS |
| libcoap | 2 | 3 | correct | block1-first-first.json.gz | 6 | [0, 1, 2] | [0, 2, 1] | 1 | ['4.00', '4.00', 'stored', 'stored'] | [0, 0, 0, 0, 0, 0, 1, 1, 2] | True | 0 | PASS |
| libcoap | 2 | 3 | correct | block1-first-first.json.gz | 23 | [2, 1, 0] | [2, 0, 1] | 1 | ['4.00', '4.00', 'stored', 'stored'] | [0, 0, 0, 0, 0, 0, 1, 1, 2] | True | 0 | PASS |
| libcoap | 3 | 1 | correct | block1-shared-port.json.gz | 11 | [0, 1, 2] | [2, 1, 0] | 2 | ['stored', '4.00', '4.00', 'stored'] | [0, 0, 0, 0, 1, 1, 1, 1, 2] | True | 0 | PASS |
| libcoap | 3 | 1 | correct | block1-shared-port.json.gz | 18 | [2, 1, 0] | [0, 1, 2] | 0 | ['stored', '4.00', '4.00', 'stored'] | [0, 0, 0, 0, 1, 1, 1, 1, 2] | True | 0 | PASS |
| libcoap | 3 | 2 | correct | block1-first-first.json.gz | 11 | [0, 1, 2] | [0, 2, 1] | 2 | ['4.00', 'stored', '4.00', 'stored'] | [0, 0, 0, 0, 0, 1, 1, 1, 2] | True | 0 | PASS |
| libcoap | 3 | 2 | correct | block1-first-first.json.gz | 18 | [2, 1, 0] | [2, 0, 1] | 0 | ['4.00', 'stored', '4.00', 'stored'] | [0, 0, 0, 0, 0, 1, 1, 1, 2] | True | 0 | PASS |
| libcoap | 3 | 3 | correct | block1-middle-first.json.gz | 11 | [0, 1, 2] | [1, 0, 2] | 2 | ['4.00', '4.00', 'stored', 'stored'] | [0, 0, 0, 0, 0, 0, 1, 1, 2] | True | 0 | PASS |
| libcoap | 3 | 3 | correct | block1-middle-first.json.gz | 18 | [2, 1, 0] | [1, 2, 0] | 0 | ['4.00', '4.00', 'stored', 'stored'] | [0, 0, 0, 0, 0, 0, 1, 1, 2] | True | 0 | PASS |

### Worker samples by completion order

Descriptive worker readings only, excluded from all grades. Each group includes all six trials for that order, including service failures. Samples follow the initial GET, each of three 960 B prefixes, the three final probes and the reuse probe. These are common traffic boundaries at different elapsed times. The Windows socket owner's private committed bytes include the runtime. The last peak working set includes startup through reuse, before the quiet period. Driver and separate Python launcher excluded. Never combine these overlapping readings with each other or Rust object sizes. Storage ceilings and retained bytes are unmatched.

KiB, median [minimum, maximum]. Each row uses a separate group of six fresh workers. Orders use zero-based opening positions. See progress.json for all six samples per window.

| Server | Order | Correct | Atomic | Initial private | Three prefixes private | Reuse private | Peak working set |
|---|---|---:|---:|---|---|---|---|
| aiocoap | [2, 1, 0] | 6/6 | 6/6 | 19158 [18736, 19292] | 20244 [19760, 20388] | 20266 [19760, 20388] | 28648 [28192, 28752] |
| coap-rs | [2, 1, 0] | 2/6 | 0/6 | 938 [932, 948] | 912 [880, 948] | 916 [880, 952] | 5208 [5208, 5216] |
| coaptic | [2, 1, 0] | 6/6 | 6/6 | 828 [812, 832] | 828 [812, 832] | 828 [812, 832] | 4954 [4948, 4956] |
| go-coap | [2, 1, 0] | 6/6 | 6/6 | 45782 [45648, 45984] | 46402 [46336, 46472] | 46482 [46416, 46552] | 8894 [8812, 8932] |
| libcoap | [2, 1, 0] | 6/6 | 6/6 | 896 [892, 900] | 908 [900, 916] | 908 [900, 916] | 5336 [5332, 5336] |
| aiocoap | [1, 0, 2] | 6/6 | 6/6 | 19068 [18636, 19340] | 20198 [19660, 20628] | 20198 [19660, 20628] | 28552 [28164, 28736] |
| coap-rs | [1, 0, 2] | 0/6 | 0/6 | 944 [936, 952] | 918 [884, 952] | 924 [884, 956] | 5214 [5212, 5216] |
| coaptic | [1, 0, 2] | 6/6 | 6/6 | 820 [816, 832] | 820 [816, 832] | 820 [816, 832] | 4954 [4948, 4956] |
| go-coap | [1, 0, 2] | 6/6 | 6/6 | 45654 [45644, 46116] | 46384 [46220, 46428] | 46450 [46300, 46508] | 8842 [8812, 8900] |
| libcoap | [1, 0, 2] | 6/6 | 6/6 | 900 [896, 912] | 912 [908, 924] | 914 [908, 924] | 5342 [5332, 5344] |
| aiocoap | [0, 2, 1] | 6/6 | 6/6 | 19122 [18944, 19308] | 20150 [19972, 20512] | 20150 [19972, 20512] | 28560 [28316, 28784] |
| coap-rs | [0, 2, 1] | 0/6 | 0/6 | 940 [936, 944] | 888 [884, 944] | 888 [884, 948] | 5212 [5208, 5216] |
| coaptic | [0, 2, 1] | 6/6 | 6/6 | 828 [816, 832] | 828 [816, 832] | 828 [816, 832] | 4956 [4952, 4960] |
| go-coap | [0, 2, 1] | 6/6 | 6/6 | 45652 [45644, 45660] | 46362 [46128, 46404] | 46446 [46212, 46484] | 8842 [8804, 8900] |
| libcoap | [0, 2, 1] | 6/6 | 6/6 | 898 [896, 904] | 910 [904, 924] | 912 [904, 924] | 5340 [5336, 5348] |
