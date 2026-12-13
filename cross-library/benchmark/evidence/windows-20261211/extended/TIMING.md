# Block2 on Windows loopback

CPU **inconclusive**. A zero reading means unresolved CPU time at this clock resolution. See [the experiment and audit](../../../BATCH.md), [protocol outcomes](PROGRESS.md) and [corrected measurements](progress.json).

Unprotected CON GET, two independent sockets, 16 lockstep 64-byte blocks per download. Each window schedules 1,024 downloads. Each rate is a separate experiment. No steady-state client-library, capacity, memory-equivalence or CPU winner claim. Coaptic and repeat are the identical candidate binary. Baseline is an earlier Coaptic build.

Summaries are medians of complete windows. Each percentile uses nearest rank over downloads. Scheduled time starts at the intended dispatch. Slip ends at first send. Service runs from first send through final verification, including barriers and driver work. Jitter is scheduled p99 − p50. A miss reaches the next group boundary. The 200 ms group timeout begins at actual dispatch. Backlog can exceed 200 ms even where no group timed out. Prefix completions count only as useful work.

CPU is raw process user plus kernel time. The clock increments in 15.625 ms steps in these runs. The floor counts complete windows with at least 20 server ticks. A high count alone does not rule out sampling bias. Raw margins include all complete pairs. Subtract each arm from the candidate in its common round. Brackets give observed minima and maxima. Positive means higher candidate cost. Cycles stay in cycles. Private bytes at end and peak working set overlap. Never add them.

## WIN-BLOCK2-2X128

Validation e62c12b67c05, candidate da69b4973f02, previous 72ef786a9b5e. Equal MID and token. The archived manifest has incorrect percentile fields. All percentiles here are recomputed from events.

| Server | Complete / 7 | Verified in full windows | Prefix | Downloads/s | Missed / timed | ≥200 ms | Slip p99 ms | Service p99 ms | Scheduled p50 / p99 ms | Jitter ms |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| coaptic da69b49 | 7 | 7168 | 0 | 255.97 | 4 / 7168 | 0 | 0.603 | 2.649 | 2.234 / 3.122 | 0.845 |
| go-coap 3.6.0 | 6 | 6144 | 26 | 234.81 | 3350 / 6144 | 2209 | 340.071 | 13.160 | 6.955 / 352.130 | 323.146 |
| baseline 72ef786 | 7 | 7168 | 0 | 255.98 | 0 / 7168 | 0 | 0.572 | 2.171 | 1.954 / 2.651 | 0.736 |
| aiocoap 0.4.16 | 7 | 7168 | 0 | 160.57 | 7168 / 7168 | 5755 | 2347.798 | 25.849 | 1029.704 / 2360.515 | 1034.658 |
| repeat da69b49 | 7 | 7168 | 0 | 255.98 | 6 / 7168 | 0 | 0.580 | 2.225 | 1.970 / 2.643 | 0.707 |
| libcoap 4.3.5 | 7 | 7168 | 0 | 255.99 | 0 / 7168 | 0 | 0.570 | 2.471 | 2.205 / 2.905 | 0.700 |
| coap-rs 0.29.0 | 7 | 7168 | 0 | 255.99 | 0 / 7168 | 0 | 0.583 | 2.985 | 2.579 / 3.459 | 0.736 |

| Server | At floor | Both at floor | Raw µs/download | Raw paired Δ µs | kcycles/download | Paired Δ cycles % | Private KiB | Peak working set KiB |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| coaptic da69b49 | 1 | 1 / 7 | 0.00 | +0.0 [+0.0, +0.0] | 1279.2 | +0.0 [+0.0, +0.0] | 840 | 4940 |
| go-coap 3.6.0 | 6 | 1 / 6 | 3631.59 | -3631.6 [-4348.8, -1678.5] | 11415.2 | -88.6 [-89.9, -88.0] | 58864 | 20504 |
| baseline 72ef786 | 0 | 0 / 7 | 0.00 | +0.0 [-274.7, +1236.0] | 1193.9 | +4.1 [-12.3, +30.9] | 848 | 4936 |
| aiocoap 0.4.16 | 7 | 1 / 7 | 5432.13 | -5004.9 [-6286.6, -4333.5] | 19545.6 | -92.9 [-94.1, -91.7] | 82160 | 90356 |
| repeat da69b49 | 1 | 0 / 7 | 0.00 | +0.0 [-1358.0, +1236.0] | 1178.8 | +2.7 [-10.9, +26.9] | 844 | 4940 |
| libcoap 4.3.5 | 2 | 1 / 7 | 0.00 | +0.0 [-1434.3, +0.0] | 1289.2 | -4.4 [-14.7, +5.6] | 920 | 5352 |
| coap-rs 0.29.0 | 6 | 1 / 7 | 2426.15 | -2426.1 [-2609.3, -91.6] | 2426.3 | -48.0 [-55.4, -47.3] | 1076 | 5256 |

### All rotations

| Round | Server | Work | Seconds | Missed | Late starts | P99 ms | CPU ticks server / driver | Idle ticks server / driver | Wire and counters |
|---:|---|---:|---:|---:|---:|---:|---:|---:|---|
| 1 | coaptic | 1024 | 4.000 | 4 | 0 | 2.597 | 0 / 1 | 0 / 0 | [trace](paced/00.json.gz) |
| 1 | go-coap | 1024 | 4.121 | 375 | 214 | 124.903 | 110 / 29 | 0 / 0 | [trace](paced/01.json.gz) |
| 1 | baseline | 1024 | 4.000 | 0 | 0 | 2.521 | 0 / 0 | 0 / 0 | [trace](paced/02.json.gz) |
| 1 | aiocoap | 1024 | 4.743 | 1024 | 1006 | 748.043 | 284 / 80 | 0 / 0 | [trace](paced/03.json.gz) |
| 1 | repeat | 1024 | 4.000 | 0 | 0 | 2.470 | 2 / 6 | 0 / 0 | [trace](paced/04.json.gz) |
| 1 | libcoap | 1024 | 4.000 | 0 | 0 | 2.609 | 0 / 0 | 0 / 0 | [trace](paced/05.json.gz) |
| 1 | coap-rs | 1024 | 4.000 | 0 | 0 | 3.078 | 166 / 224 | 0 / 0 | [trace](paced/06.json.gz) |
| 2 | aiocoap | 1024 | 4.781 | 1024 | 1008 | 782.108 | 287 / 75 | 0 / 0 | [trace](paced/07.json.gz) |
| 2 | repeat | 1024 | 4.000 | 0 | 0 | 2.561 | 1 / 1 | 0 / 0 | [trace](paced/08.json.gz) |
| 2 | libcoap | 1024 | 4.000 | 0 | 0 | 2.396 | 9 / 20 | 0 / 0 | [trace](paced/09.json.gz) |
| 2 | coap-rs | 1024 | 4.000 | 0 | 0 | 2.890 | 159 / 234 | 0 / 0 | [trace](paced/10.json.gz) |
| 2 | coaptic | 1024 | 4.000 | 0 | 0 | 2.505 | 0 / 0 | 0 / 0 | [trace](paced/11.json.gz) |
| 2 | go-coap | 1024 | 4.009 | 124 | 10 | 15.850 | 285 / 95 | 0 / 0 | [trace](paced/12.json.gz) |
| 2 | baseline | 1024 | 4.000 | 0 | 0 | 2.496 | 0 / 0 | 0 / 0 | [trace](paced/13.json.gz) |
| 3 | coap-rs | 1024 | 4.000 | 0 | 0 | 2.975 | 47 / 58 | 0 / 0 | [trace](paced/14.json.gz) |
| 3 | coaptic | 1024 | 4.000 | 0 | 0 | 2.923 | 0 / 0 | 0 / 0 | [trace](paced/15.json.gz) |
| 3 | go-coap | 1024 | 4.211 | 317 | 250 | 201.623 | 252 / 56 | 0 / 0 | [trace](paced/16.json.gz) |
| 3 | baseline | 1024 | 4.001 | 0 | 0 | 3.064 | 0 / 0 | 0 / 0 | [trace](paced/17.json.gz) |
| 3 | aiocoap | 1024 | 6.512 | 1024 | 1020 | 2510.813 | 356 / 73 | 0 / 0 | [trace](paced/18.json.gz) |
| 3 | repeat | 1024 | 4.000 | 0 | 0 | 2.471 | 0 / 0 | 0 / 0 | [trace](paced/19.json.gz) |
| 3 | libcoap | 1024 | 4.000 | 0 | 0 | 2.669 | 0 / 0 | 0 / 0 | [trace](paced/20.json.gz) |
| 4 | baseline | 1024 | 4.000 | 0 | 0 | 2.614 | 0 / 0 | 0 / 0 | [trace](paced/21.json.gz) |
| 4 | aiocoap | 1024 | 5.448 | 1024 | 1020 | 1438.716 | 328 / 71 | 0 / 0 | [trace](paced/22.json.gz) |
| 4 | repeat | 1024 | 4.000 | 4 | 2 | 2.643 | 0 / 1 | 0 / 0 | [trace](paced/23.json.gz) |
| 4 | libcoap | 1024 | 4.000 | 0 | 0 | 2.989 | 0 / 0 | 0 / 0 | [trace](paced/24.json.gz) |
| 4 | coap-rs | 1024 | 4.000 | 0 | 0 | 3.629 | 6 / 5 | 0 / 0 | [trace](paced/25.json.gz) |
| 4 | coaptic | 1024 | 4.000 | 0 | 0 | 3.574 | 0 / 0 | 0 / 0 | [trace](paced/26.json.gz) |
| 4 | go-coap | 1024 | 10.278 | 1024 | 1020 | 6264.543 | 237 / 92 | 0 / 0 | [trace](paced/27.json.gz) |
| 5 | libcoap | 1024 | 4.000 | 0 | 0 | 2.905 | 0 / 0 | 0 / 0 | [trace](paced/28.json.gz) |
| 5 | coap-rs | 1024 | 4.000 | 0 | 0 | 3.459 | 162 / 222 | 0 / 0 | [trace](paced/29.json.gz) |
| 5 | coaptic | 1024 | 4.000 | 0 | 0 | 3.122 | 0 / 0 | 0 / 0 | [trace](paced/30.json.gz) |
| 5 | go-coap | 26 | ValueError timeout, 22 ≥200 ms | 26 prefix | 24 prefix | — | — | — | [trace](paced/31.json.gz) |
| 5 | baseline | 1024 | 4.000 | 0 | 0 | 3.140 | 0 / 0 | 0 / 0 | [trace](paced/32.json.gz) |
| 5 | aiocoap | 1024 | 7.221 | 1024 | 1020 | 3197.515 | 412 / 103 | 0 / 0 | [trace](paced/33.json.gz) |
| 5 | repeat | 1024 | 4.001 | 0 | 0 | 3.480 | 0 / 0 | 0 / 0 | [trace](paced/34.json.gz) |
| 6 | go-coap | 1024 | 4.802 | 1024 | 1022 | 791.311 | 232 / 87 | 0 / 0 | [trace](paced/35.json.gz) |
| 6 | baseline | 1024 | 4.000 | 0 | 0 | 2.898 | 0 / 0 | 0 / 0 | [trace](paced/36.json.gz) |
| 6 | aiocoap | 1024 | 6.377 | 1024 | 1018 | 2360.515 | 386 / 87 | 0 / 0 | [trace](paced/37.json.gz) |
| 6 | repeat | 1024 | 4.000 | 0 | 0 | 3.339 | 0 / 0 | 0 / 0 | [trace](paced/38.json.gz) |
| 6 | libcoap | 1024 | 4.000 | 0 | 0 | 4.044 | 101 / 243 | 0 / 0 | [trace](paced/39.json.gz) |
| 6 | coap-rs | 1024 | 4.000 | 0 | 0 | 4.068 | 158 / 217 | 0 / 0 | [trace](paced/40.json.gz) |
| 6 | coaptic | 1024 | 4.000 | 0 | 0 | 3.343 | 81 / 216 | 0 / 0 | [trace](paced/41.json.gz) |
| 7 | repeat | 1024 | 4.000 | 2 | 0 | 4.054 | 89 / 219 | 0 / 0 | [trace](paced/42.json.gz) |
| 7 | libcoap | 1024 | 4.000 | 0 | 0 | 3.564 | 94 / 224 | 0 / 0 | [trace](paced/43.json.gz) |
| 7 | coap-rs | 1024 | 4.000 | 0 | 0 | 3.464 | 171 / 215 | 0 / 0 | [trace](paced/44.json.gz) |
| 7 | coaptic | 1024 | 4.000 | 0 | 0 | 3.462 | 0 / 0 | 0 / 0 | [trace](paced/45.json.gz) |
| 7 | go-coap | 1024 | 4.522 | 486 | 454 | 502.636 | 239 / 79 | 0 / 0 | [trace](paced/46.json.gz) |
| 7 | baseline | 1024 | 4.000 | 0 | 0 | 2.651 | 18 / 32 | 0 / 0 | [trace](paced/47.json.gz) |
| 7 | aiocoap | 1024 | 6.883 | 1024 | 1018 | 2859.365 | 397 / 87 | 0 / 0 | [trace](paced/48.json.gz) |

## WIN-BLOCK2-2X127

Validation 54ab776c0074, candidate da69b4973f02, previous 72ef786a9b5e. Distinct MID and token.

| Server | Complete / 7 | Verified in full windows | Prefix | Downloads/s | Missed / timed | ≥200 ms | Slip p99 ms | Service p99 ms | Scheduled p50 / p99 ms | Jitter ms |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| coaptic da69b49 | 7 | 7168 | 0 | 253.98 | 2 / 7168 | 0 | 0.792 | 2.429 | 2.141 / 2.925 | 0.724 |
| go-coap 3.6.0 | 7 | 7168 | 0 | 237.17 | 2929 / 7168 | 846 | 264.992 | 12.259 | 6.799 / 277.191 | 269.955 |
| baseline 72ef786 | 7 | 7168 | 0 | 253.98 | 6 / 7168 | 0 | 0.784 | 2.471 | 2.232 / 2.947 | 0.735 |
| aiocoap 0.4.16 | 7 | 7168 | 0 | 177.45 | 7168 / 7168 | 6243 | 1723.014 | 23.401 | 844.964 / 1734.053 | 827.956 |
| repeat da69b49 | 7 | 7168 | 0 | 253.98 | 6 / 7168 | 0 | 0.788 | 2.478 | 2.130 / 2.902 | 0.760 |
| libcoap 4.3.5 | 7 | 7168 | 0 | 253.98 | 272 / 7168 | 0 | 0.791 | 2.683 | 2.354 / 3.221 | 0.837 |
| coap-rs 0.29.0 | 7 | 7168 | 0 | 253.98 | 2 / 7168 | 0 | 0.792 | 3.125 | 2.716 / 3.565 | 0.882 |

| Server | At floor | Both at floor | Raw µs/download | Raw paired Δ µs | kcycles/download | Paired Δ cycles % | Private KiB | Peak working set KiB |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| coaptic da69b49 | 6 | 6 / 7 | 366.21 | +0.0 [+0.0, +0.0] | 1282.5 | +0.0 [+0.0, +0.0] | 852 | 4948 |
| go-coap 3.6.0 | 7 | 6 / 7 | 3402.71 | -3067.0 [-3372.2, -2639.8] | 11660.7 | -89.1 [-89.8, -87.4] | 59248 | 20604 |
| baseline 72ef786 | 7 | 6 / 7 | 396.73 | +0.0 [-198.4, +76.3] | 1308.0 | -1.6 [-5.5, +12.3] | 856 | 4952 |
| aiocoap 0.4.16 | 7 | 6 / 7 | 5279.54 | -4913.3 [-5065.9, -4058.8] | 17814.8 | -92.7 [-93.1, -91.6] | 82060 | 90604 |
| repeat da69b49 | 7 | 6 / 7 | 381.47 | +15.3 [-122.1, +137.3] | 1264.6 | +1.1 [-0.2, +8.6] | 848 | 4944 |
| libcoap 4.3.5 | 7 | 6 / 7 | 488.28 | -106.8 [-183.1, +61.0] | 1416.8 | -7.8 [-14.7, +3.3] | 916 | 5360 |
| coap-rs 0.29.0 | 7 | 6 / 7 | 808.72 | -442.5 [-534.1, -289.9] | 2521.2 | -49.5 [-50.8, -42.9] | 1076 | 5252 |

### All rotations

| Round | Server | Work | Seconds | Missed | Late starts | P99 ms | CPU ticks server / driver | Idle ticks server / driver | Wire and counters |
|---:|---|---:|---:|---:|---:|---:|---:|---:|---|
| 1 | coaptic | 1024 | 4.032 | 2 | 0 | 3.143 | 18 / 61 | 0 / 0 | [trace](phase/00.json.gz) |
| 1 | go-coap | 1024 | 4.445 | 530 | 452 | 402.922 | 235 / 76 | 0 / 0 | [trace](phase/01.json.gz) |
| 1 | baseline | 1024 | 4.032 | 0 | 0 | 2.766 | 28 / 62 | 0 / 0 | [trace](phase/02.json.gz) |
| 1 | aiocoap | 1024 | 5.991 | 1024 | 1020 | 1950.244 | 350 / 85 | 0 / 0 | [trace](phase/03.json.gz) |
| 1 | repeat | 1024 | 4.032 | 0 | 0 | 2.768 | 26 / 55 | 0 / 0 | [trace](phase/04.json.gz) |
| 1 | libcoap | 1024 | 4.032 | 272 | 211 | 83.619 | 30 / 81 | 0 / 0 | [trace](phase/05.json.gz) |
| 1 | coap-rs | 1024 | 4.032 | 2 | 0 | 4.453 | 43 / 77 | 0 / 0 | [trace](phase/06.json.gz) |
| 2 | aiocoap | 1024 | 5.866 | 1024 | 1018 | 1827.384 | 346 / 86 | 0 / 0 | [trace](phase/07.json.gz) |
| 2 | repeat | 1024 | 4.032 | 0 | 0 | 2.907 | 30 / 65 | 0 / 0 | [trace](phase/08.json.gz) |
| 2 | libcoap | 1024 | 4.032 | 0 | 0 | 3.264 | 20 / 64 | 0 / 0 | [trace](phase/09.json.gz) |
| 2 | coap-rs | 1024 | 4.032 | 0 | 0 | 3.600 | 54 / 71 | 0 / 0 | [trace](phase/10.json.gz) |
| 2 | coaptic | 1024 | 4.032 | 0 | 0 | 3.021 | 24 / 59 | 0 / 0 | [trace](phase/11.json.gz) |
| 2 | go-coap | 1024 | 4.409 | 498 | 432 | 364.390 | 245 / 76 | 0 / 0 | [trace](phase/12.json.gz) |
| 2 | baseline | 1024 | 4.032 | 0 | 0 | 2.946 | 37 / 63 | 0 / 0 | [trace](phase/13.json.gz) |
| 3 | coap-rs | 1024 | 4.032 | 0 | 0 | 3.464 | 50 / 68 | 0 / 0 | [trace](phase/14.json.gz) |
| 3 | coaptic | 1024 | 4.032 | 0 | 0 | 2.999 | 28 / 65 | 0 / 0 | [trace](phase/15.json.gz) |
| 3 | go-coap | 1024 | 4.306 | 408 | 276 | 263.976 | 215 / 85 | 0 / 0 | [trace](phase/16.json.gz) |
| 3 | baseline | 1024 | 4.032 | 0 | 0 | 2.800 | 24 / 58 | 0 / 0 | [trace](phase/17.json.gz) |
| 3 | aiocoap | 1024 | 5.568 | 1024 | 1020 | 1528.907 | 330 / 74 | 0 / 0 | [trace](phase/18.json.gz) |
| 3 | repeat | 1024 | 4.032 | 0 | 0 | 2.902 | 25 / 62 | 0 / 0 | [trace](phase/19.json.gz) |
| 3 | libcoap | 1024 | 4.032 | 0 | 0 | 3.221 | 28 / 65 | 0 / 0 | [trace](phase/20.json.gz) |
| 4 | baseline | 1024 | 4.032 | 0 | 0 | 2.985 | 26 / 65 | 0 / 0 | [trace](phase/21.json.gz) |
| 4 | aiocoap | 1024 | 5.668 | 1024 | 1020 | 1635.121 | 336 / 82 | 0 / 0 | [trace](phase/22.json.gz) |
| 4 | repeat | 1024 | 4.032 | 6 | 2 | 3.144 | 22 / 62 | 0 / 0 | [trace](phase/23.json.gz) |
| 4 | libcoap | 1024 | 4.032 | 0 | 0 | 2.900 | 33 / 69 | 0 / 0 | [trace](phase/24.json.gz) |
| 4 | coap-rs | 1024 | 4.032 | 0 | 0 | 4.013 | 50 / 78 | 0 / 0 | [trace](phase/25.json.gz) |
| 4 | coaptic | 1024 | 4.032 | 0 | 0 | 2.770 | 31 / 58 | 0 / 0 | [trace](phase/26.json.gz) |
| 4 | go-coap | 1024 | 5.381 | 461 | 440 | 1329.656 | 238 / 76 | 0 / 0 | [trace](phase/27.json.gz) |
| 5 | libcoap | 1024 | 4.032 | 0 | 0 | 3.271 | 32 / 75 | 0 / 0 | [trace](phase/28.json.gz) |
| 5 | coap-rs | 1024 | 4.032 | 0 | 0 | 3.563 | 57 / 69 | 0 / 0 | [trace](phase/29.json.gz) |
| 5 | coaptic | 1024 | 4.032 | 0 | 0 | 2.925 | 22 / 55 | 0 / 0 | [trace](phase/30.json.gz) |
| 5 | go-coap | 1024 | 4.181 | 298 | 230 | 146.008 | 195 / 95 | 0 / 0 | [trace](phase/31.json.gz) |
| 5 | baseline | 1024 | 4.032 | 0 | 0 | 2.992 | 32 / 63 | 0 / 0 | [trace](phase/32.json.gz) |
| 5 | aiocoap | 1024 | 5.771 | 1024 | 1018 | 1734.053 | 346 / 76 | 0 / 0 | [trace](phase/33.json.gz) |
| 5 | repeat | 1024 | 4.032 | 0 | 0 | 3.122 | 30 / 63 | 0 / 0 | [trace](phase/34.json.gz) |
| 6 | go-coap | 1024 | 4.318 | 423 | 238 | 277.191 | 223 / 85 | 0 / 0 | [trace](phase/35.json.gz) |
| 6 | baseline | 1024 | 4.032 | 4 | 2 | 3.162 | 22 / 63 | 0 / 0 | [trace](phase/36.json.gz) |
| 6 | aiocoap | 1024 | 5.850 | 1024 | 1020 | 1810.032 | 350 / 81 | 0 / 1 | [trace](phase/37.json.gz) |
| 6 | repeat | 1024 | 4.032 | 0 | 0 | 2.751 | 21 / 53 | 0 / 0 | [trace](phase/38.json.gz) |
| 6 | libcoap | 1024 | 4.032 | 0 | 0 | 2.896 | 32 / 67 | 0 / 0 | [trace](phase/39.json.gz) |
| 6 | coap-rs | 1024 | 4.032 | 0 | 0 | 3.565 | 53 / 63 | 0 / 0 | [trace](phase/40.json.gz) |
| 6 | coaptic | 1024 | 4.032 | 0 | 0 | 2.645 | 22 / 50 | 0 / 0 | [trace](phase/41.json.gz) |
| 7 | repeat | 1024 | 4.032 | 0 | 0 | 2.674 | 22 / 58 | 0 / 0 | [trace](phase/42.json.gz) |
| 7 | libcoap | 1024 | 4.032 | 0 | 0 | 3.041 | 34 / 72 | 0 / 0 | [trace](phase/43.json.gz) |
| 7 | coap-rs | 1024 | 4.032 | 0 | 0 | 3.475 | 56 / 68 | 0 / 0 | [trace](phase/44.json.gz) |
| 7 | coaptic | 1024 | 4.032 | 0 | 0 | 2.785 | 27 / 54 | 0 / 0 | [trace](phase/45.json.gz) |
| 7 | go-coap | 1024 | 4.207 | 311 | 144 | 174.328 | 213 / 67 | 0 / 0 | [trace](phase/46.json.gz) |
| 7 | baseline | 1024 | 4.032 | 2 | 0 | 2.947 | 23 / 62 | 0 / 0 | [trace](phase/47.json.gz) |
| 7 | aiocoap | 1024 | 4.836 | 1024 | 1010 | 806.205 | 293 / 68 | 0 / 0 | [trace](phase/48.json.gz) |
