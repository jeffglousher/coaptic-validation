# Two clients sharing one server

Both client processes run Coaptic for every server. Server labels identify the peer under test.

HOST-TWO-C1-200 · [Procedure](../../../TWO-PEER.md) · [Plan](two-native/plan.json) · [Receipts](two-native/campaign.json) · [Interactive results](index.html)

Validation 98958d9a6dbfa10fd7e845751a7a134ce59298b5. Coaptic 1cb9dfc9f31354cb34c130694131c815645267b3 with the plan-only checkout 4356ddbed5263831e236f309ae16769eb4dffbb5. Stock libcoap 4.3.5b 851533c3cf63d16984d370ce39d586ecb3694971.

[RFC 7252 §4.7](https://www.rfc-editor.org/rfc/rfc7252.html#section-4.7) · [RFC 7252 §5.2.1](https://www.rfc-editor.org/rfc/rfc7252.html#section-5.2.1) · [RFC 7252 §5.3](https://www.rfc-editor.org/rfc/rfc7252.html#section-5.3) · [RFC 7959 §2.4](https://www.rfc-editor.org/rfc/rfc7959.html#section-2.4)

Windows IPv4 UDP loopback. One unprotected server and two copies of the same native client on distinct ports. CON GET /bench, one outstanding per client, piggybacked 2.05, octet-stream, ETag fixture. 64 B or four 1 KiB Block2 fragments.

Four separate wire controls before 32 direct windows. Two bootstrap GETs per window, one per process. Each client warms up with 32 GETs, waits through one idle second and offers 3,200 reads at 200/s. Service includes body verification. Alternate gate order. Rotate identical server binaries A/C and B/D per size.

Earliest client origin immediately before its run signal, latest at observed measured gate less elapsed. No simultaneous call or clock synchronization claim.

Every read must complete correctly within the 1 s client timeout. No extra datagrams. Keep incomplete attempts and veto ranking. A wire control failure stops acquisition.

Each client separately needs fewer than 1% starts and completions at least 5 ms late, maximum scheduled time below 1 s and elapsed time within 1% of 16 s. Require at least 15.84 s conservative common overlap. Host and CPU spans at most 16.16 s.

At least 20 ticks on every process in every window. Compare paired same-size mean server CPU per verified GET. All four rotations must clear the largest same-binary repeat gap and two process ticks per window in one direction, with cycle agreement.

Whole processes. Different cache and body retention. Stock C adds Size2 on Block2. Setup and warmup share a gate. Loopback only. A common time interval does not prove simultaneous transfers or retained bodies. No ranking across payloads, client implementations or memory guarantees. No security or qualification credit.

## Untimed relay checks

Each pair of requests arrives before either is forwarded. This artificial barrier checks two clients on distinct ports. The timed windows connect directly.

| Server | Body B | GETs after warmup | Datagrams including startup |
|---|---:|---:|---:|
| [coaptic-async](two-native/00.json.gz) | 64 | 8 | 28 |
| [coaptic-async](two-native/01.json.gz) | 4096 | 8 | 112 |
| [libcoap](two-native/02.json.gz) | 64 | 8 | 28 |
| [libcoap](two-native/03.json.gz) | 4096 | 8 | 112 |

## Direct windows

Counts are totals. Other columns show the median [min, max] of eight windows. Each scheduled p99 and jitter entry uses the worse client per window. Jitter is scheduled p99 minus scheduled median. CPU below the 20-tick floor remains in the raw ledger. A timing or resolution failure vetoes CPU direction.

| Body B | Server | Verified | Late | Timing | CPU floor | GET/s | Scheduled p99 ms | Jitter ms |
|---:|---|---:|---:|---:|---:|---:|---:|---:|
| 64 | coaptic-async | 51,200 | 5 | 8/8 | 1/8 | 400.107 [400.093, 400.112] | 0.611 [0.599, 0.930] | 0.307 [0.276, 0.589] |
| 64 | libcoap | 51,200 | 6 | 8/8 | 0/8 | 400.108 [400.099, 400.113] | 0.612 [0.595, 0.707] | 0.314 [0.257, 0.366] |
| 4096 | coaptic-async | 51,200 | 0 | 8/8 | 6/8 | 400.106 [400.099, 400.111] | 0.802 [0.730, 0.894] | 0.359 [0.307, 0.493] |
| 4096 | libcoap | 51,200 | 3 | 8/8 | 8/8 | 400.103 [400.097, 400.108] | 0.828 [0.758, 0.918] | 0.374 [0.312, 0.506] |

### Process accounting

Each client uses its own completions. The server uses their combined verified count. CPU is in microseconds per GET. Idle is CPU milliseconds in the idle interval. A reading below the floor in any window leaves the estimate unresolved. Peak is the lifetime working set in MiB. Process values include the runtime. Client processes and the server have different roles.

| Body B | Server | Process | CPU µs | Ticks | Idle ms | Peak MiB |
|---:|---|---|---:|---:|---:|---:|
| 64 | coaptic-async | server | Unresolved | 13.500 [2.000, 21.000] | Unresolved | 6.055 [6.051, 6.059] |
| 64 | coaptic-async | left | Unresolved | 14.000 [6.000, 25.000] | Unresolved | 5.018 [5.004, 5.023] |
| 64 | coaptic-async | right | Unresolved | 17.500 [13.000, 28.000] | Unresolved | 5.012 [5.008, 5.016] |
| 64 | libcoap | server | Unresolved | 12.000 [0.000, 17.000] | Unresolved | 5.426 [5.426, 5.434] |
| 64 | libcoap | left | Unresolved | 18.000 [2.000, 27.000] | Unresolved | 5.010 [5.008, 5.020] |
| 64 | libcoap | right | Unresolved | 15.500 [2.000, 26.000] | Unresolved | 5.010 [5.008, 5.020] |
| 4096 | coaptic-async | server | 75.684 [61.035, 136.719] | 31.000 [25.000, 56.000] | Unresolved | 6.098 [6.094, 6.105] |
| 4096 | coaptic-async | left | Unresolved | 31.500 [14.000, 41.000] | Unresolved | 5.051 [5.047, 5.062] |
| 4096 | coaptic-async | right | Unresolved | 31.500 [18.000, 47.000] | Unresolved | 5.053 [5.047, 5.062] |
| 4096 | libcoap | server | 80.566 [56.152, 107.422] | 33.000 [23.000, 44.000] | Unresolved | 5.467 [5.461, 5.477] |
| 4096 | libcoap | left | 146.484 [112.305, 273.438] | 30.000 [23.000, 56.000] | Unresolved | 5.055 [5.051, 5.062] |
| 4096 | libcoap | right | 168.457 [107.422, 219.727] | 34.500 [22.000, 45.000] | Unresolved | 5.055 [5.047, 5.062] |

### Same-binary controls

Positive paired changes mean Coaptic used more server CPU per GET. Repeat differences are signed. The guard uses the largest absolute gap.

#### 64 B · Inconclusive

CPU resolution, repeat gap or inconsistent direction, cycle agreement

Paired difference 10.986 [-13.428, 17.090] µs. Guard 34.180 µs.

| Round | Coaptic repeat µs | C repeat µs | Paired Δ µs | Paired Δ cycles |
|---|---:|---:|---:|---:|
| 1 | 0.000 | 31.738 | 13.428 | 18865.7 |
| 2 | -2.441 | -34.180 | 8.545 | 20308.3 |
| 3 | 17.090 | 9.766 | -13.428 | 19808.9 |
| 4 | 2.441 | 12.207 | 17.090 | 18815.1 |

#### 4096 B · Inconclusive

CPU resolution, repeat gap or inconsistent direction

Paired difference 9.766 [-8.545, 17.090] µs. Guard 75.684 µs.

| Round | Coaptic repeat µs | C repeat µs | Paired Δ µs | Paired Δ cycles |
|---|---:|---:|---:|---:|
| 1 | 4.883 | -2.441 | -8.545 | -8388.2 |
| 2 | 39.062 | -4.883 | 14.648 | 3341.6 |
| 3 | 21.973 | -26.855 | 4.883 | 13231.1 |
| 4 | -75.684 | 51.270 | 17.090 | 40759.6 |

### Window ledger

Client pairs are left / right. CPU ticks are server / left / right. Timing uses separate per-client limits. The overlap bound is conservative. The full receipts include raw arrays for starts, service and dispatch order.

| Slot | Body B | Arm | Server | Overlap s ≥ | Late starts | Late finishes | Scheduled p99 ms | CPU ticks | Timing |
|---:|---:|---|---|---:|---:|---:|---:|---:|---|
| [0](two-native/04.json.gz) | 64 | A | coaptic-async | 15.9954 | 0 / 0 | 0 / 0 | 0.597 / 0.603 | 16 / 17 / 17 | PASS |
| [1](two-native/05.json.gz) | 64 | B | libcoap | 15.9949 | 0 / 0 | 0 / 0 | 0.605 / 0.608 | 4 / 4 / 2 | PASS |
| [2](two-native/06.json.gz) | 64 | D | libcoap | 15.9948 | 0 / 0 | 0 / 0 | 0.607 / 0.616 | 17 / 27 / 24 | PASS |
| [3](two-native/07.json.gz) | 64 | C | coaptic-async | 15.9945 | 0 / 0 | 0 / 0 | 0.612 / 0.614 | 16 / 15 / 19 | PASS |
| [4](two-native/08.json.gz) | 4096 | A | coaptic-async | 15.9948 | 0 / 0 | 0 / 0 | 0.749 / 0.822 | 28 / 39 / 38 | PASS |
| [5](two-native/09.json.gz) | 4096 | B | libcoap | 15.9950 | 0 / 0 | 0 / 0 | 0.816 / 0.773 | 33 / 33 / 35 | PASS |
| [6](two-native/10.json.gz) | 4096 | D | libcoap | 15.9950 | 0 / 0 | 0 / 0 | 0.756 / 0.770 | 32 / 23 / 34 | PASS |
| [7](two-native/11.json.gz) | 4096 | C | coaptic-async | 15.9952 | 0 / 0 | 0 / 0 | 0.740 / 0.726 | 30 / 30 / 31 | PASS |
| [8](two-native/12.json.gz) | 4096 | B | libcoap | 15.9950 | 0 / 0 | 0 / 0 | 0.832 / 0.856 | 35 / 35 / 35 | PASS |
| [9](two-native/13.json.gz) | 4096 | C | coaptic-async | 15.9950 | 0 / 0 | 0 / 0 | 0.736 / 0.713 | 48 / 41 / 18 | PASS |
| [10](two-native/14.json.gz) | 4096 | A | coaptic-async | 15.9950 | 0 / 0 | 0 / 0 | 0.711 / 0.730 | 32 / 14 / 32 | PASS |
| [11](two-native/15.json.gz) | 4096 | D | libcoap | 15.9952 | 0 / 0 | 0 / 0 | 0.752 / 0.758 | 33 / 33 / 22 | PASS |
| [12](two-native/16.json.gz) | 64 | B | libcoap | 15.9952 | 0 / 0 | 0 / 0 | 0.616 / 0.614 | 14 / 17 / 14 | PASS |
| [13](two-native/17.json.gz) | 64 | C | coaptic-async | 15.9950 | 0 / 0 | 0 / 0 | 0.610 / 0.606 | 10 / 13 / 13 | PASS |
| [14](two-native/18.json.gz) | 64 | A | coaptic-async | 15.9947 | 0 / 0 | 0 / 0 | 0.599 / 0.598 | 11 / 10 / 28 | PASS |
| [15](two-native/19.json.gz) | 64 | D | libcoap | 15.9949 | 0 / 0 | 0 / 0 | 0.605 / 0.605 | 0 / 2 / 12 | PASS |
| [16](two-native/20.json.gz) | 64 | C | coaptic-async | 15.9948 | 0 / 0 | 0 / 0 | 0.601 / 0.604 | 9 / 12 / 13 | PASS |
| [17](two-native/21.json.gz) | 64 | D | libcoap | 15.9948 | 0 / 0 | 0 / 0 | 0.625 / 0.600 | 13 / 19 / 17 | PASS |
| [18](two-native/22.json.gz) | 64 | B | libcoap | 15.9947 | 0 / 0 | 0 / 0 | 0.601 / 0.605 | 9 / 14 / 14 | PASS |
| [19](two-native/23.json.gz) | 64 | A | coaptic-async | 15.9948 | 0 / 0 | 0 / 0 | 0.633 / 0.612 | 2 / 6 / 17 | PASS |
| [20](two-native/24.json.gz) | 4096 | C | coaptic-async | 15.9948 | 0 / 0 | 0 / 0 | 0.752 / 0.782 | 38 / 33 / 30 | PASS |
| [21](two-native/25.json.gz) | 4096 | D | libcoap | 15.9951 | 0 / 1 | 1 / 2 | 0.918 / 0.872 | 26 / 27 / 30 | PASS |
| [22](two-native/26.json.gz) | 4096 | B | libcoap | 15.9950 | 0 / 0 | 0 / 0 | 0.759 / 0.782 | 37 / 24 / 45 | PASS |
| [23](two-native/27.json.gz) | 4096 | A | coaptic-async | 15.9950 | 0 / 0 | 0 / 0 | 0.893 / 0.733 | 29 / 27 / 31 | PASS |
| [24](two-native/28.json.gz) | 4096 | D | libcoap | 15.9953 | 0 / 0 | 0 / 0 | 0.735 / 0.839 | 44 / 56 / 38 | PASS |
| [25](two-native/29.json.gz) | 4096 | A | coaptic-async | 15.9950 | 0 / 0 | 0 / 0 | 0.894 / 0.847 | 56 / 38 / 47 | PASS |
| [26](two-native/30.json.gz) | 4096 | C | coaptic-async | 15.9948 | 0 / 0 | 0 / 0 | 0.812 / 0.860 | 25 / 29 / 33 | PASS |
| [27](two-native/31.json.gz) | 4096 | B | libcoap | 15.9953 | 0 / 0 | 0 / 0 | 0.862 / 0.869 | 23 / 24 / 24 | PASS |
| [28](two-native/32.json.gz) | 64 | D | libcoap | 15.9951 | 3 / 3 | 3 / 3 | 0.659 / 0.707 | 16 / 23 / 26 | PASS |
| [29](two-native/33.json.gz) | 64 | A | coaptic-async | 15.9951 | 0 / 0 | 0 / 0 | 0.607 / 0.612 | 20 / 22 / 18 | PASS |
| [30](two-native/34.json.gz) | 64 | C | coaptic-async | 15.9949 | 2 / 2 | 3 / 2 | 0.859 / 0.930 | 21 / 25 / 26 | PASS |
| [31](two-native/35.json.gz) | 64 | B | libcoap | 15.9947 | 0 / 0 | 0 / 0 | 0.595 / 0.589 | 11 / 20 / 20 | PASS |
