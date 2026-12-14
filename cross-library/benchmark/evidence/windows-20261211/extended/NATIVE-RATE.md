# Single-client GET costs by server path

**HOST-PATH-C1-64-400** · diagnostic only · [Offline matrix](index.html) · [Two-client results](FIVE-NATIVE.md)

Does the higher cycle count on the async path persist at 400/s from one client? This changes arrival intervals. Directly compare only within this campaign.

The two Coaptic modes use one executable. They include different scheduling, ingress and dispatch work. The C reference is stock libcoap 4.3.5b. All three handle a successful unprotected 64 B CON GET on /bench over Windows IPv4 loopback. The same native client checks the complete body. Preflight verifies 14 replies per server against the same two-port wire trace. Preflight, bootstrap, warmup and idle time are outside the direct sample.

Each 16 s window offers 6,400 GETs at 400/s with one request outstanding. The 2.5 ms budget runs from the scheduled start. Both missed starts and late completions must stay below 64, the client span within 1%, the maximum scheduled latency below 1 s and the resource span at most 16.16 s. The p99 column is the median of the six scheduled p99 values.

Server | GETs | Timing windows passed | Late starts | Late GETs | p99 ms | Both processes ≥20 ticks
---|---:|---:|---:|---:|---:|---:
coaptic-async | 38,400 | 6/6 | 0 | 0 | 0.58075 | 1/6
coaptic-mio | 38,400 | 6/6 | 0 | 0 | 0.57820 | 0/6
libcoap | 38,400 | 6/6 | 0 | 0 | 0.58170 | 0/6

## Server cost per verified GET

Each difference is the left server minus the right server. Positive values mean the left server used more. Average each pair of repeats in a round before subtracting. Every round must clear the largest within-round repeat gap in the same direction, and both servers must meet timing. CPU time also requires at least 20 ticks per process in every window, a minimum gap of two ticks per 6,400 GETs and agreement with the cycle result. Process cycle counts cannot establish elapsed CPU time.

Pair | Metric | Round 1 | Round 2 | Round 3 | Median | Threshold | Result for left server
---|---|---:|---:|---:|---:|---:|---
coaptic-async − libcoap | cycles | +46,541.54 | +45,265.24 | +41,158.22 | +45,265.24 | 7,650.96 | Higher
coaptic-async − libcoap | CPU µs | +13.43 | -2.44 | +26.86 | +13.43 | 31.74 | Inconclusive
coaptic-mio − libcoap | cycles | -10,932.01 | -8,585.74 | -10,626.97 | -10,626.97 | 9,276.69 | Inconclusive
coaptic-mio − libcoap | CPU µs | +2.44 | -6.10 | -2.44 | -2.44 | 21.97 | Inconclusive
coaptic-async − coaptic-mio | cycles | +57,473.55 | +53,850.98 | +51,785.19 | +53,850.98 | 9,276.69 | Higher
coaptic-async − coaptic-mio | CPU µs | +10.99 | +3.66 | +29.30 | +10.99 | 31.74 | Inconclusive

## Direct windows

Select a receipt for the individual delays, service times, idle costs, process counters and memory observations. Each link opens compressed JSON. An asterisk marks fewer than 20 ticks. Zero recorded ticks cannot establish zero cost.

Receipt | Server | Timing | Late starts | Late GETs | Service p99 ms | Scheduled p99 ms | Raw CPU µs client / server | Cycles client / server | Ticks client / server
---|---|---|---:|---:|---:|---:|---:|---:|---:
[00](native-rate/complete/00.json.gz) | coaptic-async | PASS | 0 | 0 | 0.0773 | 0.5799 | 2.44\* / 7.32\* | 216,628.08 / 157,107.62 | 1 / 3
[01](native-rate/complete/01.json.gz) | coaptic-mio | PASS | 0 | 0 | 0.0707 | 0.5660 | 0.00\* / 0.00\* | 183,565.36 / 97,386.47 | 0 / 0
[02](native-rate/complete/02.json.gz) | libcoap | PASS | 0 | 0 | 0.0800 | 0.5761 | 34.18\* / 9.77\* | 203,769.97 / 109,202.05 | 14 / 4
[03](native-rate/complete/03.json.gz) | libcoap | PASS | 0 | 0 | 0.0785 | 0.5726 | 122.07 / 0.00\* | 200,213.09 / 109,811.87 | 50 / 0
[04](native-rate/complete/04.json.gz) | coaptic-mio | PASS | 0 | 0 | 0.0722 | 0.5727 | 48.83 / 14.65\* | 184,235.59 / 99,763.44 | 20 / 6
[05](native-rate/complete/05.json.gz) | coaptic-async | PASS | 0 | 0 | 0.0809 | 0.5816 | 36.62\* / 29.30\* | 212,816.57 / 154,989.37 | 15 / 12
[06](native-rate/complete/06.json.gz) | coaptic-mio | PASS | 0 | 0 | 0.0705 | 0.5706 | 63.48 / 36.62\* | 185,736.74 / 97,920.11 | 26 / 15
[07](native-rate/complete/07.json.gz) | libcoap | PASS | 0 | 0 | 0.0795 | 0.5707 | 73.24 / 36.62\* | 202,449.17 / 107,318.72 | 30 / 15
[08](native-rate/complete/08.json.gz) | coaptic-async | PASS | 0 | 0 | 0.0809 | 0.5786 | 46.39\* / 26.86\* | 209,755.35 / 152,650.28 | 19 / 11
[09](native-rate/complete/09.json.gz) | coaptic-async | PASS | 0 | 0 | 0.0818 | 0.5906 | 41.50\* / 36.62\* | 221,131.38 / 160,168.58 | 17 / 15
[10](native-rate/complete/10.json.gz) | libcoap | PASS | 0 | 0 | 0.0805 | 0.5873 | 65.92 / 31.74\* | 212,151.61 / 114,969.67 | 27 / 13
[11](native-rate/complete/11.json.gz) | coaptic-mio | PASS | 0 | 0 | 0.0824 | 0.5977 | 75.68 / 19.53\* | 200,759.96 / 107,196.79 | 31 / 8
[12](native-rate/complete/12.json.gz) | libcoap | PASS | 0 | 0 | 0.0869 | 0.5926 | 68.36 / 43.95\* | 213,438.29 / 116,139.06 | 28 / 18
[13](native-rate/complete/13.json.gz) | coaptic-async | PASS | 0 | 0 | 0.0960 | 0.5891 | 65.92 / 75.68 | 220,750.52 / 160,247.42 | 27 / 31
[14](native-rate/complete/14.json.gz) | coaptic-mio | PASS | 0 | 0 | 0.0734 | 0.5837 | 58.59 / 39.06\* | 200,488.65 / 106,391.74 | 24 / 16
[15](native-rate/complete/15.json.gz) | coaptic-mio | PASS | 0 | 0 | 0.0733 | 0.5875 | 43.95\* / 21.97\* | 193,492.94 / 103,597.47 | 18 / 9
[16](native-rate/complete/16.json.gz) | coaptic-async | PASS | 0 | 0 | 0.0813 | 0.5752 | 78.12 / 43.95\* | 214,802.44 / 153,312.16 | 32 / 18
[17](native-rate/complete/17.json.gz) | libcoap | PASS | 0 | 0 | 0.0805 | 0.5873 | 51.27 / 21.97\* | 212,378.18 / 115,104.08 | 21 / 9

## Sources and limits

Validation `3663eb53baa8303c7b15bb0e232ee2ac7ed86455`, Coaptic checkout `913ca42280fe03791b3d2fc1268217f0ca38351f`, Coaptic build `1cb9dfc9f31354cb34c130694131c815645267b3`. Only PLAN.md changed between build and checkout. The trial covers the successful route only. Whole-path differences cannot identify one function or qualify a library, concurrent load, memory or OSCORE.

[Frozen plan and binaries](native-rate/complete/plan.json) · [Preflight](native-rate/complete/proof.json) · [Receipts](native-rate/complete/campaign.json) · [Controller](native-rate/controller.py.txt) · [Reproduction](../../../NATIVE-PATH.md)

The 400/s run recorded eight module locations and source digests. Compiler checks sampled the start and end of each window. Other work between checks is possible. Keep this rate and the 200/s run separate.
