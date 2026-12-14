# Single-client GET costs by server path

**HOST-PATH-C1-64** · diagnostic only · [Offline matrix](index.html) · [Two-client results](FIVE-NATIVE.md)

Does the positive 64 B cycle gap against C follow the async adapter?

The two Coaptic modes use one executable. They include different scheduling, ingress and dispatch work. The C reference is stock libcoap 4.3.5b. All three handle a successful unprotected 64 B CON GET on /bench over Windows IPv4 loopback. The same native client checks the complete body. Preflight verifies 14 replies per server against the same two-port wire trace. Preflight, bootstrap, warmup and idle time are outside the direct sample.

Each 16 s window offers 3,200 GETs at 200/s with one request outstanding. The 5 ms budget runs from the scheduled start. Both missed starts and late completions must stay below 32, the client span within 1%, the maximum scheduled latency below 1 s and the resource span at most 16.16 s. The p99 column is the median of the six scheduled p99 values.

Server | GETs | Timing windows passed | Late starts | Late GETs | p99 ms | Both processes ≥20 ticks
---|---:|---:|---:|---:|---:|---:
coaptic-async | 19,200 | 6/6 | 0 | 0 | 0.58750 | 0/6
coaptic-mio | 19,200 | 6/6 | 1 | 1 | 0.57940 | 1/6
libcoap | 19,200 | 6/6 | 0 | 0 | 0.58305 | 0/6

## Server cost per verified GET

Each difference is the left server minus the right server. Positive values mean the left server used more. Average each pair of repeats in a round before subtracting. Every round must clear the largest within-round repeat gap in the same direction, and both servers must meet timing. CPU time also requires at least 20 ticks per process in every window, a minimum gap of two ticks per 3,200 GETs and agreement with the cycle result. Process cycle counts cannot establish elapsed CPU time.

Pair | Metric | Round 1 | Round 2 | Round 3 | Median | Threshold | Result for left server
---|---|---:|---:|---:|---:|---:|---
coaptic-async − libcoap | cycles | +48,487.24 | +48,239.15 | +44,500.42 | +48,239.15 | 9,617.22 | Higher
coaptic-async − libcoap | CPU µs | +48.83 | +4.88 | +7.32 | +7.32 | 34.18 | Inconclusive
coaptic-mio − libcoap | cycles | -5,055.91 | -7,425.07 | -10,996.03 | -7,425.07 | 15,541.82 | Inconclusive
coaptic-mio − libcoap | CPU µs | +68.36 | +0.00 | +2.44 | +2.44 | 63.48 | Inconclusive
coaptic-async − coaptic-mio | cycles | +53,543.15 | +55,664.22 | +55,496.45 | +55,496.45 | 15,541.82 | Higher
coaptic-async − coaptic-mio | CPU µs | -19.53 | +4.88 | +4.88 | +4.88 | 63.48 | Inconclusive

## Direct windows

Select a receipt for the individual delays, service times, idle costs, process counters and memory observations. Each link opens compressed JSON. An asterisk marks fewer than 20 ticks. Zero recorded ticks cannot establish zero cost.

Receipt | Server | Timing | Late starts | Late GETs | Service p99 ms | Scheduled p99 ms | Raw CPU µs client / server | Cycles client / server | Ticks client / server
---|---|---|---:|---:|---:|---:|---:|---:|---:
[00](native-path/complete/00.json.gz) | coaptic-async | PASS | 0 | 0 | 0.0855 | 0.5902 | 283.20 / 43.95\* | 220,375.57 / 159,765.58 | 58 / 9
[01](native-path/complete/01.json.gz) | coaptic-mio | PASS | 0 | 0 | 0.0779 | 0.5781 | 126.95 / 102.54 | 195,901.31 / 103,260.12 | 26 / 21
[02](native-path/complete/02.json.gz) | libcoap | PASS | 0 | 0 | 0.0788 | 0.5883 | 4.88\* / 4.88\* | 211,987.13 / 116,302.74 | 1 / 1
[03](native-path/complete/03.json.gz) | libcoap | PASS | 0 | 0 | 0.0749 | 0.5723 | 78.12\* / 0.00\* | 217,245.66 / 115,871.15 | 16 / 0
[04](native-path/complete/04.json.gz) | coaptic-mio | PASS | 0 | 0 | 0.1029 | 2.4985 | 63.48\* / 39.06\* | 219,389.25 / 118,801.95 | 13 / 8
[05](native-path/complete/05.json.gz) | coaptic-async | PASS | 0 | 0 | 0.1124 | 0.5768 | 78.12\* / 58.59\* | 237,609.53 / 169,382.79 | 16 / 12
[06](native-path/complete/06.json.gz) | coaptic-mio | PASS | 1 | 1 | 0.0859 | 0.5807 | 0.00\* / 0.00\* | 219,434.73 / 115,464.32 | 0 / 0
[07](native-path/complete/07.json.gz) | libcoap | PASS | 0 | 0 | 0.0769 | 0.5710 | 48.83\* / 14.65\* | 225,819.39 / 121,538.52 | 10 / 3
[08](native-path/complete/08.json.gz) | coaptic-async | PASS | 0 | 0 | 0.0805 | 0.5795 | 0.00\* / 4.88\* | 235,539.99 / 168,604.19 | 0 / 1
[09](native-path/complete/09.json.gz) | coaptic-async | PASS | 0 | 0 | 0.0920 | 0.5920 | 68.36\* / 34.18\* | 233,463.34 / 165,176.89 | 14 / 7
[10](native-path/complete/10.json.gz) | libcoap | PASS | 0 | 0 | 0.0849 | 0.5778 | 43.95\* / 14.65\* | 214,218.49 / 115,764.26 | 9 / 3
[11](native-path/complete/11.json.gz) | coaptic-mio | PASS | 0 | 0 | 0.0788 | 0.5833 | 34.18\* / 29.30\* | 200,205.81 / 106,988.33 | 7 / 6
[12](native-path/complete/12.json.gz) | libcoap | PASS | 0 | 0 | 0.0835 | 0.5887 | 43.95\* / 24.41\* | 219,079.00 / 119,607.43 | 9 / 5
[13](native-path/complete/13.json.gz) | coaptic-async | PASS | 0 | 0 | 0.0805 | 0.5911 | 34.18\* / 43.95\* | 228,071.15 / 165,669.89 | 7 / 9
[14](native-path/complete/14.json.gz) | coaptic-mio | PASS | 0 | 0 | 0.0788 | 0.5737 | 29.30\* / 24.41\* | 202,335.49 / 108,281.71 | 6 / 5
[15](native-path/complete/15.json.gz) | coaptic-mio | PASS | 0 | 0 | 0.0820 | 0.5751 | 63.48\* / 19.53\* | 207,116.42 / 109,245.19 | 13 / 4
[16](native-path/complete/16.json.gz) | coaptic-async | PASS | 0 | 0 | 0.0837 | 0.5848 | 9.77\* / 9.77\* | 223,215.10 / 162,849.91 | 2 / 2
[17](native-path/complete/17.json.gz) | libcoap | PASS | 0 | 0 | 0.0851 | 0.5912 | 29.30\* / 14.65\* | 216,788.14 / 119,911.52 | 6 / 3

## Sources and limits

Validation `1dfb109c4f8e800351fa9ed9ee5b6f0df0e07da2`, Coaptic checkout `2c7dcf3c80d439e7c14ccc2806ab522c924c61c1`, Coaptic build `1cb9dfc9f31354cb34c130694131c815645267b3`. Only PLAN.md changed between build and checkout. The trial covers the successful route only. Whole-path differences cannot identify one function or qualify a library, concurrent load, memory or OSCORE.

[Frozen plan and binaries](native-path/complete/plan.json) · [Preflight](native-path/complete/proof.json) · [Receipts](native-path/complete/campaign.json) · [Controller](native-path/controller.py.txt) · [Reproduction](../../../NATIVE-PATH.md)

**BLOCKED** on the [first attempt](native-path/attempt/00.json.gz). `AttributeError` prevented validation of server storage. The first 3,200 operations are excluded. The operator observed an older staging module and relaunched with Python safe path mode. Neither plan recorded the import path or safe path flag. Replay checks the accepted data against the pinned sources.
