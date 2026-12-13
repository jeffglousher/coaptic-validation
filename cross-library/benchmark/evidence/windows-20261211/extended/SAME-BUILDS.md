# Protocol and cost on the same five builds

These two campaigns used the same five Windows endpoint images. Each protocol column counts passing cells over scheduled cells in the fresh common run. The counts include offline C.1 vectors where available. The aiocoap image hash identifies Python. Pair outcomes follow the initiating client. An early sender error gives no server verdict. The separate 1 KiB Block2 campaign used two driver sockets and 64-byte blocks at 127 pairs/s.

Timing and CPU cover complete windows only. Values show medians and ranges across windows. CPU is microseconds per verified download on the server or the independent driver. The driver verifies bodies independently. The repeat has the same Coaptic binary. A lower CPU result refers to Coaptic against the named peer. Process costs include adapters. Service guarantees and retained storage differ. No ranking.

[Common run](COMMON-392.md) at 21719592a4ed9e66273815de111abb0cbd906f85. [Block2 run](CURRENT-BLOCK2.md) at 143dc56b5b249ff0a441587b4e9943bd3c14fa9e. [Detailed records](progress.json) include all attempted windows and the original failed controls. The Python interpreter, package, worker script and driver are checked separately. The two blocked aiocoap derivations passed in a separate environment. Five Go trials stopped before injection in this run. Separate controls reached the drop.

The protocol cells list passes, failures, blocked and untested in that order. The repeat only ran in the timing campaign. Prefix is verified work before interruption. Unverified includes unsent operations.

| Build | Client | Server | Pairs | Full / 6 | Verified | Late | Prefix (late) | Unverified | Scheduled p99 ms | Server µs | Driver µs | Coaptic server CPU vs peer |
|---|---|---|---|---:|---:|---:|---|---:|---|---|---|---|
| coaptic dc685f9 | 8 / 0 / 0 / 9 | 8 / 0 / 0 / 9 | 24 / 0 / 0 / 16 | 6 | 18288 | 2 | 0 (0) | 0 | 2.80 [2.60, 3.99] | 351.15 [307.58, 451.12] | 899.67 [850.97, 1138.04] | control |
| libcoap 4.3.5 | 7 / 0 / 0 / 10 | 7 / 0 / 0 / 10 | 24 / 0 / 0 / 16 | 6 | 18288 | 0 | 0 (0) | 0 | 2.86 [2.73, 3.60] | 410.10 [322.96, 492.13] | 938.12 [881.73, 1122.66] | unresolved |
| go-coap 3.9.2 | 5 / 2 / 0 / 10 | 7 / 0 / 0 / 10 | 16 / 8 / 0 / 16 | 6 | 18288 | 3144 | 0 (0) | 0 | 6.14 [4.54, 5735.23] | 1904.43 [1778.83, 2081.28] | 1086.78 [979.13, 1199.56] | unresolved |
| coap-rs 0.29.0 | 7 / 0 / 0 / 10 | 7 / 0 / 0 / 10 | 24 / 0 / 0 / 16 | 6 | 18288 | 0 | 0 (0) | 0 | 3.11 [3.00, 3.83] | 712.56 [661.29, 768.95] | 950.93 [907.36, 1189.30] | lower |
| aiocoap 0.4.16 | 7 / 0 / 1 / 9 | 7 / 0 / 1 / 9 | 24 / 0 / 0 / 16 | 4 | 12192 | 12192 | 4124 (4124) | 1972 | 3185.86 [2508.64, 4990.87] | 4682.89 [4480.40, 5213.46] | 1184.18 [1148.29, 1235.44] | unresolved |
| repeat dc685f9 | — | — | — | 6 | 18288 | 0 | 0 (0) | 0 | 2.79 [2.65, 3.14] | 356.28 [312.71, 507.50] | 868.91 [753.57, 1066.27] | control |
