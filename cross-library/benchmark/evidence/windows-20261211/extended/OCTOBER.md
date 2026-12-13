# Historical Windows CoAP benchmarks

Coaptic 739c277642219ae235b0ab0926b5c95d81f51b59, validation eb1645f18ede454a85f28677a4a97698137c9a9b.

Windows loopback GETs, five closed-loop windows, 1 s deadline and one warmup per worker. Common Rust, Python and Go clients. Python also verifies bootstrap. DTLS excludes initial handshakes and uses no CoAP retransmission. Rate counts completions over wall time including failed attempts. Latency covers successful requests only. No offered-load, current-source or qualification credit. Coap-lite is a codec fixture. Coaptic and coap-rs DTLS use test adapters. Keep drivers separate. HTTP/3 is outside the CoAP totals.

Raw process-tree CPU covers driver startup through exit, including warmup, and can round to zero. After-run private bytes are a process-tree snapshot. Neither measures per-request CPU or peak memory. No cross-stack resource ranking.

263,945 completed, 7 failed, 48 unaccounted across 3 invalid windows. Total planned 264,000.

See [original digests](../../../../../tools/benchmark/evidence/comprehensive-windows-20261022/SHA256SUMS) and [configuration notes](../../../../../tools/benchmark/evidence/comprehensive-windows-20261022/README.md). Original comparison exclusions remain visible and do not remove descriptive samples. Eligible rows include self-controls and the codec. Each cell has five scheduled windows. Medians and ranges include every window with a sample, including the partially successful one. The archive uses linear interpolation for p99. Open October benchmarks in the [offline readout](index.html) for timing and process snapshots. The numbered JSON Pointer is relative to comparison-data.json. Window k is zero-based under raw-sessions.tar.gz in the campaign folder, window-k/CASE--PEER.json. OSCORE belongs to matched. The follow-up Go control has a different compiler. None of its operations replace original measurements.

## Rust UDP

| Case | Endpoint and version | Scope | Done / planned | Failed | Unaccounted | Original exclusions | Rate/s median [range] | p99 ms median [range] | Record |
|---|---|---|---:|---:|---:|---:|---:|---:|---|
| coap-con-64-16 | coaptic 739c277 | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 103338.312 [66090.099, 107036.836] | 0.184 [0.168, 0.307] | /reports/native/summary/0 |
| coap-con-64-16 | coaptic-reusable 739c277 | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 95497.445 [67982.048, 107857.594] | 0.228 [0.149, 0.342] | /reports/native/summary/1 |
| coap-con-64-16 | coap-rs 0.28.1 | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 66882.642 [54673.985, 73499.856] | 0.321 [0.272, 0.544] | /reports/native/summary/2 |
| coap-con-64-16 | coap-lite-codec 0.13.3 | codec fixture | 1280 / 1280 | 0 | 0 | 0 / 5 | 104149.715 [76545.868, 121632.537] | 0.194 [0.135, 0.223] | /reports/native/summary/3 |
| coap-con-64-16 | aiocoap 0.4.16 | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 6124.885 [4521.498, 6459.769] | 3.068 [2.790, 5.857] | /reports/native/summary/4 |
| coap-con-64-16 | go-coap 3.5.4 | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 77745.384 [58027.518, 82196.179] | 0.449 [0.430, 0.660] | /reports/native/summary/5 |
| coap-con-64-16 | libcoap 4.3.5b (851533c3) | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 73641.515 [47047.581, 76088.572] | 0.243 [0.226, 0.476] | /reports/native/summary/6 |
| coap-con-1024-1 | coaptic 739c277 | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 46498.111 [42047.172, 57204.147] | 0.036 [0.026, 0.037] | /reports/native/summary/7 |
| coap-con-1024-1 | coaptic-reusable 739c277 | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 51438.675 [48127.538, 57520.334] | 0.026 [0.025, 0.033] | /reports/native/summary/8 |
| coap-con-1024-1 | coap-rs 0.28.1 | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 22699.463 [15028.766, 23595.775] | 0.068 [0.066, 0.135] | /reports/native/summary/9 |
| coap-con-1024-1 | coap-lite-codec 0.13.3 | codec fixture | 640 / 640 | 0 | 0 | 0 / 5 | 35275.313 [27788.029, 42433.284] | 0.047 [0.034, 0.064] | /reports/native/summary/10 |
| coap-con-1024-1 | aiocoap 0.4.16 | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 5514.413 [4192.048, 5597.023] | 0.260 [0.235, 0.336] | /reports/native/summary/11 |
| coap-con-1024-1 | go-coap 3.5.4 | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 15270.272 [11985.580, 16359.918] | 0.108 [0.079, 0.158] | /reports/native/summary/12 |
| coap-con-1024-1 | libcoap 4.3.5b (851533c3) | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 33914.472 [25597.440, 35603.026] | 0.048 [0.040, 0.077] | /reports/native/summary/13 |
| coap-con-1024-16 | coaptic 739c277 | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 75356.176 [56544.595, 95486.759] | 0.282 [0.163, 0.319] | /reports/native/summary/14 |
| coap-con-1024-16 | coaptic-reusable 739c277 | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 90767.267 [72652.969, 93526.231] | 0.216 [0.181, 0.224] | /reports/native/summary/15 |
| coap-con-1024-16 | coap-rs 0.28.1 | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 58005.166 [52431.082, 75285.261] | 0.311 [0.239, 0.388] | /reports/native/summary/16 |
| coap-con-1024-16 | coap-lite-codec 0.13.3 | codec fixture | 640 / 640 | 0 | 0 | 0 / 5 | 101386.139 [64944.949, 103459.425] | 0.163 [0.153, 0.299] | /reports/native/summary/17 |
| coap-con-1024-16 | aiocoap 0.4.16 | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 6145.013 [4334.120, 6303.990] | 2.874 [2.592, 4.089] | /reports/native/summary/18 |
| coap-con-1024-16 | go-coap 3.5.4 | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 57696.642 [54987.542, 74121.258] | 0.631 [0.363, 0.706] | /reports/native/summary/19 |
| coap-con-1024-16 | libcoap 4.3.5b (851533c3) | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 66197.766 [44543.430, 69357.898] | 0.279 [0.223, 0.382] | /reports/native/summary/20 |
| coap-non-1024-1 | coaptic 739c277 | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 56407.545 [33252.799, 59551.503] | 0.019 [0.019, 0.059] | /reports/native/summary/21 |
| coap-non-1024-1 | coaptic-reusable 739c277 | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 52210.801 [48715.509, 58613.426] | 0.030 [0.024, 0.041] | /reports/native/summary/22 |
| coap-non-1024-1 | coap-rs 0.28.1 | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 20079.061 [18529.510, 22240.370] | 0.090 [0.061, 0.103] | /reports/native/summary/23 |
| coap-non-1024-1 | coap-lite-codec 0.13.3 | codec fixture | 640 / 640 | 0 | 0 | 0 / 5 | 34380.876 [25887.350, 39362.814] | 0.051 [0.036, 0.061] | /reports/native/summary/24 |
| coap-non-1024-1 | aiocoap 0.4.16 | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 5987.856 [5409.632, 6180.500] | 0.255 [0.199, 0.338] | /reports/native/summary/25 |
| coap-non-1024-1 | go-coap 3.5.4 | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 15808.715 [11354.665, 16230.061] | 0.093 [0.087, 0.134] | /reports/native/summary/26 |
| coap-non-1024-1 | libcoap 4.3.5b (851533c3) | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 35897.580 [28789.924, 38859.710] | 0.054 [0.030, 0.062] | /reports/native/summary/27 |
| coap-non-65536-4 | coaptic 739c277 | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 1662.804 [1078.342, 1715.027] | 2.420 [2.328, 3.723] | /reports/native/summary/28 |
| coap-non-65536-4 | coaptic-reusable 739c277 | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 1683.537 [1603.640, 1725.421] | 2.406 [2.337, 2.661] | /reports/native/summary/29 |
| coap-non-65536-4 | coap-rs 0.28.1 | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 1060.488 [788.850, 1126.824] | 4.042 [3.776, 5.826] | /reports/native/summary/30 |
| coap-non-65536-4 | coap-lite-codec 0.13.3 | codec fixture | 80 / 80 | 0 | 0 | 0 / 5 | 1885.770 [1837.707, 1921.207] | 2.273 [2.217, 2.359] | /reports/native/summary/31 |
| coap-non-65536-4 | aiocoap 0.4.16 | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 80.946 [76.445, 82.077] | 51.854 [51.174, 54.690] | /reports/native/summary/32 |
| coap-non-65536-4 | go-coap 3.5.4 | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 845.907 [652.923, 885.210] | 4.951 [4.781, 7.782] | /reports/native/summary/33 |
| coap-non-65536-4 | libcoap 4.3.5b (851533c3) | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 1189.237 [989.664, 1206.418] | 3.535 [3.514, 4.632] | /reports/native/summary/34 |
| coap-non-64-1 | coaptic 739c277 | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 58606.717 [57782.593, 65914.826] | 0.020 [0.016, 0.023] | /reports/native/summary/35 |
| coap-non-64-1 | coaptic-reusable 739c277 | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 56782.894 [54202.837, 63926.485] | 0.027 [0.020, 0.029] | /reports/native/summary/36 |
| coap-non-64-1 | coap-rs 0.28.1 | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 23100.523 [20507.398, 24961.972] | 0.072 [0.050, 0.091] | /reports/native/summary/37 |
| coap-non-64-1 | coap-lite-codec 0.13.3 | codec fixture | 1280 / 1280 | 0 | 0 | 0 / 5 | 39301.176 [38994.075, 46550.533] | 0.051 [0.024, 0.055] | /reports/native/summary/38 |
| coap-non-64-1 | aiocoap 0.4.16 | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 6008.459 [5768.013, 6302.904] | 0.245 [0.176, 0.273] | /reports/native/summary/39 |
| coap-non-64-1 | go-coap 3.5.4 | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 17485.144 [16588.261, 18595.326] | 0.091 [0.083, 0.141] | /reports/native/summary/40 |
| coap-non-64-1 | libcoap 4.3.5b (851533c3) | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 37353.722 [35647.149, 41030.901] | 0.043 [0.028, 0.060] | /reports/native/summary/41 |
| coap-con-65536-16 | coaptic 739c277 | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 1614.026 [1528.468, 1690.724] | 9.715 [9.295, 10.276] | /reports/native/summary/42 |
| coap-con-65536-16 | coaptic-reusable 739c277 | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 1628.250 [1373.945, 1655.955] | 9.623 [9.520, 11.459] | /reports/native/summary/43 |
| coap-con-65536-16 | coap-rs 0.28.1 | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 1386.902 [1353.718, 1478.033] | 11.383 [10.615, 11.654] | /reports/native/summary/44 |
| coap-con-65536-16 | coap-lite-codec 0.13.3 | codec fixture | 80 / 80 | 0 | 0 | 0 / 5 | 1869.923 [1847.746, 1899.628] | 8.321 [8.213, 8.454] | /reports/native/summary/45 |
| coap-con-65536-16 | aiocoap 0.4.16 | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 72.767 [65.744, 76.603] | 219.657 [208.648, 243.100] | /reports/native/summary/46 |
| coap-con-65536-16 | go-coap 3.5.4 | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 1275.988 [1035.237, 1323.517] | 12.393 [11.970, 15.324] | /reports/native/summary/47 |
| coap-con-65536-16 | libcoap 4.3.5b (851533c3) | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 1128.628 [1028.582, 1178.733] | 14.016 [13.475, 15.385] | /reports/native/summary/48 |
| coap-con-64-4 | coaptic 739c277 | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 109871.245 [103459.425, 112537.366] | 0.042 [0.038, 0.092] | /reports/native/summary/49 |
| coap-con-64-4 | coaptic-reusable 739c277 | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 102910.436 [96538.200, 109457.842] | 0.072 [0.044, 0.151] | /reports/native/summary/50 |
| coap-con-64-4 | coap-rs 0.28.1 | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 57029.562 [49903.507, 63979.207] | 0.112 [0.097, 1.382] | /reports/native/summary/51 |
| coap-con-64-4 | coap-lite-codec 0.13.3 | codec fixture | 1280 / 1280 | 0 | 0 | 0 / 5 | 118567.922 [113470.148, 123260.629] | 0.050 [0.046, 0.191] | /reports/native/summary/52 |
| coap-con-64-4 | aiocoap 0.4.16 | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 6212.416 [6033.126, 6421.093] | 0.860 [0.658, 1.210] | /reports/native/summary/53 |
| coap-con-64-4 | go-coap 3.5.4 | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 66924.605 [65138.292, 73333.524] | 0.106 [0.087, 0.119] | /reports/native/summary/54 |
| coap-con-64-4 | libcoap 4.3.5b (851533c3) | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 74755.439 [73063.531, 78242.000] | 0.079 [0.073, 0.090] | /reports/native/summary/55 |
| coap-con-1024-4 | coaptic 739c277 | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 104849.279 [102367.242, 109908.982] | 0.045 [0.040, 0.047] | /reports/native/summary/56 |
| coap-con-1024-4 | coaptic-reusable 739c277 | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 103601.781 [100811.215, 106693.340] | 0.044 [0.043, 0.051] | /reports/native/summary/57 |
| coap-con-1024-4 | coap-rs 0.28.1 | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 56577.086 [46771.659, 57957.890] | 0.121 [0.116, 0.232] | /reports/native/summary/58 |
| coap-con-1024-4 | coap-lite-codec 0.13.3 | codec fixture | 640 / 640 | 0 | 0 | 0 / 5 | 108825.030 [105514.797, 114469.683] | 0.058 [0.056, 0.065] | /reports/native/summary/59 |
| coap-con-1024-4 | aiocoap 0.4.16 | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 6025.798 [5852.044, 6444.013] | 0.832 [0.665, 0.977] | /reports/native/summary/60 |
| coap-con-1024-4 | go-coap 3.5.4 | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 51114.128 [45760.046, 56881.305] | 0.158 [0.136, 0.204] | /reports/native/summary/61 |
| coap-con-1024-4 | libcoap 4.3.5b (851533c3) | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 69599.261 [65329.454, 71616.405] | 0.089 [0.080, 0.096] | /reports/native/summary/62 |
| coap-con-65536-4 | coaptic 739c277 | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 1607.023 [1566.984, 1700.481] | 2.518 [2.346, 2.801] | /reports/native/summary/63 |
| coap-con-65536-4 | coaptic-reusable 739c277 | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 1644.348 [1623.294, 1695.436] | 2.499 [2.380, 2.567] | /reports/native/summary/64 |
| coap-con-65536-4 | coap-rs 0.28.1 | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 1064.708 [887.085, 1172.659] | 4.039 [3.696, 5.801] | /reports/native/summary/65 |
| coap-con-65536-4 | coap-lite-codec 0.13.3 | codec fixture | 80 / 80 | 0 | 0 | 0 / 5 | 1881.180 [1835.199, 1922.846] | 2.263 [2.146, 2.295] | /reports/native/summary/66 |
| coap-con-65536-4 | aiocoap 0.4.16 | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 75.894 [73.624, 77.768] | 55.156 [54.253, 57.679] | /reports/native/summary/67 |
| coap-con-65536-4 | go-coap 3.5.4 | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 989.658 [960.828, 1034.226] | 4.222 [4.064, 4.509] | /reports/native/summary/68 |
| coap-con-65536-4 | libcoap 4.3.5b (851533c3) | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 1153.461 [833.160, 1231.726] | 3.667 [3.315, 5.899] | /reports/native/summary/69 |
| coap-non-65536-16 | coaptic 739c277 | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 1618.909 [1494.712, 1719.062] | 9.576 [9.122, 10.512] | /reports/native/summary/70 |
| coap-non-65536-16 | coaptic-reusable 739c277 | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 1677.729 [1270.275, 1714.200] | 9.324 [9.162, 12.394] | /reports/native/summary/71 |
| coap-non-65536-16 | coap-rs 0.28.1 | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 1417.334 [1127.213, 1488.109] | 11.046 [10.577, 14.032] | /reports/native/summary/72 |
| coap-non-65536-16 | coap-lite-codec 0.13.3 | codec fixture | 80 / 80 | 0 | 0 | 0 / 5 | 1872.177 [1415.441, 1931.901] | 8.355 [8.121, 11.113] | /reports/native/summary/73 |
| coap-non-65536-16 | aiocoap 0.4.16 | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 79.989 [70.966, 82.215] | 199.823 [194.418, 225.260] | /reports/native/summary/74 |
| coap-non-65536-16 | go-coap 3.5.4 | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 1030.324 [857.605, 1155.427] | 15.232 [13.713, 18.470] | /reports/native/summary/75 |
| coap-non-65536-16 | libcoap 4.3.5b (851533c3) | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 1170.301 [695.166, 1205.800] | 13.515 [13.097, 22.801] | /reports/native/summary/76 |
| coap-con-65536-1 | coaptic 739c277 | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 845.501 [686.492, 973.129] | 1.318 [1.117, 5.779] | /reports/native/summary/77 |
| coap-con-65536-1 | coaptic-reusable 739c277 | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 894.439 [812.480, 917.657] | 1.389 [1.161, 1.513] | /reports/native/summary/78 |
| coap-con-65536-1 | coap-rs 0.28.1 | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 369.139 [311.272, 399.126] | 3.059 [2.637, 3.758] | /reports/native/summary/79 |
| coap-con-65536-1 | coap-lite-codec 0.13.3 | codec fixture | 80 / 80 | 0 | 0 | 0 / 5 | 670.424 [584.276, 709.364] | 1.793 [1.530, 2.188] | /reports/native/summary/80 |
| coap-con-65536-1 | aiocoap 0.4.16 | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 72.757 [69.174, 75.503] | 16.624 [16.036, 17.297] | /reports/native/summary/81 |
| coap-con-65536-1 | go-coap 3.5.4 | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 225.341 [214.461, 238.683] | 5.040 [4.702, 5.645] | /reports/native/summary/82 |
| coap-con-65536-1 | libcoap 4.3.5b (851533c3) | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 543.513 [409.997, 618.618] | 2.042 [1.834, 2.934] | /reports/native/summary/83 |
| coap-non-64-4 | coaptic 739c277 | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 109173.099 [98765.432, 114741.607] | 0.039 [0.036, 0.072] | /reports/native/summary/84 |
| coap-non-64-4 | coaptic-reusable 739c277 | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 106083.209 [79980.005, 110798.528] | 0.041 [0.039, 0.074] | /reports/native/summary/85 |
| coap-non-64-4 | coap-rs 0.28.1 | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 54685.664 [50798.690, 67235.719] | 0.153 [0.098, 0.225] | /reports/native/summary/86 |
| coap-non-64-4 | coap-lite-codec 0.13.3 | codec fixture | 1280 / 1280 | 0 | 0 | 0 / 5 | 114587.530 [99727.308, 119810.923] | 0.059 [0.050, 0.187] | /reports/native/summary/87 |
| coap-non-64-4 | aiocoap 0.4.16 | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 6584.413 [4579.262, 6740.532] | 0.783 [0.669, 1.061] | /reports/native/summary/88 |
| coap-non-64-4 | go-coap 3.5.4 | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 54906.166 [49590.299, 60587.414] | 0.138 [0.130, 0.173] | /reports/native/summary/89 |
| coap-non-64-4 | libcoap 4.3.5b (851533c3) | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 74401.302 [63394.582, 78803.177] | 0.087 [0.074, 0.219] | /reports/native/summary/90 |
| coap-non-65536-1 | coaptic 739c277 | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 890.492 [792.746, 1008.668] | 1.340 [1.117, 1.510] | /reports/native/summary/91 |
| coap-non-65536-1 | coaptic-reusable 739c277 | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 891.132 [876.592, 965.839] | 1.254 [1.090, 1.294] | /reports/native/summary/92 |
| coap-non-65536-1 | coap-rs 0.28.1 | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 355.265 [285.045, 413.131] | 3.264 [2.608, 4.508] | /reports/native/summary/93 |
| coap-non-65536-1 | coap-lite-codec 0.13.3 | codec fixture | 80 / 80 | 0 | 0 | 0 / 5 | 695.311 [616.155, 727.958] | 1.670 [1.492, 1.952] | /reports/native/summary/94 |
| coap-non-65536-1 | aiocoap 0.4.16 | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 75.268 [72.242, 78.258] | 16.124 [15.755, 16.917] | /reports/native/summary/95 |
| coap-non-65536-1 | go-coap 3.5.4 | endpoint | 73 / 80 | 7 | 0 | 1 / 5 | 203.206 [1.776, 226.937] | 5.712 [4.946, 6.697] | /reports/native/summary/96 |
| coap-non-65536-1 | libcoap 4.3.5b (851533c3) | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 585.890 [545.113, 619.011] | 1.975 [1.808, 2.308] | /reports/native/summary/97 |
| coap-con-64-1 | coaptic 739c277 | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 57324.556 [48067.896, 63172.441] | 0.026 [0.020, 0.036] | /reports/native/summary/98 |
| coap-con-64-1 | coaptic-reusable 739c277 | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 54018.696 [52146.989, 62131.398] | 0.030 [0.026, 0.034] | /reports/native/summary/99 |
| coap-con-64-1 | coap-rs 0.28.1 | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 23349.143 [22146.861, 24014.108] | 0.060 [0.054, 0.076] | /reports/native/summary/100 |
| coap-con-64-1 | coap-lite-codec 0.13.3 | codec fixture | 1280 / 1280 | 0 | 0 | 0 / 5 | 39441.046 [33484.187, 42681.605] | 0.049 [0.044, 0.065] | /reports/native/summary/101 |
| coap-con-64-1 | aiocoap 0.4.16 | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 5647.237 [5325.777, 5886.045] | 0.250 [0.209, 0.265] | /reports/native/summary/102 |
| coap-con-64-1 | go-coap 3.5.4 | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 16880.976 [14594.795, 18038.713] | 0.096 [0.082, 0.256] | /reports/native/summary/103 |
| coap-con-64-1 | libcoap 4.3.5b (851533c3) | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 36340.923 [32504.222, 38612.368] | 0.047 [0.030, 0.054] | /reports/native/summary/104 |
| coap-non-64-16 | coaptic 739c277 | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 106343.206 [100565.682, 110349.584] | 0.160 [0.150, 0.233] | /reports/native/summary/105 |
| coap-non-64-16 | coaptic-reusable 739c277 | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 100688.299 [80467.719, 108543.566] | 0.209 [0.162, 0.295] | /reports/native/summary/106 |
| coap-non-64-16 | coap-rs 0.28.1 | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 68566.531 [61367.341, 77217.748] | 0.332 [0.237, 0.394] | /reports/native/summary/107 |
| coap-non-64-16 | coap-lite-codec 0.13.3 | codec fixture | 1280 / 1280 | 0 | 0 | 0 / 5 | 117264.440 [88033.012, 117847.443] | 0.148 [0.144, 0.245] | /reports/native/summary/108 |
| coap-non-64-16 | aiocoap 0.4.16 | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 6134.176 [5845.069, 6561.226] | 2.910 [2.764, 4.371] | /reports/native/summary/109 |
| coap-non-64-16 | go-coap 3.5.4 | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 63363.200 [47844.207, 66269.739] | 0.597 [0.468, 0.845] | /reports/native/summary/110 |
| coap-non-64-16 | libcoap 4.3.5b (851533c3) | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 75391.683 [71156.572, 76899.970] | 0.236 [0.222, 0.370] | /reports/native/summary/111 |
| coap-non-1024-4 | coaptic 739c277 | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 101378.109 [76099.881, 108880.572] | 0.045 [0.041, 0.069] | /reports/native/summary/112 |
| coap-non-1024-4 | coaptic-reusable 739c277 | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 105193.951 [85813.891, 106898.280] | 0.043 [0.040, 0.064] | /reports/native/summary/113 |
| coap-non-1024-4 | coap-rs 0.28.1 | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 58324.979 [50981.798, 59933.511] | 0.106 [0.094, 0.134] | /reports/native/summary/114 |
| coap-non-1024-4 | coap-lite-codec 0.13.3 | codec fixture | 640 / 640 | 0 | 0 | 0 / 5 | 93704.246 [61898.544, 103367.520] | 0.077 [0.061, 0.202] | /reports/native/summary/115 |
| coap-non-1024-4 | aiocoap 0.4.16 | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 6134.587 [5529.038, 6340.777] | 0.831 [0.691, 0.869] | /reports/native/summary/116 |
| coap-non-1024-4 | go-coap 3.5.4 | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 46262.831 [44492.336, 49815.139] | 0.137 [0.127, 0.154] | /reports/native/summary/117 |
| coap-non-1024-4 | libcoap 4.3.5b (851533c3) | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 65489.895 [56995.280, 67631.829] | 0.097 [0.077, 0.212] | /reports/native/summary/118 |
| coap-non-1024-16 | coaptic 739c277 | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 76427.036 [51673.328, 100093.838] | 0.256 [0.170, 0.358] | /reports/native/summary/119 |
| coap-non-1024-16 | coaptic-reusable 739c277 | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 68540.830 [50548.930, 98712.115] | 0.246 [0.145, 0.326] | /reports/native/summary/120 |
| coap-non-1024-16 | coap-rs 0.28.1 | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 53962.901 [44198.895, 64948.244] | 0.396 [0.268, 0.445] | /reports/native/summary/121 |
| coap-non-1024-16 | coap-lite-codec 0.13.3 | codec fixture | 640 / 640 | 0 | 0 | 0 / 5 | 73466.108 [52625.087, 103626.943] | 0.233 [0.139, 0.342] | /reports/native/summary/122 |
| coap-non-1024-16 | aiocoap 0.4.16 | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 5925.789 [4877.417, 6367.494] | 3.393 [2.605, 4.033] | /reports/native/summary/123 |
| coap-non-1024-16 | go-coap 3.5.4 | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 55122.518 [35398.230, 65376.168] | 0.506 [0.440, 0.733] | /reports/native/summary/124 |
| coap-non-1024-16 | libcoap 4.3.5b (851533c3) | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 68809.805 [45802.619, 71190.211] | 0.249 [0.248, 0.518] | /reports/native/summary/125 |

## Python UDP

| Case | Endpoint and version | Scope | Done / planned | Failed | Unaccounted | Original exclusions | Rate/s median [range] | p99 ms median [range] | Record |
|---|---|---|---:|---:|---:|---:|---:|---:|---|
| coap-con-64-16 | coaptic 739c277 | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 17315.197 [14799.484, 18382.353] | 2.039 [1.704, 2.304] | /reports/matched/summary/0 |
| coap-con-64-16 | coaptic-reusable 739c277 | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 18317.770 [15211.294, 18465.622] | 1.891 [1.748, 2.317] | /reports/matched/summary/1 |
| coap-con-64-16 | coap-rs 0.28.1 | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 16390.924 [16271.635, 16849.643] | 2.073 [2.026, 2.165] | /reports/matched/summary/2 |
| coap-con-64-16 | coap-lite-codec 0.13.3 | codec fixture | 1280 / 1280 | 0 | 0 | 0 / 5 | 18219.733 [17609.509, 18800.029] | 1.966 [1.868, 2.036] | /reports/matched/summary/3 |
| coap-con-64-16 | aiocoap 0.4.16 | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 6117.129 [6089.815, 6268.733] | 2.765 [2.666, 2.823] | /reports/matched/summary/4 |
| coap-con-64-16 | go-coap 3.5.4 | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 15835.117 [14794.182, 16646.076] | 2.317 [2.053, 2.381] | /reports/matched/summary/5 |
| coap-con-64-16 | libcoap 4.3.5b (851533c3) | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 16725.139 [13218.429, 17859.884] | 2.360 [1.891, 2.534] | /reports/matched/summary/6 |
| coap-con-1024-1 | coaptic 739c277 | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 18239.074 [14613.040, 19646.667] | 0.083 [0.066, 0.115] | /reports/matched/summary/7 |
| coap-con-1024-1 | coaptic-reusable 739c277 | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 18010.919 [17515.292, 18494.704] | 0.085 [0.070, 0.130] | /reports/matched/summary/8 |
| coap-con-1024-1 | coap-rs 0.28.1 | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 10927.096 [8085.811, 11846.148] | 0.139 [0.109, 0.198] | /reports/matched/summary/9 |
| coap-con-1024-1 | coap-lite-codec 0.13.3 | codec fixture | 640 / 640 | 0 | 0 | 0 / 5 | 15557.014 [14779.406, 16578.378] | 0.102 [0.091, 0.143] | /reports/matched/summary/10 |
| coap-con-1024-1 | aiocoap 0.4.16 | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 4499.248 [4133.686, 4571.429] | 0.318 [0.272, 0.335] | /reports/matched/summary/11 |
| coap-con-1024-1 | go-coap 3.5.4 | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 8391.627 [7019.045, 8876.253] | 0.160 [0.145, 0.178] | /reports/matched/summary/12 |
| coap-con-1024-1 | libcoap 4.3.5b (851533c3) | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 13995.189 [11875.273, 15446.438] | 0.112 [0.090, 0.138] | /reports/matched/summary/13 |
| coap-con-64-1 | coaptic 739c277 | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 19027.233 [17576.502, 19534.082] | 0.082 [0.071, 0.098] | /reports/matched/summary/14 |
| coap-con-64-1 | coaptic-reusable 739c277 | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 17935.460 [16214.539, 19725.842] | 0.083 [0.073, 0.090] | /reports/matched/summary/15 |
| coap-con-64-1 | coap-rs 0.28.1 | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 10627.875 [10127.103, 11357.435] | 0.138 [0.124, 0.164] | /reports/matched/summary/16 |
| coap-con-64-1 | coap-lite-codec 0.13.3 | codec fixture | 1280 / 1280 | 0 | 0 | 0 / 5 | 14932.164 [12229.377, 16569.579] | 0.095 [0.088, 0.130] | /reports/matched/summary/17 |
| coap-con-64-1 | aiocoap 0.4.16 | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 4348.698 [4105.676, 4481.440] | 0.326 [0.307, 0.349] | /reports/matched/summary/18 |
| coap-con-64-1 | go-coap 3.5.4 | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 9256.313 [7678.879, 9569.915] | 0.141 [0.129, 0.313] | /reports/matched/summary/19 |
| coap-con-64-1 | libcoap 4.3.5b (851533c3) | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 15577.935 [13112.604, 16105.491] | 0.102 [0.099, 0.214] | /reports/matched/summary/20 |
| coap-non-1024-16 | coaptic 739c277 | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 16670.791 [15379.809, 16948.255] | 2.055 [1.668, 2.300] | /reports/matched/summary/21 |
| coap-non-1024-16 | coaptic-reusable 739c277 | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 16613.236 [15786.098, 17138.878] | 1.940 [1.820, 2.191] | /reports/matched/summary/22 |
| coap-non-1024-16 | coap-rs 0.28.1 | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 15922.378 [15440.290, 16120.501] | 2.176 [1.694, 2.502] | /reports/matched/summary/23 |
| coap-non-1024-16 | coap-lite-codec 0.13.3 | codec fixture | 640 / 640 | 0 | 0 | 0 / 5 | 17399.815 [13086.329, 17994.461] | 2.136 [1.758, 2.350] | /reports/matched/summary/24 |
| coap-non-1024-16 | aiocoap 0.4.16 | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 6259.842 [6171.262, 6342.505] | 2.642 [2.627, 2.692] | /reports/matched/summary/25 |
| coap-non-1024-16 | go-coap 3.5.4 | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 10365.044 [10068.830, 10794.856] | 2.652 [2.392, 2.956] | /reports/matched/summary/26 |
| coap-non-1024-16 | libcoap 4.3.5b (851533c3) | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 16322.575 [13798.754, 16872.520] | 1.882 [1.698, 2.152] | /reports/matched/summary/27 |
| coap-non-65536-4 | coaptic 739c277 | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 260.131 [254.337, 272.456] | 16.463 [15.898, 17.811] | /reports/matched/summary/28 |
| coap-non-65536-4 | coaptic-reusable 739c277 | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 259.379 [235.038, 272.555] | 17.125 [15.354, 18.498] | /reports/matched/summary/29 |
| coap-non-65536-4 | coap-rs 0.28.1 | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 244.946 [230.615, 250.188] | 18.112 [16.903, 18.727] | /reports/matched/summary/30 |
| coap-non-65536-4 | coap-lite-codec 0.13.3 | codec fixture | 80 / 80 | 0 | 0 | 0 / 5 | 275.566 [266.442, 281.322] | 15.775 [15.027, 16.224] | /reports/matched/summary/31 |
| coap-non-65536-4 | aiocoap 0.4.16 | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 77.018 [73.112, 79.039] | 55.541 [54.320, 59.868] | /reports/matched/summary/32 |
| coap-non-65536-4 | go-coap 3.5.4 | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 166.581 [162.435, 174.398] | 26.118 [24.208, 26.302] | /reports/matched/summary/33 |
| coap-non-65536-4 | libcoap 4.3.5b (851533c3) | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 243.644 [242.254, 249.597] | 17.986 [17.472, 18.718] | /reports/matched/summary/34 |
| coap-con-65536-16 | coaptic 739c277 | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 245.152 [235.165, 249.326] | 64.841 [63.787, 67.486] | /reports/matched/summary/35 |
| coap-con-65536-16 | coaptic-reusable 739c277 | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 247.164 [233.418, 250.704] | 64.351 [63.469, 68.174] | /reports/matched/summary/36 |
| coap-con-65536-16 | coap-rs 0.28.1 | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 232.044 [222.701, 235.859] | 68.518 [67.397, 71.323] | /reports/matched/summary/37 |
| coap-con-65536-16 | coap-lite-codec 0.13.3 | codec fixture | 80 / 80 | 0 | 0 | 0 / 5 | 250.286 [217.800, 255.375] | 63.383 [62.281, 73.057] | /reports/matched/summary/38 |
| coap-con-65536-16 | aiocoap 0.4.16 | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 74.897 [62.730, 75.849] | 213.373 [210.270, 254.103] | /reports/matched/summary/39 |
| coap-con-65536-16 | go-coap 3.5.4 | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 212.637 [171.732, 217.755] | 74.424 [72.819, 92.737] | /reports/matched/summary/40 |
| coap-con-65536-16 | libcoap 4.3.5b (851533c3) | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 230.260 [229.911, 231.797] | 68.889 [68.668, 69.136] | /reports/matched/summary/41 |
| coap-non-1024-4 | coaptic 739c277 | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 17047.119 [13985.250, 18815.505] | 0.404 [0.329, 0.667] | /reports/matched/summary/42 |
| coap-non-1024-4 | coaptic-reusable 739c277 | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 18272.662 [17198.522, 18743.045] | 0.360 [0.346, 0.398] | /reports/matched/summary/43 |
| coap-non-1024-4 | coap-rs 0.28.1 | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 16157.332 [14165.246, 16563.361] | 0.444 [0.410, 0.495] | /reports/matched/summary/44 |
| coap-non-1024-4 | coap-lite-codec 0.13.3 | codec fixture | 640 / 640 | 0 | 0 | 0 / 5 | 19331.551 [16827.492, 19566.181] | 0.363 [0.319, 0.396] | /reports/matched/summary/45 |
| coap-non-1024-4 | aiocoap 0.4.16 | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 6206.301 [5740.631, 6268.518] | 0.823 [0.810, 0.933] | /reports/matched/summary/46 |
| coap-non-1024-4 | go-coap 3.5.4 | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 10418.193 [10206.848, 10632.201] | 0.593 [0.538, 0.745] | /reports/matched/summary/47 |
| coap-non-1024-4 | libcoap 4.3.5b (851533c3) | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 17838.727 [17024.899, 18172.009] | 0.363 [0.347, 0.365] | /reports/matched/summary/48 |
| coap-non-65536-1 | coaptic 739c277 | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 235.549 [218.841, 258.474] | 4.968 [4.185, 5.528] | /reports/matched/summary/49 |
| coap-non-65536-1 | coaptic-reusable 739c277 | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 245.672 [199.922, 246.520] | 4.551 [4.339, 6.837] | /reports/matched/summary/50 |
| coap-non-65536-1 | coap-rs 0.28.1 | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 154.958 [151.718, 159.682] | 7.042 [6.695, 8.366] | /reports/matched/summary/51 |
| coap-non-65536-1 | coap-lite-codec 0.13.3 | codec fixture | 80 / 80 | 0 | 0 | 0 / 5 | 218.234 [180.378, 230.512] | 4.976 [4.673, 6.171] | /reports/matched/summary/52 |
| coap-non-65536-1 | aiocoap 0.4.16 | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 54.819 [49.535, 57.587] | 20.820 [20.148, 23.642] | /reports/matched/summary/53 |
| coap-non-65536-1 | go-coap 3.5.4 | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 113.328 [109.038, 121.394] | 10.006 [9.224, 10.333] | /reports/matched/summary/54 |
| coap-non-65536-1 | libcoap 4.3.5b (851533c3) | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 187.892 [165.160, 199.347] | 5.719 [5.305, 6.779] | /reports/matched/summary/55 |
| coap-con-64-4 | coaptic 739c277 | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 19778.267 [17771.360, 20647.992] | 0.362 [0.336, 0.393] | /reports/matched/summary/56 |
| coap-con-64-4 | coaptic-reusable 739c277 | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 18988.985 [15310.089, 20530.093] | 0.377 [0.349, 0.447] | /reports/matched/summary/57 |
| coap-con-64-4 | coap-rs 0.28.1 | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 17634.740 [16701.135, 18230.632] | 0.393 [0.371, 0.425] | /reports/matched/summary/58 |
| coap-con-64-4 | coap-lite-codec 0.13.3 | codec fixture | 1280 / 1280 | 0 | 0 | 0 / 5 | 19826.211 [16766.655, 20871.040] | 0.340 [0.318, 0.452] | /reports/matched/summary/59 |
| coap-con-64-4 | aiocoap 0.4.16 | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 6037.437 [5265.832, 6196.702] | 0.986 [0.799, 1.158] | /reports/matched/summary/60 |
| coap-con-64-4 | go-coap 3.5.4 | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 17074.863 [15825.034, 17803.742] | 0.409 [0.394, 0.425] | /reports/matched/summary/61 |
| coap-con-64-4 | libcoap 4.3.5b (851533c3) | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 18966.335 [18171.236, 19092.794] | 0.356 [0.340, 0.386] | /reports/matched/summary/62 |
| coap-con-65536-1 | coaptic 739c277 | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 239.019 [196.467, 255.278] | 5.155 [4.090, 5.767] | /reports/matched/summary/63 |
| coap-con-65536-1 | coaptic-reusable 739c277 | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 242.910 [235.895, 251.575] | 4.600 [4.138, 4.752] | /reports/matched/summary/64 |
| coap-con-65536-1 | coap-rs 0.28.1 | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 163.005 [133.922, 168.963] | 6.723 [6.245, 9.223] | /reports/matched/summary/65 |
| coap-con-65536-1 | coap-lite-codec 0.13.3 | codec fixture | 80 / 80 | 0 | 0 | 0 / 5 | 225.980 [181.845, 227.489] | 4.809 [4.572, 6.944] | /reports/matched/summary/66 |
| coap-con-65536-1 | aiocoap 0.4.16 | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 55.430 [54.630, 56.785] | 21.063 [20.461, 21.587] | /reports/matched/summary/67 |
| coap-con-65536-1 | go-coap 3.5.4 | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 122.219 [105.621, 128.136] | 9.099 [8.953, 11.528] | /reports/matched/summary/68 |
| coap-con-65536-1 | libcoap 4.3.5b (851533c3) | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 189.660 [184.208, 208.425] | 5.751 [5.059, 6.575] | /reports/matched/summary/69 |
| coap-non-65536-16 | coaptic 739c277 | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 218.091 [205.596, 243.477] | 72.829 [65.415, 76.924] | /reports/matched/summary/70 |
| coap-non-65536-16 | coaptic-reusable 739c277 | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 237.798 [178.057, 246.319] | 66.734 [64.599, 89.417] | /reports/matched/summary/71 |
| coap-non-65536-16 | coap-rs 0.28.1 | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 219.717 [209.682, 234.613] | 72.055 [67.639, 75.633] | /reports/matched/summary/72 |
| coap-non-65536-16 | coap-lite-codec 0.13.3 | codec fixture | 80 / 80 | 0 | 0 | 0 / 5 | 245.064 [228.389, 252.524] | 64.730 [62.783, 69.728] | /reports/matched/summary/73 |
| coap-non-65536-16 | aiocoap 0.4.16 | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 75.755 [72.553, 78.097] | 210.714 [204.151, 219.961] | /reports/matched/summary/74 |
| coap-non-65536-16 | go-coap 3.5.4 | endpoint | 48 / 80 | 0 | 32 | 2 / 5 | 160.794 [153.174, 166.434] | 98.925 [95.692, 104.014] | /reports/matched/summary/75 |
| coap-non-65536-16 | libcoap 4.3.5b (851533c3) | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 216.322 [194.184, 222.502] | 73.635 [71.599, 81.856] | /reports/matched/summary/76 |
| coap-con-65536-4 | coaptic 739c277 | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 244.764 [241.616, 270.387] | 17.621 [15.899, 17.972] | /reports/matched/summary/77 |
| coap-con-65536-4 | coaptic-reusable 739c277 | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 255.703 [243.339, 271.775] | 17.705 [15.931, 18.159] | /reports/matched/summary/78 |
| coap-con-65536-4 | coap-rs 0.28.1 | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 239.276 [232.280, 249.232] | 17.778 [16.745, 18.442] | /reports/matched/summary/79 |
| coap-con-65536-4 | coap-lite-codec 0.13.3 | codec fixture | 80 / 80 | 0 | 0 | 0 / 5 | 263.304 [224.666, 277.957] | 15.861 [15.359, 18.942] | /reports/matched/summary/80 |
| coap-con-65536-4 | aiocoap 0.4.16 | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 72.843 [66.256, 75.447] | 57.856 [55.237, 62.963] | /reports/matched/summary/81 |
| coap-con-65536-4 | go-coap 3.5.4 | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 215.352 [211.493, 228.432] | 19.549 [18.332, 20.262] | /reports/matched/summary/82 |
| coap-con-65536-4 | libcoap 4.3.5b (851533c3) | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 240.690 [229.756, 250.081] | 18.323 [17.092, 18.621] | /reports/matched/summary/83 |
| coap-non-64-4 | coaptic 739c277 | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 19541.985 [17722.641, 20647.826] | 0.373 [0.329, 0.441] | /reports/matched/summary/84 |
| coap-non-64-4 | coaptic-reusable 739c277 | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 19673.693 [17109.097, 20699.749] | 0.405 [0.328, 0.463] | /reports/matched/summary/85 |
| coap-non-64-4 | coap-rs 0.28.1 | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 18397.148 [17318.477, 18729.332] | 0.386 [0.355, 0.494] | /reports/matched/summary/86 |
| coap-non-64-4 | coap-lite-codec 0.13.3 | codec fixture | 1280 / 1280 | 0 | 0 | 0 / 5 | 20917.596 [18931.691, 21522.010] | 0.332 [0.289, 0.366] | /reports/matched/summary/87 |
| coap-non-64-4 | aiocoap 0.4.16 | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 6360.438 [6127.055, 6639.176] | 0.770 [0.673, 0.856] | /reports/matched/summary/88 |
| coap-non-64-4 | go-coap 3.5.4 | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 12521.705 [11713.031, 13136.356] | 0.504 [0.460, 0.523] | /reports/matched/summary/89 |
| coap-non-64-4 | libcoap 4.3.5b (851533c3) | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 18769.292 [17150.590, 19705.799] | 0.390 [0.351, 0.429] | /reports/matched/summary/90 |
| coap-non-1024-1 | coaptic 739c277 | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 16901.483 [14974.964, 19253.332] | 0.095 [0.067, 0.133] | /reports/matched/summary/91 |
| coap-non-1024-1 | coaptic-reusable 739c277 | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 18089.827 [14695.752, 18831.561] | 0.082 [0.075, 0.117] | /reports/matched/summary/92 |
| coap-non-1024-1 | coap-rs 0.28.1 | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 11735.260 [9938.737, 12491.339] | 0.111 [0.100, 0.180] | /reports/matched/summary/93 |
| coap-non-1024-1 | coap-lite-codec 0.13.3 | codec fixture | 640 / 640 | 0 | 0 | 0 / 5 | 14896.886 [13076.302, 16152.846] | 0.104 [0.074, 0.126] | /reports/matched/summary/94 |
| coap-non-1024-1 | aiocoap 0.4.16 | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 4342.943 [3576.188, 4774.587] | 0.322 [0.235, 0.352] | /reports/matched/summary/95 |
| coap-non-1024-1 | go-coap 3.5.4 | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 7387.016 [6511.576, 7833.921] | 0.196 [0.177, 0.199] | /reports/matched/summary/96 |
| coap-non-1024-1 | libcoap 4.3.5b (851533c3) | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 14335.954 [10712.642, 15588.275] | 0.114 [0.084, 0.133] | /reports/matched/summary/97 |
| coap-non-64-1 | coaptic 739c277 | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 18847.921 [15249.169, 19528.568] | 0.087 [0.076, 0.112] | /reports/matched/summary/98 |
| coap-non-64-1 | coaptic-reusable 739c277 | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 17909.111 [17663.334, 19544.969] | 0.086 [0.080, 0.132] | /reports/matched/summary/99 |
| coap-non-64-1 | coap-rs 0.28.1 | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 11285.886 [9775.320, 11856.573] | 0.121 [0.117, 0.143] | /reports/matched/summary/100 |
| coap-non-64-1 | coap-lite-codec 0.13.3 | codec fixture | 1280 / 1280 | 0 | 0 | 0 / 5 | 15312.195 [14165.403, 17964.156] | 0.104 [0.070, 0.152] | /reports/matched/summary/101 |
| coap-non-64-1 | aiocoap 0.4.16 | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 4559.858 [4087.707, 4887.324] | 0.286 [0.274, 0.423] | /reports/matched/summary/102 |
| coap-non-64-1 | go-coap 3.5.4 | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 8510.355 [8000.075, 9357.272] | 0.165 [0.139, 0.246] | /reports/matched/summary/103 |
| coap-non-64-1 | libcoap 4.3.5b (851533c3) | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 14964.459 [14018.487, 16614.746] | 0.110 [0.082, 0.114] | /reports/matched/summary/104 |
| coap-non-64-16 | coaptic 739c277 | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 17648.235 [15406.559, 18551.531] | 2.020 [1.936, 2.328] | /reports/matched/summary/105 |
| coap-non-64-16 | coaptic-reusable 739c277 | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 17669.430 [13553.579, 18375.360] | 2.054 [1.953, 2.907] | /reports/matched/summary/106 |
| coap-non-64-16 | coap-rs 0.28.1 | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 16490.064 [15372.421, 16944.665] | 2.100 [1.835, 2.441] | /reports/matched/summary/107 |
| coap-non-64-16 | coap-lite-codec 0.13.3 | codec fixture | 1280 / 1280 | 0 | 0 | 0 / 5 | 17648.722 [17263.703, 18991.521] | 1.915 [1.768, 2.113] | /reports/matched/summary/108 |
| coap-non-64-16 | aiocoap 0.4.16 | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 6411.444 [5910.807, 6559.292] | 2.881 [2.527, 3.198] | /reports/matched/summary/109 |
| coap-non-64-16 | go-coap 3.5.4 | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 12160.769 [11850.261, 12495.790] | 2.422 [2.292, 2.700] | /reports/matched/summary/110 |
| coap-non-64-16 | libcoap 4.3.5b (851533c3) | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 17434.535 [16543.559, 17819.728] | 1.989 [1.875, 2.163] | /reports/matched/summary/111 |
| coap-con-1024-4 | coaptic 739c277 | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 17599.098 [17349.345, 18003.066] | 0.409 [0.381, 0.460] | /reports/matched/summary/112 |
| coap-con-1024-4 | coaptic-reusable 739c277 | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 17112.757 [14945.414, 18973.926] | 0.403 [0.362, 0.432] | /reports/matched/summary/113 |
| coap-con-1024-4 | coap-rs 0.28.1 | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 16258.717 [14311.430, 17678.825] | 0.416 [0.378, 0.465] | /reports/matched/summary/114 |
| coap-con-1024-4 | coap-lite-codec 0.13.3 | codec fixture | 640 / 640 | 0 | 0 | 0 / 5 | 18776.313 [17527.284, 20109.976] | 0.383 [0.313, 0.391] | /reports/matched/summary/115 |
| coap-con-1024-4 | aiocoap 0.4.16 | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 6051.180 [5645.979, 6129.358] | 0.848 [0.764, 0.970] | /reports/matched/summary/116 |
| coap-con-1024-4 | go-coap 3.5.4 | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 13426.198 [12684.948, 14120.243] | 0.504 [0.475, 0.547] | /reports/matched/summary/117 |
| coap-con-1024-4 | libcoap 4.3.5b (851533c3) | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 17707.685 [11629.914, 18465.356] | 0.377 [0.349, 0.610] | /reports/matched/summary/118 |
| coap-con-1024-16 | coaptic 739c277 | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 14889.781 [14584.235, 17089.453] | 2.124 [1.961, 2.354] | /reports/matched/summary/119 |
| coap-con-1024-16 | coaptic-reusable 739c277 | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 16452.865 [15186.569, 17024.672] | 2.130 [1.738, 2.272] | /reports/matched/summary/120 |
| coap-con-1024-16 | coap-rs 0.28.1 | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 15149.005 [14948.905, 15612.041] | 2.095 [1.957, 2.175] | /reports/matched/summary/121 |
| coap-con-1024-16 | coap-lite-codec 0.13.3 | codec fixture | 640 / 640 | 0 | 0 | 0 / 5 | 16290.169 [14812.757, 17691.532] | 1.843 [1.795, 2.352] | /reports/matched/summary/122 |
| coap-con-1024-16 | aiocoap 0.4.16 | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 6040.671 [5975.166, 6279.466] | 2.728 [2.575, 2.838] | /reports/matched/summary/123 |
| coap-con-1024-16 | go-coap 3.5.4 | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 12818.715 [12448.940, 13602.550] | 2.534 [2.353, 2.606] | /reports/matched/summary/124 |
| coap-con-1024-16 | libcoap 4.3.5b (851533c3) | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 14921.023 [14360.401, 16713.237] | 2.069 [1.890, 2.231] | /reports/matched/summary/125 |

## Python OSCORE

| Case | Endpoint and version | Scope | Done / planned | Failed | Unaccounted | Original exclusions | Rate/s median [range] | p99 ms median [range] | Record |
|---|---|---|---:|---:|---:|---:|---:|---:|---|
| coap-oscore-con-64-16 | coaptic-oscore 739c277 | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 5648.122 [5086.642, 5703.020] | 4.126 [3.945, 4.240] | /reports/oscore/summary/0 |
| coap-oscore-con-64-16 | coaptic-reusable-oscore 739c277 | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 5508.670 [5142.803, 5557.437] | 4.160 [3.819, 4.411] | /reports/oscore/summary/1 |
| coap-oscore-con-64-16 | aiocoap-oscore 0.4.16 | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 3210.184 [3075.722, 3283.070] | 5.393 [4.986, 6.057] | /reports/oscore/summary/2 |
| coap-oscore-con-64-16 | libcoap-oscore 4.3.5b (851533c3) | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 4525.399 [3997.970, 4611.109] | 4.027 [3.741, 4.385] | /reports/oscore/summary/3 |
| coap-oscore-non-65536-1 | coaptic-oscore 739c277 | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 82.018 [73.028, 89.160] | 13.281 [11.776, 14.570] | /reports/oscore/summary/4 |
| coap-oscore-non-65536-1 | coaptic-reusable-oscore 739c277 | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 82.535 [79.597, 88.757] | 13.353 [11.994, 13.485] | /reports/oscore/summary/5 |
| coap-oscore-non-65536-1 | aiocoap-oscore 0.4.16 | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 27.978 [26.305, 28.547] | 37.503 [37.009, 40.932] | /reports/oscore/summary/6 |
| coap-oscore-non-65536-1 | libcoap-oscore 4.3.5b (851533c3) | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 62.896 [61.348, 69.099] | 17.039 [14.965, 23.909] | /reports/oscore/summary/7 |
| coap-oscore-non-65536-16 | coaptic-oscore 739c277 | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 74.738 [69.406, 77.321] | 213.561 [206.437, 230.089] | /reports/oscore/summary/8 |
| coap-oscore-non-65536-16 | coaptic-reusable-oscore 739c277 | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 77.214 [71.174, 77.963] | 206.713 [204.596, 224.177] | /reports/oscore/summary/9 |
| coap-oscore-non-65536-16 | aiocoap-oscore 0.4.16 | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 44.029 [40.497, 44.785] | 362.787 [356.438, 394.301] | /reports/oscore/summary/10 |
| coap-oscore-non-65536-16 | libcoap-oscore 4.3.5b (851533c3) | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 72.189 [64.438, 72.942] | 221.272 [218.977, 247.664] | /reports/oscore/summary/11 |
| coap-oscore-con-1024-1 | coaptic-oscore 739c277 | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 5997.226 [5154.535, 6037.992] | 0.255 [0.220, 0.264] | /reports/oscore/summary/12 |
| coap-oscore-con-1024-1 | coaptic-reusable-oscore 739c277 | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 6124.167 [6051.723, 6198.787] | 0.213 [0.213, 0.234] | /reports/oscore/summary/13 |
| coap-oscore-con-1024-1 | aiocoap-oscore 0.4.16 | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 2066.349 [1807.325, 2114.787] | 0.619 [0.555, 0.724] | /reports/oscore/summary/14 |
| coap-oscore-con-1024-1 | libcoap-oscore 4.3.5b (851533c3) | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 4126.729 [3578.198, 4212.078] | 0.343 [0.290, 0.375] | /reports/oscore/summary/15 |
| coap-oscore-con-1024-4 | coaptic-oscore 739c277 | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 5648.072 [4341.853, 5764.545] | 1.212 [1.012, 1.893] | /reports/oscore/summary/16 |
| coap-oscore-con-1024-4 | coaptic-reusable-oscore 739c277 | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 5767.506 [5121.946, 5933.123] | 1.038 [0.976, 1.472] | /reports/oscore/summary/17 |
| coap-oscore-con-1024-4 | aiocoap-oscore 0.4.16 | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 3090.287 [2882.247, 3154.069] | 1.510 [1.418, 2.039] | /reports/oscore/summary/18 |
| coap-oscore-con-1024-4 | libcoap-oscore 4.3.5b (851533c3) | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 4525.351 [3918.495, 4554.577] | 1.695 [1.592, 2.122] | /reports/oscore/summary/19 |
| coap-oscore-non-64-4 | coaptic-oscore 739c277 | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 5580.004 [5282.097, 5899.651] | 1.123 [0.993, 1.290] | /reports/oscore/summary/20 |
| coap-oscore-non-64-4 | coaptic-reusable-oscore 739c277 | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 5871.640 [5010.402, 6031.136] | 1.004 [0.984, 1.200] | /reports/oscore/summary/21 |
| coap-oscore-non-64-4 | aiocoap-oscore 0.4.16 | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 3143.515 [2948.089, 3211.924] | 1.602 [1.396, 1.837] | /reports/oscore/summary/22 |
| coap-oscore-non-64-4 | libcoap-oscore 4.3.5b (851533c3) | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 5709.876 [5211.652, 5769.209] | 1.223 [1.158, 1.279] | /reports/oscore/summary/23 |
| coap-oscore-non-1024-1 | coaptic-oscore 739c277 | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 5942.102 [5735.949, 6193.838] | 0.227 [0.210, 0.272] | /reports/oscore/summary/24 |
| coap-oscore-non-1024-1 | coaptic-reusable-oscore 739c277 | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 6148.437 [5770.445, 6295.557] | 0.225 [0.207, 0.271] | /reports/oscore/summary/25 |
| coap-oscore-non-1024-1 | aiocoap-oscore 0.4.16 | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 2060.787 [1991.375, 2092.119] | 0.620 [0.586, 0.661] | /reports/oscore/summary/26 |
| coap-oscore-non-1024-1 | libcoap-oscore 4.3.5b (851533c3) | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 4495.061 [3836.999, 4978.085] | 0.312 [0.268, 0.337] | /reports/oscore/summary/27 |
| coap-oscore-con-65536-4 | coaptic-oscore 739c277 | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 79.934 [75.288, 82.944] | 51.829 [50.485, 56.174] | /reports/oscore/summary/28 |
| coap-oscore-con-65536-4 | coaptic-reusable-oscore 739c277 | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 79.324 [78.241, 81.074] | 52.430 [50.535, 55.346] | /reports/oscore/summary/29 |
| coap-oscore-con-65536-4 | aiocoap-oscore 0.4.16 | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 39.780 [37.842, 41.403] | 110.391 [98.765, 118.924] | /reports/oscore/summary/30 |
| coap-oscore-con-65536-4 | libcoap-oscore 4.3.5b (851533c3) | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 63.366 [61.362, 65.000] | 68.488 [65.108, 72.526] | /reports/oscore/summary/31 |
| coap-oscore-non-65536-4 | coaptic-oscore 739c277 | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 81.594 [74.959, 82.880] | 50.911 [49.691, 60.066] | /reports/oscore/summary/32 |
| coap-oscore-non-65536-4 | coaptic-reusable-oscore 739c277 | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 79.060 [75.393, 81.817] | 51.954 [50.410, 56.930] | /reports/oscore/summary/33 |
| coap-oscore-non-65536-4 | aiocoap-oscore 0.4.16 | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 42.353 [41.094, 42.476] | 97.791 [97.167, 100.089] | /reports/oscore/summary/34 |
| coap-oscore-non-65536-4 | libcoap-oscore 4.3.5b (851533c3) | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 76.090 [74.869, 78.557] | 54.567 [51.879, 58.161] | /reports/oscore/summary/35 |
| coap-oscore-con-1024-16 | coaptic-oscore 739c277 | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 5398.133 [3791.772, 5542.781] | 4.249 [4.106, 4.896] | /reports/oscore/summary/36 |
| coap-oscore-con-1024-16 | coaptic-reusable-oscore 739c277 | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 5307.305 [4970.642, 5563.693] | 4.376 [4.095, 4.387] | /reports/oscore/summary/37 |
| coap-oscore-con-1024-16 | aiocoap-oscore 0.4.16 | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 3212.335 [3166.655, 3239.981] | 5.185 [5.051, 5.730] | /reports/oscore/summary/38 |
| coap-oscore-con-1024-16 | libcoap-oscore 4.3.5b (851533c3) | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 4379.992 [4258.179, 4495.424] | 4.151 [3.767, 4.464] | /reports/oscore/summary/39 |
| coap-oscore-con-65536-1 | coaptic-oscore 739c277 | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 86.967 [80.508, 88.813] | 12.344 [11.985, 13.587] | /reports/oscore/summary/40 |
| coap-oscore-con-65536-1 | coaptic-reusable-oscore 739c277 | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 88.350 [79.546, 89.921] | 11.923 [11.826, 13.710] | /reports/oscore/summary/41 |
| coap-oscore-con-65536-1 | aiocoap-oscore 0.4.16 | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 27.458 [27.382, 28.308] | 38.249 [36.321, 40.681] | /reports/oscore/summary/42 |
| coap-oscore-con-65536-1 | libcoap-oscore 4.3.5b (851533c3) | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 55.573 [52.206, 59.544] | 20.308 [17.417, 22.541] | /reports/oscore/summary/43 |
| coap-oscore-non-1024-16 | coaptic-oscore 739c277 | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 5267.533 [5191.603, 5579.457] | 4.351 [4.109, 4.567] | /reports/oscore/summary/44 |
| coap-oscore-non-1024-16 | coaptic-reusable-oscore 739c277 | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 5225.471 [4920.673, 5646.129] | 4.078 [4.000, 4.461] | /reports/oscore/summary/45 |
| coap-oscore-non-1024-16 | aiocoap-oscore 0.4.16 | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 3208.937 [3086.777, 3309.332] | 5.157 [5.018, 5.968] | /reports/oscore/summary/46 |
| coap-oscore-non-1024-16 | libcoap-oscore 4.3.5b (851533c3) | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 5056.750 [4854.553, 5260.043] | 4.212 [3.984, 4.488] | /reports/oscore/summary/47 |
| coap-oscore-con-65536-16 | coaptic-oscore 739c277 | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 74.320 [70.242, 78.301] | 214.753 [203.810, 227.460] | /reports/oscore/summary/48 |
| coap-oscore-con-65536-16 | coaptic-reusable-oscore 739c277 | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 72.735 [66.936, 77.254] | 219.446 [206.861, 238.602] | /reports/oscore/summary/49 |
| coap-oscore-con-65536-16 | aiocoap-oscore 0.4.16 | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 41.991 [32.095, 42.991] | 380.404 [371.520, 497.631] | /reports/oscore/summary/50 |
| coap-oscore-con-65536-16 | libcoap-oscore 4.3.5b (851533c3) | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 59.755 [58.974, 62.481] | 267.332 [255.666, 270.765] | /reports/oscore/summary/51 |
| coap-oscore-non-64-16 | coaptic-oscore 739c277 | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 5252.219 [4924.365, 5486.404] | 4.381 [3.996, 4.561] | /reports/oscore/summary/52 |
| coap-oscore-non-64-16 | coaptic-reusable-oscore 739c277 | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 5334.400 [4418.036, 5538.524] | 4.072 [3.991, 4.360] | /reports/oscore/summary/53 |
| coap-oscore-non-64-16 | aiocoap-oscore 0.4.16 | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 3256.306 [3080.763, 3299.241] | 5.321 [5.027, 7.153] | /reports/oscore/summary/54 |
| coap-oscore-non-64-16 | libcoap-oscore 4.3.5b (851533c3) | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 5128.945 [4664.468, 5191.097] | 4.116 [4.024, 4.396] | /reports/oscore/summary/55 |
| coap-oscore-non-64-1 | coaptic-oscore 739c277 | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 6788.272 [4789.568, 7088.605] | 0.234 [0.206, 0.489] | /reports/oscore/summary/56 |
| coap-oscore-non-64-1 | coaptic-reusable-oscore 739c277 | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 6639.245 [6039.972, 6792.126] | 0.231 [0.205, 0.347] | /reports/oscore/summary/57 |
| coap-oscore-non-64-1 | aiocoap-oscore 0.4.16 | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 1981.860 [1675.204, 2189.861] | 0.630 [0.593, 0.741] | /reports/oscore/summary/58 |
| coap-oscore-non-64-1 | libcoap-oscore 4.3.5b (851533c3) | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 4925.739 [4292.248, 5123.289] | 0.268 [0.245, 0.393] | /reports/oscore/summary/59 |
| coap-oscore-con-64-4 | coaptic-oscore 739c277 | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 5630.049 [5432.026, 6074.296] | 1.075 [0.988, 1.214] | /reports/oscore/summary/60 |
| coap-oscore-con-64-4 | coaptic-reusable-oscore 739c277 | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 5705.587 [5624.569, 5977.900] | 1.162 [0.946, 1.282] | /reports/oscore/summary/61 |
| coap-oscore-con-64-4 | aiocoap-oscore 0.4.16 | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 3087.983 [2989.837, 3190.989] | 1.594 [1.474, 1.732] | /reports/oscore/summary/62 |
| coap-oscore-con-64-4 | libcoap-oscore 4.3.5b (851533c3) | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 4540.738 [4075.057, 4764.785] | 1.737 [1.637, 1.961] | /reports/oscore/summary/63 |
| coap-oscore-non-1024-4 | coaptic-oscore 739c277 | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 5511.658 [4583.903, 5802.673] | 1.364 [1.020, 1.511] | /reports/oscore/summary/64 |
| coap-oscore-non-1024-4 | coaptic-reusable-oscore 739c277 | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 5493.209 [4974.622, 5862.819] | 1.051 [1.035, 1.492] | /reports/oscore/summary/65 |
| coap-oscore-non-1024-4 | aiocoap-oscore 0.4.16 | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 3099.394 [3055.972, 3222.347] | 1.451 [1.378, 1.621] | /reports/oscore/summary/66 |
| coap-oscore-non-1024-4 | libcoap-oscore 4.3.5b (851533c3) | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 5419.090 [4796.487, 5497.880] | 1.262 [1.048, 1.692] | /reports/oscore/summary/67 |
| coap-oscore-con-64-1 | coaptic-oscore 739c277 | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 6530.063 [6466.557, 6771.269] | 0.222 [0.203, 0.266] | /reports/oscore/summary/68 |
| coap-oscore-con-64-1 | coaptic-reusable-oscore 739c277 | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 6608.959 [6540.156, 6935.470] | 0.208 [0.189, 0.226] | /reports/oscore/summary/69 |
| coap-oscore-con-64-1 | aiocoap-oscore 0.4.16 | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 1959.380 [1722.265, 2112.349] | 0.652 [0.626, 0.793] | /reports/oscore/summary/70 |
| coap-oscore-con-64-1 | libcoap-oscore 4.3.5b (851533c3) | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 4015.743 [3743.571, 4258.264] | 0.353 [0.323, 0.360] | /reports/oscore/summary/71 |

## Go DTLS

| Case | Endpoint and version | Scope | Done / planned | Failed | Unaccounted | Original exclusions | Rate/s median [range] | p99 ms median [range] | Record |
|---|---|---|---:|---:|---:|---:|---:|---:|---|
| coap-dtls-con-64-16 | coaptic-dtls 739c277 | test DTLS adapter | 1280 / 1280 | 0 | 0 | 0 / 5 | 55964.847 [41687.022, 60600.322] | 0.558 [0.540, 0.696] | /reports/dtls/summary/0 |
| coap-dtls-con-64-16 | coap-rs-dtls 0.28.1 | test DTLS adapter | 1280 / 1280 | 0 | 0 | 0 / 5 | 58715.596 [55506.169, 64560.059] | 0.754 [0.558, 0.914] | /reports/dtls/summary/1 |
| coap-dtls-con-64-16 | go-coap-dtls 3.5.4 | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 48291.864 [41367.720, 50797.682] | 1.080 [0.920, 1.232] | /reports/dtls/summary/2 |
| coap-dtls-con-64-16 | libcoap-dtls 4.3.5b (851533c3) | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 60977.062 [53494.933, 67940.552] | 0.642 [0.394, 0.931] | /reports/dtls/summary/3 |
| coap-dtls-con-1024-1 | coaptic-dtls 739c277 | test DTLS adapter | 640 / 640 | 0 | 0 | 0 / 5 | 10944.567 [10565.589, 12513.809] | 0.123 [0.102, 0.205] | /reports/dtls/summary/4 |
| coap-dtls-con-1024-1 | coap-rs-dtls 0.28.1 | test DTLS adapter | 640 / 640 | 0 | 0 | 0 / 5 | 10394.504 [10294.851, 11069.313] | 0.122 [0.108, 0.159] | /reports/dtls/summary/5 |
| coap-dtls-con-1024-1 | go-coap-dtls 3.5.4 | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 10930.268 [10021.766, 11785.287] | 0.145 [0.108, 0.151] | /reports/dtls/summary/6 |
| coap-dtls-con-1024-1 | libcoap-dtls 4.3.5b (851533c3) | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 14303.274 [13105.355, 15491.492] | 0.109 [0.093, 0.145] | /reports/dtls/summary/7 |
| coap-dtls-con-1024-16 | coaptic-dtls 739c277 | test DTLS adapter | 640 / 640 | 0 | 0 | 0 / 5 | 45533.777 [39768.844, 47668.703] | 0.725 [0.577, 1.061] | /reports/dtls/summary/8 |
| coap-dtls-con-1024-16 | coap-rs-dtls 0.28.1 | test DTLS adapter | 640 / 640 | 0 | 0 | 0 / 5 | 47802.218 [45060.903, 50709.136] | 0.964 [0.796, 1.195] | /reports/dtls/summary/9 |
| coap-dtls-con-1024-16 | go-coap-dtls 3.5.4 | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 36222.656 [35383.552, 43382.478] | 1.078 [0.914, 1.154] | /reports/dtls/summary/10 |
| coap-dtls-con-1024-16 | libcoap-dtls 4.3.5b (851533c3) | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 47934.689 [28554.220, 49685.583] | 0.874 [0.824, 0.988] | /reports/dtls/summary/11 |
| coap-dtls-non-1024-1 | coaptic-dtls 739c277 | test DTLS adapter | 640 / 640 | 0 | 0 | 0 / 5 | 11474.264 [11198.992, 12289.376] | 0.111 [0.108, 0.120] | /reports/dtls/summary/12 |
| coap-dtls-non-1024-1 | coap-rs-dtls 0.28.1 | test DTLS adapter | 640 / 640 | 0 | 0 | 0 / 5 | 11049.056 [10706.459, 11454.651] | 0.117 [0.108, 0.123] | /reports/dtls/summary/13 |
| coap-dtls-non-1024-1 | go-coap-dtls 3.5.4 | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 8855.925 [8710.979, 9391.118] | 0.261 [0.257, 0.336] | /reports/dtls/summary/14 |
| coap-dtls-non-1024-1 | libcoap-dtls 4.3.5b (851533c3) | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 14777.017 [12174.128, 15857.481] | 0.089 [0.079, 0.114] | /reports/dtls/summary/15 |
| coap-dtls-non-65536-4 | coaptic-dtls 739c277 | test DTLS adapter | 80 / 80 | 0 | 0 | 0 / 5 | 566.837 [473.022, 636.907] | 8.311 [6.677, 8.958] | /reports/dtls/summary/16 |
| coap-dtls-non-65536-4 | coap-rs-dtls 0.28.1 | test DTLS adapter | 80 / 80 | 0 | 0 | 0 / 5 | 455.465 [412.532, 461.718] | 9.289 [8.921, 10.274] | /reports/dtls/summary/17 |
| coap-dtls-non-65536-4 | go-coap-dtls 3.5.4 | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 523.893 [438.764, 557.252] | 7.979 [7.346, 9.937] | /reports/dtls/summary/18 |
| coap-dtls-non-65536-4 | libcoap-dtls 4.3.5b (851533c3) | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 847.925 [692.941, 874.073] | 5.061 [4.776, 7.607] | /reports/dtls/summary/19 |
| coap-dtls-non-64-1 | coaptic-dtls 739c277 | test DTLS adapter | 1280 / 1280 | 0 | 0 | 0 / 5 | 13995.419 [13402.369, 15049.617] | 0.102 [0.094, 0.143] | /reports/dtls/summary/20 |
| coap-dtls-non-64-1 | coap-rs-dtls 0.28.1 | test DTLS adapter | 1280 / 1280 | 0 | 0 | 0 / 5 | 12205.879 [12046.492, 12818.202] | 0.111 [0.101, 0.125] | /reports/dtls/summary/21 |
| coap-dtls-non-64-1 | go-coap-dtls 3.5.4 | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 10729.479 [8891.945, 11220.098] | 0.209 [0.136, 0.226] | /reports/dtls/summary/22 |
| coap-dtls-non-64-1 | libcoap-dtls 4.3.5b (851533c3) | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 17153.923 [14647.236, 18101.979] | 0.081 [0.074, 0.137] | /reports/dtls/summary/23 |
| coap-dtls-con-65536-16 | coaptic-dtls 739c277 | test DTLS adapter | 80 / 80 | 0 | 0 | 0 / 5 | 809.274 [741.596, 871.502] | 19.764 [18.327, 21.545] | /reports/dtls/summary/24 |
| coap-dtls-con-65536-16 | coap-rs-dtls 0.28.1 | test DTLS adapter | 80 / 80 | 0 | 0 | 0 / 5 | 451.390 [407.659, 469.054] | 35.393 [34.071, 39.212] | /reports/dtls/summary/25 |
| coap-dtls-con-65536-16 | go-coap-dtls 3.5.4 | endpoint | 64 / 80 | 0 | 16 | 1 / 5 | 788.143 [665.660, 847.803] | 20.355 [18.851, 23.952] | /reports/dtls/summary/26 |
| coap-dtls-con-65536-16 | libcoap-dtls 4.3.5b (851533c3) | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 836.903 [484.282, 868.056] | 19.078 [18.387, 32.999] | /reports/dtls/summary/27 |
| coap-dtls-con-64-4 | coaptic-dtls 739c277 | test DTLS adapter | 1280 / 1280 | 0 | 0 | 0 / 5 | 41922.542 [35090.605, 43994.569] | 0.167 [0.126, 0.203] | /reports/dtls/summary/28 |
| coap-dtls-con-64-4 | coap-rs-dtls 0.28.1 | test DTLS adapter | 1280 / 1280 | 0 | 0 | 0 / 5 | 45899.523 [43082.412, 48118.492] | 0.140 [0.126, 0.145] | /reports/dtls/summary/29 |
| coap-dtls-con-64-4 | go-coap-dtls 3.5.4 | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 43845.377 [42149.631, 47768.324] | 0.149 [0.134, 0.178] | /reports/dtls/summary/30 |
| coap-dtls-con-64-4 | libcoap-dtls 4.3.5b (851533c3) | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 68315.854 [52240.633, 71908.092] | 0.115 [0.107, 0.129] | /reports/dtls/summary/31 |
| coap-dtls-con-1024-4 | coaptic-dtls 739c277 | test DTLS adapter | 640 / 640 | 0 | 0 | 0 / 5 | 35967.180 [29421.906, 38356.657] | 0.178 [0.155, 0.207] | /reports/dtls/summary/32 |
| coap-dtls-con-1024-4 | coap-rs-dtls 0.28.1 | test DTLS adapter | 640 / 640 | 0 | 0 | 0 / 5 | 39020.821 [25984.044, 41091.493] | 0.165 [0.142, 0.348] | /reports/dtls/summary/33 |
| coap-dtls-con-1024-4 | go-coap-dtls 3.5.4 | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 30991.986 [28837.272, 33367.222] | 0.386 [0.349, 0.453] | /reports/dtls/summary/34 |
| coap-dtls-con-1024-4 | libcoap-dtls 4.3.5b (851533c3) | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 53763.441 [38313.029, 55208.109] | 0.146 [0.121, 0.153] | /reports/dtls/summary/35 |
| coap-dtls-con-65536-4 | coaptic-dtls 739c277 | test DTLS adapter | 80 / 80 | 0 | 0 | 0 / 5 | 598.341 [540.249, 616.948] | 6.977 [6.953, 8.372] | /reports/dtls/summary/36 |
| coap-dtls-con-65536-4 | coap-rs-dtls 0.28.1 | test DTLS adapter | 80 / 80 | 0 | 0 | 0 / 5 | 441.722 [418.115, 453.366] | 9.532 [9.057, 10.581] | /reports/dtls/summary/37 |
| coap-dtls-con-65536-4 | go-coap-dtls 3.5.4 | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 644.436 [549.151, 661.846] | 6.867 [6.453, 7.874] | /reports/dtls/summary/38 |
| coap-dtls-con-65536-4 | libcoap-dtls 4.3.5b (851533c3) | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 729.036 [715.260, 855.222] | 6.422 [5.221, 6.843] | /reports/dtls/summary/39 |
| coap-dtls-non-65536-16 | coaptic-dtls 739c277 | test DTLS adapter | 80 / 80 | 0 | 0 | 0 / 5 | 867.768 [746.237, 921.967] | 18.401 [17.316, 21.403] | /reports/dtls/summary/40 |
| coap-dtls-non-65536-16 | coap-rs-dtls 0.28.1 | test DTLS adapter | 80 / 80 | 0 | 0 | 0 / 5 | 456.501 [443.727, 477.022] | 35.000 [33.493, 36.024] | /reports/dtls/summary/41 |
| coap-dtls-non-65536-16 | go-coap-dtls 3.5.4 | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 709.421 [685.612, 731.432] | 22.527 [21.812, 23.282] | /reports/dtls/summary/42 |
| coap-dtls-non-65536-16 | libcoap-dtls 4.3.5b (851533c3) | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 791.672 [616.084, 881.193] | 20.181 [18.142, 25.917] | /reports/dtls/summary/43 |
| coap-dtls-con-65536-1 | coaptic-dtls 739c277 | test DTLS adapter | 80 / 80 | 0 | 0 | 0 / 5 | 186.698 [171.025, 195.500] | 6.177 [5.577, 6.984] | /reports/dtls/summary/44 |
| coap-dtls-con-65536-1 | coap-rs-dtls 0.28.1 | test DTLS adapter | 80 / 80 | 0 | 0 | 0 / 5 | 170.678 [139.276, 179.313] | 6.600 [6.079, 8.307] | /reports/dtls/summary/45 |
| coap-dtls-con-65536-1 | go-coap-dtls 3.5.4 | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 198.962 [175.306, 205.500] | 5.677 [5.497, 8.020] | /reports/dtls/summary/46 |
| coap-dtls-con-65536-1 | libcoap-dtls 4.3.5b (851533c3) | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 240.211 [215.473, 250.974] | 4.596 [4.363, 5.668] | /reports/dtls/summary/47 |
| coap-dtls-non-64-4 | coaptic-dtls 739c277 | test DTLS adapter | 1280 / 1280 | 0 | 0 | 0 / 5 | 42466.367 [30334.629, 43775.650] | 0.173 [0.155, 0.242] | /reports/dtls/summary/48 |
| coap-dtls-non-64-4 | coap-rs-dtls 0.28.1 | test DTLS adapter | 1280 / 1280 | 0 | 0 | 0 / 5 | 46129.451 [40039.414, 47858.518] | 0.150 [0.132, 0.164] | /reports/dtls/summary/49 |
| coap-dtls-non-64-4 | go-coap-dtls 3.5.4 | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 35273.369 [30201.857, 37494.325] | 0.349 [0.281, 0.394] | /reports/dtls/summary/50 |
| coap-dtls-non-64-4 | libcoap-dtls 4.3.5b (851533c3) | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 63611.967 [38688.227, 73698.756] | 0.118 [0.097, 0.140] | /reports/dtls/summary/51 |
| coap-dtls-non-65536-1 | coaptic-dtls 739c277 | test DTLS adapter | 80 / 80 | 0 | 0 | 0 / 5 | 187.992 [174.334, 191.211] | 6.017 [5.833, 6.111] | /reports/dtls/summary/52 |
| coap-dtls-non-65536-1 | coap-rs-dtls 0.28.1 | test DTLS adapter | 80 / 80 | 0 | 0 | 0 / 5 | 172.964 [161.923, 174.066] | 6.431 [6.321, 7.353] | /reports/dtls/summary/53 |
| coap-dtls-non-65536-1 | go-coap-dtls 3.5.4 | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 153.839 [151.276, 180.684] | 7.785 [6.164, 8.147] | /reports/dtls/summary/54 |
| coap-dtls-non-65536-1 | libcoap-dtls 4.3.5b (851533c3) | endpoint | 80 / 80 | 0 | 0 | 0 / 5 | 242.599 [230.389, 243.982] | 4.637 [4.571, 5.880] | /reports/dtls/summary/55 |
| coap-dtls-con-64-1 | coaptic-dtls 739c277 | test DTLS adapter | 1280 / 1280 | 0 | 0 | 0 / 5 | 14040.476 [12592.600, 14500.881] | 0.100 [0.095, 0.130] | /reports/dtls/summary/56 |
| coap-dtls-con-64-1 | coap-rs-dtls 0.28.1 | test DTLS adapter | 1280 / 1280 | 0 | 0 | 0 / 5 | 11934.231 [9868.890, 12282.537] | 0.128 [0.115, 0.232] | /reports/dtls/summary/57 |
| coap-dtls-con-64-1 | go-coap-dtls 3.5.4 | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 12963.732 [11794.735, 13865.644] | 0.111 [0.104, 0.120] | /reports/dtls/summary/58 |
| coap-dtls-con-64-1 | libcoap-dtls 4.3.5b (851533c3) | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 16925.396 [14564.819, 18371.536] | 0.088 [0.081, 0.133] | /reports/dtls/summary/59 |
| coap-dtls-non-64-16 | coaptic-dtls 739c277 | test DTLS adapter | 1280 / 1280 | 0 | 0 | 0 / 5 | 55926.945 [40237.654, 58703.479] | 0.697 [0.596, 0.741] | /reports/dtls/summary/60 |
| coap-dtls-non-64-16 | coap-rs-dtls 0.28.1 | test DTLS adapter | 1280 / 1280 | 0 | 0 | 0 / 5 | 58837.049 [37035.430, 64184.531] | 0.714 [0.704, 1.025] | /reports/dtls/summary/61 |
| coap-dtls-non-64-16 | go-coap-dtls 3.5.4 | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 37709.724 [33388.546, 38834.951] | 1.089 [1.051, 1.934] | /reports/dtls/summary/62 |
| coap-dtls-non-64-16 | libcoap-dtls 4.3.5b (851533c3) | endpoint | 1280 / 1280 | 0 | 0 | 0 / 5 | 51365.397 [38298.700, 65123.378] | 0.691 [0.604, 1.005] | /reports/dtls/summary/63 |
| coap-dtls-non-1024-4 | coaptic-dtls 739c277 | test DTLS adapter | 640 / 640 | 0 | 0 | 0 / 5 | 37019.898 [33039.932, 38492.768] | 0.185 [0.173, 0.309] | /reports/dtls/summary/64 |
| coap-dtls-non-1024-4 | coap-rs-dtls 0.28.1 | test DTLS adapter | 640 / 640 | 0 | 0 | 0 / 5 | 39451.379 [34875.484, 41759.102] | 0.150 [0.144, 0.177] | /reports/dtls/summary/65 |
| coap-dtls-non-1024-4 | go-coap-dtls 3.5.4 | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 27230.566 [26035.840, 30891.013] | 0.443 [0.364, 0.553] | /reports/dtls/summary/66 |
| coap-dtls-non-1024-4 | libcoap-dtls 4.3.5b (851533c3) | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 53070.194 [41016.439, 53842.595] | 0.137 [0.127, 0.147] | /reports/dtls/summary/67 |
| coap-dtls-non-1024-16 | coaptic-dtls 739c277 | test DTLS adapter | 640 / 640 | 0 | 0 | 0 / 5 | 45367.548 [32724.019, 51819.764] | 0.631 [0.494, 1.233] | /reports/dtls/summary/68 |
| coap-dtls-non-1024-16 | coap-rs-dtls 0.28.1 | test DTLS adapter | 640 / 640 | 0 | 0 | 0 / 5 | 53702.538 [46838.407, 56919.246] | 0.737 [0.631, 0.946] | /reports/dtls/summary/69 |
| coap-dtls-non-1024-16 | go-coap-dtls 3.5.4 | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 28457.092 [27756.093, 32498.032] | 1.239 [1.207, 1.466] | /reports/dtls/summary/70 |
| coap-dtls-non-1024-16 | libcoap-dtls 4.3.5b (851533c3) | endpoint | 640 / 640 | 0 | 0 | 0 / 5 | 46479.538 [35837.276, 51089.646] | 0.752 [0.646, 0.837] | /reports/dtls/summary/71 |
