# Paced CoAP host diagnostic

This server diagnostic reuses the socket driver's verified complete GETs.
It has no qualification verdict. A successful window establishes delivery
and accounting for that window. The strongest eligible peer, full capacity
match, LAN, physical and long-duration criteria remain open.

Use the [prepared native bundle](development_suite.md) from a clean source
tree. From the validation root build the C fixture with the existing pinned
stock source (851533c3cf63d16984d370ce39d586ecb3694971) and mbedTLS 3.6.7.
Keep the CMake cache, compiler version and binary hash with the run.

```sh
cmake -S tools/benchmark/peers/libcoap -B target/stock -DLIBCOAP_SOURCE=ABSOLUTE_SOURCE -DBENCH_ENABLE_SECURITY=ON -DBENCH_DTLS_BACKEND=mbedtls -DCMAKE_PREFIX_PATH=MBEDTLS_INSTALL -DCMAKE_BUILD_TYPE=Release
cmake --build target/stock --config Release --target bench-libcoap
python tools/benchmark/host_control.py --prepared PREPARED --libcoap target/stock/bench-libcoap --output NEW_DIRECTORY
```

Use Release/bench-libcoap.exe for a Visual Studio build. Use the same native
Coaptic client with spin scheduling and one outstanding CON request on IPv4
loopback. A is the Coaptic async host-control server. B is the C server.
For each 64-byte and 4096-byte representation run ABBA then BAAB in separate
rounds. Use piggybacked unprotected responses and separate CON for established
volatile OSCORE. The driver checks exact content and aggregate packet counts.
Individual wire shape needs a separate trace. The shared client limits
independence. Never subtract the client from total CPU to estimate the server.

Each fresh process bootstraps, warms up 32 times and waits one second for
idle measurement. Offer 1,600 reads at 400/s. Require all verified, no drops,
the expected packet totals, no client timeout (1 s) and a complete positive
latency series. Report missed starts separately from service over 2.5 ms.
A late start plus service can exceed one period even when both are individually
below it. Scheduled completion lateness is unknown. Preserve every failed
window. Never rank by quantized zero CPU. Inspect per-process Windows cycle
counts, timing samples and ranges across identical binaries. Treat all
comparisons as partial, including results with nonoverlapping ranges.

The client waits for a command on stdin during the idle sample. Its CPU
cost is only a gated-process baseline. The server is still servicing its
socket. A zero tick count constrains the measurement resolution. It does
not establish zero CPU cost.
