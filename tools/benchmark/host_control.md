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
below it. New runs pair delay with verified service time. Count a scheduled miss
at or beyond the next nominal dispatch, including the period after the last
start. Retain the p99 and maximum with each window. Older runs without paired
records cannot supply this count. On Windows retain unadjusted per-process
CPU, zero ticks and cycle counts separately. Report median and full range
across four repeats per cell. The archived paired Windows report applies
a retrospective resolution screen to both server paths. Sum active user
and kernel ticks separately for each endpoint. At 15.625 ms per tick,
require at least 20 ticks (312.5 ms) on each endpoint in all eight windows
before showing the signed difference between server CPU medians divided
by the C median. One shortfall leaves the CPU difference inconclusive.
Keep every reading and report cycles separately. A failed or blocked window
blocks both comparisons. The original acquisition and grades stand. A range
overlap leaves direction unresolved. Separate each size and security mode.
Matched capacity and independent delivery remain prerequisites for ranking. Preserve every failed
window. Never rank by quantized zero CPU. Inspect per-process Windows cycle
counts, timing samples and ranges across identical binaries. Treat all
comparisons as partial, including results with nonoverlapping ranges.

The client waits for a command on stdin during the idle sample. Its CPU
cost is only a gated-process baseline. The server is still servicing its
socket. A zero tick count constrains the measurement resolution. It does
not establish zero CPU cost.

The rotation check rejects an exact repeat of a full service-time series,
even if the slot, counter readings or summary differ. Reusing a baseline
binary still requires an independent observation. The reader checks the
one-client CON profile, dispatch sequence, idle interval and process gates
before using CPU and cycle deltas. Both Windows process cycle counters
must advance during the 1,600 verified reads. Equal CPU time counters
remain possible. The two archived collectors without paired timestamps
retain their original service-only scope.

## Unprotected runtime and handler comparison

Use dispatch_control.py with a fresh host_control.py results.json, its prepared binary
directory, its stock C executable and a fresh output directory. This test
requires the recorded artifacts and core. Run on Windows. Use the same rate,
timeout, client, warmup, idle gate, operation budget and sizes. First verify
32 complete reads per arm and size with the independent Python driver.
Rotate four orders ABDC, BCAD, CDBA, DACB for both sizes. Each arm occupies
every slot once and precedes each other arm once within an order across rounds.

A and B serve the same representation through the Coaptic async and Mio
paths of one binary. Compare service p99, scheduled misses, CPU per completion
and process cycles. C and D use one libcoap executable with its stock
large-body handler and the application-managed Block2 handler. Compare C and D
separately. Use the lower median server cycle count to identify a stronger
diagnostic control only if ranges are disjoint. Report all arms. If the
faster Coaptic path still costs more than either C path, keep the gap open.
A runtime change cannot qualify the other runtime. Do not infer cache or
executor causality from a server comparison.

For new native C measurements rebuild bench-libcoap with the updated
fixture. With --fixture-etag it reports the selected handler, security,
validator and allocated body size after handler registration. The driver
requires this record before sampling CPU. The body is one heap allocation.
It excludes libcoap contexts, retained transfers and process overhead.
Older C binaries have no startup receipt. Reproduce the archived launch-only
results using the corresponding runner revision. Do not relabel those runs.
