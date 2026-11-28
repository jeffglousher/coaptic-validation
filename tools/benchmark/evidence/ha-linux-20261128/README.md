# Native Linux on Home Assistant OS

Two manual starts of the same amd64 [benchmark app](../../home_assistant/coaptic_benchmark/DOCS.md) completed 262,144 verified reads on a Ryzen 7 7735HS. Each start ran two pairs, with peer order reversed in the second pair. There were 4,096 timed reads per peer and case, 32 warmup reads, and one outstanding Call on container loopback. Each start also completed eight independent wire checks covering empty ACKs, separate CON responses and final ACKs. All timed datagram totals matched.

Coaptic core was `3eb6de583080c9ed71a0e3bc6015fe30da4068ac`. The suite was `31eb422b58e6d646fc214502b3bdabf0f848f92d` and libcoap was stock `851533c3cf63d16984d370ce39d586ecb3694971` with mbedTLS. The server used the shipped Tokio UDP adapter. Both starts used the same three executable hashes, Rust 1.99.1 and GCC 14.2.0. The native image build ran the Rust server tests. The Home Assistant host continued normal service.

## Capacity with one read outstanding

| Security and body | Coaptic reads/s | libcoap reads/s | Pairs with higher Coaptic throughput |
|---|---:|---:|---:|
| Unprotected, 64 B | 41,830 | 36,269 | 4 of 4 |
| Unprotected, 4 KiB | 12,449 | 11,319 | 2 of 4 |
| Established OSCORE, 64 B | 56,306 | 53,271 | 4 of 4 |
| Established OSCORE, 4 KiB | 12,520 | 11,078 | 4 of 4 |

Values are medians of four windows per peer. For 4 KiB unprotected reads the second server won every pair. With Coaptic first, it reached 10.0–10.1k reads/s and C reached 13.7k. With C first, it reached 9.0k and Coaptic reached 14.8–15.0k. The pooled 10.0% difference cannot establish a winner. The runs kept the security/body order fixed, so cross-case differences also include order and host effects.

## At 800 offered reads/s

Both servers sustained the offered rate for every case. The clearest libcoap advantage was 64-byte unprotected reads. Median server CPU was 42.72 µs/read for libcoap and 62.26 for Coaptic, with C lower in all four pairs. Client CPU was 59.81 and 81.79 µs/read, respectively. Median p95 read latency was 105 and 139 µs. The direction changed at capacity, where Coaptic used 19.53 µs of server CPU and C used 23.19. This makes the interval between packets, including reactor wake and send/ACK dispatch, worth profiling. Process clocks omit time asleep and cannot assign the difference to a function.

For 4 KiB established OSCORE at 800/s, Coaptic used 155.03 µs of server CPU and 186.77 µs of client CPU per read. C used 172.12 and 206.30 µs. Median p95 read latency was 281 and 320 µs. The CPU clock advanced in 10 ms ticks, equivalent to 2.44 µs/read in one window. Small CPU differences can fall inside that resolution.

Across matched windows, Coaptic server RSS was a median 3.01 MiB higher. The Linux shared-resident field accounted for 2.79 MiB of that paired difference. The Rust executable contains several benchmark server modes. End-window RSS measures the running fixture, including resident mappings, runtime and shared pages. The two servers' pool layouts differ.

[All per-case medians](summary.json) report server and client CPU, server and client end-window RSS, p50 and p95 latency and verified throughput. [First raw receipt](boot1.json.gz) and [second raw receipt](boot2.json.gz) preserve individual timings, process counters, resource and build information and wire checks. Neither security mode has a Linux before/after comparison against the original Coaptic baseline. Both 50% CPU targets remain open.
