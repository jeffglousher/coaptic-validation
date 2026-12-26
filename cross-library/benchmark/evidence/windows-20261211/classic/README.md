# Rejected classic Block2 encoder

The candidate wrote ETag, Content-Format and Block2 in order. Retain the
original encoder. For the primary 4096-byte unprotected GET the candidate
needed fewer median cycles per verified read than the best baseline repeat.
It missed that target. Four repeats per arm are insufficient to establish a
causal slowdown. Process time is quantized and disagreed with cycles.

| GET bytes | Security | A cycles | B cycles | B vs A | C cycles |
|---:|---|---:|---:|---:|---:|
|4096|unprotected|461685|500464|+8.40%|385333|
|4096|established OSCORE|949510|942124|-0.78%|1551358|
|64|unprotected|150245|151078|+0.55%|112039|
|64|established OSCORE|253366|267517|+5.59%|368674|

Medians are server process cycles per verified completion. All 76,800
measured reads completed. 6 starts missed a period across the three
arms. No measured service interval exceeded 2.5 ms. Scheduled completion
lateness remains unknown. This Windows loopback diagnostic cannot establish
qualification, causality, device performance or long-run stability.

Run `python verify.py` with psutil installed for the ranges, CPU times,
tail latency and misses from [results.json](results.json). The record keeps
the policy, rotation, toolchain, binary hashes, samples and observed checkouts.
Hostnames and local paths were redacted. The prepared receipts identify the
actual binaries, including older binaries measured from a newer checkout.

Follow the [host diagnostic](../../../../../tools/benchmark/host_control.md)
for preparation, pacing, transport, security, limitations and stock build.
Under cross-library/target prepare A in prepared-3 from validation e8392ef
and Coaptic 41df7b7. Prepare B in prepared-classic from df28d98 and
Coaptic 2733735 from [PR 874](https://github.com/jeffglousher/coaptic/pull/874).
The [production diff](candidate.patch) also applies to 41df7b7. Preserve
build logs confirming both library and server rebuilds. C is the pinned
stock libcoap 4.3.5 build under stock-security/Release. Use a fresh output
directory and run `python run.py --suite-root SUITE` on Windows. SUITE must be the df28d98 checkout with both prepared bundles so the
running harness matches both receipts. The original run pinned C by
hash. For a rebuilt binary pass `--receipt FILE` with a JSON file with the same c_build fields as results.json
and its independently verified SHA-256. Recheck with `python verify.py PATH`
using cross-library/target/classic-trial/results.json as PATH. The A client stays fixed across ABCCBA and BCAACB.

Keep the new classic fragment and short-buffer tests in Coaptic. Measure
per-datagram cost before attempting another encoder specialization.
