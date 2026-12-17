# Server adapter wait control

Choose **Server wait** in the [private comparison](EXISTING.md#inspect-the-combined-record).
Filter **Adapter wait** in the trial index for the eight windows. This
is a historical diagnostic on one Windows machine. Both requested
modes used one debug Coaptic executable and one Python client over
unprotected IPv4 UDP loopback. The launcher selected sleep after
polling (A) or socket readiness with a timer (B). The archive retains
neither proof of socket ownership nor a mode acknowledgement.

## What was measured

The plan ordered the windows ABBA then BAAB. Each started a new server,
warmed up with two reads, paused for about one second, then measured
twelve reads. Every read obtained 1,024 bytes from `/large` in sixteen
64-byte Block2 requests. The client clock includes construction, logging
and verification. The slowest read is the nearest-rank p95 for twelve
samples. This gives limited information about rare delays.

| Requested wait | Lowest window p95 | Highest window p95 | Median idle CPU fraction |
| --- | ---: | ---: | ---: |
| A · 2 ms sleep | 41.3799 ms | 41.5223 ms | 0 |
| B · readiness | 1.9341 ms | 2.0366 ms | 0 |

All 112 reads matched. Even the slowest B window came in below the
fastest A window on this measure. Median idle CPU fraction did not
increase. Those are the three original conditions. Only one A interval
had a nonzero server CPU change, 15.625 ms. The process samples span
slightly more than the timed sleep. These observations cannot resolve
idle CPU savings. Active and client costs were not collected. No
confidence level or practical margin was fixed for this comparison.

## Verify the archive

Run `python -B -m unittest test_wait_archive` from this directory with
the [release dependencies](EXISTING.md). For the separate source check,
run `python -B wait_archive.py PATH_TO_COAPTIC_GIT_CHECKOUT` from a
suite checkout with history. Both repositories must contain their
original source objects. The command only reads those objects.

The archive seal fixes the captured windows, order, preflight and build
receipts. Replay checks the original decision and reconstructs all 3,584
datagrams independently of the historical decoder. It checks message
IDs, tokens, options, endpoint pairs, response codes, offsets, body and
final flags. These exact fixture bytes do not define all valid encodings.
The raw data have no per-packet timestamps. Repeated deterministic frames
alone cannot prove independent collection.

- `wait-windows.csv` links canonical window hashes, binary, adapter and source
  hashes to durations, CPU deltas and overlapping memory
  samples. Server CPU units are derived from the one observed increment.
- `wait-reads.csv` lists all 112 durations, phases, first reads after idle
  and pointers to the matching frames.
- `wait-frames.csv` holds 224 distinct request and response pairs. Each
  pair appears eight times across eight socket pairs. Timing series differ.
- `wait-order.csv` compares adjacent windows in execution order. Each
  percentage uses A as the denominator. The first measured read,
  midpoint median and slowest read are separate measures.

Suite `23d2105` and Coaptic `41ea693` identify the recorded checkouts.
The adapter hash matches. Cargo reported
[`fresh: true`](https://doc.rust-lang.org/cargo/reference/external-tools.html#artifact-descriptions),
meaning reuse. The four early decoder hashes match the same mixed
line layout. These timings confer no library rank, CPU advantage or
product grade.

## Historical driver inputs

Choose **Driver inputs** or open `driver-inputs.csv`. With suite Git
history available, run `python -B driver_sources.py` here. Both this
and the full wait source check reconstruct each file at the revision in
its own receipt. The archive-only replay checks the pinned result and
each receipt association without requiring historical Git objects.

| Windows receipts | LF | CRLF | Mixed | Total |
| --- | ---: | ---: | ---: | ---: |
| Original common, reuse, wait, strict recheck | 4 | 24 | 8 | 36 |
| Discovery, server lifetime, candidate common | 3 | 24 | 3 | 30 |

All 66 input hashes match. There are 23 distinct Git file contents.
For the first four `wire.py` captures, line numbers 22, 63–69,
85–117, 122–130, 132, 145, 148–150 and 153–158 end with LF. The
other 105 lines use CRLF. All seven libcoap `CMakeLists.txt` captures
use LF on lines 35–42 and CRLF on the other 35 lines. The audit
checks both the unmodified Git object and the reconstructed byte string.
Line endings explain the digest differences. The receipts alone do
not identify the editing tool, loaded Python modules or compiler inputs.
