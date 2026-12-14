# Two native CoAP clients on one server

HOST-TWO-C1-200 measures complete GETs from two processes on Windows
IPv4 loopback. Each process has one outstanding CON at a time and its
own local port. Both target one server. The server returns piggybacked
2.05 Content with ETag `fixture` and application/octet-stream. There is
no security context. See the [frozen procedure](two_peer.py).

Run `python -B two_peer.py PREPARED_STAGE NEW_PRIVATE_OUTPUT` with the
[prepared 1cb9dfc executables](SECURE.md) and benchmark Python environment.
The Coaptic checkout 4356ddb differs only in PLAN.md. Native code,
compiler, source tree, lock and stock C images are verified before and
after acquisition. Both checkouts must stay clean. Preserve all output
privately. A new directory is required. Do not rerun an interrupted
window in isolation.

## Recorded run

The [recomputed results](evidence/windows-20261211/extended/TWO-PEER.md)
use validation `98958d9`. The four separate relay checks covered 280
datagrams. All 64 client windows in the 32 direct trials met the
timing rule. The minimum conservative overlap was 15.994 seconds.
Each payload and server completed 51,200 reads. At 64 B, Coaptic and
libcoap had five and six late completions. At 4 KiB they had zero and
three. Neither comparison resolved a CPU winner. The server CPU
difference changed sign across rotations and was smaller than the
largest repeat gap. At 64 B, cycles per GET were higher for Coaptic
in every rotation. The two CPU counters answer different questions.

## Before timing

For each server and payload, two UDP relays hold each pair of requests
until both have arrived, then forward each unchanged. Each relay
returns responses only to its own client. Require bootstrap, two warmups
and four test GETs per client. Verify MID and token echoes, method,
path, format, ETag, block order, M, SZX and complete byte pattern. The
64 B representation is a single response. The 4 KiB representation
uses four 1 KiB blocks. Stock C adds Size2. A different wire profile
stops timing. The controls run separately and never enter timing totals.

## Timing and resources

Use fresh processes and direct UDP, without relays. Each client
performs one bootstrap and 32 warmups before a common idle second.
The order is fixed. Native identifiers use OS randomness. The wire
control checks token continuity within a read for this fixture alone.
Four balanced rotations per payload use two copies of each server
image per rotation. Start the clients in alternating order at 200/s
each. Each 16 s window covers 3,200 scheduled reads per client. The
deadline is 5 ms for each client's reads. No pooled deadline budget.

For each client the earliest possible origin is just before sending its
run signal. The latest is receipt of its measured signal minus native
elapsed time. Subtract the latest possible start of either client from
the earliest possible finish of either client to bound their overlap.
This proves overlapping workload intervals. It cannot demonstrate two
simultaneous pending bodies at the server. Use the common wall interval
for combined throughput and both verified client counts for server CPU.
Each client's CPU uses its own count. Process snapshots include platform
costs. Duty, application storage and retained cache policies differ.

The async server reserves one route, four datagrams per direction,
eight deduplication entries, four Observe entries, one receive body
and two transmit bodies rounded to KiB. Each client reserves one
receive body rounded to KiB, one 1 KiB transmit body, four datagrams
per direction, eight deduplication entries and four Observe entries.
The stock C cache is retained. No memory parity follows from a
complete transfer. Idle cost is limited by Windows timer resolution.
The setup interval includes bootstrap and warmup.

The precise timing and CPU gates, sample counts and byte and time
budgets are part of the plan saved before the first control. Results
are descriptive for these binaries. An interrupted attempt invalidates
the corresponding comparison. Preserve its partial output and do
not infer completed operations from a process signal alone.
