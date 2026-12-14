# Five servers with two native clients

HOST-FIVE-C1-200 extends the [two-server procedure](TWO-PEER.md). These are
fresh measurements on Windows x64 IPv4 loopback. Keep the earlier cohort
separate. Both clients run the Coaptic 1cb9dfc executable with a single
outstanding CON at 200 GETs/s each. The five servers handle the same
successful unprotected GET on /bench. Each representation has ETag
`fixture` and Content-Format 42. Go and libcoap include Size2 on all four
1024-byte blocks. Coaptic, coap-rs and aiocoap omit it. The oracle checks
both encodings against the declared server and requires the same bytes.

## Freeze before starting

Use the Windows stage from [the native procedure](SECURE.md), Coaptic
checkout 7e4d9e8 and the 1cb9dfc executables. Only PLAN.md differs. Use
the existing 3.14.4 interpreter and aiocoap 0.4.16 distribution in
`existing-285/env`. The Python fixture selects simplesocketserver and uses
the base interpreter directly. Isolated mode, disabled site initialization,
an absent bytecode prefix and disabled bytecode writes keep old caches
out of its startup path.

Build `tools/benchmark/peers/go` from clean validation a993f1867794
with Windows amd64 Go 1.27.2, CGO_ENABLED=0, GOWORK=off and
`go build -mod=readonly -trimpath -o STAGE/dual-go-360/bench-go.exe .`.
Use the default Go runtime scheduler at measurement. The Go adapter uses
plgd/go-coap 3.6.0. The coap-rs and Coaptic modes share one Rust binary.
The process check distinguishes them by observed arguments before and
after measurement. Every process must own its UDP port.

Run `python -B five_native.py STAGE NEW_PRIVATE_OUTPUT` from the benchmark
environment. Supply both benchmark and interop tooling on PYTHONPATH. A
different build needs its own pins. The [plan](five_native.py) fixes all ten
untimed checks and 80 direct 16-second windows. Both sizes use four
forward and reversed rotations. Every server occupies mean position three
and leads with each client four times per size. Preserve all attempts under
16 MiB and 2,280 seconds. Each size and server offers 51,200 reads. The
wire checks use the two native clients, hold both requests before delivery
and check all 700 packets including startup. Direct measurement has no relay.

## Interpretation

Apply [the per-client and shared timing gates](TWO-PEER.md) to all five
servers. Count misses at 5 ms. For each of two clients, fewer than 32
missed starts and fewer than 32 late completions per 3,200 GETs are
allowed. Use at least 15.84 s of overlap and at most 16.16 s of host
and resource time. Demand eight complete passing windows for timing.
For CPU compare each peer separately against the two Coaptic replicas
in that round. All processes must reach 20 ticks in each compared
window. Apply the same repeat guard and cycle agreement as the original
comparison. Process totals include runtime work on every thread. The
plausibility bound allows three processors for coap-rs and 16 for Go.
Costs divide by verified work only.

The coap-rs handler copies the complete representation and serves it
without method or route selection. Runtime, cache, routing and retained
storage differ. Report these as observations for one successful endpoint.
There is no capacity, general CPU, memory or qualification ranking.
