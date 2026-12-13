# Native directory delivery and unicast filters

The archived five endpoint servers answer the same compact request.
Use validation e074b50 with Coaptic 09e8357 for these original binaries.
Preserve their digests and input records. The old Coaptic client rejects
the discovery path before the socket is created. Check its refusal and
at least 50 ms without a datagram before and after the measured roster.
This is an adapter boundary only.

Use the standalone [Coaptic discovery client](../peers/coaptic-udp/examples/coaptic-discovery.rs)
at validation 1923996 and Coaptic d8ed1d9 for its requests. All other
clients use the original images. Run 20 distinct native client/server
directions. A two-socket relay and fresh processes isolate deterministic
tokens and MIDs. Verify both relay legs, correlation, content format 40,
the three fixture targets, optional self-link and exact client receipt.
The observer parses the links. The native clients expose code and body.
This does not establish client Link Format parsing.

Following [RFC 6690 sections 4 and 4.1](https://www.rfc-editor.org/rfc/rfc6690.html#section-4.1),
issue five requests on one socket to each server. Read the full directory,
then query `href=/nested/test`, `href=/nested*` and `href=/nested`.
Read the full directory again. Either all three unicast queries are
ignored, or the first two yield the nested target and the third has an
empty payload. Give filtering credit only for the latter. Check each of
those queries again with the native Coaptic client against the four other
servers. The Go and coap-rs fixtures use application directories. No
multicast, default port, throughput or authenticated discovery result.

## Collection

From the cross-library folder on a clean checkout, use the registered
Cargo wrapper where installed. Prepare the pinned client in a fresh
private stage with the full Cargo JSON output as build-1.log. The retained
client and log are checked independently. The benchmark uses a locked
offline dev build on Windows x64 with two jobs and no incremental cache.
The collector rejects a cached library or fixture. The observer uses the
replay environment and its original base interpreter for the Python peer.

```text
cargo build --locked --offline --message-format=json-render-diagnostics -p coaptic-udp --example coaptic-discovery
cd benchmark
python -B discovery_roles.py ORIGINAL_BINARIES PRIVATE/coaptic-discovery.exe NEW.json
python -B -m unittest test_discovery_roles test_discovery
```

The acquisition pins the runner environment, library revisions, executable
and build log. Rebuilding elsewhere requires a new reviewed input set.
Inspect each receipt through the Additional checks view and replay the
retained release using [BATCH.md](BATCH.md).

One attempt per case, 30 seconds per trial, at most 1 MiB per campaign.
Check both sockets for extra traffic over at least 50 ms. The third
diagnostic pilot was rejected because a requested 51 ms wait returned as
early as 41.94 ms. The observer now rechecks a monotonic deadline and
rearms the receive wait. A follow-up during that interval invalidates
the trial. Live receive timeouts are guards, not service-time benchmarks.
Process and socket observations are bound to these records. A replay
cannot independently establish Windows process ownership.

## Queries in every direction

The second campaign tests all 20 ordered pairs with the same three href
values. It includes a repeat of the 12 Coaptic requests. Compare both
campaigns against their own five fresh server sequences. Each sequence
has five controls, for 85 total operations across 65 traces in the
second campaign. Preserve a repeat as a second observation of the same
cell. The release table counts a directed query cell once. A failed
reference sequence leaves dependent native results partial. The budgets,
loopback scope and earlier server binaries stay fixed. These new clients
cannot earn credit for the original path-only command line interfaces.

- Use libcoap 4.3.5 in a separate Release client. Issue a single Uri-Query
  with the public option API. Verify the stock archive, headers and logs
  using [bootstrap_limit.py](bootstrap_limit.py) before and after building.
- The independent Rust client calls coap-rs 0.29.0 with the same UDP
  transport and coap-lite 0.13.3 options. Use the registered Cargo lane
  where available. Require that Cargo rebuilt this example. This Windows
  stage reused compiled coap and coap-lite dependencies. The library
  builds used no coap features and the default coap-lite features with
  lru_time_cache and std. Only the client example was compiled anew.
- Build the Go command from the existing peer module with Go 1.26.9 and
  the pinned plgd/go-coap v3.6.0. Check its version and module checksum.
  Pass exactly one Uri-Query to the native GET method.
- aiocoap uses its original URI-based client. Coaptic uses the original
  discovery example. No server implementation changes for this comparison.

The build uses cached dependencies. Supply a fresh private directory,
an existing verified MSVC stage, CMake 4.4.3 and Go. Set GOMODCACHE,
GOCACHE and CARGO_TARGET_DIR to the prepared locations. From benchmark run

```text
python -B query_build.py NEW_QUERY_STAGE MSVC_STAGE CMAKE_EXE GO_EXE
python -B discovery_roles.py ORIGINAL_BINARIES PRIVATE/coaptic-discovery.exe NEW.json --queries NEW_QUERY_STAGE
```

The acquisition checks the dated preparation digest, source files, build
logs and binary images before and after the run. The logs stay private.
A different build must be recorded and reviewed under its own preparation
digest. A diagnostic pilot is ineligible for the release report. Read the
canonical evidence offline using the release replay without the build stages.
