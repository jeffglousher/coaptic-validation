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

## CoAP#4 LINK discovery on loopback

The five-stack compact profile above and the two-stack LINK fixture answer
different questions. The compact comparison exercises 102 historical workflows
and 142 reads. All 20 distinct client and server pairs retrieved the directory
and tried all three href controls. The first campaign adds 12 earlier Coaptic
query trials. The original Coaptic CLI rejected the path before sending. All
28 Coaptic client workflows use a dedicated discovery adapter. Retain that
limitation and both campaigns. Two reference sequences per server establish
whether the application filtered the queries or returned the full directory.

The LINK comparison exercises Coaptic 0.0.10 and coap-rs 0.28.1 with
coap-lite 0.13.3. The compact comparison uses coap-rs 0.29.0.
Each LINK case runs in both mixed directions and both self-pairs. The
coap-rs self-pair has no Coaptic endpoint, but its client adapter encodes
Block2 with Coaptic's BlockValue. The servers share each directory and
application filter. All transfers are unprotected UDP on IPv4 loopback.
The fixtures are finite. A passing workflow says nothing about arbitrary
Link Format parsing, live type extraction, user displays, authenticated
discovery, default ports or multicast.

| [CoAP#4 case](../../tests/plugtest/td-coap4/link.yml) | Independent check | Boundary |
|---|---|---|
| LINK_01 | All six advertised links after assembly | Applications select the advertised set |
| LINK_02 | Exact type matches two links | Fixed query chosen from known types |
| LINK_03 | Empty prefix selects four present rt attributes | Missing attributes stay excluded |
| LINK_04 | A second type selects groups one and two | Typed profile replaces the fourth empty type with other |
| LINK_05 | Interface prefix selects groups one and two | Typed profile uses lowercase if* |
| LINK_06 | Both links with sz | Checks presence only |
| LINK_07 and LINK_08 | One exact target and three prefix matches | One href query at a time |
| LINK_09 | Read the directory, both child links and the selected /path/sub1 | Fixed entry point and acyclic tree |

The named productions for rt and if in
[RFC 6690 §2](https://www.rfc-editor.org/rfc/rfc6690.html#section-2)
require a nonempty relation type or quoted list. A registered-form value
uses lowercase letters, digits, periods and hyphens and begins with a letter.
A URI is also possible. The historical fixture uses uppercase names and an
empty fourth type. The generic extension alternative overlaps the named
grammar. Retain the historical workflow verdict and leave the typed claim
unmet. LINK_04 and LINK_05 in the typed profile are adapted tests.
The synthetic /test size estimate 123 is distinct from its 17-byte body.
The original /large estimate is 1024. The typed fixture uses its body size
of 2000.

### Reproduce the server-path finding

Start with clean suite and product sources, Rust 1.99.1 stable on
x86_64-pc-windows-msvc, Python 3.14.4 and the offline dependencies for the
[prepared build](CONDITIONAL.md). Use Coaptic
`80d08de0f3d9f64d9e2566e06165135d431de912`. Run the first command at suite
`41e010c4ee7cb32f1db46cc0b263113ae173b5e5` and the second at
`a6df3c49e8da5e6afc037fe82c61be8c4cd600ef`. Supply a new destination per
command. Each command runs from cross-library/benchmark and needs at most
24 MiB of temporary private source and log space besides the registered lane.

```powershell
agent-resources status --json
agent-resources run --id coaptic-core-reusable --directory "$PWD" -- python -B link_capture.py "$core" "$private/link-1" --leased
agent-resources run --id coaptic-core-reusable --directory "$PWD" -- python -B link_comparison.py "$core" "$private/link-2" --leased
```

The runners export pinned inputs, require new local Cargo artifacts, verify
the lock and executable and keep all captures on a failed test. On the
recorded inputs both commands exit 101. Keep the private record hashes
separately. The second command runs three fresh processes on one executable.
From the reviewing checkout run `python -B link_evidence.py FOLDER SHA256`
once per folder using the saved record hashes. This checks the specified
source archives, rebuild and actual outcomes independently. Success means
the reader accounted for the results, including recorded failures. A changed
shape or unrecognized discrepancy stops for review. The command grants no
release credit and does not change the pins.

| Profile | Scheduled and captured | GET exchanges | Workflow pass | Workflow fail |
|---|---:|---:|---:|---:|
| Original | 56 | 100 | 46 | 10 |
| Historical repeat | 56 | 100 | 46 | 10 |
| Typed | 56 | 104 | 52 | 4 |
| Typed size controls without Block2 | 20 | 20 | 20 | 0 |

Each 56-workflow schedule contains 36 LINK runs and 20 supplemental size
controls. The historical matcher includes 123 for the complete string 12
and misses the prefix 12*. Both behaviors disagree with
[RFC 6690 §4.1](https://www.rfc-editor.org/rfc/rfc6690.html#section-4.1)
for this filtering profile. A server without filtering may ignore the
unicast query and must then return the entire directory.

For each client, send a CON GET for `/.well-known/core` with Uri-Query
`sz=12` or `sz=1024` on the typed profile. Request Block2 zero, M clear,
SZX 2. Both searches should produce an empty 2.05. Instead the coap-rs
server path returned 4.00, two Content-Format options (40 and 0), and
`num=0, block_size=64`. Without the Block2 request all four controls
returned empty 2.05. The pinned Coaptic server path returned empty 2.05 in
both configurations. Under
[RFC 7252 §5.4.5](https://www.rfc-editor.org/rfc/rfc7252.html#section-5.4.5)
a sender cannot repeat this option. The recipient handles an excess elective
occurrence as unrecognized. This finding concerns the sender.

A plausible explanation follows the locked sources. Inspect coap-lite
0.13.3 src/block_handler/mod.rs lines 248–257, coap 0.28.1 src/server.rs
lines 361–362, coap-lite src/request.rs lines 44–50 and src/packet.rs
lines 481–486. A zero-byte body has no first chunk. The error path sets
text/plain by appending a value to a response the application already
marked as Link Format. Isolating a particular library or adapter needs
a separate experiment. No other version inherits this finding.

### Inspect the evidence

Supply `--discovery DIRECTORY` with both reviewed folders for the
[private report](EXISTING.md). The independent reader verifies the
receipt, inputs, compiler artifacts, PCAP inventory, Rust log, execution
order and complete reassembly. The PCAP files wrap socket payloads in
synthetic IPv4/UDP headers. A Coaptic self-pair has both taps. Other
directions have a client tap for the Coaptic client, otherwise a server tap.
The logs and pins bind each direction. Single-tap bytes alone cannot do so.

Treat reused request and response byte pairs, indistinguishable tap
offsets or delays beyond the 1500 ms request budget as inconclusive.
These checks apply to the conditional captures too. Equal offsets or
identical datagrams do not by themselves show copying. New runs need
their own receipts. Never replace an earlier pin with the hash of its
current local file.

The compact.csv export has one row per read. The discovery.csv export
has one row per exchange, with the complete expected directory, the
expected response slice or child body, and the actual body. Relative
tap times are microseconds from the first request. Count application
workflow outcomes once in trials.csv. Both detailed files can repeat
a workflow verdict on several rows.

## Five-server controls

The compact discovery profiles run against all five [sealed server
images](FRESH-HOST.md). Both use IPv4 UDP loopback, a reference client,
unprotected CON GETs, new ephemeral ports and two opposite orders. A
process owns one pass. Each transfer gets a separate socket, retained
through the closing drain. These are application and endpoint observations.
The Go and coap-rs servers supply application directories. The fixed
profiles establish no default-port, multicast, parser or hardware claim.

### Reproduce the searches

Use the same Python environment and the clean source and package checks
from the host build. Keep each attempt in a fresh private folder. For
the matching collector commits, use the first command at
`9a947649ea39c692c406f1d246da531738fecb70` and the second at
`a5e3ea5d7cd7e34c58df67954421563a9eaa31fe`. Both drivers also accept
`--verify SHA256` in place of `--stage STAGE` for raw replay.

```text
python -B directory_capture.py PRIVATE/directory-1 --stage STAGE
python -B search_capture.py PRIVATE/search-1 --stage STAGE
```

Both schedules are saved before the first request. Each observer checks
the build proof, owner, binding and monotonic chronology. It waits up to
two seconds for a response, then observes 120 ms after the first arrival.
The limit is four datagrams per request and four per socket at the final
drain. This is a finite observation window. Each job has a 900-second,
3 MiB budget. Preserve interrupted traces and use a new path on retry.
New samples have fresh tokens, times and receipts. Only independently
reviewed receipts belong in the [report reader](directory_view.py).

The first schedule rotates the three initial Block2 choices and reverses
the eight queries between unfiltered reads. It covers 300 transfers and
390 exchanges. The second uses no Block2 proposal. For 180 single reads,
it brackets 16 queries with a baseline and a recovery check. The named
href is a positive control. A missing target tests the empty result.
The supplemental probes check each attribute separately.

| Server | First schedule PASS | First schedule PARTIAL | Second schedule PASS | Second schedule FAIL |
|---|---:|---:|---:|---:|
| Coaptic | 60 | 0 | 36 | 0 |
| libcoap | 44 | 16 | 36 | 0 |
| plgd/go-coap | 40 | 20 | 36 | 0 |
| coap-rs | 60 | 0 | 36 | 0 |
| aiocoap | 28 | 32 | 30 | 6 |

All 68 partial transfers delivered complete bodies without a requested
Block2 option. This leaves the explicit size unknown under
[RFC 7959 §2.2](https://www.rfc-editor.org/rfc/rfc7959.html#section-2.2).
Use the M bit and offset to assemble blocks. Size2 is an estimate.
The 142 older compact discovery reads had no Size2 and retain their grades.

### Reproduce the aiocoap filter discrepancy

On the pinned aiocoap 0.4.16 server, GET the unfiltered directory. None
of four links advertise rt or if. Only the self-link advertises ct=40.
Send one Uri-Query at a time. The last column gives counts per order.

| Attribute | Empty-prefix request | Expected links when filtering | Observed | Other controls |
|---|---|---:|---:|---|
| rt | `rt=*` | 0 | 4 | `rt=x` and `rt=x*` both returned 0 |
| if | `if=*` | 0 | 4 | `if=x` and `if=x*` both returned 0 |
| ct | `ct=*` | 1 | 4 | `ct=40` and `ct=4*` both returned 1 |

[RFC 6690 §4.1](https://www.rfc-editor.org/rfc/rfc6690.html#section-4.1)
allows unicast fallback. Filtering on an empty prefix requires the
attribute to exist. In the pinned package inspect resource.py lines
257–286. The rt, if and ct path joins values then splits on a space.
An absent attribute can produce one empty string, which starts with the
empty prefix. The sz path iterates the values directly. This mechanism
fits the observations. No other version inherits the finding.

The first schedule has six matching aiocoap `rt=*` observations. Keep
four original passes and two partials with a separate retrospective flag.
The second schedule has 174 passes including 20 unfiltered controls,
96 full responses consistent with fallback, 50 correct empty sets and
eight nonempty selections. Only the last category demonstrates positive
selection. Coaptic, Go and coap-rs returned complete directories for
all queries. Their passes establish fallback only.

Supply `--directories PRIVATE` to the private report. Each row of
directories.csv or search.csv is a single exchange. Count transfers in
trials.csv. The signed Size2 error is the estimate less the assembled
length in bytes. The raw receipt hashes are
`6b6f4437cb78bec8313ad7a206169aec3136be6c66dcf72ca4da647d3f2a5856` and
`b8de12f5a76f56a668e6793bf2c7800c2e0099ef7cb3bf2758bcf639c9124134`.
