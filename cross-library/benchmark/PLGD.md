# Native plgd 3.9.2 supplement

The original release selected go-coap 3.6.0. Preserve its cells and the
separate Aquilliam composite. Stock [3.7.0](https://github.com/plgd-dev/go-coap/releases/tag/v3.7.0)
added experimental Q-Block and [3.9.0](https://github.com/plgd-dev/go-coap/releases/tag/v3.9.0)
added native OSCORE. The [3.9.2](https://github.com/plgd-dev/go-coap/releases/tag/v3.9.2)
pin includes later Blockwise fixes. The two command sources in
`cross-library/peers/plgd392` are built **individually by filename**.

Run this standalone profile once per build. Four directions pair Go
with stock C and Coaptic. Each uses a fresh process per client operation.
Three flows have independent verdicts. Eight stock OSCORE unit tests
stay separate. See `plgd_native.POLICY` and `plgd_vectors.POLICY` for
the obligations, references, release order, exact checks and budgets.
The collector checks executable SHA-256 pins. A new build with changed
hashes is a new profile requiring review.

1. Use the Windows x64 candidate Plugtest tree prepared from 893cde4
   and 25207ac, including its selected Cargo.lock. Build the stock C
   binary as for `qblock_campaign`. Use Rust 1.99.0 and Go 1.26.9.
   Copy the four files from `peers/plgd392` to an empty STAGE.
2. In STAGE run `go mod download all` with checksum verification.
   Use the environment in `plgd_native.ENV` for subsequent Go steps.
   Run `go mod verify`, then
   `go build -mod=readonly -trimpath -buildvcs=false -p=2 -o qmatch.exe qmatch.go`
   and the equivalent command for protected.exe from protected.go.
3. With incremental compilation off, from `cross-library/benchmark`
   run `python -B plgd_rust.py VALIDATION_REPO PREPARED_VALIDATION STAGE`.
   Both the peer and core must compile from the verified source tree.
   For an already-built peer use its exact receipt. Set PYTHONPATH
   to the checkout's tools/interop. Use the release replay environment.
4. Run `python -B plgd_native.py STAGE GO_EXE NEW_OUTPUT` under the
   registered build wrapper when present. Keep the record local. Source,
   build and raw trace checks precede comparison. A server exit vetoes
   success. If the final response is missing, the application effect is
   unknown. Do not infer that an upload was never applied.

The exploratory Q-only control asked for Q-Block2 even for the tiny
counter reads. The retained Coaptic process stopped and the C counter
reply did not complete at the Go client. Those attempts cannot measure
Q-Block1. The matched profile uses the same ordinary control GETs as the
reference pair, Q-only for the actual transfers, and rejects RFC 7959
fallback. Go may request Q-Block2 alongside Q-Block1 per RFC 9177
sections 4.2 and 4.7. The C discovery probe is checked independently.
The positive OSCORE profile keeps sequence numbers 0, 100 and 300
from the earlier fixture, with one authenticated Echo retry when
required. No negative or persistence case is credited here.

## Matched rerun for whole-body response preferences

The Go upload to 25207ac exited without a Created response. Retain its
prefix including the retransmission and the server's MissingIdentity
diagnostic digest. For the rerun keep both Go binaries, libcoap, toolchains,
fixture sources, Cargo.lock, thresholds, peer order and workload. Recompile
only the Rust endpoint with dc685f9. Use the prepared tree as above with
`python -B plgd_rust.py VALIDATION_REPO PREPARED_VALIDATION STAGE/recheck dc685f9fc20fe25f3bfd3fce3a3eeda2cd738bc5`.
Run the full collector again with `--recheck` and a fresh output filename.

Require the Echo exchange with the C server. Verify the actual fixture
request tags, content format, Max-Age and ETag, as well as full exchange
times against the raw wire for each build. A successful rerun cannot
replace the earlier failure. Peer clocks are consistency checks only.

## Independent aiocoap direction checks

At 696af26 the same plgd 3.9.2 image and aiocoap 0.4.16 on Python
3.14.4 completed two more positive OSCORE flows. Use the pinned replay
environment and run `python -B plgd_python.py STAGE/protected.exe NEW.json`.
The two lifecycles each use a persistent server and three fresh clients.
Go records all three handler results. Python records the one accepted PUT.
Both have authenticated readback and exact response checks. The independent
wire decoder shares its implementation with the Python peer. The release
replay checks the collector, monotonic duration, minimum drain time, and
the first token shape emitted by each pinned client. No general restriction
on valid CoAP token formats follows. Neither Coaptic image ran in this pair.
The original Go 3.6.0 cells and the two other 3.9.2 campaigns stay separate.

## Classic Block2 on both Go releases

Run `go build -mod=readonly -trimpath -buildvcs=false -p=2 -o common-coap.exe PATH_TO_MAIN_GO`
in the pinned 3.9.2 module. Use the unchanged
`tools/benchmark/peers/go/cmd/common-coap/main.go` file from e074b50.
Set GO_TOOL to the pinned Go 1.26.9 executable. With the original binaries
in ORIGINAL, use `python -B plgd_loss.py ORIGINAL STAGE NEW.json` from the
benchmark directory. The frozen acquisition is 5dc9795. The established
Python environment supplies the original base interpreter.

Both releases sent Block2 requests with M set, contrary to
[RFC 7959 section 2.3](https://www.rfc-editor.org/rfc/rfc7959.html#section-2.3).
The comparison distinguishes the five Go client results from server
behavior. Each 3.9.2 transfer retried the dropped request and delivered
1,024 correct bytes. A payload-only oracle would have passed all five.
The wire check finds 15 distinct affected block numbers and 16 outgoing
datagrams with M per transfer, including the retransmission. The receiving
servers are supposed to ignore the bit. The four-second observations
meet the fixture window and cannot establish timer randomization. Neither
CPU nor setup cost is measured. The old and new toolchains and dependency
sets differ. No change is attributed solely to a library patch.
