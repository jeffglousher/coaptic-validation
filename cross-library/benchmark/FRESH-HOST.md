# Clean host campaign

This is a protocol comparison on Windows IPv4 loopback. It confers no
speed ranking, security exchange result, hardware result or qualification.
The original [common catalog](cases.json) governs all five actors. Its
370 obligations include 200 directed pair slots, 10 per ordered pair.
The six executable pair cases include all 12 directions without Coaptic.
The other four cases per direction remain open.

## Rebuild from a clean checkout

Use Windows x64 with Git, VS 2022 MSVC 19.44.35228.0, CMake 4.4.3,
Rust and Cargo 1.99.1, Go 1.26.9, CPython 3.14.4 and pip 26.0.1.
Use a virtual environment with [the existing dependencies](requirements-existing.txt).
The compiler lane needs the locked crates and the checked Go modules
already populated. The programs build offline in the registered lane.
An independent shallow clone of aiocoap and pip's isolated setuptools
build require public read access. The pinned release tag resolves to
c251e4127f2c5abe7cffb7c0791039968fb4d804. The package installed in the
campaign directory must win import resolution over any preinstalled copy.

In PowerShell, start in cross-library/benchmark with the environment
activated. Set $stage to a new absolute private path. $core and $stock
name local Git mirrors containing Coaptic 80d08de0f3d9f64d9e2566e06165135d431de912
and libcoap 851533c3cf63d16984d370ce39d586ecb3694971.
Set $go and $cmake to absolute paths to the respective programs. Keep
the object stores available while the local sparse clones use them.
The Windows host triple isolates outputs from older receipt-bound images.
Do not use a live or unrelated lane. On other installations use the
local registered lane name with the same go-mod and go-build layout.

```powershell
$py = (Get-Command python).Source
& $py -B fresh_sources.py $stage $core $stock
if ($LASTEXITCODE) { throw "checkout" }
agent-resources run --id coaptic-core-reusable --directory "$PWD" -- $py -B fresh_build.py leased $stage $go
if ($LASTEXITCODE) { throw "leased build" }
& $py -B fresh_build.py other $stage $cmake
if ($LASTEXITCODE) { throw "other builds" }
& $py -B fresh_campaign.py $stage --capture
```

The launcher creates the start receipt before the single attempt. It
does not retry or overwrite a run. Keep an incomplete stage on error.
Strict exit 1 with a complete end receipt means there were failures or
blocked cases. Keep the printed SHA-256 of end.json separately and run
`python -B fresh_campaign.py STAGE --verify END_SHA256`. Verification
replays packet and control evidence. A successful verifier can reproduce
a product failure. A previously unseen outcome needs an independent
oracle review before use in the combined report. Raw captures remain
available even if that review stops.

The C and Go commands are supplied as explicit adapters. The Rust
images are copied under lease after Cargo identifies the optimized
artifacts and the reader checks local recompilation. Stock coap-rs
0.29.0 links coap-lite 0.13.3. This is one endpoint, not two votes.
Stock plgd/go-coap 3.6.0 uses the Go module recorded in the image.
No application code replaces its native continuations. The aiocoap
wheel is built at a fixed epoch using setuptools 84.2.1. The original
builder resolved that version dynamically. A second clean checkout
with the exact constraint reproduced SHA-256
`de823d8e96ff4fa98a98859dac9c5654e6fd79cc152ae811a0411317f5bf81be`.
Other binaries are identified for each run. Identical machine code
across builds has not been established.

## Retained run and failure reproduction

The endpoint checkout is afbfb11f37e96f25e1073922bf5852e54d80cebd.
The launcher and reference build scripts are in 452fc42aa9eee2818eb0e23d19f9c51556e81027.
The original start record binds the launcher, manifests, package and
images. The separate build script was retained after compilation and
cannot prove its own execution. Subsequent builds seal the driver hash
in each manifest. Receipts are unsigned. The completion digest is
`9a3c8e74f2a2a64535bf4f64bcd79bd59c0010b6e68ab273347d8889a2781371`.

The 184 passes comprise 180 wire trials and four derivation checks.
All 10 failures are Go-client Block2 continuations. Four C and Go
derivation checks returned adapter exit 77. The other 172 slots
were untested. All 370 matched the previous verdict and loss status.
There were 45 actual drops and five trials that failed before the drop.

For the failure, inspect P-BLOCK2, R-BLOCK2-LOSS, I-BLOCK2 and
I-BLOCK2-LOSS in common-native/results.json. The client requests a
64-byte block using option 23 value 0x02. The first response describes
block zero with more data using 0x0a. The next client request uses
0x1a instead of 0x12. The adapter supplies the first option only.
The pinned Go blockwise implementation encodes block.more on the
continuation. See [the sender and receiver rules in RFC 7959 §2.2](https://www.rfc-editor.org/rfc/rfc7959.html#section-2.2)
and [Block2 control use in §2.4](https://www.rfc-editor.org/rfc/rfc7959.html#section-2.4).
The relay stops before forwarding the invalid request. The pair trace
does not grade a server's handling of that request. Do not extend the
finding to another Go revision or to every profile.

For the reviewed private comparison, add `--rebuild STAGE` to both
[report commands](EXISTING.md) with the original upload receipt.
Check the separately retained canonical hash with replay_private.py
and run check_current_filter.js against the same output. The canonical
matrix distinguishes the clean rebuild, earlier attempts, historical
profiles, measurements and supporting receipts. It contains private
paths. Do not publish it.

## Block2 receiver check

With the separately retained clean run, execute
`python -B fresh_receiver.py STAGE --capture` once and retain its
SHA-256. Use `python -B fresh_receiver.py STAGE --verify SHA256`
to replay the ten arm records and verify the five paired checks.
Each new server sees a 16-block control or a 16-block probe, with the
same MID and token sequences. Only the second probe request sets M.
The original wire oracle checks offsets, metadata, response identity
and each 64-byte payload. A failed control blocks the inference.
A stop before the probe leaves the behavior unresolved.

All five servers passed at the retained builds. The control and probe
returned byte-identical datagrams at all 80 corresponding positions.
Another valid build could choose a different ETag after restart.
Do not treat this additional observation as a new protocol rule.
Observer e89afc443fd0286809432f6aa3b7465327f6a406 produced receipt
`daf121a96bf810a70c88a647eb70c4f82880721203762a9e3fd81deb6ba6ee9d`.
The reader rejects timing sequences with at least eight common positions
and at least 75 percent identical intervals. This flags possible copies
for evidence review. It cannot authenticate arbitrary new data.
