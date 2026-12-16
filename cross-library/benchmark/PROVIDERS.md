# Independent security packages

The [provider table](evidence/windows-20261211/extended/PROGRESS.md)
is separate from the native client, server and pair schedule. The Go
implementations below are independently maintained. Their presence in
this checkout adds no feature to the stock plgd or coap-rs builds.

## Frozen example profile

At a0b19a5, Go 1.26.9 windows/amd64 exercised
[aquilliam/oscore v1.0.2](https://github.com/aquilliam/oscore/tree/275616a07cf56485de99268ec1a2614a3267b65f)
and [aquilliam/edhoc v1.0.2](https://github.com/aquilliam/edhoc/tree/18d559f35101492d3a2149c0e5e540610aff5caf).
The checksum database confirmed both identities and the three dependencies.
Use the exact sums in [the profile](provider_vectors.py). Earlier OSCORE
v0.1.0 was retracted in the module metadata. Do not use that version as a
state recovery control.

| Scope | Procedure | Retained result |
|---|---|---|
| [RFC 8613 C.1 through C.3](https://www.rfc-editor.org/rfc/rfc8613.html#appendix-C.1) | Both roles, salt and ID Context variations. Compare info, keys, IV and nonces. The tests compute the keys with test-side HKDF. Production clears the key buffers. | 6 PASS |
| [RFC 8613 C.4 through C.8](https://www.rfc-editor.org/rfc/rfc8613.html#appendix-C.4) | Check protected bytes and reverse processing. Both response examples explicitly set the private freshness flag. | 5 PASS |
| [RFC 9529 §2](https://www.rfc-editor.org/rfc/rfc9529.html#section-2) and [§3](https://www.rfc-editor.org/rfc/rfc9529.html#section-3) | Published signature and static DH traces with injected ephemeral inputs. In trace 2 the unsupported initial proposal is fed directly to the responder. No comparison of the initiator’s first attempt. | 2 PASS |

The independent input audit matched the 72 ordered fields of the six
OSCORE derivation examples and all five frame examples to the local RFC.
[Verified erratum 8229](https://www.rfc-editor.org/errata/eid8229)
clarifies RFC 8613 §7.3. Message binding alone cannot establish server
liveness. The examples do not test liveness, persistence or system security.

## Reproduction

Use an empty output directory name. Populate the Go module cache from a
trusted source before the run, with the standard checksum database enabled.
The test itself uses the cache offline. A machine with the registered
build lease should hold it during package preparation and tests.

```powershell
$env:GOTOOLCHAIN = 'local'
$env:GOWORK = 'off'
go mod download github.com/aquilliam/edhoc@v1.0.2 github.com/aquilliam/oscore@v1.0.2 github.com/pion/dtls/v4@v4.0.2 golang.org/x/crypto@v0.59.0 golang.org/x/sys@v0.50.0
python -B provider_vectors.py NEW_DIRECTORY --go (Get-Command go).Source
python -B -m unittest test_provider_vectors
```

Each job uses a read-only module graph and uncached test execution.
The runner checks each resolved module and verifies the module cache
before and after testing. Retain the normalized test events, package
and case exits, pinned input digests, toolchain and exact arguments. Raw
test output may contain cryptographic material and is excluded. Missing
runs, skips, conflicting exits, overlapping serial tests, impossible
durations, wrong pins or stale summaries invalidate the observation.
The [record](evidence/windows-20261211/extended/providers-1.json)
includes its limitations and the complete ordered event stream used by
the audit. A diagnostic record cannot substitute for a release record.

### Inspect package examples in the private report

The **derivation** filter is separate from **provider**. Across the three
common campaigns, ten historical common slots and six historical vector
trials, there are 46 local RFC 8613 C.1 positions. Client and server name
the two input sets, 23 positions each. The index preserves 22 passes, 12
blocked results and 12 untested positions. Search by the input name to
distinguish directions. No UDP endpoint was exercised by a derivation.
The original role labels remain in the acquisition documents.

The [case index](provider_examples.py) verifies the original 13 leaf
results against the pinned historical table. The event positions come
from the observed test names. Trace 2 ran before trace 1. Use the
provider role and the aquilliam package name in the trial finder, or
inspect providers.csv for source and event references. Test binaries
were not retained separately. Package source, toolchain, event digests
and the runner revision identify the archived jobs.

The [trace review](trace_readings.py) separates published examples
from operational obligations. RFC 9529 §4 examples need separate
applicability decisions. Nothing in the nominal traces qualifies those
cases or the transport. Keep published example inputs isolated from
real credentials under [§5](https://www.rfc-editor.org/rfc/rfc9529.html#section-5).

## Protected peer acquisition

The [nine handshake trials](evidence/windows-20261211/extended/handshake-1.json)
and [eight OSCORE trials](evidence/windows-20261211/extended/provider-oscore-1.json)
were collected from a clean local checkout at 2d88ff0. Both adapters
rebuilt to exactly the same bytes as the pilots. A read-only module build
checked the five EDHOC dependencies and six OSCORE dependencies against
compiled module metadata and go.sum, with cache verification before and after.
The [EDHOC build receipt](../peers/aq-edhoc/rebuild.json) and the OSCORE
record's build_log include the toolchain hash, modules, flags and inputs.
The Go test command also required two passing OSCORE adapter tests.

| Profile | Observed | Boundary |
|---|---|---|
| [RFC 9528 §§5.2–5.5](https://www.rfc-editor.org/rfc/rfc9528.html#section-5.2), method 3 suite 2 with message 4 | Both subprocess directions agreed on all five export challenges. Go rejected a changed final bit in messages 2, 3 and 4 in separate exchanges. | Coaptic e07fcad, synthetic CCS. Hashes and equality decisions cannot reauthenticate a transcript. |
| [Sequential CoAP mapping](https://www.rfc-editor.org/rfc/rfc9528.html#appendix-A.2.1), [RFC 9668 §2](https://www.rfc-editor.org/rfc/rfc9668.html#section-2) | Both UDP directions completed the handshake, protected PUT and response. Go rejected independent request and response corruption. | Coaptic e07fcad. The two tamper cases only grade Go as receiver. Combined requests remain open. |
| [RFC 8613 §§8.1–8.4](https://www.rfc-editor.org/rfc/rfc8613.html#section-8.1), established OSCORE | Six directions between the Go adapter and Coaptic da69b49, stock libcoap 4.3.5b and aiocoap 0.4.16. Each verified three GETs, one PUT and two refusals. | Wrong keys led to four timeouts, one unprotected 4.00 and one NotAProtectedMessage. No diagnostic or timeout counted as authenticated success. Each direction also required protected readbacks. |
| [Replay and response binding](https://www.rfc-editor.org/rfc/rfc8613.html#section-7.4) | Go rejected two replays and a bad request tag. The intact request with the same Partial IV succeeded. A bad response followed by the intact response completed one outstanding GET exactly once. | Separate aiocoap wire driver. One volatile context with a 64-entry replay window. No power-loss inference. |

The Go OSCORE adapter owns UDP, Echo retry and the resource. It uses
plgd v3.6.0 for encoding and decoding. The handshake fixture supplies
its own wire mapping. The original five-stack comparison retains the
two failed aiocoap mappings. No provider result changes a native grade.

### Repeat the Windows capture

Use the pinned interpreter and dependencies from the [procedure](BATCH.md)
and the Go driver above. Prepopulate each adapter's cache with
`go mod download` from its module directory using the trusted checksum
database before the offline build. Run from this directory under the
registered build lease where applicable. Use new output names. The
independent Rust EDHOC stage must contain the matching build.log,
edhoc_peer.exe and edhoc_udp_peer.exe. The established OSCORE stage
must contain the protected-1 Coaptic binary under upload-rust/protected.
The C adapter must match protected-1 in the stock interop build directory.
Missing prerequisites prevent fresh acquisition. Offline replay needs
neither those binaries nor the private stages.

```powershell
python -B provider_build.py NEW_GO_STAGE --go (Get-Command go).Source
python -I -B provider_handshake.py NEW_HANDSHAKE.json --capture NEW_GO_STAGE/aq-edhoc EDHOC_STAGE
python -B provider_oscore.py NEW_OSCORE.json --capture EXISTING_STAGE --go-stage NEW_GO_STAGE/aq-oscore
python -B test_provider_oscore.py NEW_OSCORE.json --suite REVISION --sha256 DIGEST
python -B -m unittest test_provider_build test_provider_handshake test_provider_oscore test_progress
```

The normalized evidence digest and suite revision must come from the trusted
capture. Review found four false accepts in a pilot. An artificially zero
or long Go duration, an early timeout hidden by teardown and a two-second
C diagnostic now fail verification. The host clock brackets the Go process,
wire events and receipt, allowing a 16 ms tolerance for the coarse Go
counter. These exchanges carry no comparative latency or CPU grade.
All four counterexamples and 66 acquisition mutations were rejected on the
official OSCORE evidence. The first incomplete pilot remained private.
The security review covers these synthetic fixtures only. Publication is
still on hold.

## Independent C and Go checks

[Validation 843b540](cgo_handshake.py) exercised libedhoc revision
0363bd3af02265e919e888b60ccffb4606b68f16 and Aquilliam v1.0.2 in
both roles. Two clean pipe sessions agreed on five custom exporter values
each. Four independent negative sessions exercised the C fixture with a
wrong key or unknown KID. Go rejected the peer at message 2 or 3. A C
EOF was accepted only as cleanup after explicit rejection by Go.

The [UDP proof](cgo_application.py) uses fresh sessions. The C side uses
aiocoap 0.4.16 for framing and OSCORE, the Go side uses the Aquilliam
fixture. Both directions exchanged M1 through M4 then authenticated a
PUT and response. The observer checks both session receipts before
processing the application datagrams. The Go request can already be queued.
The 100 ms quiet interval ends with the queue inspection, excluding
process cleanup. The media types follow [RFC 9528 §10.9](https://www.rfc-editor.org/rfc/rfc9528.html#section-10.9)
and [Appendix A.2](https://www.rfc-editor.org/rfc/rfc9528.html#appendix-A.2).
The profile requires explicit Content-Format, distinct connection
identifiers and no EAD. Active identifier collisions and persistence
remain untested. Reported EDHOC corrections 8258 and 8272 concern CDDL
and persistence. Neither changes the volatile application check.

From a clean collector checkout, use the [pinned C build](../../tools/interop/libedhoc/)
and the Go adapter rebuilt above. Keep the executable sidecars, including
the C evidence directory and Go rebuild receipt. Supply an unused output
path outside the repository.

```powershell
python -B collect_cgo.py $goExecutable $cExecutable $output
python -B -m unittest test_cgo_handshake test_cgo_application
```

Each stdio or UDP trial has an eight-second allowance. The independent
[stdio](evidence/windows-20261211/extended/cgo-stdio-1.json) and
[UDP](evidence/windows-20261211/extended/cgo-udp-1.json) records are
bound to separate external digests. Replay cannot repeat the live
authentication without the discarded secrets. An exception caught during
collection or verification keeps the checked prefix in a separate incomplete
file. Hard termination may lose that prefix. An incomplete file cannot
supply a grade. No Coaptic performance claim follows from this pair.

## Go to Coaptic receiver checks

The [five receiver trials](evidence/windows-20261211/extended/reverse-abort-1.json)
use the collector at cb5f45f, Coaptic e07fcad and Aquilliam 1.0.2.
Both clean role assignments matched five exports. Flipping the final bit
of Go message 2, 3 or 4 yielded an explicit Coaptic authentication error,
exit code 1 and no subsequent output. The observer kept the Go sender
open until the receiver exited. The sender of message 4 can finish first.
Earlier trials with a Go receiver retain their own direction.

This tests rejection under [RFC 9528 section 9.7](https://www.rfc-editor.org/rfc/rfc9528.html#section-9.7).
The procedure does not require an error message on a suspected forgery.
Section 6 error delivery, UDP framing and durable state have no grade here.
The live relay compares secrets transiently. Replay checks commitments
and ordering but cannot repeat that comparison or prove the bit flip.

In the clean collector checkout use the pinned executables above, from
the benchmark directory. Pass a trusted digest from outside the capture
for later replay. Each acquisition uses fresh ephemeral randomness.

```python
import json
from pathlib import Path
import reverse_handshake as receiver

suite = "cb5f45fe79ac23a238a800b60cfd528bbdd544cc"
doc = receiver.acquire(Path(go_executable), Path(coaptic_executable), suite)
raw = (json.dumps(doc, sort_keys=True, allow_nan=False, separators=(",", ":")) + "\n").encode()
with Path(output).open("xb") as stream:
    stream.write(raw)
print(receiver.p.digest(raw))
# receiver.replay(Path(output).read_bytes(), suite, trusted_sha256)
```

## Optional coap-rs and independent C

The [six UDP sessions](evidence/windows-20261211/extended/rs-edhoc-1.json)
use collector 62ce22f. The [Rust fixture](../peers/rs-edhoc/) enables
`edhoc` and `router` on coap 0.29.0 with Lakers 0.8.0 and Tokio 1.54.1.
The ordinary five-stack build keeps its original features. The C implementation
is libedhoc 0363bd3, framed by the observer, independent of libcoap.

Both initiators completed message 4, agreed on the reversed sender and
recipient IDs and matched the master secret and salt. Separate runs put
the wrong synthetic key or an unknown key identifier in the C peer. Rust
rejected each case explicitly. The server logged zero session callbacks
and zero pending sessions after rejection. The client exited before the
observer closed the C input. The C fixture never consumes an error as M4.
The transport follows [RFC 9668 section 2](https://www.rfc-editor.org/rfc/rfc9668.html#section-2)
with explicit formats from [RFC 9528 section 10.9](https://www.rfc-editor.org/rfc/rfc9528.html#section-10.9).
All four messages use the role-specific UDP and credential checks in
[the observer](rs_live.py). A fresh initial Message ID followed by the
next 16-bit value is a fixture invariant. Rejection requires a specific
error and no further datagrams for at least 100 ms. Each exchange has
an eight-second ceiling. These tests stop before OSCORE application traffic.

The original C CLI exposes the authenticated responder ID after M4.
The C initiator needs it earlier to prefix M3. [The separate driver](rs_build.py)
reads only that ID after successful M2 processing and a single authenticated
credential match. It verifies the internal structure size, pins the library
header and generated configuration and checks both final IDs. The crypto
archives and original executable remain unchanged. The accessor is tied to
that libedhoc revision. The observer keeps only equality results for exported
key material. Replaying the commitments cannot reconstruct M1, recover
a connection ID from ciphertext or verify the discarded secrets.

For the recorded Windows build use a prepared libedhoc home containing
`source` and `build` from the original C procedure. Set `CARGO_TARGET_DIR`
to the existing registered lane and use an empty private stage. Fetch the
locked crates first if absent. The build checks require the Rust binary to
be freshly compiled. Keep the two build receipts with the staged images.

```powershell
python -B rs_build.py $libedhocHome $privateStage
agent-resources run --id coaptic-core-reusable --directory $PWD -- python -B rs_compile.py $privateStage
python -B rs_handshake.py $privateStage $newOutput
python -B -m unittest test_rs_live test_rs_handshake
```

New hosts or different compiler outputs require independently reviewed
image and receipt pins in the collector before grading. Keep the prior
pins for replay. Never copy a recorded verdict to a rebuilt binary.

## Acknowledgement regression

The [eight trials](evidence/windows-20261211/extended/ack-recheck-1.json)
test the distinction between delivery and response acceptance in
[RFC 7252 sections 4.2 and 4.4](https://www.rfc-editor.org/rfc/rfc7252.html#section-4.2).
A Coaptic initiator received a correlated Changed ACK from aiocoap 0.4.16
without the Content-Format required by this sequential EDHOC profile.
Original e07fcad retried at 2,882.41 and 2,264.65 ms after M1. Candidate
25207ac made no further send across the 3,503.87 and 3,510.35 ms observation
windows. Withholding the ACK exposed a retry from each binary. Both also
authenticated a fresh protected PUT with Aquilliam. The two original
interoperability failures remain in the release schedule.

[The collector](ack_recheck.py) samples progress immediately after release,
around 2.5 s, after the 3.5 s observation and at stop. A queued extra packet
invalidates the quiet conclusion. The samples give no scheduling guarantee.
Independent exports built at different source revisions can include other
changes. The focused Rust tests reproduce the extra M1 and M3 sends on
2bcc976 with the new tests applied, then pass on the correction. The
aiocoap wire trial checks M1 only. No memory or CPU grade follows.

Build each Coaptic source separately with Rust 1.99.0, locked dependencies,
the default debug profile, features std,edhoc and the edhoc_udp_peer
example. The measured candidate uses 15 Coaptic codegen units. Preserve
the Cargo JSON compiler events as build.log and the actual executable
in different private directories. Both library and example must recompile.
The [manifest](collect_ack.py) binds the independently supplied candidate
hashes. The before image and Go control retain their original build receipts.

```powershell
python -B collect_ack.py $beforeDir $afterDir $goStage $newOutput
python -B -m unittest test_ack_recheck
```

## Bare EDHOC with aiocoap

This separate observer checks standalone application key agreement from
[RFC 9528 Appendix A.1](https://www.rfc-editor.org/rfc/rfc9528.html#appendix-A.1)
and [RFC 8613 section 3.2.1](https://www.rfc-editor.org/rfc/rfc8613.html#section-3.2.1).
Use the existing method 3, suite 2 P-256 fixture with mutually pinned
synthetic CCS credentials by KID, no EAD and mandatory message 4.
Run one fresh session per initiator in each comparison. Permit eight
seconds per session including process startup and clean exit. No repeats
replace partial or failed sessions. Allow 32 KiB per redacted record.

* Coaptic e07fcad and aiocoap 0.4.16 share Lakers ancestry. Both derive
  OSCORE material. The observer checks the two directional keys in
  reverse order, the common IV and reciprocal identifiers.
* libedhoc 0363bd3 supplies a separately maintained C implementation.
  The observer checks both public CCS fingerprints and derives the
  comparison keys and IV from the C exports in memory. Check the derivation
  separately against RFC 8613 Appendix C.1. This gives no libcoap credit.

The observer adapts only the local aiocoap request framing and supplies
C_I 00 for the synthetic fixture. Real ephemeral keys remain fresh.
The native peer returns C_R 01 as responder. The Python responder selects
C_R 37 (CBOR integer -24). A complete comparison must
observe all four messages, a verified session and clean shutdown. A
mismatch fails. Missing evidence leaves the direction partial. Preserve
the two sequential CoAP mapping failures independently. This test uses
neither a network nor a subsequent application transaction.

### Decoder prerequisite

The original responder pilot stopped during message 3. The Python binding
reported a panic and no successful agreement was credited. In a benign
two-item input, asking the installed cbor2 5.8.0 extension to read only
the first item left zero of the eight trailing bytes available from the
stream. The caller needs the second item. Keep this configuration blocked
for the responder fixture. No conclusion about the cryptographic cause
or general CBOR conformance follows.

The measured configuration uses the same package's pure Python backend
in an isolated process. Its stream probe leaves eight bytes. Both backend
outcomes and implementation digests are part of each record. No package
files or installed settings change. Fresh collection requires the retained
native build receipts, the pinned Windows Python environment and clean
source. Use distinct output files outside the checkout.

```text
python -B py_agreement.py EDHOC_STAGE PY_RUST.json
python -B py_agreement.py LIBEDHOC_BUILD PY_C.json --libedhoc
python -B -m unittest test_py_agreement
```

The acquisition emits only public metadata, aggregate equality results
and control outcomes. Keep raw streams, derived values, transcript hashes
and secrets out of artifacts. Replaying a pinned record checks consistency.
It cannot repeat authentication or the in-memory key comparisons.
