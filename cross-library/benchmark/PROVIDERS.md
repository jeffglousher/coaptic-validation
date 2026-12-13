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
