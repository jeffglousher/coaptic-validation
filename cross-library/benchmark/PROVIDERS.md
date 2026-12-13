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
