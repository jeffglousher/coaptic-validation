# go-coap UDP endpoint for the common benchmark

Use the same Go module and checksums as the socket benchmark peer.
From the repository root, with Go 1.26.2 or newer, run

```sh
mkdir -p cross-library/target/debug
(cd tools/benchmark/peers/go && go build -mod=readonly -o ../../../../cross-library/target/debug/ ./cmd/common-coap)
cross-library/target/debug/common-coap version
go version -m cross-library/target/debug/common-coap
```

On Windows use the executable suffix `.exe` when inspecting the binary.
For a shared build lane, substitute the runner's binary directory in these
commands. Keep the module and compiler details from `go version -m` with
the run. The adapter reports the linked go-coap version from Go build
metadata and rejects a replaced or unidentified dependency.

The [common CLI](../../../../../../cross-library/benchmark/README.md) drives
a fresh IPv4 loopback server or an unprotected UDP client. go-coap handles
routing, exchange state, acknowledgements, retransmission, duplicate
handling and Block2 assembly. The adapter requests 64-byte blocks on
`/large`, sets a 15-second transfer timeout and caps the client context
at 12 seconds. OSCORE is outside this adapter's profile. Process startup
and the fixture's resident 1024-byte representation make these correctness
cases unsuitable for CPU or memory rankings.

When inspecting a Block2 failure, distinguish sender and receiver rules
in [RFC 7959 section 2.2](https://www.rfc-editor.org/rfc/rfc7959#section-2.2).
For example, the second 64-byte GET should encode Block2 as `12` in hex.
A value of `1a` sets M. A server can ignore that bit and still complete the
transfer, so payload equality alone cannot grade the client. The adapter
leaves continuation requests to the library and never normalizes their bytes.
