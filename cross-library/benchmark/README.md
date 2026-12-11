# CoAP cross-library benchmark

Use this suite to compare CoAP implementations against the same test cases,
including Coaptic in the client and server roles. The benchmark measures a
host-based unicast UDP profile. It records evidence by case, version, role and
adapter configuration.

## Run and read the report

From the validation repository root, with Rust, Git, Python 3.11+, Go 1.26.2+, CMake 3.20+ and a C compiler:

```sh
git clone https://github.com/jeffglousher/coaptic.git coaptic-benchmark-source
git -C coaptic-benchmark-source checkout --detach 41df7b75a38667ab0bb181267b3eb94d7104c0d2
git clone https://github.com/obgm/libcoap.git cross-library/target/libcoap
git -C cross-library/target/libcoap checkout --detach 851533c3cf63d16984d370ce39d586ecb3694971
cd cross-library
python -m pip install -r benchmark/requirements-oscore.txt
python -m unittest discover -s benchmark
python benchmark/benchmark.py --build --build-go --libcoap-source target/libcoap --strict
```

On Windows, use `py -3` if that is your Python launcher. The Rust build uses the
locked dependencies and the sibling `../coaptic-benchmark-source` checkout.
The setup command selects the December 11 candidate. Point that checkout
at another compatible Coaptic revision to benchmark a candidate. A registered
Cargo build lane can supply `CARGO_TARGET_DIR`. To use prebuilt binaries, omit
`--build` and supply `--bin-dir` if necessary. Results for prebuilt binaries
identify the artifacts by hash. The source revision of that build needs separate evidence.

Open `target/benchmark/matrix.md` for a summary. Each client and server is graded
against the independent wire fixture. The directed pair matrices show the result
of every distinct client/server combination. Protocol observations include the
UDP datagrams that the reference or relay saw. The vector rows include the
published test outputs. `target/benchmark/results.json` contains the evidence,
configuration, observations and reason for every cell. Regenerate the Markdown
from a saved run with `python benchmark/report.py path/to/results.json`.

Use a separate output directory for a focused comparison:

```sh
python benchmark/benchmark.py --case I-BLOCK2 --implementation coaptic --implementation aiocoap --out target/block2
```

`--strict` exits with status 1 after writing results if a case records FAIL
or BLOCKED. A planned case or absent adapter is NOT TESTED. NOT APPLICABLE is
used when the configured adapter excludes the profile, such as a codec without
an exchange engine. The suite reports failures at their observed endpoints;
a pair failure alone cannot attribute the cause to one side.

## Reading a host run

The stock C peer shares the socket benchmark CMake pin and enables native
single-body Block2 with a maximum of 64 bytes. The [Go endpoint](../../tools/benchmark/peers/go/cmd/common-coap/README.md)
shares the socket driver module and uses the linked go-coap version.
The Rust coap-rs endpoint uses the coap crate with its UDP listener and
client on a current-thread Tokio runtime. It shares coap-lite with the codec
fixture. Exclude the codec from independent endpoint rankings. C and Go build
switches are independent of the locked Rust build. A missing binary is BLOCKED.
Keep the source trees, lockfiles, JSON and build diagnostics together.

The runner first challenges each client with 12 unpredictable ASCII bytes
on /test. The JSON retains the challenge, wire bytes and process output.
This control detects canned output on that path. It cannot prove every
subsequent adapter invocation consumed its response. The relay requires
the first retry one to six seconds after a drop, excluding immediate
duplicates. I-BLOCK2-LOSS applies that schedule to the second GET.
Use a standalone absolute executable as the only command and artifact, or an absolute script
in argv[1] when invoking the runner's Python interpreter.

A strict run may exit 1 with valid evidence. Check the first offending
datagram before attributing a pair failure. For instance, the Block2 M bit
must be clear in requests, although the server must ignore it. A rejected
request before the scheduled drop gives no recovery evidence. The oracle
also checks consistent advertised ETags and Content-Formats on the immutable
body. This host fixture includes process startup and relay work. Its elapsed
times do not qualify CPU, device memory, service latency or stability.

## What's covered

- [Common cases](cases.json) define the acceptance criteria, exact spec
  sections, roles, fixtures and pending cases. The same GET, missing resource
  and nested path fixtures run in each direction. Additional cases cover NON,
  separate responses, duplicate acknowledgements and recovery from a single
  dropped request. Block2 covers a 1 KiB binary representation and a dropped
  request during reassembly. Duplicate acknowledgement evidence does not measure handler dispatch.
- [Documented capabilities](capabilities.json) and the [standards guide](standards.md)
  cover Coaptic, coap-lite, coap-rs, plgd/go-coap, aiocoap, libcoap, Californium, RIOT gcoap and Zephyr.
  Published claims and runtime results appear in separate matrices.
- The common security case compares both roles' OSCORE key derivation with the
  exact public RFC 8613 C.1 outputs. A core-only installation can use
  `requirements.txt` and select protocol cases with `--case`. If the OSCORE
  dependencies are absent, the aiocoap vector is BLOCKED.
- Known follow-up campaigns include protected pair interoperability, EDHOC,
  Observe, Block1 uploads, resource measurement and physical
  power-loss qualification. The case catalog keeps them visible.

The bundled coap-lite endpoint uses the library's codec with fixture-supplied
transport, routing and ACK/NON framing. Its wire outcomes apply to the combined
endpoint. The benchmark uses an unprotected UDP configuration for the common
protocol and reliability cases. It does not rank libraries by throughput or
assign a compliance percentage.

## Add an implementation

Add a version and sourced capability profile to `capabilities.json`, or use
one of the existing candidate IDs. Supply an adapter override with
`--adapters adapters.json`. For example:

```json
{
  "libcoap": {
    "argv": ["/absolute/path/to/libcoap-adapter"],
    "artifact": "/absolute/path/to/libcoap-adapter",
    "version": "4.3.5",
    "configuration": "IPv4 UDP, confirmable GET, named build options here"
  }
}
```

The runner invokes the following operations for every adapter:

| Operation | Contract |
| --- | --- |
| `version` | Print one line with the configured library version. |
| `benchmark-serve` | Bind IPv4 loopback on an ephemeral port and print `READY PORT` once bound. Serve `/test` as `2.05 qualification`, `/nested/test` as `2.05 nested`, and unknown routes as 4.04. For the Block2 profile, serve `/large` as 1,024 bytes, with byte at zero-based offset `i` equal to `(i + 53 * floor(i / 256)) mod 256`. |
| `benchmark-get HOST:PORT PATH` | Issue a confirmable GET. Print `RESULT CODE PAYLOAD_HEX` where CODE is the decimal CoAP code byte, then exit. For `large`, print the complete reassembled payload. An empty payload may omit the hex field. |
| `benchmark-oscore-kat client\|server` | Derive the public Appendix C.1 inputs. Print `OSCORE-C1 SENDER_HEX RECIPIENT_HEX IV_HEX`. Exit 77 with a diagnostic if prerequisites are missing. |

Keep application fixture logic small and use the target implementation for
protocol behavior. Record any application behavior that the adapter supplies.

## Recheck the host diagnostic

The [Windows matrix](evidence/windows-20261211/matrix.md) combines common
UDP and vector evidence at bfa243b with the [rotated server diagnostic](../../tools/benchmark/host_control.md)
at e8392ef. Both used Coaptic 41df7b7. These observations are partial.
All ten failures were Block2 requests from go-coap 3.6.0 with M set.
The second-request drop was never reached for that client. Coaptic used more
server cycles in each unprotected trial than the stock C server at both sizes.
The reverse held for established OSCORE. Windows CPU times were quantized.
See the per-window data and timing limits before drawing conclusions.

With psutil installed, combine a full common run and the paced diagnostic
using the commands below from this directory. Keep raw outputs private until
local paths and hostnames have been removed. The saved record identifies the
two suite commits separately. The checker validates record structure and
recomputes host summaries. It cannot authenticate an arbitrary submitted
capture or reconstruct the source of a supplied C binary.

```sh
python bundle.py COMMON/results.json CONTROL/results.json NEW_DIRECTORY
python check_bundle.py COMMON/results.json CONTROL/results.json
python report.py NEW_DIRECTORY/results.json
```

The [subsequent classic Block2 trial](evidence/windows-20261211/classic/README.md)
rejected the proposed encoder after 48 rotated windows.
