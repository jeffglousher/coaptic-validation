# CoAP#4 conditional workflow evidence

These controls exercise the validation adapters with Coaptic 0.0.10 and
coap-rs 0.28.1 (coap-lite 0.13.3) over unprotected IPv4 loopback. The
coap-rs self-pair has no Coaptic endpoint. The Rust harness still uses the
product's message types. The independent reader uses neither Rust codec.
This is separate from the five-stack benchmark and its coap-rs 0.29.0.

## Scope and coverage

Each of four runs schedules CORE_20–23 for both self-pairs and both
directions. Each step opens a fresh client socket. The suite owns the
resource, the state transitions, the request builder and the representation
choices. The stand-alone checks cover the following exchanges.

| CoAP#4 | Fixture observation | Still open |
|---|---|---|
| [CORE_20](../../tests/plugtest/td-coap4/base.yml#L535) | GET text then XML with matching Accept, Content-Format and payload | Other representations, 4.06 and competing errors |
| [CORE_21](../../tests/plugtest/td-coap4/base.yml#L577) | Read a tag, validate it, PUT a new value, revalidate the old tag and read back the new value | Actual cache reuse, multiple offered tags and display |
| [CORE_22](../../tests/plugtest/td-coap4/base.yml#L641) | Successful If-Match PUT, GET, overwrite, refusal of stale PUT and final GET of the preserved value | Fixed sockets, concurrent operations, alternate preconditions and display |
| [CORE_23](../../tests/plugtest/td-coap4/base.yml#L740) | Create once, reject second creation, GET first value | Concurrent creation and display |

The YAML refers to CMID4 and CTOK4 on both the overwrite and the stale PUT
([first](../../tests/plugtest/td-coap4/base.yml#L708),
[second](../../tests/plugtest/td-coap4/base.yml#L726)). The two operations
have different bodies and preconditions. Under
[RFC 7252 §4.4](https://www.rfc-editor.org/rfc/rfc7252.html#section-4.4)
a new request within the exchange lifetime needs a different MID on the
same endpoint pair. The checker records named MID differences across ports
separately. All sixteen CORE_22 trials used different IDs and ports. The
coap-rs client used an empty token twice. The Coaptic client changed
tokens. The wire check records the two aliases separately and leaves
literal equivalence open. A mutation that binds the second
PUT and its ACK to the same port and MID must fail. A fresh client port can
reuse a number under this protocol check. No archived Engine or App verdict
is upgraded by this evidence.

## Reproduce

Run from this directory on the registered Windows lane with a clean source
checkout, offline dependencies, Python 3.11+ and Rust stable. The reviewed
compiler was 1.99.1 on x86_64-pc-windows-msvc. Use a new private destination
and a clean Coaptic checkout at 80d08de0f3d9f64d9e2566e06165135d431de912.

```powershell
agent-resources status --json
agent-resources run --id coaptic-core-reusable --directory "$PWD" -- python -B conditional_capture.py "$core" "$destination" --leased
```

The collector exports clean Git snapshots, stages the selected lock,
requires rebuilt local units, checks both registry libraries and hashes
the actual executable before and after use. The Rust test records the
client tap first when present and always records the server tap. The
synthetic IPv4/UDP framing wraps real socket payloads. Sends are recorded
before the syscall. The Rust job checks application results. Relative
tap times support order checks only. A single server tap cannot prove
every client API result by itself.

| Private directory | Suite revision | Scheduled | Exercised | Observed fixture failures |
|---|---|---:|---:|---|
| conditional-2 | 1c79caf0776cb0d11ea2abbd3b30a89a7b7c8f71 | 16 | 16 | CORE_20 coap-rs self-pair |
| conditional-3 | e9a541161c2d26b3fab6de568e363d48a793491b | 16 | 16 | None |
| conditional-4 | 4714bc819076701bd329a4ffd950c574e9f04b44 | 16 | 16 | None |
| conditional-5 | 045541a2a3b797b082e858b25e675f6891598bb0 | 16 | 16 | None |

The plan lists the inventory in product order. The runner executes the
mixed pairs first for each workflow. Both orders appear in the export as
one-based indices. The last run adds a partial-copy control and requires
strict event ordering at the resolution of the PCAP. A tie is inconclusive.
The same check was applied retrospectively to the earlier captures.

The preceding conditional-1 build stopped before test execution on Windows
path identity. Its logs have no trial credit. To reproduce each tested
snapshot, use the corresponding suite revision. The original exits 101
on the recorded mismatch. Keep the files even on a nonzero exit. Compare
the emitted receipt hash to a separately saved value. Fresh builds and
runs have their own identities, ports and timestamps.

The original server handler matched only the minimal XML encoding. The
suite client supplied two bytes, 00 29. The response contained text.
The server-only adapter change preserved the client input and returned
XML. The recheck also rejected copied logs, time inversions, unrequested
options and resource changes. [RFC 7252 §3.2](https://www.rfc-editor.org/rfc/rfc7252.html#section-3.2)
recommends short integer encodings and requires handling permitted leading
zeroes. The coap-rs adapter's padded encoding remains a deliberate receiver
control. Do not attribute either adapter decision to the library.

Use `--conditional DIRECTORY` with the complete [private report inputs](EXISTING.md).
The directory contains all four reviewed subdirectories. The reader
checks the full manifest, command, build log, Rust case outcomes and
independent packet reconstruction. The receipt hash protects against drift
relative to the retained record. It cannot establish the authenticity
of arbitrary replacement files. No new run automatically replaces a pin.
In conditional.csv, request_us and response_us are relative microseconds
from the start of each workflow, client then server when both exist.
The reader flags identical absolute offsets across both taps of a workflow,
repeated wire request and response pairs across observations and request spans
at or beyond 1500 ms as inconclusive. Timing alone cannot authenticate a tap.
Source aliases are local to each workflow. The workflow column records
one verdict repeated for its steps. Count workflows in trials.csv.
