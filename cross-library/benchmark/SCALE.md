# Fixed history replay experiment

**HOST-REPLAY-SCALE** measures one storage change. The driver and policy
were committed as f5314ec before collecting the 72 retained windows.
[Scale](evidence/windows-20261211/comparison.html) and the
[report](evidence/windows-20261211/matrix.md) derive their values from
`replay_scale` in the same release record. It remains a diagnostic.

## What changed

Baseline 72ef786 stores a nested duplicate key. Candidate da69b49
stores the MID and Endpoint directly. The key accessor reconstructs the
same identity, including OSCORE association when enabled. This lets Rust
pack the two-byte inline length into alignment space. The previous
320-byte x64 slot failed the new 312-byte ceiling. The new slot passes
without narrowing the pin index, address, expiry or 256-byte cache.
The exact layout is compiler and target specific. Derived debug output
now exposes two fields instead of a nested key.

## Controlled work

- RFC 7252 §§4.1, 4.5. Send the same confirmable POST /value (MID 1, token
  07) from 1, 4, 32 or 256 source ports. A single handler effect per
  source is required. The in-memory transport checks the complete ACK,
  including a peer-specific one-byte body, destination, status, MID and token.
  All trials use sequential replay, fixed logical time and power-of-two sweeps.
  History depth does not measure concurrent transfers or insertion rate.
- Pools use 8 × 512-byte RX and TX datagrams each, one 1 KiB body each way
  and eight Observe entries. App size includes the synthetic transport.
  The row size is already inside the App measurement. No summation,
  conversion to process memory or extrapolation to 32-bit targets.
- Construction and warm-up precede the first barrier. The Rust clock
  includes App polling, source selection and byte checks. Process counters
  also include the command and result handshakes. No constructor, teardown,
  UDP stack, security operation, or tail latency claim. OSCORE was compiled
  into both libraries. The operation is unprotected.
- Both Cargo builds used fresh library artifacts. Each group orders two
  executions of the same baseline file and one candidate. Each of six
  permutations runs once. Keep each ratio paired by turn. The control
  captures execution variability within a build. There is one build per
  revision and no statistical claim across compilers or builds.
- The original smoke check used peer-specific tokens, which could conceal
  a token-only cache key. It is excluded. The final probe makes requests
  byte-identical across peers and rejects zero, partial and unverified sweeps.
  CPU is unresolved below the reporting floor in three profiles. At 256
  active peers the control CPU range spans the measured difference.
  At four peers the elapsed change cleared this observed control range.
  There is no general CPU win.

## Reproduce

From the benchmark directory, use the prepared Windows Python environment,
Rust 1.99.1 x86_64-pc-windows-msvc and a Coaptic Git repository containing
both commits. The acquisition reads those revisions via git archive and
leaves the checkout intact. Run in a clean validation checkout at f5314ec.
Use a new output directory. On unmanaged hosts omit the lane option.

```text
python -B replay_scale.py PATH_TO_COAPTIC NEW_OUTPUT --lane coaptic-core-reusable
```

Use the current validation checkout to check the retained raw capture or
canonical record. The archived checker deliberately pins the original
receipt and build identities. Never label a fresh trial as the historical
run. Review and pin future acquisitions separately.

```text
python -B check_scale.py ORIGINAL_OUTPUT/capture.json
python -B check_scale.py evidence/windows-20261211/results.json
```

## Socket follow-up

Select **Scale** and then **UDP pairs · matched build**. The series
remain separate in both reports. Each uses 16 windows and 524,288
verified pairs. A pair is the first GET /test and an immediate duplicate,
with a new MID and token for the next pair. This is a different workload
from the in-memory POST. The Constrained server retains four duplicate
entries. The closed-loop client sees both replies without directly observing
handler effects. A queued duplicate ACK is indistinguishable from a new
identical ACK. A timeout leaves the run incomplete.

| Record | Validation revision | Candidate build | Observation versus 72ef786 |
|---|---|---|---|
| udp_replay | c57ba8f | 1.99.1, controls 1.99.0 | Median paired CPU +3.79%. Mixed compiler diagnostic only. |
| udp_matched | 84c11a4 | 1.99.0, single package | CPU +9.43%. Server cycles and pair p95 increased in all four turns. The syn and windows-sys feature lists differed. |
| udp_features | 555810d | 1.99.0, combined Cargo build | CPU +0.41%, cycles +0.77%, pair p95 −0.43%. All three observed ranges cross zero. |

The last run matched 107 Cargo units by package fragment, target name,
kind, features and profile. Independent review compared the full local
package and target metadata and recomputed the raw deltas. The library
and fixture rebuilt, and 105 units were reused. The first marker check at
cc11f89 rejected a Windows separator before any timing. The fixed check
normalizes separators and requires the expected Rust 1.99.0 standard
library marker on all executables. A marker corroborates the compiler
receipt. It does not prove build provenance by itself.

For the most comparable run, paired server CPU versus the coap-rs
fixture fell 47.08% [40.21% to 48.60% lower]. This applies to the
specific endpoint processes, including their adapters. Both return
identical bytes. Scheduling, caching policy and capacity guarantees may
differ. The result cannot support a ranking of all implementations.

Reproduction uses the retained baseline coaptic-udp.exe, its original
combined build.log and the aligned coap-rs 0.29.0 fixed-rs.exe from
[the five-way build](COMPARISON.md). The initial baseline built both
coaptic-udp and coap-rs-peer together. Use the exact receipts. The timed
peer is always the retained executable. The combined build reproduces
the baseline dependency features for the candidate. Use the pinned
library da69b49 at coaptic-benchmark-source and Rust 1.99.0 MSVC with a
clean validation checkout at 555810d. Require a fresh candidate library
and fixture. The runner rejects an already-fresh Cargo artifact. On this
shared host the library input timestamp was refreshed without a source
change. On unmanaged hosts omit the lane option.

```text
python -B udp_replay.py RETAINED NEW_OUTPUT --lane coaptic-core-reusable
python -B check_udp_replay.py evidence/windows-20261211/results.json
```

The second command uses the current validation checkout and verifies all
three archived series. A closed-loop result includes client construction
and hashing in the rate calculation. The active server and driver each
have independent process counters. Idle ticks are raw diagnostics. The
clock starts before the first send, and the pair latency ends after both
ACK checks. The checker independently regenerates the expected transcript
digest and reconstructs every pair time. No new unsafe code, benchmark
dependency in the library or device access is required. See
[measurement rules](METHODOLOGY.md) for clock limits.
