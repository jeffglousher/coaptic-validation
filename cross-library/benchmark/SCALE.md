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

The commands emit raw input counters, per-process work and hashes. No
new unsafe code, benchmark dependency in the library, or device access
is required. See [measurement rules](METHODOLOGY.md) for clock limits.
