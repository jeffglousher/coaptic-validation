# Handover and release-maintenance guide

This repository (`jeffglousher/coaptic-validation`) is an independent,
reproducible CoAP validation and benchmarking suite for
[Coaptic](https://github.com/jeffglousher/coaptic).

The suite owns its rules and verdicts. Coaptic receives no favors: a
reproducible product or peer failure is a valid suite result. Suite readiness
and Coaptic product qualification are separate decisions.

## Current baseline on `main`

- **Offline suite integrity (`audit_release.py`):** passes on `main`
  (52 benchmark test modules, 34 RFCs / 71 errata snapshot, 17 tamper/replay
  integrity checks, classic matrix reproduction, and portable tool tests).
- **Suite readiness:** `PARTIAL` (exit code `3` under `--require-ready`).
  This reflects open prerequisites rather than broken tooling:
  - **42 unsupported native peer cases** (native OSCORE, EDHOC, combined
    EDHOC+OSCORE, and Q-Block where stock peers lack native support).
  - **6 physical / hardware checks** (ESP32 Ethernet, physical persistence /
    power-loss recovery, and routed or off-site endpoints).
- **Coaptic qualification:** `NOT TESTED` (product qualification stays separate
  from suite maintenance).
- **Hosted CI baseline (`library.json` and `.github/workflows/ci.yml`):**
  pinned to Coaptic `b8750885f8bd10d2f5dd73c92807df00c7f2f0a8` (30 of 31 jobs
  green). The single red job (`validation / App plugtest and dogfood`) fails 5
  of 40 tests in `coaptic-plugtest --test interop` because it enforces strict
  CoAP#4 rules against both the pinned `b8750885` baseline and stock
  `coap-rs 0.28.1` (known stock `coap-rs` server defects on
  `TD_COAP_OBS_01`/`04`/`05` and `TD_COAP_BLOCK_03`/`04`, plus older
  `b8750885` findings on `OBS_13`/`14`, `CORE_12`, and `BLOCK_05`). Do not
  weaken or skip these assertions to force a green badge.

## Release-maintenance checks

Run these from a clean checkout of `coaptic-validation`:

1. **Offline suite integrity and portable test gate** (no device or network
   required):
   ```sh
   python -B cross-library/benchmark/audit_release.py
   ```
   Use `--require-ready` to assert the strict gate (returns `3` while
   readiness remains `PARTIAL`).

2. **Prepare a Coaptic checkout and run Plugtest / host checks** (Python 3.13,
   matching CI):
   ```sh
   git clone https://github.com/jeffglousher/coaptic.git coaptic
   git -C coaptic checkout --detach LIBRARY_COMMIT_SHA
   python tools/prepare.py --select-macro-locks --expected-revision LIBRARY_COMMIT_SHA --output target/validation-source.json
   cargo test --locked -p coaptic-plugtest --features dtls,oscore
   ```

3. **Targeted protocol regression drivers** in `cross-library/benchmark/`:
   - Deferred Observe / Q-Block2 Reset and repair controls: `q1_cancel.py`
     (`--notify-repair`) and `q2_expiry.py` (see `cross-library/benchmark/Q1-CANCEL.md`).
   - Observe cancellation controls: `observe_cancellation.py`.
   - Direct blockwise / two-way POST replay: `direct_post.py`.
   - Qualification runners (host, seeded, `no_std` cross-builds, coverage,
     fuzz, container): `tools/qualification/` (see [README.md](README.md#qualification)).

## Advancing the pinned Coaptic baseline

When cutting a Coaptic release pin (for example, moving from `b8750885` to
current Coaptic `main`):

1. Update the commit SHA in `library.json`, `.github/workflows/ci.yml`
   (both workflow input default and fallback), and `CI_TOKIO_REVISION` in
   `tools/macro_lock_selection.py`.
2. If Coaptic's exact dependency pins changed (for example `blake3`, `uuid`,
   `getrandom`, or `rustix`), regenerate and verify the checked `Cargo.lock`
   and `Cargo.syn3.lock` pairs listed in `tools/macro_lock_selection.py` and
   update their recorded SHA-256 digests.
3. Verify `python tools/prepare.py --select-macro-locks --expected-revision <SHA>`
   and the `Validation runner tests` suite before merging.

## Maintenance rules

- Land changes to `main` by **squash merge** only and delete merged branches.
- Keep private captures, raw local receipts, credentials, and host-specific
  paths out of this public repository.
- Keep benchmark profiles, provisional budgets, and host loopback timings
  strictly separated from product qualification or deployment SLA claims.
- Do not average away regressions, hide peer/product failures, or grant
  exclusions without explicit approval.
