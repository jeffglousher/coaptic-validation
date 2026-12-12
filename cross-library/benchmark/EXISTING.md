# Existing CoAP tests in the comparison

[Interactive matrix](evidence/windows-20261211/comparison.html) · [All results](evidence/windows-20261211/matrix.md) · [Record](evidence/windows-20261211/results.json)

## What counts

The Plugtests view covers all 88 IDs in the repository's CoAP#4 YAML. Open a
cell to see its objective, fixture reference, source line, role and outcome.
The YAML predates some final standards. References are preserved as supplied.
This harness is a selected scenario check. It does not establish third-party
certification or whole-RFC conformance.

| Layer | Procedure and oracle | What a pass can establish |
|---|---|---|
| Engine | Coaptic's `tests/plugtest.rs`, normal features. Verify YAML identity, run inventory and each grouped assertion. | Two in-memory Engines exercised the group. LINK includes fixture-side filtering. No packets crossed a socket. |
| Block sweep | `tests/block_sweep.rs` exercises seven sizes from 16 to 1024 bytes and one to 25 blocks, in both directions, with classic and Q-Block transfers. | The named storage and assembly assertions passed, including overflow, BERT and Request-Tag checks. The sweep profile allows larger bodies than the default. |
| App | `coaptic-plugtest` with dtls,oscore, on loopback. The runner grades captured exchanges in both mixed directions with coap-rs 0.28.1 and on the Coaptic self-pair. | One explicit outcome is required per eligible TD and role. CORE_01 has three additional smoke observations excluded from totals. The separate common benchmark uses coap-rs 0.29.0. |
| Protocol and state | Library tests with no defaults, alloc, oscore, alloc+oscore, std, and all features. Fixed storage and examples are separate invocations. | Per-feature assertions cover seeded wire and state tests, capacity, replay, recovery, blockwise transfers, exchanges and memory limits. The same case can run more than once. |
| Security and adapters | Vendored DTLS final-flight and record policy checks, peer binaries' Rust tests, EDHOC admission, async-host, Tokio, Embassy, receipt and portable durable-host fixtures. | Each result covers its own harness. DTLS uses the webrtc-dtls 0.12.0 adapter. Admission uses synthetic time and transport. Host storage tests give no physical reboot evidence. |
| Harness regression | Python tests from interop, benchmark, ESPHome, qualification and security-profile, including the seven `*_tests.py` interop modules. | Tests the tooling, including altered evidence, Observe, Q-Block and relay oracles. Each skipped platform requirement stays visible. Current live runs include the preparation tests too. |
| Timing controls | Original two-iteration dogfood baselines with and without the OSCORE extension, plus the explicitly ignored idle test in release mode. | Counter floors and successful exit are required. Timing is descriptive. Only the Coaptic self-pair performs OSCORE. NullIo timing measures idle processing without the network. |

The App's 59 non-6LoWPAN scenarios give 177 directed checks. Missing controls
for mixed Observe tests, the DTLS_02 fixture conflict, unavailable raw public
keys and the unsupported DTLS_03 server direction stay open. The 29 original
6LoWPAN keys remain listed. The Engine skips DTLS. Passing a skip assertion
does not qualify the skipped protocol. No Engine grade or test-framework
count fills a C, Go, Rust or Python common-matrix gap. The existing five-way
benchmark remains independent of these diagnostic controls.

## Reproduce

Offline replay uses the [normal release procedure](README.md). It checks
the archived inputs by digest, verifies the scenario and job census,
recomputes both reports and challenges the importer with altered receipts.
The digest establishes consistency only. It neither authenticates the
producer nor replays every historical packet. Use live mode to run the
original tests. It does not flash hardware or require a cloud account.

For a live run use a dedicated, clean Git checkout of validation. Clone the
library as `coaptic/` and select the exact candidate below. Prepare the
checkout once. The preparation command changes only its selected lockfiles.
Put the environment and both output paths outside the checkout. Use an
interpreter that provides `python3` on PATH for the DTLS verifier. On Windows
a virtual environment can supply that executable name. The separate ESPHome
Python environment uses ESPHome 2026.9.1 and aiocoap 0.4.16.

```sh
python -m pip install -r cross-library/benchmark/requirements-existing.txt
python -m pip check
git -C coaptic checkout --detach 72ef786a9b5ef310c33806b33c8f20236cb66834
python -B tools/prepare.py --select-macro-locks --expected-revision 72ef786a9b5ef310c33806b33c8f20236cb66834 --output ../prepared.json
python -B cross-library/benchmark/audit_release.py --live-existing ../prepared.json ../new-host-run --esphome-python /path/to/esphome/python
```

Use the registered build wrapper on managed machines. Wrap the last command
with `agent-resources run --id coaptic-core-reusable --directory . --`.
Leave loopback UDP 5684 free and allow real Observe expiry and retry time.
The first live step rechecks the archived evidence. The next step runs the
named commands serially. A fresh directory receives a progress record,
private logs and captures, final receipt, new results.json, matrix.md and
comparison.html. Existing comparisons in the output retain their original
dates and revisions. Only the existing-test section is newly measured.
Keep the entire output private pending review. A failed live job returns
nonzero. Offline replay can succeed with documented failures. Add
`--require-ready` for the separate readiness gate.

The command set is in [run_existing.py](run_existing.py). The release gate
uses [existing.py](existing.py). For each row inspect `existing.jobs` for
the command, cwd, exit status, named assertions, skips and raw-log hash.
The Engine inventory only identifies membership. The App view requires
both the actual per-pair log line and its enclosing group verdict.
The historical rerun is preserved in `existing.app_recheck`. The first
campaign's sidecar timings are checked against the rounded log values.
The newer collector also binds the JSON file digest. Exact build and
preparation details are in `existing.source`, `existing.settings`,
`existing.rustc`, `existing.cargo` and `existing.packages`.

## Limits

Hardware, routed connections, physical persistence, independent DTLS
backends, Linux-specific instrumentation, sanitizer and continuous fuzz
campaigns need separate environments. This host run does not exercise
those deployments. ESPHome configuration tests do not deploy an image.
A transport failure in a diagnostic test remains a failure of that test
even if every directed TD passes. Neither the suite readiness gate nor
Coaptic qualification is advanced by these supplemental counts alone.
