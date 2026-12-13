# R-CLIENT-1800

This is the single-outstanding **client** profile of R-SOAK. Each client
runs for 1,800 seconds. Sixteen-byte representations vary by client, read
index and raw request. The driver commits the challenge seed before the
first read and discloses it after exit. It uses a separate local UDP socket
per client and rotates the initial phase by 10 ms per position each epoch.
All five remain resident together. This is a functional endurance test.
Different runtimes, token sizes, block handling, retries and wait strategies
preclude speed or memory rankings. Sustained admission pressure, concurrency,
blockwise clients and OSCORE remain separate work.

## Before collecting

Freeze the source, lockfiles and exact build logs, manifests and binaries.
The policy in [client_soak.py](client_soak.py) applies unchanged to all five.
A 1.9 s minimum gap allows 100 ms of clock and scheduler tolerance below the
nominal two seconds and excludes immediate duplicates. This local
acceptance rule does not establish RFC timer conformance. The 6 s service
deadline for the drop includes the retry. Other services get 100 ms from
command to application receipt. Include burst queueing in dispatch slip.
Use nearest-rank p95 over 200 steady reads at each end. Retain every missed
deadline, failure and interrupted run. Sampled private growth uses the
first epoch end as baseline, all subsequent samples including final exit
preparation and a zero floor. It can miss transient spikes. Process CPU
includes IPC, the runtime and diagnostics. It excludes the reference host
process. The older server trial has its own schedule and revision.

## Reproduction on Windows x64

Use a clean companion checkout, with a clean Coaptic checkout at
`coaptic-benchmark-source` (c4d74784f8b8f10dc37ab493b093b6e22ce46f46).
Use an isolated Python 3.14.4 environment with aiocoap 0.4.16 and
psutil 7.2.2. Prepare an empty private stage outside the checkout.
Save each build log under its stage subfolder as `build.log`.
The measured build used the following settings.

* From `cross-library`, use Rust 1.99.0 for MSVC with
  `cargo +1.99.0 build --offline --locked --release -p coaptic-udp -p coap-rs-peer --example coaptic-soak --example rs-soak --config profile.release.package.coaptic.codegen-units=17 --config profile.release.package.coap.codegen-units=17 --config profile.release.package.coap-lite.codegen-units=17 --message-format=json-render-diagnostics`.
  Populate the locked dependencies first. Verify the three packages and
  examples rebuilt on a shared target. Copy both examples to `rust/`.
  Coaptic uses Constrained, deterministic test identity, std and oscore
  compiled, unprotected mode with blockwise off. coap-rs 0.29.0 uses
  coap-lite 0.13.3, Tokio current-thread and caller-supplied tokens.
* From `tools/benchmark/peers/go`, use Go 1.26.9 windows/amd64, GOWORK off,
  GOTOOLCHAIN local, CGO_ENABLED 1. Run
  `go build -mod=readonly -trimpath -o soak-client.exe ./cmd/soak-client`.
  Copy to `go/`. Verify go-coap v3.6.0 with `go version -m`.
  Native blockwise support uses SZX64 with 15 s timeout.
* Configure `cross-library/peers/soak-c` via CMake 4.4.3 for Visual Studio
  17 2022 x64, build the soak-libcoap target in Release and copy the
  executable to `c/`. The measured run reused stock libcoap 4.3.5
  at 851533c3cf63d16984d370ce39d586ecb3694971 via LIBCOAP_SOURCE and
  LIBCOAP_UPLOAD_BUILD. MSVC 19.44.35228.0, SDK 10.0.26100.0,
  /O2 /Ob2 /MD /DNDEBUG /DWIN32 /D_WINDOWS /D_MBCS /TC. The build
  checks the retained archive digest. Native 64-byte block support stays
  enabled. Disable preemptive Request-Tag to keep the plain GET identical.
* Python uses a single aiocoap simple6 context, isolated mode and the
  bundled adapter. Confirm the distribution digest before use.

From `cross-library/benchmark`, use
`python -B client_soak.py STAGE NEW_OUTPUT --pilot` to check the fixture.
A pilot compresses dispatch and is ineligible. Omit `--pilot` and choose
a fresh output directory for the actual run. Preserve plan.json, the epoch
journals and clients.json. Keep build logs private. They can contain local
paths. The capture records hashes for identity, not cryptographic proof of
execution. The reference can observe only the loopback traffic it receives.
