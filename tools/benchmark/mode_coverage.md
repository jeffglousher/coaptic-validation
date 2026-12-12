# Execution modes and platform comparisons

Performance comparisons must exercise the actual synchronous and asynchronous
App APIs using the same library source, capacities, security settings and complete
response checks. A synchronous result cannot be relabelled asynchronous. Record
unsupported combinations explicitly and retain the original failed attempts.

The prepared development suite now has 32 socket cells: eight resource profiles,
unprotected/OSCORE, and synchronous Mio/native async. Schema 3 comparison refuses
missing mode rows. The six socket-free core probes and separate reliability and
Observe lifecycle proofs remain synchronous supporting checks; they do not
supply asynchronous performance evidence. Both Windows initiator and listener
diagnostics now select the actual driving API and report their mode. Awaited
receive spans include pre-arrival waiting, so the synchronous hop-decomposition
analyzer rejects those server traces; compare complete operation durations
instead of treating waits as CPU service. The async server uses awaited I/O and
App readiness/progress, with a future borrowing the selected concrete App.

The ESPHome normal paired application already uses async networking. Its finite
24-read performance campaign now also supports explicit synchronous and native
async driving. Both variants verify the same identity, 7-byte and 2,000-byte
representations; OSCORE preserves durable state and checkpoints. C++ record mode
and Rust preparation word 10 must agree. The fixed-record parser binds expected
source, build and installed-image hashes supplied by the operator.

The libcoap_benchmark component supports an ESP32-S3 Wi-Fi fixture and an
opt-in classic ESP32 Ethernet client with Bluetooth forwarding for an unprotected comparison
using Espressif coap 4.3.5~8 / ESP-IDF 5.5.5. It assembles complete Block2 bodies and verifies
every byte. Its event loop is labelled as such; no Rust-future or protected-mode
parity is claimed. Keep ESPHome WiFi, encrypted API, OTA and partition/NVS layout
identical, use app-only OTA, and restore the original running application after
finite tests. Never reset provisioning, counters or stored ownership for a run.

Keep steady-state verified throughput and complete-operation latency primary.
Report process memory, startup to first verified response and supported graceful
shutdown separately. Windows private commit and RSS are different quantities;
sampled maxima are not whole-system peaks. Forced process termination is not
graceful shutdown. Library code, dedicated tests, external tests and adapter code
need separate stated LOC scopes; source-line totals are not feature-equivalent
implementation sizes or quality scores.
