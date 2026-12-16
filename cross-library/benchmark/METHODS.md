# What the method workflows establish

The process archive has two runs with the same 181 enabled Windows cases.
This review selects the 28 method and patch workflows in each. The original
runner passed all 56. Of these, 40 have enough process evidence to check
the application model. The remaining 16 are partial. None qualifies a
complete method implementation.

## Reproduce the check

From this directory, put the suite's tools/interop and tools/benchmark
directories on PYTHONPATH and run `python -B -m unittest test_historical_methods`.
[The model](historical_methods.py) reads the digest-pinned
[process archive](evidence/windows-20261211/results.json). Each ID must
occur exactly once in the relevant schedule and once in the executed cases.
Their orders differ. Use the two indices rather than zipping the lists.
The [full comparison](EXISTING.md) adds the verified feature logs.

The fixed schedule consists of five directions across unprotected UDP
and PSK DTLS over IPv4 and IPv6 loopback. Each revision has the Coaptic
self-control and both directions between Coaptic and each of coap-rs and
libcoap. Both Rust fixtures use the same MethodResource from
[tools/interop/support.rs](../../tools/interop/support.rs) and the same
webrtc-dtls backend. The C fixture has its own resource implementation.
The library is stock with the Q-Block patch disabled. See the build
record for MSVC integration and mbedTLS. Each executable retains its own
SHA-256. The candidate runner at fd13ceb used Coaptic 09e8357 built at
24e0c97. It kept the other two executables from the 03403bb run against
41ea693. Neither cohort inherits a newer build's claims.

## Read the evidence

Each of the 40 workflows starts with a missing /methods resource.
The independent model computes state from the request sequence. It checks
all 1,160 returned codes and the 880 expected bodies, including expected
empty bodies. For the remaining 280 errors the runner left the diagnostic
body unconstrained. The private methods.csv keeps the actual bytes for
both groups. Check the body flag and the model existence flags before
interpreting an empty field. States are predictions. Only responses were
retained. Readbacks test specific states, without continuous observation.

* The private octet-stream syntax appends a suffix for PATCH and assigns
  a replacement for iPATCH. The two readbacks after repeats distinguish
  these semantics. The selector returns the final value. Invalid inputs
  and two size errors leave that value readable.
* The separate IPv6 UDP /test controls cover socket operation. For IPv6
  DTLS the 300 relay traces carry opaque traffic. The 20 additional DTLS
  attempts with a different fixture key returned 16 generic alerts and
  four timeouts. The subsequent GET still returned the earlier value.
  None of those errors identifies the exact cause.
* The /patch workflows cover two limited JSON formats over IPv4 UDP.
  Four directions per format omit the coap-rs client. The format
  controls came from the reference driver. Each of the eight summaries
  is identical across runs. Keep both schedule positions without treating
  them as independent proof of execution.

The last DELETE in each /methods workflow returned the fixture's 4.04
after the first DELETE succeeded. RFC 7252 §5.8.4 recommends 2.02 when
the target was already absent. Keep all 40 discrepancies visible.
The original results are application checks only.

## Related executions

[The contract index](host_contracts.py) identifies 289 links from 52
declarations to 288 distinct tests. The one shared Observe test counts
once per profile. Verify both lists and execution logs. The 246 absent
listings require feature applicability review. The catalog citations are
declarations, separate from original section and errata review.

[Eight historical Observe selector trials](selector_history.py) replay
21 datagrams each against Coaptic or libcoap. A Python reference client
used a query or a FETCH body. Each functional check accepts either an
independent changed selection or a refusal. These server observations
give no native client or pacing credit.

## Applicability and remaining work

[Original readings](extension_readings.py) cover RFC 8132 §§2–3, RFC 8516
§§3–4 and RFC 8768 §§3–5. No scoped erratum changes these readings.
CoAP#4 CORE_01–04 exercise related basic requests. CORE_20–23 concern
negotiation, validators and preconditions. These are separate scenarios.
The catalog does not directly exercise FETCH, PATCH, iPATCH, 4.29 or
CoAP Hop-Limit. 6LoWPAN IPv6 hop-limit compression is a different layer.

The local projection contains 424 feature-profile executions. The test name
matched in 362 of them. Another 36 matched only through the executable
owner. The final 26 came from five tests named by RFC 8132 contracts. No local match gets endpoint credit. The six profiles overlap.
Neither timings nor repeated assertions make a ranking sample.

Still needed are native per-message evidence including FETCH Content-Format,
conditional and cached selections, Observe and transfers, concurrent
readbacks of multi-change documents, distinct requests versus duplicates,
pairs without Coaptic, comparable application fixtures across peers,
client-specific overload with independent traffic and boundary timing,
and actual proxy relays with two-sided evidence. These gaps stay open.
