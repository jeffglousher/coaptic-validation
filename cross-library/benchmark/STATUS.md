# CoAP validation checkpoint, 2026-12-11

**Suite readiness is PARTIAL. Coaptic qualification remains open.** The goal is a
reproducible common release matrix from constrained endpoints to cloud hosts,
then source-matched correctness, predictable timing, CPU, memory and sustained
stability against the strongest eligible peer per profile. See [the recorded
matrix](evidence/windows-20261211/matrix.md) and [procedure](README.md).

- Common bfa243b against 41df7b7 recorded 222 PASS, 10 FAIL, 12 NOT APPLICABLE
  and 782 NOT TESTED. All ten failures involve the go-coap client setting M in
  a Block2 follow-up. Retain them until the same cases pass on a new revision.
- Process suite 03403bb against 41ea693 recorded 181 Windows loopback cases,
  all passing. The latter tree matches Coaptic squash merge 09b8147. Only the
  two independent OSCORE state cases have offline decryption in this report.
  Check process_campaign.manifest.gaps and all common NOT TESTED rows.
- Historical host e8392ef against 41df7b7 found an unprotected server cycle
  deficit against stock libcoap. A 48-window encoder trial failed its frozen
  criterion. [PR 874](https://github.com/jeffglousher/coaptic/pull/874) kept
  regression tests and the plan update. No production optimization landed.
- The two baseline CI failures passed at 61f0585. The common record, process
  captures and trial have different source identities. Never transfer grades
  between them. The short reuse screen has its own build and policy.

Next isolate dispatch wait and per-datagram work with the same native client,
rotated binaries and matched service guarantees. Expand protected pair replay,
Block1 and Observe in the common adapters. Reconcile the process catalog and
its open gaps with exact RFC sections, conditional applicability and errata.
Finish independent EDHOC profiles, concurrent load and disruption sweeps,
matched body and replay storage accounting, long-duration recovery and fresh
release rehearsal before declaring any release profile qualified.

Only loopback is evidenced here. LAN and device-to-cloud testing require
a named remote endpoint and topology. Physical work remains open under
[#130](https://github.com/jeffglousher/coaptic/issues/130) pending authorized
custody, prior state and restoration. No device, persistent security state,
deployment, outreach, release or tag was changed. The validation session owns
the ignored cross-library/target diagnostic outputs until PR settlement and
evidence retention checks. The shared Cargo lane stays with its existing owners.
