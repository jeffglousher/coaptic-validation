# Q-Block1 cancellation controls

These tests use separate IPv4 loopback processes with prior knowledge of
Q-Block support, an unprotected App and deterministic test identifiers.
The driver advances the App clock in milliseconds. It records every
datagram at the application transport boundary and the independent socket.
The clock does not measure real latency. Neither run tests discovery,
protected cancellation, or an asynchronous executor.

## Rules and limits

[Section 4.3 of RFC 9177](https://www.rfc-editor.org/rfc/rfc9177.html#section-4.3)
requires a cancelling client without an overriding local policy to forget
the tracked tokens for that body. A subsequent 4.08 report elicits an
empty Reset. The server's deletion of a partial body on Reset is a
recommendation. The test applies that recommendation as a declared
recovery profile. A miss alone establishes no unconditional RFC violation.
[Section 4.4 of RFC 7252](https://www.rfc-editor.org/rfc/rfc7252.html#section-4.4)
requires the remote endpoint and Message ID to match. A reported change of
MID during retry is a separate control for the selected App behavior.

* **Client.** The external origin observes three distinct NON requests,
  with a 3,000-byte body. It simulates the omission of one block and
  returns a missing-block report using one of the two received tokens.
  All three token positions are exercised. With an active Call, the
  origin requires the exact missing fragment and a successful completion.
  With cancellation, require an explicit cancellation result followed by
  one empty Reset matching the report. Run both before and after starting
  the next upload. Require a new full transfer and its completion.
* **Server.** Hold two distinguishable partial 1,024-byte bodies on a
  single socket with different Request-Tags. Observe both 4.08 reports.
  Exercise no Reset, current Reset, different endpoint, different MID,
  a Reset queued at the overdue poll, and the old or latest report after
  replacement. The sibling must still commit exactly once. Use the omitted
  original fragment with a fresh token as a diagnostic for residual state.
  It must complete only in the retaining controls. An original fragment
  after cancellation is a probe, not a prescribed client operation.
  Verify exact handler bytes, the external GET count and one further
  complete transfer. The last transfer proves usable service after repair.
  It cannot establish the precise time memory was released.

For both roles run each case on each image twice in opposite orders, using a
fresh process per trial. A schedule that cannot reach a prerequisite stays
incomplete. A lost or copied record, a delivery mismatch, or a changed
stimulus cannot produce pass credit. Review positive controls and all
incomplete outcomes before attributing any profile miss. Keep separate
receipts for the exact source, build options, compiler, fixture and image
hashes. Never use the fixture with production credentials or addresses.

## Reproduction

Use the [replay environment](README.md) and two clean, compatible Coaptic
revisions. In each suite checkout, place the pinned product source at
`coaptic-benchmark-source` in the repository root. From that root build
the [fixture](../peers/coaptic-udp/examples/q1-cancel.rs) with the same
toolchain, profile and features for both images.

```sh
cargo build --manifest-path cross-library/Cargo.toml --locked -p coaptic-udp --example q1-cancel
```

Keep a private copy of each executable from the target's
`debug/examples` directory before switching sources. Confirm the library
and fixture were rebuilt for the selected source. Record their digests and
build logs. Stop if the lock or public API is incompatible. The driver
checks executable identity but cannot infer a source revision from it.

From `cross-library/benchmark`, give the driver a new private directory
outside the repository and both executable paths. Retain the printed finish
digest separately. Verification needs the original driver and both images.
Profile version 2 normalizes CRLF to LF only when hashing source text.
It checks the exact bytes of the images, plan, trials and finish record.
It also requires the App to log receipt before any response or write in
a step that delivers a datagram.

```sh
python -B q1_cancel.py NEW_DIRECTORY FIRST_IMAGE SECOND_IMAGE
python -B q1_cancel.py NEW_DIRECTORY FIRST_IMAGE SECOND_IMAGE --verify FINISH_SHA256
```

The process exits 3 for incomplete trials and 1 for a completed comparison
with profile failures. No native register grade changes automatically.

## Separate shared-token client profile

Add `--body-token` to both commands to run only the client controls with a
single token within each upload. The next upload must still use a different
token. All three block Message IDs must differ. Each omission is a distinct
schedule. The three reports exercise three missing block numbers, not three
distinct token identities. [RFC 9177 §6](https://www.rfc-editor.org/rfc/rfc9177.html#section-6)
describes general token use. This diagnostic makes no judgment about token
policy or protected exchanges. A shared-token result cannot close a
distinct-token trial.

## Early admission under slot pressure

Use `--slot-pressure` on both commands for a separate two-slot server
experiment. With both original gaps unresolved, try a third tagged upload
after the Reset stimulus and before repairing either body. Require a complete
third write only after the current, overdue or latest matching Reset.
Otherwise require an explicit, correlated capacity refusal (4.13, 4.29 or
5.03) on the third body's prefix. Check that the surviving upload repairs,
probe the original operation, then complete a fourth tagged upload. Verify
the independent counts before and after each operation. This demonstrates
available service at the observation point and does not identify a particular
internal allocation or establish a wall-clock deadline.
