# Tagged POST recovery

Use [q2_post.py](q2_post.py) to check whether a server can repair a
Q-Block2 response without dispatching the original write again. It uses a
[real loopback server](../peers/coaptic-udp/examples/q2-post.rs) with a
controlled clock and a transport that can refuse or stall a selected send.

## What the results mean

The scenario uses an unprotected NON POST with prior knowledge of Q-Block
support. [RFC 9177 Section 4.4](https://www.rfc-editor.org/rfc/rfc9177#section-4.4)
describes Q-Block2 selection and repair, including POST. See also
[RFC 9175 Section 3](https://www.rfc-editor.org/rfc/rfc9175#section-3) for Request-Tag.
These tests impose a specific single-dispatch service contract. Some probes
deliberately arrive before the usual NON repair delay. An exact 5.03 while
pending, the storage counts, the local failure behavior and the retry on
the original handle are requirements of this diagnostic. A failed check
alone does not establish an RFC violation.

Each attempt starts a new process. The first request carries the body
`change`. The handler returns a 35-byte representation in three blocks
of at most 16 bytes. A probe is a bodyless POST using the same ordered
query and tags. The server must invoke the write handler once. A GET from
a second socket checks the handler counter. A counter records dispatch
and says nothing about durable application effects.

| Response mode | Cases per build | What must happen |
| --- | ---: | --- |
| Immediate controls | 48 | A poll or async call completes the original response. |
| Immediate interruption | 96 | Refuse one of three sends or drop a pending send. Serve the requested repair or stay quiet in the no-probe control. |
| Deferred control | 8 | Complete the original handle with no probe. |
| Waiting for the result | 16 | Refuse both probes with 5.03 without a Q-Block2 payload or a second write. Complete the original handle. |
| Interrupted deferred send | 32 | After one or two delivered blocks, refuse the next send. Serve block zero to each probe and complete the original handle on retry. |

Immediate attempts request block zero after one injected millisecond,
request a list after 4,005 ms, or stay quiet. The list asks for the
unsent tail, or all blocks following a successful control. Deferred
attempts with probes use both the original and a fresh token in both
orders. Each probe is graded before the full retry. A successful retry
cannot erase an earlier failure.

All groups cover borrowed and static response constructors, a single tag
and a second route with repeated tags and ordered queries. The second pass
reverses the roster. The oracle compares the response code, token, message
ID reuse, selected block numbers, bytes and metadata. It checks the failed
send separately from delivered datagrams. Async cancellation requires a
pending send and its drop receipt. The last poll checks storage release.
Keep groups separate when comparing revisions. The clock, one deferred
slot and single retained response limit the claims to this service profile.
There is no timing, security, physical-device or client credit.

## Capture and replay

Build from a clean suite checkout with a compatible, clean Coaptic checkout
at `coaptic-benchmark-source`. Keep the executable and build record in
private storage. Record both source IDs and trees, the fixture, lockfile,
compiler, options, output and binary hashes. Verify the linked library
and example were rebuilt for the requested source. The driver binds the
receipt bytes to the plan. It cannot prove the receipt describes the build.

```sh
cargo build --locked --manifest-path cross-library/Cargo.toml -p coaptic-udp --example q2-post
```

In the [replay environment](README.md), run the following from
`cross-library/benchmark`. Use a new directory outside the checkout.
Keep the printed manifest digest independently. Keep all raw evidence,
worker identities and local build details private.

```sh
python -B -m unittest test_q2_post test_q2_fetch
python -B q2_post.py capture "$NEW_DIRECTORY" --image "$IMAGE" --receipt "$BUILD_RECORD"
python -B q2_post.py verify "$NEW_DIRECTORY" --image "$IMAGE" --receipt "$BUILD_RECORD" --seal "$SAVED_DIGEST"
```

Capture records observations only. Verification requires the original
source revision, binary, receipt and exact inventory. Each JSON result has
an index into the numbered trial files, a sample digest and a specification
in the order backing, mode, route, send action, probe order and repetition.
Errors include the injected millisecond. If no original handle is issued,
the fixture records the unavailable operation and the attempt fails.
Step intervals use the host monotonic clock only to check evidence order
and detect replayed observations. The verifier rejects repeated histories
even if socket assignments and the absolute clock origin change. A seal
does not authenticate the original collector. Keep build and collection
oversight independent.

Exit 0 means all 200 attempts passed. Exit 1 with a complete report
preserves service failures. Incomplete
capture, invalid evidence or missing prerequisites give no pass credit.
Replay existing FETCH and POST campaigns with their original suite sources.
