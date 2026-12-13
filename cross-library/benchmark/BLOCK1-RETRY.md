# PUT acknowledgement loss and application effects

Run the five pinned unprotected upload-1 servers on Windows IPv4 loopback
with one outstanding CON per socket. The original adapters check the
complete offset pattern before incrementing an application counter. Each
trial gets a fresh server. The reference sender uses one socket and a
separate observer reads the counter on another.

[RFC 7252 sections 4.2 and 4.5](https://www.rfc-editor.org/rfc/rfc7252.html#section-4.5)
describe retransmission and duplication. Relaxations apply to idempotent
requests such as PUT. [Section 5.2](https://www.rfc-editor.org/rfc/rfc7252.html#section-5.2)
allows separate responses. This service requires replay of the exact
piggybacked 2.04 stored ACK and one invocation per complete operation.
A different valid CoAP response can therefore fail this service.
The counter measures handler calls on accepted bodies. Repeated calls
alone cannot establish corruption or a change in the final representation.

## Frozen comparison

* For each implementation, run an ordinary 1,024-byte PUT and then
  sixteen 64-byte Block1 PUT fragments. Both carry the same body.
  Record the final ACK and discard it at the reference receiver.
  Repeat the entire ordinary request or just the final fragment with
  identical bytes from the same port after 2.4 s. Allow 200 ms of
  scheduling slack. This is a fixed server stimulus within the default
  retransmission interval. No random client backoff inference follows.
* Use the independent GET before and after the retry. Repeat both arms
  without the intervening GET. Its absence tests whether observing the
  effect could alter retained state. Only the cumulative number of
  effects at the retry boundary is then observed.
* Read again after a fresh complete upload with a new Request-Tag, MIDs
  and tokens. Report whether the new transfer added one effect separately
  even if the first transfer added two. The same body cannot detect stale
  data from a prior write. Count each fresh PUT with its own identity.
* For [Block1](https://www.rfc-editor.org/rfc/rfc7959.html#section-2.5),
  check the prefix count before the last fragment of each transfer.
  Retain the M bit in every 2.31 Continue as a separate observation. The
  [original atomic control](upload_matrix.py) retains its own verdict.
* Check ownership per send and after the final exchange. Require a
  queue check immediately before sending, at most 5 ms to send, 2 s for
  each response, 2 s without follow-up after the retry and 50 ms after
  each final PUT and last probe. More traffic invalidates this profile.
  The setup budget is 5 s and the whole trial budget is 25 s. A local
  queue check cannot establish precise network arrival order. A timeout
  before the selected retry is incomplete. Preserve its phase and partial
  progress. No crash recovery, security or performance claim.

## Local reproduction

Use the retained [upload-1](evidence/windows-20261211/extended/upload-1.json)
server executables and environment. The Rust binaries are under upload-rust/final,
the C and Go binaries under upload-native. The immutable Python adapter runs
in the verified environment. The release pins the earlier server revisions.
Build changes require fresh input records and review.

```text
python -B -m unittest test_block1_retry
python -B block1_retry.py PRIVATE_STAGE NEW_PRIVATE_RECORD.json
```

Each campaign has 20 fresh servers and at most 512 KiB of retained
evidence. The release procedure replays all wire checks, counters, timings
and identities without a live server. Diagnostic pilots remain separate.
