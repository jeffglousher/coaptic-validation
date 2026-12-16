# Native Q-Block and OSCORE checks

These Windows IPv4 loopback observations supplement the common five-library
schedule. They leave its open cells unchanged. Never compare the debug Rust
fixture with the optimized C peer for timing. The OSCORE package tests,
endpoint exchanges and relay observations have different oracles.

## Reproducing the discovery failure

Use the unmodified libcoap 4.3.5 source at
`851533c3cf63d16984d370ce39d586ecb3694971` with Q-Block enabled and the
[process fixture](../../tools/interop/README.md). The archived C image used
MSVC Release and Mbed TLS 3.6.7. The Rust image used Rust 1.99.0 dev and
Coaptic `1efed8b86be1bf9380de3fc3862292826501db95`. The Rust fixture source
is validation `893cde4e460d78a56877b32be5e095f3bea44602`. A different image
requires a new cohort. Do not replace a digest in an old record.

1. Start a fresh server. Use one UDP socket for three CON GETs to
   `/.well-known/core`. The first request is the C client's discovery probe
   from schedule 07. Send Q-Block2 NUM 0 with M clear and SZX 0, then NUM 1
   with the same settings. Use a new MID and token each time.
2. Send a third GET without Q-Block2. Compare each of the first two
   response payloads with the corresponding 16 bytes of the ordinary
   response from that same server. The exact requests are in
   [q_probe.py](q_probe.py).
3. Check each fragment for a common ETag under
   [RFC 9177 §4.4](https://www.rfc-editor.org/rfc/rfc9177.html#section-4.4)
   and the exact, unchanged Size2 under
   [§4.6](https://www.rfc-editor.org/rfc/rfc9177.html#section-4.6).
   Accept a matching piggybacked ACK or Empty ACK followed by NON in this
   profile. A different legal exchange needs separate review.

Both servers returned 229-byte directories. Their contents differ. In
each of three fresh processes per server, both fragments matched that
server's full response. The libcoap fixture omitted both options on every
fragment. Coaptic supplied both. Fixed requests gave byte-identical C
responses across distinct socket pairs and timelines. This isolates the
observed failure to this fixture and resource. It does not assign a cause
within the C stack. The successful `/large` transfer in the same original
trial retains its own grade.

## Schedule and interpretation

The 19 [native trials](q_live.py) use a separate server per attempt.
Four short NON uploads drew a missing-block sequence or Continue. In
each case the incomplete body left the handler untouched. After delivery,
the POST returned 4.00 for the deliberately short body. The GET returned
2.05 with `0:1`, meaning no accepted write and one call. The report format
uses [RFC 9177 §5](https://www.rfc-editor.org/rfc/rfc9177.html#section-5)
and [§12.3](https://www.rfc-editor.org/rfc/rfc9177.html#section-12.3).

Thirteen downloads returned exactly 2,000 bytes. Two permanent losses
forwarded 1,744 representation bytes apiece. Their forwarded 2.05 datagrams
totaled 1,912 and 1,919 CoAP bytes respectively, excluding IP and UDP.
Neither transaction delivered a complete application body. Six transactions
reused a token across different GETs. Report the resulting ambiguity,
distinct from an identical CON retransmission. The five observed delays
to the first selective retry cannot establish an endpoint timer policy or
exponential backoff. The C client lacks explicit NON selection. The C
self-pair remains open for separate loss and reordering coverage.

For new process campaigns use
[qualify.py](../../tools/interop/qualify.py). Preserve the two historical
mixed-mode uploads and earlier window grades as observations only. The
[uniform refusal check](q_refusal.py) replays 17 first replies from 12
earlier server observations. It gives any matching 4.02 the same
refusal classification. Five diagnostics named the option. Two echoed
option 31 without Size2 on a diagnostic. None earns transfer credit.
The historical verdict, handler effects and control results stay visible.

## Replaying the native records

Use Python with the suite dependencies and make `tools/interop` available
on the module path. Run in `cross-library/benchmark`. The private inputs
retain the earlier Go 3.9.2 build receipts and the stock C executable in
its declared build location. Use absent output directories.

```sh
python -B q_live.py PLGD_STAGE PRIVATE/q-1
python -B q_probe.py PLGD_STAGE PRIVATE/probe-1
```

These commands reproduce the schedules with new timestamps and process
identities. The original collectors ran at validation `275f140` and
`f0cfa65` respectively. The second collector is bound by its clean revision
and frozen policy. Its source map lists the imported runner and helpers.
The native peer images, Rust receipt, build log and suite cleanliness are
checked before and after acquisition. Use `--native PRIVATE` alongside the
other reviewed inputs for `current_report.py` to replay the sealed runs.
The report rejects an extra or missing sidecar, a changed source seal,
a mismatched projection and copied trace receipts. A new acquisition
requires independent review before admission.

Of 136 native observations, five inspect parent setup traffic. They add
no new executions. The 106 older observations cover 60 Go 3.9.2 wire
trials across five runs, eight package cases run twice, 24 ACK controls
and six 64-byte-block transfers. Preserve the original Coaptic server
exit with unknown upload effect and the missing ACK on the Go to libcoap
protected GET. The later controls cannot explain that loss. No result
carries over to Go 3.6.0, another Coaptic revision or a different topology.

Use `native.csv` to find the canonical row and the corresponding source
event. Packet times are relative to the first relay event or direct
send of each operation. Protected observations retain packet lengths,
relative times and fingerprints without payload bytes or logs. Source
hashes cover decompressed JSON for gzip files and LF-normalized JSON
for the older plain files. New trials distinguish the plan, record and
individual receipt. See [the independent reader](native_receipts.py).
