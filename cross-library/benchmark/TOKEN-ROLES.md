# Extended tokens on the verified role images

## Stateful UDP

Start with the [clean builds](ROLES.md). These host-only trials use the
same release checksum, package, Python interpreter and server commands.
The listener binds IPv4 loopback. The Coaptic and libcoap 32-byte
configurations use separate executables. Do not infer equal storage
or overwrite a default result. The Go and coap-rs boundary clients
identify dependencies through the builds. They have no version command.

The first six probes exercise 8, 9, 12, 13, 32 and 8 bytes on one socket.
Keep the historical reader result beside the individual observations.
Apply the existing Coaptic storage checks to the same six requests
as a separate configured contract. Those checks are not new trials.
Next send a discovery GET with If-None-Match and a 32-byte token,
then GET /test with 33, 268, 269, 32 and 8 bytes. The last two check
reuse. Every send starts a two-second reply interval followed by a
120 ms check for additional traffic. Four extras stop the check.
Do not treat silence as proof of missing support.

Under [RFC 8974 §2.2.2](https://www.rfc-editor.org/rfc/rfc8974.html#section-2.2.2),
a matched discovery response can demonstrate recognition even on error.
A 4.00 with an exact echo beyond the configured bound can meet a refusal
contract. Only 2.05 with the exact payload passes the GET service check.
A Reset alone cannot establish why a request was rejected. Report any
Reset after an extension echo on the same endpoint for investigation.
A separate CON or NON reply can precede or follow the Empty ACK.
The observer acknowledges a matching CON response and keeps the original
deadline for both arrivals. Preserve incomplete and ambiguous sequences.
The initial reader only consumes the first reply.

Ten client slots retain the independent per-attempt challenge and
typed-refusal controls. Go tries 8, 9, 12, 13, 32 and 8. coap-rs
tries 8, 9 and 8. Its adapter exposes only these lengths. aiocoap
selects its own token. An ordinary control cannot qualify extended
lengths. No client grade transfers to another implementation or to
a native pair. Separate-client processes do not test retained state.

Use an empty output under the private role stage. Keep all sidecars
and interrupted attempts, plus the separately recorded SHA-256.
Set `$previousTokens` to the earlier sealed token-service JSON.

```powershell
$lengths = Join-Path $roles 'lengths-1'
& $py -B roles_token_run.py $clean $roles $buildHash $previousTokens $lengths --preflight
& $py -B roles_token_run.py $clean $roles $buildHash $previousTokens $lengths
& $py -B roles_token_run.py $clean $roles $buildHash $previousTokens $lengths --verify $lengthHash
```

## Scope

A CoAP intermediary terminates one hop and establishes another.
An unmodified datagram relay does not test this. CSM limits, stateless
request handling, Observe aggregation, caching of support and protected
token reuse all require different evidence. See [the source readings](token_readings.py).

The first sealed run, revision 3962dc2, uses the checksum in
[the replay reader](roles_token_run.py). Replay also requires one
sweep within the default exchange lifetime. A separate CON or NON
response cannot reuse a server MID for another exchange. Do not
confuse echoed request MIDs with server allocations. All observed
responses in this run were ACKs or Resets. There was no separate
response coverage from these servers.

- Server 04, index 3, carries a 13-byte token in the request. The
  aiocoap response has nibble 13 and extension 0 but only twelve
  subsequent bytes. The independent full parser classifies a truncated
  token. The first reader called it unmatched.
- Client 01, coap-rs, sent the nine-byte request twice. Two correct
  challenge replies left the fixture. The client printed TIMEOUT and
  exited zero. No successful application receipt followed.
- Client indices 04 through 07 record typed local refusals by Go. No
  packet was observed. These are client results only.
- coap-rs at 12 bytes is an open adapter gap. Lengths 13 and 32 have
  distinct encoding prerequisites. One ordinary aiocoap receipt cannot
  establish its ability to select an extended token.
