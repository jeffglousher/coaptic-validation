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
- That first client adapter left 12 and 13 bytes open for coap-rs.
  The next fixture exercises both. Its 32-byte setting is still unavailable.
  The aiocoap adapter only selects automatic mode.

## Directed trials and the second coap-rs client

Keep the ordinary and extended builds distinct. Start from a clean checkout
with the original host stage and registered Cargo target described in
[ROLES.md](ROLES.md). Use an empty private directory for the new build.
The release build ran at 1f3e746. The first attempt with coap-rs alone
had different Windows features and a different library hash. It supplied
no trial evidence. Building both workspace targets restored the original
coap 0.29.0 and coap-lite 0.13.3 library hashes. The adapter only adds
12 and 13 to the accepted lengths. Its 32-byte input would exceed the
underlying setter's range.

```powershell
$matched = Join-Path $extensions 'matched'
$pairs = Join-Path $extensions 'pairs-1'
agent-resources run --id coaptic-core-reusable --directory "$PWD" -- $py -B rs_length_build.py $clean $matched --leased
& $py -B rs_length_build.py $clean $matched --verify $clientBuildHash
$inputs = @($clean,$roles,$buildHash,$extensions,$clientBuildHash,$previousTokens,$pairs)
& $py -B roles_token_directions.py @inputs --preflight
& $py -B roles_token_directions.py @inputs
& $py -B roles_token_directions.py @inputs --verify $directionHash
```

Use the printed, separately retained SHA-256 values. The sealed acquisition
at b089061 uses the hashes in [roles_token_evidence.py](roles_token_evidence.py).
A fresh run gets its own record and digest. It cannot replace the reviewed
campaign by copying a directory or changing a command-line hash.

Every slot starts new endpoint processes. The fixture and relay observe
loopback UDP for up to five seconds, then watch the sockets for 120 ms.
A clean completion needs a valid message, the exact application receipt
and successful process exit within three seconds. The watchdog can expire
before the native client's own deadline. The two-ACK fixture deliberately
reuses the MID while changing the final token byte and body. A missing
completion cannot establish acceptance of the first body. The single-ACK
fixture uses a nonce-bound reply for each valid request, including retries.
No response is fabricated on a native path.

## Reproduction index

Use the zero-based slot in the direction JSON, plus the token coverage
CSV to distinguish a trial from an actual GET received by the relay.

- Slots 010–014 and 045–049 separate the libcoap wrong-suffix and clean
  controls. Slots 050 and 055 both complete an ordinary GET. Their
  32-byte discovery responses differ, respectively a full echo in 4.00
  and an Empty Reset.
- Slots 026–029 and 031–034 show matching Resets followed by Coaptic
  client exit 101. A hash alone cannot identify the cause.
- In 075 and 076 the coap-rs client retries after a complete ACK and
  times out despite a second matching ACK. Both ordinary controls, 074
  and 078, complete. The same 9- and 12-byte behavior occurs against
  aiocoap and both wide servers.
- In 077, the intended 13-byte token starts with 01 where the zero
  extension byte belongs. The packet declares 14 token bytes. The
  remaining bytes do not form the intended URI path. Six native
  destinations receive no application request in their corresponding
  slots. No server fault follows from these client failures.

Protocol references include [RFC 7252 §5.3](https://www.rfc-editor.org/rfc/rfc7252.html#section-5.3),
[rejected EID 5284](https://www.rfc-editor.org/errata/eid5284) and
[the secure-client update](https://www.rfc-editor.org/rfc/rfc9175.html#section-4.2).
CORE_10 checks a nonempty token, CORE_11 a separate response and CORE_12
an empty token. None qualifies the extension or secure reuse.

## Separate diagnostic runs

These checks use the retained build and raw receipts above. Keep the
acquisition checkout clean and save every new receipt outside it. Use
the same registered target and toolchain for the two compilation steps.
The original pair campaign must verify first. The diagnostics have
separate schedules, budgets and hashes.

```powershell
$inputs = @($clean,$roles,$extensions,$previousTokens)
$reset = Join-Path $extensions 'reset-1'
$codec = Join-Path $extensions 'codec-1'
$arms = Join-Path $extensions 'adapter-2'
$check = Join-Path $extensions 'recheck-1'
& $py -B roles_reset.py @inputs $reset --preflight
& $py -B roles_reset.py @inputs $reset
& $py -B roles_reset.py @inputs $reset --verify $resetHash
& $py -B roles_codec.py @inputs $codec --preflight
agent-resources run --id coaptic-core-reusable --directory "$PWD" -- $py -B roles_codec.py @inputs $codec --leased
& $py -B roles_codec.py @inputs $codec --verify $codecHash
& $py -B roles_adapter_build.py $clean $roles $arms --preflight
agent-resources run --id coaptic-core-reusable --directory "$PWD" -- $py -B roles_adapter_build.py $clean $roles $arms --leased
& $py -B roles_adapter_build.py $clean $roles $arms --verify $armBuildHash
& $py -B roles_adapter_run.py @inputs $armBuildHash $check --preflight
& $py -B roles_adapter_run.py @inputs $armBuildHash $check
& $py -B roles_adapter_run.py @inputs $armBuildHash $check --verify $armRunHash
```

Stop on any unsuccessful command. Supply each separately recorded hash at
the verification step. These are the acquisition paths. For replay of
reviewed evidence, use only verification with the original named folders.
In particular, the matched run requires the original Reset history to
reject reused packet traces. A newly captured diagnostic cannot replace
that history. The release view uses the four pinned receipts in
[token_diagnostics.py](token_diagnostics.py) and checks the sanitized
join independently. The replay readers preserve the collector identities
at ddd9eba, 64994b8 and 592187a. Raw process streams stay private.

- The decoder consumes the bytes from every capture event in direction
  order, including injected replies, retries and malformed inputs. A
  forwarded copy adds no new input. The decoder matched four fields on
  100 ordinary occurrences, rejected 205 valid extended occurrences and
  rejected 16 malformed occurrences. The 321 occurrences contain 221
  distinct byte strings. This direct check of the pinned coap-lite
  library cannot establish what caused an endpoint timeout.
- The Reset control starts fresh clients at 16 settings and sends an
  Empty Reset for each valid test GET. A write cannot prove reception.
  The 13-byte coap-rs setting never reached a valid GET. At three other
  settings its GET repeated after the first Reset write. libcoap logged
  the matching message IDs and was stopped by the five-second observer.
  The Coaptic library returned a Reset error in five isolated controls.
  The validation adapter panicked on that error. A previous exit 101
  without a retained diagnostic cannot establish the same cause.
- The two adapters differ only in handling a returned error. The first
  paired build could not locate the host macro. It supplied no trial
  results. The matched build used the pinned host macro and the same
  Coaptic rlib in both arms. Order alternated over 40 settings. Each
  adapter passed 11 of 25 native service trials and all ten programmed
  ACK controls. The remaining 14 native trials were partial. Five
  additional Reset settings per arm were diagnostic only. The revision
  reported ERROR Reset and exited 4 on those five and on eight native
  trials. No additional GET completed. No library change was made.

Use [RFC 7252 §4.2](https://www.rfc-editor.org/rfc/rfc7252.html#section-4.2)
and [§4.4](https://www.rfc-editor.org/rfc/rfc7252.html#section-4.4)
to distinguish retransmission cancellation and Reset processing from
application success. P-RESET is a diagnostic label outside the frozen
common roster. Neither decoder nor Reset checks fill endpoint cells.
