# Clean host role fixtures

Start with the [retained clean host inputs](FRESH-HOST.md). The adapters
for Block1, concurrent tags, limits, discovery, Observe, extended tokens
and sustained work already exist in that checkout. Use the actual source
tree and verified candidate, lockfile, headers and common library. Leave
the input checkout unchanged. Use one new private sibling directory
for the combined build and separate output directories for observations.

[The builder](roles_build.py) uses a single Cargo invocation for 16 examples.
A reused library must match the clean evidence by package and bytes. The
examples must rebuild. Recheck the registry contents for coap and coap-lite.
The eight Go commands use the pinned offline module cache. Seven use Go
VCS metadata. The single-file discovery adapter uses the exact Git blob
and checked module graph. Eight C adapters link the verified static
unprotected libcoap archive and generated headers. This shared build step
creates no independent library or endpoint result. The Python adapters
use the clean aiocoap package and verified interpreter.

Use the [host environment](EXISTING.md) with a new private `$roles` path.
Set `$clean` to the original clean stage. Retain each printed digest
separately and check the build before starting trials.

```powershell
& $py -B roles_build.py $clean $roles --preflight
if ($LASTEXITCODE) { throw "source check" }
agent-resources run --id coaptic-core-reusable --directory "$PWD" -- $py -B roles_build.py $clean $roles --leased $go $cmake
if ($LASTEXITCODE) { throw "role build" }
& $py -B roles_build.py $clean $roles --verify $buildHash
```

The release has role-build digest
`c7ac3e8b7fc1c69f9eab523d4d4c608a6c79656949844af7a87095fd1c1c762d`.
An independently rebuilt set must use its own receipt. Timing or
functional evidence never carries across images by version alone.

## Atomic PUT and isolation

[The role driver](roles_upload.py) repeats the existing [upload matrix](upload_matrix.py)
and [tag isolation](upload_campaign.py) requirements without changing
body bytes, size, method, identity, timing, capacity or success criteria.
Each of five clients sends to the reference receiver. The reference
client exercises all five servers. Run all 20 directed pairs including
the 12 that exclude Coaptic. For each of the five servers, check both
stable and rotating tokens on mismatched-tag attempts. This yields
40 scheduled observations. Treat all 40 separately from the original
campaign. The fresh client and server controls do not grade their peer.

The atomic fixture selects a 1,024-byte PUT, 64-byte blocks, one final
effect, intermediate Continue replies and a final 2.04. A server can
legitimately implement another application profile. Distinguish the
selected contract from a general obligation. The counter must be read
before the transfer, before the final block and after completion. Keep
atomic signaling diagnostics separate from cross-tag assembly.
Isolation controls do not test a native client's concurrent sends.

```powershell
& $py -B roles_upload.py $clean $roles $buildHash $uploadFolder --preflight
& $py -B roles_upload.py $clean $roles $buildHash $uploadFolder
& $py -B roles_upload.py $clean $roles $buildHash $uploadFolder --verify $uploadHash
```

All sends are bound to the local host. Retain the per-trial datagrams,
counter checks and application receipts. Use a fresh folder for an
independent reproduction. Leave interrupted attempts intact. Passing
replay checks the input against the retained hash and reproduces
the individual grades. It does not certify the peers.

## Post-completion and concurrent clients

The atomic runs above stop at the final transaction checks. They do
not measure quiet time after the client returns. The terminal campaign
repeats all 30 directions. It watches every active fixture socket together
for 120 ms, including packets already queued. At four extras it stops
and fails that trial. The time observed by the stdout reader can lag
the producer. A successful result observed before the final reply write
cannot establish completion. A silent client gets no success credit.

The six client slots use two rounds with A pending under an Empty ACK
and B proceeding on the same socket. A separate CON Continue resumes A.
Replay checks the ordered requests, tokens, Request-Tags, MIDs, bodies,
responses and final digest callbacks. Keep Go's defaults separate from
the two-request setting. Coaptic adds two refusal controls per round
and reports occupancy. These profiles do not establish equal capacity.

Set `$previous` to the independently retained earlier atomic upload
directory. The reviewed campaign also requires the separately sealed
clean `upload-1` under `$roles`. Compare clocks against both and the
committed upload and tagged-client controls. Deterministic wire bytes
can repeat. Copied intervals require investigation. These checks are
not authentication. Keep each interrupted file with the campaign.

```powershell
$terminal = Join-Path $roles 'terminal-1'
& $py -B roles_campaign.py $clean $roles $buildHash $terminal --previous $previous --preflight
& $py -B roles_campaign.py $clean $roles $buildHash $terminal --previous $previous
& $py -B roles_campaign.py $clean $roles $buildHash $terminal --previous $previous --verify $terminalHash
```

The first clean run used d2ab6fb. The terminal repeat used a64a69f.
Use the release digests in [the role reader](roles_view.py). Replay
compares socket, callback and counter ordering before aliasing local
ports in the report. The prior capture remains a separate profile.

### Reproduction points

- PUT slots 07, 12, 16, 20 and 29 exercise coap-rs as server. Check all
  15 Continue replies and the counter sequence independently.
- Slot 23 uses a coap-rs client and libcoap server. Inspect the final
  response, client exit and count. The absent final Block1 option alone
  is insufficient to establish the reason for the client failure.
- In the two coap-rs server tag variants inspect events 16 through 19.
  Counts advance after B. For libcoap the counts remain consistent with
  isolation, but only the Empty ACK is observed for B by the deadline.
- In the two-request Go client trace inspect the response to the
  separate CON Continue. The ACK has code 0.03 and carries A's next
  fragment. The default limit run stopped before B arrived and does
  not demonstrate this behavior.

All four groups concern specific host adapters and builds. A future
fix needs a new run of the affected controls and directions.
