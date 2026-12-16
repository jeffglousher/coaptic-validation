# Replaying the Observe counter experiments

The subject is a native endpoint together with its counter application.
Go manages the observer list in application code. The Rust coap-rs server
uses an internal PUT for each change. The C watcher is a suite adapter linked
against the same libcoap archive. The Python subject includes both interpreter
and adapter identity. No score transfers to a codec, a transport backend or an
unmodified library in isolation.

## Read the results

In the [combined record](EXISTING.md#inspect-the-combined-record), select
Observe directions for the corrected relay or Observe client repeat for
the independent notification fixture. The server runs are separate. Inspect
the earlier fixture and relay for evidence of the two rule corrections. Each
slot has the policy in its campaign plan, the original grade, a reviewed grade,
and a pointer to the packet and callback events in matrix.json. Indices start
at zero. The identifier of a local port is meaningful only inside the trial.
The second server run retains a private log. Only its classification and
digest are in the comparison.

| Campaign | Setting | Trials | What changes |
|---|---|---:|---|
| servers-1 | Two registrations per endpoint | 5 | Explicit deregistration and Reset |
| servers-2 | Same settings | 5 | Retain stderr to investigate a Reset warning |
| clients-1 | Ordered and stale sequence | 10 | Initial narrow GET reader |
| clients-2 | Same settings | 10 | Permit Request-Tag and separate the readback challenge |
| pairs-1 | Every ordered cross-library direction | 20 | Initial relay |
| pairs-2 | Same settings | 20 | Permit ETag changes on cancellation and check ACK timing from request dispatch |

Each repeat retains the earlier rows. Use only like settings and cancellation
mechanisms together. The 12 directions without Coaptic are part of the 20.
Self pairs have no slot here. A complete counter lifecycle, successful final
read, cancellation marker and protocol verdict answer different questions.
A late callback can precede a matching FINAL line in the queue. Verify the
line order and process exit before reporting completion.

* RFC 7641 sections 3.4 to 3.6 govern freshness, token recognition and
  deregistration. Each stale trial challenges wraparound and reordering.
  The fixture checks what reached the application callback. Subsequent use
  of that data is unknown. Deregistration may change ETags. A 2.03 validation
  response needs a separate cached-representation test. This profile expects
  a full 2.05 with the current counter body.
* aiocoap cancels locally. Rejecting the first subsequent CON with Reset is
  a service objective. A NON can be ignored. For other clients the explicit
  cancellation request and server response are visible, with coap-rs reporting
  the end of callbacks. A server may treat a Reset to a NON as lost under
  section 4.5. Short observation windows cannot prove permanent removal.
* For separate responses check RFC 7252 sections 5.2.2 and 5.2.3 independently
  of the callback. Compare new server MIDs only for the same sender and peer.
  The relay paces the writer alone. It cannot settle the section 4.5.1
  transmission limit without RTT and NSTART evidence.
* See observe_readings.py for scoped interpretations and links to OBS scenarios.
  The counter is not a literal Plugtest. Keep Max-Age, state loss, liveness,
  observer capacity, repeated overload, blockwise and protected paths separate.

## Verify retained evidence

Use the private clean stage and role inputs from [ROLES.md](ROLES.md).
Run from this directory with the same interpreter and import paths.
`$obs` holds these seven folders. Reserve a new destination for every capture.
The following PowerShell commands verify the original images and all sidecars
without opening a network listener.

```powershell
$pin = & $py -B -c "import json,observe_evidence as e; print(json.dumps({e.FOLDERS.get(k,'watch-1'):v for k,v in e.LINKS.items()}))" | ConvertFrom-Json
& $py -B roles_watch_build.py $clean $roles "$obs/watch-1" --verify $pin.'watch-1'
& $py -B -c "import sys,observe_evidence as e; from pathlib import Path; data=e.load(*map(Path,sys.argv[1:]));print(e.fingerprint(data))" $clean $roles $obs
```

Pass `--observe $obs` with the other inputs to current_report.py. Compare
the canonical SHA-256 outside the evidence tree before offline replay. The
reader checks live source and image identities, retained hashes, the schedule,
independent nonces, event order, control messages, receipt timing, final
readback and the retained-sidecar census. Replay of the sanitized export
checks its own pin, the original campaign identifiers and packet verdicts.
It cannot recapture the network or rebuild missing private prerequisites.

## Acquisition history

These are the acquisition commands, in order, at their respective clean
suite commits. Use the complete revisions from the plans. Scripts for the
repeats require the original reviewed records and matching build receipts.
Fresh timing and nonce values produce new hashes. Do not relabel a new capture
as the original or edit one receipt to make the next stage accept it.

```powershell
# 23dd9a82 and 6684e2cd respectively
& $py -B roles_observe_server.py $clean $roles "$obs/servers-1"
& $py -B roles_observe_server.py $clean $roles "$obs/servers-2"
# d9c8a984
& $py -B roles_watch_build.py $clean $roles "$obs/watch-1" --cmake $cmake
# 9501c6a9 and f7a1928b
& $py -B roles_watch_run.py $clean $roles $obs "$obs/clients-1"
& $py -B roles_watch_repeat.py $clean $roles $obs "$obs/clients-2"
# 4b0d2e4b and 4454eb98
& $py -B roles_observe_pairs.py $clean $roles $obs "$obs/pairs-1"
& $py -B roles_observe_repeat.py $clean $roles $obs "$obs/pairs-2"
```

## Message ID and admission controls

These controls use the same five server builds. From a clean suite checkout
with the verified inputs above, choose new output folders. Save each printed
digest separately. To check a retained run, repeat its command with
`--verify SHA256` and its actual receipt digest.

```powershell
& $py -B roles_observe_mid.py $clean $roles "$obs/mids-1"
& $py -B roles_observe_capacity.py $clean $roles "$obs/capacity-1"
```

The first experiment uses a wire client on the same socket for registration
and both notifications. Keep the two directions of the MID space separate.
An ACK echo and a peer's fresh message may have equal numeric IDs. Under
RFC 7252 section 4.4, compare distinct CON or NON messages from one sender
to one endpoint within the exchange lifetime. The client acknowledges CONs
even after finding a collision so it can collect further evidence.

In the retained 30 slots, inspect coap-rs slots 03 and 26 at events 1 and
6, then slots 07 and 22 at events 1 and 11. These are the separate NON and
the changed CON with the same MID. Controls 11 and 18 use registration MID
64. The two changes there have distinct IDs. Event 2 records the independent
wait for an Empty ACK. Each slot uses fresh sockets and a fresh server. The
raw application and wire captures in the native pair trials remain separate.

The second experiment reuses both waves from observe_capacity.plan and the
original grade function. It verifies the full challenge and the representation
format before projecting into the older packet profile. Verify the receipt
time against the original two-second request deadline. For the quiet POST,
start another two seconds of observation from its confirmation. A late
notification still fails service. Explicit cancellation of a declined relation
is a no-op. If admission evidence is missing, keep the cancellation separate.
A missing advertised maximum leaves capacity partial even when all three
clients received notifications. The Go fixture owns its own limit. No equal
memory or performance conclusion follows from the number admitted.

See counter.csv for direction, profile, trial slot, identities and the JSON
pointer. These 35 new runs are independent of the earlier 70 trials.
