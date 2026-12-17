# Earlier state and token exchanges

Choose **State and tokens** in the [private comparison](EXISTING.md#inspect-the-combined-record).
Open the steps for one record to compare the response on the wire,
the client's result and the later readback. Use the record number
and zero-based operation index to join the three CSVs. Packet times
are offsets on a relay clock. They do not measure endpoint service.

The file hash uses SHA-256 after replacing CRLF with LF. For rows, traces,
client receipts and JSON sections use the [canonical encoding](scope_gate.py).
Hash the ASCII bytes from Python `json.dumps(value, sort_keys=True,
separators=(",", ":"), ensure_ascii=True, allow_nan=False)`. The section
is the top-level property of results.json named by the trial source,
or the entire parsed object for protected-1.json. Packet hashes use raw
datagram bytes. The method for one type of digest cannot verify another.

| Archive section | Client → server | Records | Index treatment |
|---|---|---:|---|
| aiocoap_state | Coaptic or libcoap → aiocoap | 2 | Earlier state and tokens |
| aiocoap_client_state | aiocoap → Coaptic or libcoap | 2 | Earlier state and tokens |
| protected-1 | Six directions between those three peers | 6 | Linked to historical S-OSCORE-INTEROP |
| process_tokens | Coaptic ↔ libcoap | 8 | Earlier state and tokens, unprotected GET |
| process_tokens | libcoap → Coaptic | 4 | One protected counter sequence |
| reverse_tokens | Coaptic → libcoap | 6 | A different protected sequence |

These Windows IPv4 UDP loopback results use the original collector
and executable identities. The C executable recurs across campaigns.
The aiocoap package version 0.4.16 is recorded without a per-run wheel digest.
The trace verifier shares aiocoap code with the Python endpoint.
The older Python server has an application update log. An unchanged
readback alone cannot rule out transient effects in the other fixtures.

The [state rule in RFC 8613 §8.2](https://www.rfc-editor.org/rfc/rfc8613.html#section-8.2)
requires processing to stop on failed decryption. An unprotected
4.00 is optional. Three Coaptic client attempts timed out despite that wire
response. The separate unprotected PUT received 4.01 by fixture policy.
See [EID 8229](https://www.rfc-editor.org/errata/eid8229) for the limit on
inferences about server liveness. [EID 8230](https://www.rfc-editor.org/errata/eid8230)
is held for document update. No context exhaustion or restart was tested.

The 64-byte token trial ended at an authenticated 4.00 to the discovery
GET. The outer OSCORE request code was POST. There was no application
POST. The next compact GET read 1. [RFC 8974 §2.2.2](https://www.rfc-editor.org/rfc/rfc8974.html#section-2.2.2)
distinguishes temporary and permanent refusal. That distinction needs
separate evidence. CORE_10 through CORE_12 cover related token and
response patterns without establishing extended-token support.

## Recheck the evidence

Use the [replay environment](README.md#replay-the-archived-evidence)
from this directory. The second command also needs local Git history.

```powershell
python -B -m unittest test_boundary_archive
python -B boundary_sources.py
```

The [reader](boundary_archive.py) reuses four offline verifiers and
the protected pair verifier. It checks five source sections, inherited
build receipts, capture roles, the chronological order within each
sequence, and 130 ordered wire traces. These comprise 96 new step
links, 30 traces already in the native state controls and four earlier
independent-profile traces. Different traces alone cannot establish
independence. Two changed-tag attempts have a byte-identical client
timeout receipt but different direction, packet and recovery evidence.

The Git check matches 17 supplied source digests. For the two early
Python campaigns it checks ten file references at the recorded runner
commits. These historical references cannot establish which files were
loaded from disk at execution. The current replay preserves the earlier
acquisition identities when it applies corrected verifiers.
