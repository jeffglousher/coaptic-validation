# Origin-server UDP controls

Use [the frozen rules](origin_oracle.py) and [capture and replay driver](origin_capture.py).
Each endpoint is its native stack with the same [clean host adapter](FRESH-HOST.md)
used by the common workload. All five share the test schedule, interpretation
and control requirements. Each pass starts a fresh origin on IPv4 loopback,
with one reference socket and one second of observation after each send.
The second pass reverses both actor order and the ten interior inputs. One
ordinary GET opens each pass and another closes it. Never retry a missing
reply or infer receipt from a different message.

| Stimulus | Scope and disposition |
|---|---|
| GET /test, CON or NON | Require 2.05 and the selected 13-byte body. Accept a CON reply to a NON and either ordering of an Empty ACK and separate response to a CON. |
| Unsupported elective 65000 | Compare the same GET with this option added. |
| Unsupported critical 65001 | A CON requires 4.02. A NON must be rejected. Grade a sole matching Empty Reset as positive wire evidence and leave silence inconclusive. |
| Empty NON | Exercise the same rejection behavior, without a request. |
| Empty ACK or Reset | A correlated ACK or Reset is a failure. Absence of a reply leaves receipt open. |
| Block2 NUM 0, M clear | Offer SZX 2. Accept a legal smaller block with the exact first bytes, M set and matching length. Block2 support is a prerequisite for attributing an SZX 7 result. |
| Block2 SZX 7 | On unprotected UDP require 4.00 for the reserved value. Reliable transports and BERT are outside this experiment. |

These options are [experimental numbers](https://www.iana.org/assignments/core-parameters/#option-numbers)
with no assigned behavior in this fixture. Apply the [non-proxy rules](https://www.rfc-editor.org/rfc/rfc7252.html#section-5.4.1),
[message handling rules](https://www.rfc-editor.org/rfc/rfc7252.html#section-4.2)
and [Block2 negotiation rules](https://www.rfc-editor.org/rfc/rfc7959.html#section-2.4)
separately. A successful critical CON trial concerns the 4.02 reply and
basic framing. Report diagnostic content separately. A fragment cannot
prove a complete text encoding. Non-printing or non-ASCII diagnostics
need [Net-Unicode review](https://www.rfc-editor.org/rfc/rfc5198.html#section-2).
Even a printable message can fail to describe the option.

Responses are checked against the sending tuple, message type, message
ID where echoed, token and expected result. Server IDs are directional.
Check fresh server-generated messages for reuse within the default
exchange lifetime. No internal-handler, client or long-term recovery
claim follows. This fixture complements the separate Location response
tests and Q-Block trials. It cannot replace either one.

## Reproduction

Use a clean suite checkout with the private clean host stage, the documented
[host environment](EXISTING.md) and a new local output directory. Keep
the planned inputs and unfinished files even if collection fails.
Use the independently retained finish digest when verifying.

```powershell
& $py -B origin_capture.py $folder --stage $stage --preflight
& $py -B origin_capture.py $folder --stage $stage
& $py -B origin_capture.py $folder --verify $digest
```

The 120 scheduled cases use ten fresh processes. The raw evidence
budget is 2 MiB. Each response is bounded to 2,048 bytes, with at most
four arrivals per input. Stop on a capture overflow or unattributed
inter-case traffic. Preserve all observations. Each verdict is replayed
from the exact request and datagrams. A verified file is evidence integrity
only. Consult the per-case results for the outcome.
