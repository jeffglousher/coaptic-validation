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

## Retained input and secondary review

The acquisition revision is `fbb7cf3ac0774fa660c15665bbe0ca5021c4debf`.
The retained finish digest is `f4214abfb76ad2b5d23d213b7b964033ead34c32b93ce9c17b1854c7b1762252`.
[Independent envelope replay](origin_view.py) examines response headers
and options across the same 120 scheduled inputs. Keep both adjudications
in the canonical record. Use the per-input JSON pointers in the CSV for
the original wire observation and the reviewed interpretation.

| Input | Reviewed result across two orders |
|---|---|
| Initial, final, normal NON, both elective requests and the valid Block2 offer | 60 passes |
| Critical CON | 4 passes, 4 failures, 2 partial |
| Critical NON | 2 passes, 6 failures, 2 partial |
| Empty NON | 2 passes, 8 partial |
| Empty ACK and Reset | 20 partial |
| Reserved Block2 size | 2 passes, 8 failures |

The initial value reader stopped at reserved SZX 7 in a coap-rs reply
and left the whole observation partial. A second reader compares
the response identity and code independently of the option value.
The matching 2.05 is a failure against the required 4.00. This changes
one outcome. The initial tally was 70 passes, 17 failures and 33 partial.
Of the remaining 32 partial outcomes, 24 had no observed reply, six
had unattributed traffic and two had a 4.02 carrying the challenged
critical option. No partial result earns an exclusion.

Additional sender observations have independent requirement identifiers.
Both libcoap 4.02 responses echoed 65001. Under the declared fixture
no extension defines this option on the response, so sending it violates
[RFC 7252 §5.4](https://www.rfc-editor.org/rfc/rfc7252.html#section-5.4).
The one coap-rs SZX 7 response also violates the sender rule in
[RFC 7959 §2.2](https://www.rfc-editor.org/rfc/rfc7959.html#section-2.2).
These three sender findings do not add trials. Both Coaptic 4.02
responses to a NON request with unknown critical option 65001 violated
the NON rejection rule. Direction, code and supported options matter.

### Reading the ten matching errors

The [bounded body reader](origin_problems.py) decodes the payload after
the options of a correlated error. The message verdict remains independent.
An option value containing 0xff is data. A partial Block2 reply stays
unassessed. Under [RFC 7252 §5.4.1](https://www.rfc-editor.org/rfc/rfc7252.html#section-5.4.1)
describing the option in a 4.02 body is recommended for the unknown critical
CON request. This does not mandate Content-Format 257.

| Server and stimulus | Matching error bodies over both orders | Scope |
|---|---|---|
| libcoap, critical CON | Two generic Bad Option strings without Content-Format | No option number in the body. The echoed option is a separate sender finding. |
| go-coap, critical CON | Two format 0 text bodies naming 65001 | Explicit text/plain. The absent-format rule is separate. |
| Coaptic, critical CON | Two format 257 maps | Both give response-code 130 and unprocessed option 65001. |
| Coaptic, critical NON | Two format 257 maps | Both give the same fields. Sending those responses still fails the NON rejection test. |
| Coaptic, reserved size | Two empty 4.00 bodies | No payload to decode. |

The check accepts a limited definite CBOR map with plain title, optional
numeric response-code and scalar or array unprocessed-option fields. It
checks [the generator code rule](https://www.rfc-editor.org/rfc/rfc9290.html#section-2)
and reports [the option numbers](https://www.rfc-editor.org/rfc/rfc9290.html#section-3.1.1).
An omitted code is distinct from a matching one. Duplicate keys, trailing
bytes and malformed text cannot produce a match. Other fields and
representations need review. There is no general CBOR, extension, privacy
or consumer verdict. Equal payload hashes are visible in origin.csv.
The [two older mixed Block1 checks](PROCESS.md) lack retained payloads.
