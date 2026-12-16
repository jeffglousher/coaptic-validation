# Verified Location correction on five POST clients

All five configured client adapters **failed all 12 EID 4949 probes each**.
For each trial, a native client made a fresh CON POST to /create.
The independent server sent an Empty ACK followed by a separate
confirmable 2.01 with the original token, a distinct MID and 16 random
payload bytes. Every client acknowledged and returned those exact bytes
for all 12 responses it should have rejected.

[Verified erratum 4949](https://www.rfc-editor.org/rfc/inline-errata/rfc7252.html)
corrects [RFC 7252 §5.10.7](https://www.rfc-editor.org/rfc/rfc7252.html#section-5.10.7).
If an unsupported reserved option accompanies Location-Path or Location-Query,
the client must reject the response. For this confirmable response,
[§4.2](https://www.rfc-editor.org/rfc/rfc7252.html#section-4.2) calls for a
matching Empty Reset. The [option registry](https://www.iana.org/assignments/core-parameters)
still reserves 128, 132, 136 and 140. None of the tested profiles
assigns semantics to them. The fixture supplies each as an empty option.
An adapter returning opaque options does not establish extension support.

| Client | Valid controls | EID 4949 | Unrecognized critical 65001 |
| --- | --- | --- | --- |
| Coaptic 80d08de | 9 pass | 12 fail | Reset · pass |
| libcoap 4.3.5 | 9 pass | 12 fail | Reset · pass |
| plgd/go-coap 3.6.0 | 9 pass | 12 fail | ACK and delivery · fail |
| coap-rs 0.29.0 | 9 pass | 12 fail | ACK and delivery · fail |
| aiocoap 0.4.16 | 9 pass | 12 fail | ACK and delivery · fail |

Each client receives the four baseline shapes (neither option, path,
query, both), each reserved option alone, an experimental elective option
with both Location options, and a separate unrecognized critical
option with both. The [critical option rule](https://www.rfc-editor.org/rfc/rfc7252.html#section-5.4.1)
is independent of the Location correction. The two Reset cases returned
no challenge. The adapters do not distinguish every timeout from an
application error. The suite draws no causal conclusion from NO_RESULT.

CORE_18 and CORE_19 in the [CoAP#4 source](../../tests/plugtest/td-coap4/base.yml)
exercise ordinary multi-segment locations on other resources. Their original
outcomes remain separate. This first campaign has no piggybacked or NON response,
server grade or inference about another library version.

## Reproduce

Use the [clean host setup](FRESH-HOST.md) and the separately verified
five-build stage. Set $loc to a new sibling or child private directory.
Keep the original inputs and use a clean committed suite. The new
adapters use public POST interfaces. No adapter rejects options,
constructs a Reset or sends an ACK on behalf of a client.

```powershell
& $py -B location_build.py $stage $loc
if ($LASTEXITCODE) { throw "source check" }
agent-resources run --id coaptic-core-reusable --directory "$PWD" -- $py -B location_build.py $stage $loc --leased $go $cmake
if ($LASTEXITCODE) { throw "build" }
& $py -B location_campaign.py $stage $loc $buildHash
& $py -B location_replay.py $stage $loc $buildHash $captureHash
```

Use the separately printed build and record hashes in the last two
commands. The campaign seals the policy before starting. Each of 110
slots is attempted once. Exit 1 after a complete receipt retains all
failures. A missing control prevents a passing rejection result.
An incomplete run must remain separate. The reader replays the options,
token, MID, wire disposition, application challenge and all individual
receipts. The report imports only the reviewed pair of hashes.

For the library workstream, inspect trials/038.json for the first Coaptic
path and option 128 result. Compare the Location-Path baseline at slot 9
and the separate critical-option control at slot 25. The other clients'
first path probes occupy slots 35 through 37 and 39. All numbers are
zero-based. The suite retained the build at ee63004 and the acquisition
driver at 8ece03a. The combined report adds `--location DIRECTORY` to
both original report commands. Its Location section links every verdict
to the sanitized datagrams and exact application receipt.

## ACK and NON follow-up

The same five builds also received a single 2.01 in a piggybacked ACK
and a separate NON after an Empty ACK. Each form used the same 22 shapes
per client with tokens chosen by the stack and independent 16-byte
challenges. [RFC 7252 §5.2.3](https://www.rfc-editor.org/rfc/rfc7252.html#section-5.2.3)
requires handling a NON response to a CON request. Rejection of an ACK
requires silence under [§4.2](https://www.rfc-editor.org/rfc/rfc7252.html#section-4.2).
[Section 4.3](https://www.rfc-editor.org/rfc/rfc7252.html#section-4.3) permits
a matching Empty Reset for a rejected NON. A returned challenge proves
delivery even if no reply went onto the wire. Silence without delivery
cannot distinguish rejection from a timeout or local error.

Each form had 45 passing valid controls and **60 delivered reserved-option
failures**. All five clients failed all 12 combinations in both forms.
The following separate results concern only unrecognized critical 65001.

| Client | Piggybacked ACK | Separate NON |
| --- | --- | --- |
| Coaptic | Partial, silent | Partial, silent |
| libcoap | Partial, silent | Pass, Empty Reset |
| plgd/go-coap | Fail, delivered | Fail, delivered |
| coap-rs | Fail, delivered | Fail, delivered |
| aiocoap | Fail, delivered | Fail, delivered |

Run from a clean checkout after preparing the same Location build. The
combined reader expects forms-1 under the Location directory. Never reuse
an existing output directory. The driver saves the policy before the
first request. Keep its printed hash separately and supply that value
as $formsHash. Exit 1 after the full receipt keeps failures and partials.

```powershell
$forms = Join-Path $loc forms-1
& $py -B location_forms.py $stage $loc $buildHash $forms
& $py -B forms_replay.py $stage $loc $buildHash $forms $formsHash
```

The retained driver is db919cc. For Coaptic, compare option 128 with
Location-Path in slots 76 (ACK) and 77 (NON) against controls 19 and 18
respectively. Slots 51 and 50 are the unrelated critical-option tests.
The two new forms have 220 observations. The separate CON campaign has
110. No challenge repeats across the 330 observations. The correction
alone has 180 failures, including 36 on Coaptic. This fixture establishes
client behavior for the specified responses. It gives no server, timing,
link, implementation cause or general protocol verdict.
