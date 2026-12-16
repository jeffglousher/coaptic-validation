# Echo client probes

## What is measured

[RFC 9175 §2.3](https://www.rfc-editor.org/rfc/rfc9175.html#section-2.3)
prefers a retry on 4.01 with Echo. The client may choose a different
request or discard a value. A returned 4.01 proves application delivery
of that response if the receipt matches. It does not prove the client read,
stored or understood the option. [Reported EID 9031](https://www.rfc-editor.org/errata/eid9031)
is separate from the explicit §2.3 permission to send an Echo with success.

The five [POST adapters](LOCATION.md) ran unchanged. Each POST targeted
/create over unprotected IPv4 UDP on Windows loopback. Each new client
used one ephemeral reference socket, with piggybacked responses and a
fresh random payload per response. A receipt must reproduce the code and
payload. The suite checks the complete wire exchange without relying on
the endpoint encoder. No resource was created. Random values here are
reachability stimuli. This experiment gives no grade for issuer policy,
protected freshness, address authentication or client isolation.

For each client, each of two rotations exercised bare 2.01, bare 4.01,
2.01 with Echo, challenges of 8, 12, 13 and 40 bytes and a conditional
second challenge. The suite records every randomly drawn value, including
ones it never sent. Only sent challenges count. Values longer than eight
bytes contain a binary zero and 0xff. The 12 and 13 byte cases cross the
option-length encoding boundary. A successful response with Echo checks
application delivery only. A new application request on the same context
is still required to test preemptive reuse.

## Five-client result

The [original schedule](echo_campaign.py) ran all 80 slots. Each client
passed all six delivery controls and returned ten matching 4.01 responses
without an automatic retry. All 50 challenged trials are partial. None
reached a second challenge. These public API paths include their adapter
settings. They cannot establish the absence of library support.

## One setting, two modes

The stock libcoap 4.3.5 archive contains a separate path through
[response processing](https://github.com/obgm/libcoap/blob/851533c3cf63d16984d370ce39d586ecb3694971/src/coap_net.c#L3734)
and [challenge handling](https://github.com/obgm/libcoap/blob/851533c3cf63d16984d370ce39d586ecb3694971/src/coap_block.c#L3226).
The [paired experiment](echo_modes.py) links the original archive once.
The same executable either leaves context defaults in place or enables
COAP_BLOCK_USE_LIBCOAP. The order alternates within each case and reverses
between rounds. A retry has to carry the exact Echo, use a new MID and
reach the original endpoint. The existing callback checks the original
token. A changed on-wire token alone does not prove callback delivery.

The pilot attempted 32 slots. Its reference ignored all 16 managed
requests because the new configuration also inserted a valid Request-Tag.
The same tagged packet arrived twice in each affected slot. The original
four apparent control failures and 12 dependent blocks count as 16
fixture blocks. No challenge was sent on those paths. Preserve the
original dispositions and keep the default arm separate.

The [corrected reference](echo_tagged.py) accepts an optional Request-Tag
of 0–8 bytes on every request in either mode. This fixture allows one tag.
It cannot determine tag reuse correctness across body transfers. The
same executable ran the entire 32-slot schedule again.

| Corrected run | Default | Managed |
|---|---|---|
| Delivery controls | 6 of 6 exact | 6 of 6 exact |
| Single challenges | 8 returned to application | 8 exact retries and final receipts |
| First challenge of two | 2 returned to application | 2 exact retries |
| Second challenge | Neither issued | 2 requests with duplicate Echo |

### Reproduce the double Echo finding

In mode-2 slots 014 and 031 the first 4.01 supplied eight opaque bytes.
The first retry carried those bytes once. The next 4.01 supplied 40
different bytes. In both cases the next POST used a new MID and two
instances of option 252 in order, the original eight bytes followed by
the replacement 40. It retained one unchanged four-byte Request-Tag.
The sender repeated this packet byte for byte once per trial. Count one
malformed request per trial. The reference withheld its final reply so
the subsequent lack of an application receipt adds no second fault.

[Echo is non-repeatable](https://www.rfc-editor.org/rfc/rfc9175.html#section-2.2.1).
The [sender rule](https://www.rfc-editor.org/rfc/rfc7252.html#section-5.4.5)
forbids the duplicate. A receiver treats the excess occurrence as
unrecognized. Its actual handling is outside this test. The rule applies
even though the initial decision to retry is discretionary. This result
belongs to the specific managed libcoap configuration and revision.
No grade transfers to another version or application mode.

## Standalone stock reproduction

The [stock-only runner](echo_stock.py) needs a clean suite checkout, a
local Git source containing libcoap commit
`851533c3cf63d16984d370ce39d586ecb3694971`, Python 3.14, VS 2022
Build Tools with MSVC 19.44.35228.0 x64 and CMake with executable SHA-256
`ab8247ca4554871e5d75c0ee118ee8663727bd6fdf37ad76b17e9cc8d5f286a8`.
No Coaptic checkout, private capture or network access is needed.
Choose a new private folder outside both source trees. Keep the local
Git source available while the clone borrows its objects.

```powershell
& $py -B echo_stock.py $fresh --collect $stock $cmake
& $py -B echo_stock.py $fresh --verify $printedRecordHash
```

The runner compiles a fresh static archive and client, then runs the
32 corrected cases under the original two-mode schedule. Each mode has
six delivery controls. The default arm must return all ten challenges.
Managed mode must complete eight single challenges and issue the duplicate
on both second challenges. An exact reproduction prints
`FAILURE REPRODUCED` and exits 1. An inconclusive or different pattern
exits 3. An exception is an infrastructure or verification error.
Check the printed disposition as well as the exit code. Retain the record
hash separately. Incomplete results, missing controls and packets recorded
after process exit cannot confirm the finding. The static build and
observed receipts establish local consistency. They do not authenticate
a collector that controls all source files and hashes.

### Clean build outcome

At suite dcf1016 the stock-only run rebuilt all 31 static library source
files. The executable and library digests both differed from the initial
paired build. The switched client source digest matched. The original
32 outcomes reproduced, including the two second-challenge failures.
These are two observations of the same behavior on each build. The
builds share a source revision, adapter, host and reference.

The reader also checks a signature of this specific configuration. The
managed context inserts a minimal uint32 Request-Tag on the empty POST.
The default context sends none. A missing, changed or incorrectly encoded
tag in this stock reproduction leaves its mode attribution inconclusive.
The reference accepts zero through eight bytes in both modes. Other
implementations may use different tag encodings. The mode check is a
retrospective safeguard against mixed-up cohorts, with no change to the
observed grades. It is independent of the sender's Echo obligations.

## Original private captures

Use the reviewed [clean host stage](FRESH-HOST.md) with the original
[POST builds](LOCATION.md#reproduce) in its location-1 child. The commands
below run in cross-library/benchmark. Choose a fresh private root for each
acquisition. Keep the run's separately printed hashes. The paired adapter
uses the original Release archive, VS 2022 generator and two build jobs.
There is no new Cargo lane. Replay requires the input Git objects,
binaries and receipts. A new campaign must be reviewed before admission.

```powershell
New-Item -ItemType Directory -Path $echoRoot
& $py -B echo_campaign.py $stage "$echoRoot/trials"
& $py -B echo_reader.py $stage "$echoRoot/trials" $observer $receipt $plan
```

The reader returns 1 when any trial remains outside PASS. The original
observation used suite a8c78e2, adapter source ee63004 and Coaptic 80d08de.
Readiness and product qualification remain separate.

For the private paired replay use the original mode-1 image
`516c08ddef302b4efccdc57eadc7e34861aa226d594a17a7842264e7abb048d7`.
The corrected collector checks that predecessor and its record before
acquisition. Keep an empty mode-2 destination and the verified mode-1
files under a new private root. The original collectors are f160916
and bb76258. A new build's timestamps and identities can differ. Its
receipts need separate admission and cannot substitute for these inputs.

```powershell
& $py -B echo_modes.py $stage "$echoRoot/mode-1" $cmake
```

The command above creates a fresh pilot. The command below requires the
pinned predecessor under a separate root and refuses an unrelated pilot.

```powershell
& $py -B echo_tagged.py $stage $reviewedRoot
```

Use `--echo DIRECTORY` with the [combined report](EXISTING.md#inspect-the-combined-record).
The directory holds trials, mode-1, mode-2 and stock-1. Every attempt has an
individual receipt. The report checks all four complete rosters, the
compiled image, original library, driver hashes and all eight plan and
record digests plus the clean build's pre-analysis capture. Its separate structural decoder preserves options after a
malformed retry. Packet events use zero-based indices, challenge values
use one-based indices, and the first request precedes any challenge.
