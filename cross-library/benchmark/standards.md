# CoAP benchmark standards

The common profile is unicast UDP CoAP with a client and an origin server. Each
case declares the role, configured behavior, acceptance criterion and exact
RFC section. Optional extensions have their own profile and fixtures. A
successful transfer over one profile supports only the recorded test cases,
roles, configuration and versions.

[capabilities.json](capabilities.json) is the source for the documented
capability matrix. Its source links identify exact releases where available.
Coaptic's document revision is pinned to the commit recorded in its source
links. RIOT gcoap and Zephyr are unpinned candidates described by their rolling
documentation. The benchmark report records the actual configurations exercised.

| Capability evidence | Meaning |
| --- | --- |
| Documented | The cited implementation source describes the selected support. |
| Partial | The source describes a subset, a supporting API, or an application-managed role. |
| Unverified | The inspected evidence does not establish the capability for the named profile. A missing cell has this meaning. |
| Out of scope | The cited implementation explicitly excludes the profile. |

Compare these declarations with measured results for the same role and
configuration. A codec, demo resource, shared crypto provider, or default
application behavior can support an adapter without establishing that the
library provides the entire exchange or security policy. This matters
especially for coap-lite's application-supplied transport, aiocoap's OSCORE
server integration, and RTOS builds that can select several CoAP stacks.

## Requirement selection

| Area | Applicable requirements and evidence |
| --- | --- |
| Core exchange | Apply message-type, matching, and response rules to the relevant role. Application fixture choices such as a specific payload or route have their own acceptance criteria. [RFC 7252 §§3–5](https://www.rfc-editor.org/rfc/rfc7252.html#section-3), [§7](https://www.rfc-editor.org/rfc/rfc7252.html#section-7) |
| UDP retry and duplicates | For CON retry, record the profile's timer settings and observe message IDs, tokens and delivery outcomes. Duplicate processing is a SHOULD under §4.5, which allows relaxation for idempotent transactions. A nonidempotent test needs a controlled application-side count as well as wire evidence. [RFC 7252 §§4.2–4.5](https://www.rfc-editor.org/rfc/rfc7252.html#section-4.2), [§4.8](https://www.rfc-editor.org/rfc/rfc7252.html#section-4.8) |
| Discovery | Exercise the server's link output and the client's link interpretation independently. Test `/.well-known/core`, advertised resource metadata and relevant query cases when the profile provides them. [RFC 6690 §§2–4](https://www.rfc-editor.org/rfc/rfc6690.html#section-2), [RFC 7252 §7.2](https://www.rfc-editor.org/rfc/rfc7252.html#section-7.2) |
| Observe | Apply registration, notification order, and cancellation cases for the claimed roles. Record the actual notification and cancellation mechanisms. [RFC 7641 §§3–4](https://www.rfc-editor.org/rfc/rfc7641.html#section-3) |
| Block-wise transfers | Exercise uploads and downloads independently. Record negotiated block size, more flags, complete payload equality and recovery after interruption. Q-Block is a distinct extension with its own settings and exchange. [RFC 7959 §2](https://www.rfc-editor.org/rfc/rfc7959.html#section-2), [RFC 9177 §§3–7](https://www.rfc-editor.org/rfc/rfc9177.html#section-3) |
| Additional methods and response options | Apply the selected FETCH/PATCH, No-Response or overload profiles. Select application semantics for the resource and record the configured response policy. [RFC 8132 §§2–4](https://www.rfc-editor.org/rfc/rfc8132.html#section-2), [RFC 7967 §2](https://www.rfc-editor.org/rfc/rfc7967.html#section-2), [RFC 8516 §3](https://www.rfc-editor.org/rfc/rfc8516.html#section-3) |
| Extended tokens and freshness | Select UDP or reliable transport before applying extended-token requirements. Evaluate Echo, Request-Tag and secure token processing under their individual conditions. [RFC 8974 §2](https://www.rfc-editor.org/rfc/rfc8974.html#section-2), [RFC 9175 §§2–4](https://www.rfc-editor.org/rfc/rfc9175.html#section-2) |
| Pairwise OSCORE | Record algorithms, provider, context policy and client/server roles. Use the published known-answer vectors for byte equality and a separate peer for protected exchange evidence. Recovery claims need the actual persistence policy and platform evidence. [RFC 8613 §§3, 7–8](https://www.rfc-editor.org/rfc/rfc8613.html#section-3), [Appendices B and C](https://www.rfc-editor.org/rfc/rfc8613.html#appendix-B) |
| EDHOC | Record initiator/responder, credential type, method, suite and selected message flow. Test the exporter and subsequent protected use within the chosen application profile. Give the sequential and optional combined CoAP flows their own rows. [RFC 9528 §§3, 5](https://www.rfc-editor.org/rfc/rfc9528.html#section-3), [RFC 9668 §§2–3](https://www.rfc-editor.org/rfc/rfc9668.html#section-2) |
| CBOR | Apply only the encoding and well-formedness rules required by the selected protocol and application profile. Deterministic encoding is conditional on the profile. [RFC 8949 §§3–5](https://www.rfc-editor.org/rfc/rfc8949.html#section-3), [RFC 9290 §2](https://www.rfc-editor.org/rfc/rfc9290.html#section-2) |
| Other transports and roles | TCP, TLS, WebSockets, DTLS, forwarding, Resource Directory and group communication need explicit transport and role selection. The common unicast UDP profile does not cover them. [RFC 8323](https://www.rfc-editor.org/rfc/rfc8323.html), [RFC 7252 §9](https://www.rfc-editor.org/rfc/rfc7252.html#section-9), [RFC 9147](https://www.rfc-editor.org/rfc/rfc9147.html), [RFC 8768](https://www.rfc-editor.org/rfc/rfc8768.html), [RFC 9176](https://www.rfc-editor.org/rfc/rfc9176.html) |

## Updates and errata

- The RFC Editor lists RFCs 7959, 8613, 8974, 9175, 9876 and 10020 as updates
  to RFC 7252. Apply each update where the selected behavior and role trigger
  it. RFC 9876 changes registration procedures, and RFC 9423 coordinates
  target-attribute registries. [RFC 7252 update list](https://www.rfc-editor.org/info/rfc7252/), [RFC 9876](https://www.rfc-editor.org/rfc/rfc9876.html), [RFC 9423](https://www.rfc-editor.org/rfc/rfc9423.html)
- RFC 10020 obsoletes RFC 7390 and updates RFCs 7252 and 7641. Group OSCORE
  is RFC 10021. Older RFC 7390 and Group OSCORE draft claims need new
  evidence for the published standards. [RFC 10020](https://www.rfc-editor.org/info/rfc10020/), [RFC 10021](https://www.rfc-editor.org/info/rfc10021/)
- Verified RFC 7252 erratum 4949 changes client handling of certain reserved
  options in a response containing Location-Path or Location-Query. Erratum
  5078 prohibits repeating the `ct` attribute in a link. Use 5078 to assess
  producer output. Parser strictness requires a separately stated acceptance
  criterion. Erratum 4948 applies to the cache role and 4954 updates registry
  terminology. [RFC 7252 verified errata rendering](https://www.rfc-editor.org/rfc/inline-errata/rfc7252.html)

### December verification of the full catalog

Checked the [RFC Editor index](https://www.rfc-editor.org/errata.json) for the
20 catalog RFCs and RFC 9529 on 2026-12-12. In addition to the four verified
7252 entries above, the verified items are as follows.

- [RFC 7959 §3, EID 7523](https://www.rfc-editor.org/rfc/inline-errata/rfc7959.html)
  displays the size in bytes in examples. SZX is the exponent. The Block2
  request rule in §2.4 is unchanged.
- [RFC 8613 §7.3, EID 8229](https://www.rfc-editor.org/rfc/inline-errata/rfc8613.html)
  limits the freshness conclusion. Request and response binding does not
  demonstrate that the server is currently alive.
- [RFC 8949 §5.6.1, EID 8589](https://www.rfc-editor.org/rfc/inline-errata/rfc8949.html)
  includes the sign bit in NaN key equivalence. Relevant only if the CBOR
  profile permits those map keys.

Keep held items 3751 (6690), 4895 (7252), 6083 (7959) and 8230 (8613)
separate from verified corrections. Reported items 9245 (7252), 9031
(9175), 8258 and 8272 (9528) are unresolved. Recheck the live index and
[CoRE registries](https://www.iana.org/assignments/core-parameters/core-parameters.xhtml)
for future releases. This review does not change archived verdicts.

## Recheck the RFC Editor index

The [reviewed snapshot](evidence/windows-20261211/extended/errata-catalog-1.json)
records the 20 catalog RFCs, RFC 9529 vectors, legacy group communication,
DTLS 1.3 and two registry updates. It contains 30 records over 25 RFCs from
the [public feed](https://www.rfc-editor.org/api/v1/errata.json) on
2026-12-13 UTC. The [generated table](evidence/windows-20261211/extended/PROGRESS.md#standards-review)
lists all statuses and effects. The additional verified correction,
[RFC 9147 §4.1 EID 8100](https://www.rfc-editor.org/rfc/inline-errata/rfc9147.html),
confirms plaintext ACK type 26 for DTLS 1.3. Earlier DTLS tests cannot
demonstrate DTLS 1.3 support.

From this directory run `python -B errata_review.py --live` to detect a
new, withdrawn or edited record, including a content-only change. Changes
outside the selected RFCs do not change the result. Use `--index PATH`
to compare a retained full index with the exact published digest. The
release archive pins only the small projection and the full index digest.
It neither stores unrelated text nor needs network access to replay the
review. A changed result needs a new review before updating the snapshot.
Reported, held and rejected entries grant no additional pass or failure.

### December 16 review

The [supplement](fixtures/errata-20261216.json) binds the previous projection
and the full RFC Editor feed digest. The 25 documents now have 32 entries.
All 30 previous records matched, including their text hashes. Both additions
are reported technical errata for RFC 8949. [Report 9408](https://www.rfc-editor.org/errata/eid9408)
concerns the [data models in sections 2 and 2.1](https://www.rfc-editor.org/rfc/rfc8949.html#section-2).
[Report 9409](https://www.rfc-editor.org/errata/eid9409) concerns
[bignum equality in section 3.4.3](https://www.rfc-editor.org/rfc/rfc8949.html#section-3.4.3).
The existing OSCORE and EDHOC vectors compare specified bytes. They establish
no general model for extension or bignum handling. Both reports leave these
oracles unchanged for every peer. Live checks use the supplement. Archived
replays retain the earlier projection and its original grades.

### Source register and transport review

The [originals register](fixtures/rfc-sources-20261216.json) pins 34
plain-text RFCs and 191 section locations. The [case mapping](case_sources.py)
retains the 30 fixture definitions, supplements their role-specific citations
and links related CoAP#4 descriptions. Each of the 88 descriptions retains its
original reference alongside published sections. The 14 additional topics
describe prerequisites. Section anchors and related tests provide no coverage
credit. A complete audit of individual normative clauses is still open.

The [transport supplement](fixtures/errata-transport-20261216.json) adds
the DTLS 1.2, cipher, raw-key and link references. The same 8,290-entry
[RFC Editor index](https://www.rfc-editor.org/api/v1/errata.json) yielded
69 scoped records across all 34 documents. Of these, 20 are verified, 26
reported, 16 held and 7 rejected. Keep status and text digests together.
[EID 6194](https://www.rfc-editor.org/errata/eid6194) concerns the pseudo-48-bit
address derived from a 16-bit short address. For record numbering see
[EID 3761](https://www.rfc-editor.org/errata/eid3761).

The [directory review](rd_readings.py) covers 106 indexed positions and
21 additional passages in [RFC 9176](https://www.rfc-editor.org/rfc/rfc9176.html).
Direct origin discovery does not exercise directory registration. Full
registration replaces links for the same endpoint and sector. Expiry
can leave its maintenance location usable for a refresh.
[Simple registration](https://www.rfc-editor.org/rfc/rfc9176.html#section-5.1)
uses an empty POST followed by directory retrieval of the endpoint's
discovery resource or reuse of a fresh response. It has no returned
maintenance URI and the directory must delete the registration after
expiry. Keep both role directions open. Check the selected policy before
applying the First Come First Remembered example from §7.5.

The keyword export preserves the positive search term in literal.
Use phrase and not_line to recover adjacent uppercase negations.
There are 495 such positions. Twenty-one have NOT on the adjacent
line. These include terminology lists and quotations. The scanner
does not infer the scope of a negative obligation from a keyword.

The [link review](lowpan_readings.py) classifies all 100 positions in
[RFC 4944](https://www.rfc-editor.org/rfc/rfc4944.html) and
[RFC 6282](https://www.rfc-editor.org/rfc/rfc6282.html). The
[29 case descriptions](lowpan_cases.py) stay open. Require a link
capture and endpoint receipts. For FORMAT_03 and FORMAT_04, the reply
check names EUT1 even though the sequence shows EUT2 sending that
reply. Test fragmentation by the actual sender. For FORMAT_05 and
FORMAT_06 apply the PAN broadcast rule in §3. The §9 mapping requires
a mesh. For HC_05 through HC_08, preserve the distinction between
interoperability and the preferred compression. The CoAP Ping entry
is in [Table 1](https://www.rfc-editor.org/rfc/rfc7252.html#section-4.3).
Keep a separate check on the UDP checksum treatment.

For ND_HC_01 through ND_HC_04 verify permission to send using
each context independently of reconstruction. Under
[RFC 6775 §5.4.2](https://www.rfc-editor.org/rfc/rfc6775.html#section-5.4.2)
a host may decompress with a receive-only entry. A zero lifetime
removes that entry. Check the precise CID step in each source sequence.
The nonzero context cases require the identifier. The default cases list
omission as a feature. The sequences include EUT2 sending its reply
but omit a final EUT1 receipt check. Keep separate evidence of delivery.

[Correction 4359](https://www.rfc-editor.org/errata/eid4359) gives
a six-bit selector. Apply the replacement ESC assignment with
[RFC 8066 §3](https://www.rfc-editor.org/rfc/rfc8066.html#section-3).
The corrected text of 6194 says one in §6 while the note discusses
the pseudo-address. The short-address compression mapping in
[RFC 6282 §3.2.2](https://www.rfc-editor.org/rfc/rfc6282.html#section-3.2.2)
explicitly has a zero U/L bit. Preserve each derivation and its input.
[EID 4814](https://www.rfc-editor.org/errata/eid4814) was rejected.
Check [paging](https://www.rfc-editor.org/rfc/rfc8025.html) and
[route-over fragment recovery](https://www.rfc-editor.org/rfc/rfc8931.html)
separately if configured. These updates have no execution credit here.

All 188 uppercase positions in [RFC 8613](https://www.rfc-editor.org/rfc/rfc8613.html)
have an interpretation or terminology classification. The
[role review](oscore_roles.py) covers optional roles, derivation,
field placement, Observe, signaling, discovery and recovery procedures.
A classification does not establish that a test exercises the rule.
Retain missing procedures and device evidence as open work.

The [OSCORE readings](oscore_readings.py) separate authenticated
[Inner blocks](https://www.rfc-editor.org/rfc/rfc8613.html#section-4.1.3.4.1)
from Outer reassembly. A body and its authenticated blocks give no
evidence for the maximum unfragmented size, proxy behavior or atomic
context updates. Interpret a 4.01 on duplicate delivery under
[§7.4](https://www.rfc-editor.org/rfc/rfc8613.html#section-7.4).
[Verified 8229](https://www.rfc-editor.org/errata/eid8229) limits
liveness claims. [8230](https://www.rfc-editor.org/errata/eid8230)
is held for a document update. Keep invalid-context handling open.

The [TLS supplement](tls_references.py) checks nine passages
separately from the 34-document index. It covers
[RFC 5487 §2](https://www.rfc-editor.org/rfc/rfc5487.html#section-2)
and selected [TLS 1.2 alert definitions](https://www.rfc-editor.org/rfc/rfc5246.html#section-7.2).
It checks all 22 RFC 5246 errata and the empty RFC 5487 result.
[Verified 4750](https://www.rfc-editor.org/errata/eid4750) permits
any whole number of elements within the vector bounds. In the PSK
captures, 63 codes occupy 126 bytes. [Verified 4507](https://www.rfc-editor.org/errata/eid4507)
clarifies the expected ServerHello. Apply the DTLS cookie rules too.
Use `python -B tls_references.py --live` or `--folder PATH` with both
original text files and errata.json. A verified excerpt gives no
whole-document or endpoint credit.

The [DTLS 1.2 readings](dtls_readings.py) cover 98 indexed positions
in [RFC 6347](https://www.rfc-editor.org/rfc/rfc6347.html) and 17 in
[RFC 6655](https://www.rfc-editor.org/rfc/rfc6655.html). Account for
the record layer, handshake, upper protocol and registration rules
separately. Version 1.2 traces cannot establish 1.3 behavior.
[Erratum 4103](https://www.rfc-editor.org/errata/eid4103) is reported.
Record both hello versions. The conflicting directions in §4.2.1
leave version agreement unresolved. Keep the published record sequence
field distinct from the handshake message number under reported
[5186](https://www.rfc-editor.org/errata/eid5186).

[Verified 3761](https://www.rfc-editor.org/errata/eid3761) clarifies
the ordering of the DTLS epoch and sequence fields when using the
record number as an explicit value. That construction is optional.
[3760](https://www.rfc-editor.org/errata/eid3760) is held for an update.
Read the counter requirement in §8.2 alongside §3.
[PSK CCM-8](https://www.rfc-editor.org/rfc/rfc6655.html#section-4)
and [PSK GCM](https://www.rfc-editor.org/rfc/rfc5487.html) are distinct.
Capture the selected suite. Selecting an alternative cannot establish
or disprove support for the suite required by the CoAP PSK profile.

The [original DTLS descriptions](../../tests/plugtest/td-coap4/dtls.yml)
use both /secure and /test for DTLS_01, 03, 04 and 07. Preserve the discrepancy
and identify the actual URI. The raw-key setup in DTLS_04 through 07 gives
historical extension values 122 and 123. The [IANA registry](https://www.iana.org/assignments/tls-extensiontype-values)
assigns 19 and 20, with raw key type 2 in [RFC 7250 §7](https://www.rfc-editor.org/rfc/rfc7250.html#section-7).
The historical cipher 0xC0AC selects CCM. CCM_8 is 0xC0AE for this profile
under [RFC 7251 §2](https://www.rfc-editor.org/rfc/rfc7251.html#section-2).
The [raw key and ECDSA review](raw_key_readings.py) covers 49 positions.
[Erratum 5013](https://www.rfc-editor.org/errata/eid5013) is held
for document update. Use the registry to confirm both assignments.
The wording in [RFC 7250 §4.4](https://www.rfc-editor.org/rfc/rfc7250.html#section-4.4)
refers to a client public key even though this section concerns server
authentication. The server key interpretation follows §5.1 and §6.
Keep that reading distinct from an approved correction. For certificate
profiles, [RFC 8422](https://www.rfc-editor.org/rfc/rfc8422.html)
obsoletes the RFC 4492 cited in RFC 7251. Keep current certificate policy
review separate from raw keys and from the observed PSK exchanges.

A missing named alert in DTLS_02, 05 or 06 needs a separate protocol
review. [RFC 6347 §4.1.2.7](https://www.rfc-editor.org/rfc/rfc6347.html#section-4.1.2.7)
generally recommends discarding invalid records silently.

Run `python -B case_sources.py NEW_DIRECTORY --fetch` to retrieve and
verify the originals. For offline verification run `python -B case_sources.py
EXISTING_DIRECTORY` and `python -B errata_review.py --index INDEX_FILE` with
the retained full feed. The release includes only the hashes, locations,
scoped errata metadata and interpretations. Run `python -B errata_review.py
--live` to compare the live projection. A changed original or scoped record
requires review before accepting new evidence.

### Review queue

The combined report includes [a line register](requirement_language.py).
Run `python -B requirement_language.py ORIGINALS` with the exact RFC Editor
text files named `rfcNUMBER.txt`. The reader checks all 34 original
digests and compares the section, LF-based line, character position and
literal for every reference. Multiple matches on a line have distinct
one-based ordinals. The 2,831 entries include examples, conventions,
quotations and words modified by a following NOT. They do not count
independent obligations. A rule may also have no upper-case term.

Open **Review links** in the private comparison. The [block inventory](source_blocks.py)
uses consecutive nonblank lines in a section. After separating 1,759
heading lines, including three wrapped titles, it accounts for 55,318
nonblank lines in 13,635 blocks. See `source-blocks.csv` for the 1,790
section and front matter records. Use `section_key` when importing to a
spreadsheet to keep sections such as 5.1 and 5.10 distinct. Within a
section, `unlinked_lines` gives inclusive LF-based ranges and single
lines in the original text. An empty field means there are no blocks
lacking both kinds of link. It cannot establish that a section is fully
reviewed.

The 10,916 unlinked blocks include references, diagrams and page headers.
The 67 blocks marked **Both** have a keyword and at least one overlapping
passage somewhere in the same block. They can occur on different lines.
The smaller overlap count below measures passages containing a keyword
on one of their own lines. Neither count is a new set of cases.

Read each full passage with its applicable updates. Review roles,
conditions, force, counterexamples and exceptions. Keep both the original
position and verified correction. For example EID 4949 replaces a
disposition while EID 5078 adds a constraint. The register exports all 2,831 classified
positions to `requirements.csv`. The 487 supplemental ranges in `passages.csv`
include 41 that overlap indexed lines. The original-text check validates
both ends and section membership of each whole range. Count the underlying
behavior once. Review outside this keyword set and match each applicable
case to independent evidence before granting compliance credit. A test
name there identifies related evidence only. Check stimulus, direction,
oracle and actual execution before drawing a compliance conclusion.

The [reliable transport readings](stream_readings.py) cover 60 markers
and 13 additional passages in [RFC 8323](https://www.rfc-editor.org/rfc/rfc8323.html).
Review CSM state across messages and both sides of the 1152-byte BERT
threshold. A UDP SZX 7 result cannot establish BERT behavior. Connection
scope changes response matching, notification ordering and cancellation.
Review extended tokens with [RFC 8974](https://www.rfc-editor.org/rfc/rfc8974.html)
before applying any original token limits.

The [problem detail and registry readings](problem_readings.py) cover
19 markers in [RFC 9290](https://www.rfc-editor.org/rfc/rfc9290.html)
and 14 in [RFC 9423](https://www.rfc-editor.org/rfc/rfc9423.html).
Nine further passages distinguish encoding, partial lists of option
numbers, advisory codes, references and registration syntax. An A-flagged
Resource Directory parameter also needs a target attribute registration.
A registry obligation gives no discovery endpoint credit.

[The group rules](group_readings.py) and [scope review](group_scope.py)
classify all 100 indexed positions in [RFC 10020](https://www.rfc-editor.org/rfc/rfc10020.html)
and the 38 historical positions in [RFC 7390](https://www.rfc-editor.org/rfc/rfc7390.html).
The older configuration interface cannot set current endpoint obligations.
For [group Block2](https://www.rfc-editor.org/rfc/rfc10020.html#section-3.8)
record whether the first request included block zero. When it did, the
group follow-up path requires agreement on the size returned by all
responders. An omitted initial option allows an additional choice bounded
by the smallest size received. Unicast retrieval from each responder is
a separate strategy. Neither an IPv6 loopback probe nor an individual
OSCORE exchange qualifies a multicast deployment. The [Group OSCORE register](group_oscore_readings.py)
covers 247 positions and 21 supplemental ranges in
[RFC 10021](https://www.rfc-editor.org/rfc/rfc10021.html). The full
clause audit and separate endpoint evidence remain open.

The [combined workflow](combined_readings.py) covers the 57 capitalized
keywords and 37 additional passages in [RFC 9668](https://www.rfc-editor.org/rfc/rfc9668.html).
Section 2 summarizes the sequential exchange and is explicitly
non-normative. The selected profile checks request format 65 and response
format 64. [RFC 9528 Appendix F](https://www.rfc-editor.org/rfc/rfc9528.html#appendix-F)
gives a different example without that requirement. Keep the original
two profile failures. Error responses have their own rule in Appendix A.2.3.

The [framing control](combined_example.py) derives the header, options
and payload boundaries from the public components. The originals command
also parses lines 671–677 of RFC 9668 and checks the listed components
and the complete digest. [Figure 4](https://www.rfc-editor.org/rfc/rfc9668.html#section-3.4)
places encoded message 3 at offset 14 and the OSCORE ciphertext at offset
33. `combined-example.csv` contains that example only. No cryptographic or
endpoint result follows. Negative checks for every one-bit change, every
strict prefix, an inserted connection identifier and swapped components
enforce this exact example. Other conforming messages can differ.

Check option emission and reception separately. Bind the declaration of
combined support to its EDHOC resource. Keep the fourth-message profile,
inner Block1, outer reassembly and subsequent OSCORE checks distinct.
[Published EDHOC examples](trace_readings.py) provide no combined-request
grade. The 12 keyword positions in [RFC 9529](https://www.rfc-editor.org/rfc/rfc9529.html)
include 11 terminology entries. The separate six passages identify example
scope and the initial proposal that a provider test supplied directly.

The [CBOR readings](cbor_readings.py) cover the 45 capitalized keyword
positions in [RFC 8949](https://www.rfc-editor.org/rfc/rfc8949.html) and
nine additional passages. Select the data model and encoding rules before
evaluating any vector. Generic decoding, a protocol's accepted subset and
byte-for-byte deterministic output are different claims. Keep core map
ordering separate from length-first ordering. Apply [verified correction
8589](https://www.rfc-editor.org/errata/eid8589) only for profiles allowing
NaN keys. [Report 9408](https://www.rfc-editor.org/errata/eid9408) on
extension models and [report 9409](https://www.rfc-editor.org/errata/eid9409)
on bignums remain unresolved. No CoAP endpoint earns credit from a codec
interpretation alone.

The [RFC 7959 readings](block_readings.py) classify all 62 literal positions
in this document and separately record 11 passages, one overlapping
indexed lines. This does not establish complete section coverage. In particular,
keep the ordinary ETag recommendation separate from the stronger
conditions for equivalent protection in [RFC 9175 §3.8](https://www.rfc-editor.org/rfc/rfc9175.html#section-3.8).
The two annotations in the acknowledgements describe editorial work.

The [Request-Tag readings](tag_readings.py) classify nine further markers
and eight passages from RFC 9175 §3. A further reading in §1.1 defines
matchability and concurrency. The two §3.8 markers accompany
the Block2 review. In particular, §3.3 distinguishes different option
lists even for implementations unaware of the option. It permits eviction
under pressure. Failure to resume A does not by itself show that B used
A's state. For concurrent operations check §3.5.2 separately from the
integrity conditions in §3.5.1. Check the client's Empty ACK for a
separate CON under RFC 7252 §5.2.2. A matching ACK can stop the sender's
retries even if it was invalid for the client to send it.

The [RFC 8974 readings](token_readings.py) together with the six original
UDP discovery entries classify all 39 search markers in that document.
Eleven define terminology. Two repeat earlier guidance. The 47 supplemental
readings include transport layout, the optional CSM signal, UDP support
lifetime, intermediary state and distinct response handling. The 33
unlinked blocks in RFC 8974 are in front matter, references, acknowledgements
and author addresses. A match somewhere in each remaining block gives no
guarantee of complete interpretation.

For [UDP trial discovery](https://www.rfc-editor.org/rfc/rfc8974.html#section-2.2.2)
the CON requirement is separate from the recommendation to avoid other
format errors. The GET with only If-None-Match is an example. An error
with a matching token can show recognition without proving service at
that length. It differs from a message-layer Reset. The 1,800–86,400 s
address guidance is conditional and cannot be tested by one short sweep. See RFC 7641 §3.1 and RFC 7252 §5.7.1 for the linked
aggregation and timeout obligations. No stateless or intermediary result
follows from a successful stateful exchange.
