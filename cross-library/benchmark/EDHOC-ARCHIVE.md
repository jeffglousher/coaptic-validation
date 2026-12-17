# Independent EDHOC fixture evidence

The release comparison gives **no endpoint credit** for these fixtures.
Use the EDHOC archive and Original EDHOC controls sections in the
private comparison. The implementation and revision filters include
the independent libedhoc fixture. Its handshake roles appear in trial
details. The client and server filters omit these rows.

## Reconcile the records

Run the suite checks with the locked interop environment and
`tools/interop` on the Python module path. From this directory run
`python -B -m unittest test_edhoc_archive test_edhoc_origins test_requirement_language`.
These checks use the retained records. No new exchange takes place.
The private replay verifies the exports against the sealed inputs.
Run `node check_current_filter.js REPORT_DIRECTORY` separately to test
the filters against the saved HTML.

| Group | Records | What can be checked |
| --- | ---: | --- |
| Candidate and earlier sets | 160 | Position, case, inputs, source, image links, original result, trace and selected counters |
| Six additional attempts | 98 | Receipt positions, images, packet metadata, source provenance and recorded outcomes |
| Original October controls | 46 | Handshake relay, profile comparisons, error encodings, protected application records and build links |
| October options | 11 | Counted only in Independent fixture history |

The 315 case positions have distinct trace digests. Those digests use
ordered message hashes for raw sessions or direction and datagram hashes
for UDP. They omit timestamps and labels. A whole-trace match requires
investigation. A repeated error response within two distinct exchanges
can be expected. Original logs, host paths, credential values, transcripts
and key material stay out of the derived views.

Use `agreement.csv` for the first two groups and `october.csv` for the
third. Resolve the evidence column in the first file relative to
`cross-library/benchmark/evidence/windows-20261211/extended/`. In the
October file use the repository root. Interpret any note for Prior
recovery-3 at 41ea693f05 as a statement about that historical run. The
pending handshake state in the note is unrelated to the revision named
Candidate.

The archive has 160 partial results, 94 diagnostic entries and
four retained failures. The October controls add 45 partial results and
one failure. The 11 other options belong to their original fixture table.
The six earlier attempts omit case inputs and roles. Their position
numbers alone cannot recover those fields. Campaign images do not prove
which process ran for every position.

## What changed between attempts

`october-builds.csv` lists the failed native build and three subsequent
builds. The first error-2 decoder check failed. The retained response
carries error 2 and suites 2 and 3 in a CoAP 4.00 with Content-Format 64.
The separate repeat produced identical response bytes for a different
request. It used the same Coaptic image and a different native fixture
with two suite slots instead of one. The first decoder receipt is absent.
Preserve both outcomes without assigning cause from this comparison.

The later archive reuses the final native image. For 128 trials a manifest
also matches the source revisions, package list and 19 retained configuration
fields. The remaining 130 positions link only by executable digest. No
independent rebuild count or performance ranking follows.

For the October profiles, compare the relayed messages with the sender
records and receiver input. A final native EAD stage mask only identifies
receipts by successful completion. It cannot establish callback ordering.
Eight successful configurations were repeated after the label changed.
All eight critical-stage cases exited locally with code 1 and no completed
session after the configured message. The checks bind the native stage
argument and the same generic diagnostic in each case. The cause of
each exit and transmission of a peer-visible error remain unverified.

For each of seven protected recovery trials, match all 28 packet positions,
the encapsulated handshake, the three request and response pairs, and the
handler records. The archive checker compares decoded application receipts
and independently rederives context parameters. It does not decrypt the
captured application datagrams again. Keep that limitation with the result.

## Protocol boundaries

Use [RFC 9528](https://www.rfc-editor.org/rfc/rfc9528.html) with the
section and line references in `requirements.csv` and `passages.csv`.
Keep raw handshakes separate from the forward CoAP bridge. Swapping the
implementation in the initiator role does not establish the
[reverse flow](https://www.rfc-editor.org/rfc/rfc9528.html#section-a.2.2).
The [combined request](https://www.rfc-editor.org/rfc/rfc9668.html#section-3)
needs separate evidence.

[Erratum 8258](https://www.rfc-editor.org/errata/eid8258) concerns the
collected grammar. [Erratum 8272](https://www.rfc-editor.org/errata/eid8272)
concerns persistence of connection identifiers. Both are reported.
Revisit the readings when the RFC Editor dispositions change.
