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

## Check the RFC Editor errata

The [reviewed snapshot](rfc_errata.json) covers the capability catalog
and 14 related transport, link, registry, legacy group and vector documents.
On 26 December 2026 the [RFC Editor index](https://www.rfc-editor.org/api/v1/errata.json)
contained 71 records for those 34 RFCs. Of these, 20 were verified, 28
reported, 16 held for document update and seven rejected. The list includes
documents with no errata. The absence of a record supplies no test credit.

Run these commands from this directory. The first checks the pinned
projection without network access and is part of release rehearsal.
The second compares all scoped records against the live index. The third
requires the exact full index used to create the snapshot.

```sh
python -B audit_errata.py
python -B audit_errata.py --live
python -B audit_errata.py --index SAVED_FULL_INDEX
```

Run `python -B audit_errata.py --markdown` for the offline review. It links
each of the 71 reports to the original publication and shows the RFC Editor
status beside the suite's test note. Use verified corrections where applicable.
Treat reported and held changes as review questions. Rejected changes add
no test requirements. For example, [5429](https://www.rfc-editor.org/errata/eid5429)
does not require ascending Message IDs. Check reuse for each destination
against [RFC 7252 section 4.4](https://www.rfc-editor.org/rfc/rfc7252.html#section-4.4).

The projection records document, section, disposition, type, update date
and a digest of the original text, correction and notes. It omits reporter
identities. Reconcile any new, removed or changed record against the
original section before updating the pin. Apply corrections consistently
across applicable roles and peers. Keep old results tied to their original
review. A matching projection verifies source inputs only.

Two new reports concern [RFC 8949](https://www.rfc-editor.org/rfc/rfc8949.html).
[9435](https://www.rfc-editor.org/errata/eid9435) concerns duplicate map
keys when integers also have bignum encodings in §5.6.1.
[9436](https://www.rfc-editor.org/errata/eid9436) addresses empty byte
strings under tags 2 and 3 in §3.4.3. Both remain reported. The fixed
OSCORE and EDHOC vectors still compare the specified bytes. They supply
no general evidence about CBOR map-key equivalence or non-preferred bignum
decoding.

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
