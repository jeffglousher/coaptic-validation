"""Source cross-reference for the common cases and original CoAP#4 descriptions.

Section anchors are review evidence only. They never change a trial grade.
"""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import urllib.request

import errata_review
import lowpan_cases
from replay import require

HERE = Path(__file__).resolve().parent
INDEX = HERE/"fixtures/rfc-sources-20261216.json"
PIN = "c516d5bc6175bfa71147dbd5104348eb5283ccbf7410ae01374b980d6e41cc1f"

# Supplement the frozen capture's citation when it only names one role or
# an overview. Keep its original reference and oracle in the raw record.
COMMON = {
    "P-GET I-GET": ("7252/5.3.2 7252/5.2.1", "CORE_01 CORE_10 CORE_12",
                    "Fixture bytes and CON on this route. Empty and nonempty tokens are separate checks."),
    "P-MISSING I-MISSING": ("7252/5.8.1", "", "The application selects a missing resource and expects 4.04."),
    "P-PATH I-PATH": ("7252/6.4", "CORE_13", "Check ordered path segments. No query or proxy coverage."),
    "P-NON": ("7252/4.3", "CORE_05 CORE_17", "A response on this route is part of the fixture. No ACK to NON."),
    "P-SEPARATE": ("7252/4.2 7252/5.3.2", "CORE_09 CORE_11", "Empty ACK and new response MID with original token."),
    "R-FIRST-LOSS I-FIRST-LOSS": ("7252/4.8", "CORE_15 CORE_16",
                                 "One missing request. The one to six second window is a fixture bound."),
    "R-DUPLICATE": ("7252/4.4", "CORE_15", "Wire ACK comparison cannot prove one application effect."),
    "I-BLOCK2 P-BLOCK2": ("7959/4 7252/5.10.6", "BLOCK_01 BLOCK_02 BLOCK_06",
                          "Check the 64-byte profile. Late negotiation and 16-byte blocks require other trials."),
    "I-BLOCK2-LOSS R-BLOCK2-LOSS": ("7252/4.8", "BLOCK_01 CORE_15",
                                    "Count an actual second-request drop separately from a planned one."),
    "P-DISCOVERY": ("6690/2 6690/3 7252/7.2 7252/7.2.1", "LINK_01",
                    "Unfiltered response. Check ct uniqueness per EID 5078. Filtering is separate."),
    "P-OBSERVE": ("7641/3.4 7641/3.6 7641/4 7641/4.5.1", "OBS_01 OBS_02 OBS_06 OBS_12",
                  "Section 3 is client-side only. Match server notifications and cancellation to section 4."),
    "P-BLOCK1": ("7959/2.2 7959/2.3", "BLOCK_03 BLOCK_04",
                 "Atomic effect and exact assembly are selected application guarantees."),
    "P-EXT-TOKEN": ("8974/2.1 8974/2.2 8974/2.2.2", "CORE_10 CORE_12",
                    "Base token tests give no credit for extended length or prior support discovery."),
    "P-REQUEST-TAG": ("9175/3.2 9175/3.3 9175/3.4 9175/3.5.2", "BLOCK_03",
                      "Require competing operations and correct body binding. A normal upload is insufficient."),
    "P-QBLOCK": ("9177/3.2 9177/4.3 9177/4.4 9177/5 9177/6 9177/7", "",
                 "Separate Q-Block1 and Q-Block2, missing-block repair, token use and congestion control."),
    "S-OSCORE-KAT": ("8613/3.2", "", "Only the C.1 derivation vector with Master Secret, Master Salt and identifiers. No protected exchange."),
    "S-OSCORE-INTEROP": ("8613/7.1 8613/7.3 8613/7.4 8613/8.1 8613/8.2 8613/8.3 8613/8.4", "",
                         "Check both directions, binding and replay. A bound response alone does not prove liveness."),
    "S-EDHOC": ("9528/3.9 9528/4.2.1 9528/6 9528/7 9528/8", "",
                "Name method, profile, credentials and exporter. Key equality cannot prove independence."),
    "S-EDHOC-COAP": ("9528/A.1 9528/A.2 9528/A.2.1 9528/A.2.3 9668/4", "",
                     "RFC 9668 section 2 is an overview. Use RFC 9528 Appendix A.2 for CoAP framing."),
    "S-EDHOC-COMBINED": ("9668/3.1 9668/3.2 9668/3.3 9668/4 9668/5", "",
                         "Separate optional combined request handling from sequential EDHOC."),
    "S-PERSISTENCE": ("8613/7.2 8613/7.4 8613/B.1", "",
                      "Define the state loss model. A process restart gives no physical power-loss result."),
    "R-CAPACITY": ("", "", "Suite contract. Declare the pool, ceiling, refusal and reuse guarantees."),
    "R-INTERRUPTION": ("7252/4.2", "", "The outage budget and resume or restart policy are suite choices."),
    "R-SOAK": ("", "", "Suite contract. Predeclare duration, useful completions, drift and failure budgets."),
}


# References beyond the 30 common cases and 88 historical descriptions.
# An entry names a prerequisite for review, never an exemption or a grade.
PROFILES = {
    "Group communication": ("10020/2 10020/3 10020/4 10020/5 7390/2",
        "Identify the group and membership, client, servers, response policy and link. RFC 10020 obsoletes RFC 7390."),
    "Group OSCORE": ("10021/2 10021/5 10021/6 10021/7 10021/8 10021/9 10021/10",
        "Declare group or pairwise mode and test member binding, freshness, replay and recovery with distinct senders."),
    "No-Response": ("7967/2 7967/3", "Check the requested response classes, message acknowledgement and application effect separately."),
    "FETCH, PATCH and iPATCH": ("8132/2 8132/3 8132/4", "Select methods and content formats. Verify the representation before and after each operation."),
    "Reliable transports": ("8323/3 8323/4 8323/5 8323/6 8323/7 8323/9",
        "Declare TCP, TLS or WebSockets, negotiated signaling and maximum sizes. Recheck blockwise transfer and Observe per transport."),
    "Overload": ("8516/3 8516/4", "Observe server back-off guidance and client behavior for similar requests. Pool refusal alone cannot establish this."),
    "Forwarding": ("8768/3", "Supply a forwarding chain. Inspect Hop-Limit insertion, decrement and exhaustion at each hop."),
    "CBOR": ("8949/2 8949/3 8949/4 8949/5.6.1", "Declare the applicable data model, encoding and map-key policy. A matching vector has narrower scope."),
    "DTLS versions": ("9147/4 9147/5 9147/7 9147/8 9147/13",
        "Capture the negotiated version, loss, acknowledgements and key updates. Review optional changes to DTLS 1.2 separately."),
    "Resource Directory": ("9176/4 9176/5 9176/6 9176/7", "Select directory, registrant and lookup roles. Verify lifecycle, visibility and authorization."),
    "Concise problem details": ("9290/2 9290/3 9290/4", "Declare the problem type and extensions. Validate fields and privacy separately from the response code."),
    "Target attributes": ("9423/2", "Registry review for link attributes and directory parameters. No endpoint verdict from a registration."),
    "EDHOC vectors": ("9529/2 9529/3 9529/4", "Compare intermediate values for both authentication profiles and invalid traces. Distinguish shared providers from independent peers."),
    "Content formats": ("9876/4 9876/4.3", "Registry review including reserved identifiers 64998 and 64999. Record selected formats separately from media-type registration."),
}


def profiles():
    return {name: dict(refs=values.split(), prerequisite=reason) for name, (values, reason) in PROFILES.items()}


def plug_rules():
    result = {}

    def add(family, numbers, refs):
        for n in numbers:
            key = family+f"_{n:02}"
            require(key not in result, "duplicate test description")
            result[key] = refs.split()

    for n, method in enumerate((1, 4, 3, 2), 1):
        add("CORE", [n], f"7252/5.8.{method} 7252/4.2 7252/5.2.1")
        add("CORE", [n+4], f"7252/5.8.{method} 7252/4.3 7252/5.2.3")
    add("CORE", [9, 11], "7252/5.2.2 7252/5.3.2 7252/4.2")
    add("CORE", [10, 12], "7252/5.3.1 7252/5.3.2")
    add("CORE", [13, 14], "7252/5.10.1 7252/6.4")
    add("CORE", [15], "7252/4.2 7252/4.5 7252/5.2.1")
    add("CORE", [16], "7252/4.2 7252/4.5 7252/5.2.2")
    add("CORE", [17], "7252/4.3 7252/5.2.3")
    add("CORE", [18, 19], "7252/5.8.2 7252/5.9.1.1 7252/5.10.7")
    add("CORE", [20], "7252/5.10.4")
    add("CORE", [21], "7252/5.10.6 7252/5.9.1.3")
    add("CORE", [22], "7252/5.10.6 7252/5.10.8.1 7252/5.9.2.8")
    add("CORE", [23], "7252/5.8.3 7252/5.10.8.2 7252/5.9.2.8")
    add("CORE", [31], "7252/4.2")
    add("BLOCK", [1, 2, 6], "7959/2.2 7959/2.3 7959/2.4 7959/4")
    add("BLOCK", [3, 4], "7959/2.2 7959/2.3 7959/2.5 7959/4")
    add("BLOCK", [5], "7959/2.2 7959/2.3 7959/2.4 7959/2.5 7959/2.7")
    add("OBS", [1, 2, 9], "7641/3.1 7641/3.2 7641/3.4 7641/4.1 7641/4.2 7641/4.4 7641/4.5.1")
    add("OBS", [4], "7641/3.3 7641/3.3.1 7641/3.5 7252/5.10.5")
    add("OBS", [11], "7641/3.4 7641/4.4 7641/4.5.1 7252/4.2")
    add("OBS", [5, 6], "7641/3.6 7641/4.5 7252/4.2")
    add("OBS", [7, 8], "7641/3.2 7641/4.2")
    add("OBS", [10, 12], "7641/3.6 7641/4.1")
    add("OBS", [13, 14], "7641/3.4 7641/4.4 7959/2.6")
    add("LINK", [9], "6690/2 6690/4 6690/5 7252/7.2")
    add("LINK", [1], "6690/2 6690/4 7252/7.2")
    add("LINK", range(2, 9), "6690/3 6690/4.1")
    add("DTLS", [1, 2, 3], "7252/9.1.3.1 6655/3 6655/4 6347/4.2 6347/4.2.4")
    add("DTLS", [4, 5, 6, 7], "7252/9.1.3.2 7250/3 7250/4 7250/7 7251/2 6347/4.2 6347/4.2.4")
    result["DTLS_02"].append("6347/4.1.2.7")
    result["DTLS_05"].append("7250/4.4")
    result["DTLS_06"].append("7250/4.3")
    add("FORMAT", [5, 6], "4944/2 4944/3 4944/5.1 4944/6 4944/7 4944/9 6775/5.6")
    add("FORMAT", [1, 2, 7, 8], "4944/2 4944/5.1 4944/6 4944/7 4944/8 6775/5.6")
    add("FORMAT", [3, 4], "4944/2 4944/5 4944/5.1 4944/5.3 4944/7 6775/5.6")
    add("HC", [1, 2, 3, 4, 9, 10], "6282/3 6282/3.1.1 6282/3.2.2 6775/5.6")
    add("HC", [5, 6, 7, 8], "6282/4.3 6282/4.3.2 6282/4.3.3 7252/4.2 7252/4.3")
    add("ND", [1, 2], "6775/10.2 6775/5.4 6775/5.5 8505/5.5 8505/6 6282/3.1.1")
    add("ND", [4, 5], "6775/6 6775/6.5 6775/6.5.3 4861/7.3")
    add("ND", [3], "6775/5.5 4861/7.3")
    add("ND", [6, 7], "4861/3.1 4861/6.3.4 6775/5.4 6775/5.5 6775/10.2 8505/5.5 8505/6 6282/3.1.1")
    add("ND_HC", [1, 2], "6775/5.4 6775/5.4.2 6282/3.1.1 6282/3.2.2")
    add("ND_HC", [3, 4], "6775/5.4 6775/5.4.2 6282/3.1.1 6282/3.1.2 6282/3.2.2")
    return {("TD_6LoWPAN_" if k.startswith(("FORMAT_", "HC_", "ND_")) else "TD_COAP_")+k: v
            for k, v in result.items()}


def common_rules():
    catalog = json.loads((HERE/"cases.json").read_bytes())["cases"]
    expected = {r["id"]: r for r in catalog}
    policy = {}
    td = plug_rules()
    for keys, (sections, related, reason) in COMMON.items():
        for name in keys.split():
            rule = expected[name]
            require(name not in policy, "repeated common case")
            sources = [s.replace("#section-", "/").replace("#appendix-", "/")
                       for s in (rule["rfc"], *rule.get("also", [])) if s]
            sources = list(dict.fromkeys(sources + sections.split()))
            links = ["TD_COAP_"+key for key in related.split()]
            require(set(links) <= td.keys() and (sources or name in ("R-CAPACITY", "R-SOAK")),
                    "unknown related case or missing source")
            policy[name] = dict(refs=sources, related=links, role=rule["role"], limit=reason)
    require(len(policy) == len(catalog) == 30 and policy.keys() == expected.keys(), "missing common case")
    return policy


def url(ref):
    rfc, number = ref.split("/")
    anchor = "appendix" if number[0].isalpha() else "section"
    return f"https://www.rfc-editor.org/rfc/rfc{rfc}.html#{anchor}-{number}"


def references():
    refs = {s for row in common_rules().values() for s in row["refs"]}
    refs.update(s for row in profiles().values() for s in row["refs"])
    refs.update(s for row in plug_rules().values() for s in row)
    refs.update(["7252/5.4.1", "7252/5.10.7", "7252/5.8.2", "7252/4.2", "7959/2.2", "7959/2.4"])
    return refs


def file_index(directory):
    originals, headings = {}, {}
    docs = errata_review.expanded()["scope"]
    refs = references()
    for doc in docs:
        path = directory/(doc.lower()+".txt")
        data = path.read_bytes()
        require(0 < len(data) < 1_500_000 and doc[3:].encode() in data[:2000], "wrong RFC document")
        originals[doc] = dict(bytes=len(data), sha256=sha256(data).hexdigest())
        # The original plain text indents TOC entries. Only unindented
        # section labels are eligible. Count LF, not form-feed, as newline.
        lines = data.decode("utf-8-sig").split("\n")
        for ref in sorted(s for s in refs if s.startswith(doc[3:]+"/")):
            label = ref.split("/")[1]+".  "
            hits = [i for i, line in enumerate(lines, 1) if line.startswith(label)]
            require(len(hits) == 1, f"review {ref} heading candidates {hits}")
            headings[ref] = hits[0]
    require(headings.keys() == references(), "missing original document")
    return dict(originals=originals, headings=headings)


def current():
    raw = INDEX.read_bytes().replace(b"\r\n", b"\n")
    require(sha256(raw).hexdigest() == PIN, "changed original RFC source register")
    index = json.loads(raw)
    require(set(index["originals"]) == set(errata_review.expanded()["scope"])
            and index["headings"].keys() == references()
            and {"RFC"+s.split("/")[0] for s in references()} == index["originals"].keys(), "changed source coverage")
    return dict(**index, link=lowpan_cases.current(), cases=common_rules(), plug=plug_rules(), profiles=profiles())


def verify(directory):
    data = file_index(directory)
    record = current()
    require(data == {k: record[k] for k in data}, "changed original document or section position")
    print(len(data["originals"]), "originals", len(data["headings"]), "sections",
          len(record["cases"]), "common rules", len(record["plug"]), "test descriptions")


def fetch(directory):
    directory.mkdir()
    for document, pin in current()["originals"].items():
        name = document.lower()+".txt"
        with urllib.request.urlopen("https://www.rfc-editor.org/rfc/"+name, timeout=30) as response:
            data = response.read(pin["bytes"]+1)
        require(sha256(data).hexdigest() == pin["sha256"], f"changed original for {document}")
        with (directory/name).open("xb") as stream:
            stream.write(data)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("originals", type=Path)
    parser.add_argument("--fetch", action="store_true", help="retrieve exact originals into a new directory")
    args = parser.parse_args()
    if args.fetch:
        fetch(args.originals)
    verify(args.originals)
