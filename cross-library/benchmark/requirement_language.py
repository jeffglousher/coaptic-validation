"""Locate normative language for review. A marker is neither a requirement nor a grade."""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import re

import case_sources
import errata_review
from replay import require

INDEX = Path(__file__).parent/"fixtures/language-20261216.json"
PIN = "23ab87c2e84f015d093c98f72faabfa59de3c85fb68550f4a795f1ff134edf6c"
TERM = re.compile(r"\b(?:MUST|SHALL|SHOULD|REQUIRED|RECOMMENDED|MAY|OPTIONAL)\b")
TITLE = re.compile(r"^(?:Appendix )?((?:[A-Z]|\d+)(?:\.\d+)*)\.(?:  |(?<=\d\.\d\.) )\S")
NOTE = ("The index locates upper-case words in the pinned text. Conventions, quotations and examples "
        "can contain these words. A search term like MUST can be followed by NOT. One sentence may impose several duties or none. Requirements can "
        "also appear without these words. Read each full section, updates and errata before grading. "
        "A related test can cover only part of a rule. No entry grants a pass or an exclusion.")


def scan(directory):
    result = {}
    for name, item in case_sources.current()["originals"].items():
        data = (directory/(name.lower()+".txt")).read_bytes()
        require(sha256(data).hexdigest() == item["sha256"], "changed original "+name)
        section = ""
        rows = []
        for n, text in enumerate(data.decode("utf-8-sig").split("\n"), 1):
            title = TITLE.match(text)
            if title:
                section = title[1]
            # Retain the literal positive word. A separate review identifies
            # negation, including wrapped prose, qualifications and exceptions.
            rows.extend([section, n, match.start()+1, match[0]] for match in TERM.finditer(text))
        result[name] = rows
    return result


def load():
    raw = INDEX.read_bytes().replace(b"\r\n", b"\n")
    require(sha256(raw).hexdigest() == PIN, "changed RFC language register")
    data = json.loads(raw)
    require(data.keys() == case_sources.current()["originals"].keys()
            and sum(map(len, data.values())) == 2831, "missing original or marker")
    return data


# Keys use the RFC number and LF-based line, followed by the one-based
# occurrence on that line. Content is a scoped interpretation, never the
# fragment returned by TERM. Preserve the original even when corrected.
def review():
    result = {}

    def add(ref, positions, role, expectation, boundary, correction=None):
        for pos in positions.split():
            line, _, ordinal = pos.partition(".")
            key = ref.split("/")[0]+"-"+line+"-"+(ordinal or "1")
            require(key not in result, "duplicate reviewed position")
            result[key] = dict(section=ref, role=role, expectation=expectation,
                               boundary=boundary, correction=correction)

    def con(pos, role, test, scope):
        add("7252/4.2", pos, role, test, scope)
    con("1147", "CON recipient", "Acknowledge a valid CON or reject it with a matching Reset when context is missing.",
        "Location separate CON and CORE_31 cover distinct inputs. Malformed and unsupported classes remain separate.")
    con("1153 1154", "ACK sender", "Echo the CON message ID. Allow an Empty ACK or one carrying a response.",
        "GET timing and common requests check piggybacking. A separate CON response has a stricter Empty requirement.")
    con("1155 1156", "Reset sender", "An Empty Reset echoes the CON message ID.",
        "Location separate CON and CORE_31 are related. Matching only the message type is insufficient.")
    con("1160", "ACK or Reset recipient", "Never answer an ACK or Reset with an ACK or Reset.",
        "Piggybacked Location trials cover ACK recipients only. Add Reset inputs.")
    con("1167", "CON sender", "Track both timeout and retransmission counter for each outstanding CON.",
        "R-FIRST-LOSS and I-FIRST-LOSS see one retry only. Inspect repeated backoff and terminal behavior.")
    con("1196", "CON sender", "Keep retransmissions inside MAX_TRANSMIT_SPAN and respect minimum spacing.",
        "The one-loss fixture time budget is not a full backoff check.")
    con("1200", "CON sender", "Early abandonment is permitted, for example after cancellation or a separate response.",
        "Test the selected application guarantee independently of this permission.")
    con("1208 1209", "Responder", "Retain the ability to acknowledge the request after the separate response is acknowledged.",
        "CORE_16 is related. Require a lost request ACK plus a repeated request after response acknowledgement.")
    icmp = "Check ICMP support and injected error evidence. Packet loss alone gives no credit."
    con("1213", "CON sender", "An ICMP error may lead to early termination.", icmp)
    con("1215", "CON sender", "Before acting, check the reported ports and original CoAP header including ID and token.", icmp)
    con("1219", "CON sender", "Prefer ignoring ICMP if the API prevents attribution checks.", icmp)
    con("1221", "CON sender", "When following the §4.6 sizing note, prefer ignoring Packet Too Big.", icmp)
    con("1223", "CON sender", "Otherwise prefer using Packet Too Big for path MTU discovery.", icmp)
    con("1224", "CON sender", "Prefer ignoring Source Quench and Time Exceeded.", icmp)
    con("1226", "CON sender", "Vetted unreachable or parameter problem errors may signal send failure to the application.", icmp)
    add("7252/4.3", "1249", "NON sender", "Do not send an Empty NON.",
        "P-NON and the Location NON response contain nonempty codes. Negative framing remains open.")
    add("7252/4.3", "1249.2", "NON recipient", "Never acknowledge a NON with an ACK.",
        "Inspect P-NON and separate NON response traffic. A Reset is distinct.")
    add("7252/4.3", "1250 1254 1255", "NON recipient",
        "Reject when context is missing. Always discard a rejected NON. A matching Reset is optional.",
        "The NON Location probes distinguish returned challenges from wire silence. Silence alone is inconclusive.")
    add("7252/4.3", "1259", "NON sender", "Repeated copies are optional within retransmission and congestion limits.",
        "Check intended repetitions separately from network duplication.")
    add("7252/5.2.2", "1846 1858", "Server", "After an Empty ACK, keep the response separate even on a retry.",
        "P-SEPARATE covers the normal sequence. CORE_16 and a lost ACK are needed for the retry path.")
    add("7252/5.2.2", "1862", "Client", "Only an Empty ACK acknowledges a separate CON response.",
        "Separate CON Location reader verifies all four bytes and rejects contradictory replies.")
    add("7252/5.2.2", "1863", "Server", "Stop response retries on a matching ACK or Reset.",
        "Check for no further response retries across a retry interval, even with a matching nonempty ACK.")
    add("7252/5.2.3", "1883", "Server", "Prefer NON for a response to a NON request.",
        "P-NON is one selected fixture. The protocol permits cross-type replies.")
    add("7252/5.2.3", "1885", "Client", "Handle CON replies to NON and NON replies before or after the ACK of CON.",
        "Separate NON Location trials cover only the ACK-first ordering for a CON request.")
    add("7252/5.4.1", "2049", "Non-proxy option recipient", "Ignore an ordinary unknown elective option.",
        "Location controls include elective 65000 and each reserved option alone. EID 4949 adds a distinct condition.")
    add("7252/5.4.1", "2053 2054", "Non-proxy server",
        "For an unknown critical option in a CON request return 4.02. Diagnostic content is recommended.",
        "Critical response option 65001 is the other direction. Require a server-side CON request test.")
    add("7252/5.4.1", "2058", "Non-proxy client", "Reject an unknown critical option in a separate CON or piggybacked response.",
        "Use critical 65001 in each form. Compare Empty Reset to silent rejection separately.")
    add("7252/5.4.1", "2062", "Non-proxy recipient of a NON message", "Reject a NON containing an unknown critical option.",
        "The NON critical response probe does not cover a NON request.")
    add("7252/5.10.7", "3157", "Interpreting cache", "Mark stored responses for the identified Location stale.",
        "Requires matching cache entries and cache evidence. An origin client exchange is insufficient.")
    add("7252/5.10.7", "3164", "Location-Path producer", "Do not encode a dot or double-dot segment.",
        "CORE_18 and the response controls use normal path segments only.")
    add("7252/5.10.7", "3180", "Client",
        "Reject the response when an unsupported reserved option accompanies Location-Path or Location-Query.",
        "Verified correction replaces the original error-response instruction. P-LOCATION-RESERVED covers separate CON. P-LOCATION-FORMS covers ACK and NON.", "4949")
    add("7252/7.2.1", "3593", "Discovery producer", "Use 16-bit unsigned decimal content-format identifiers.",
        "P-DISCOVERY checks a selected resource set. Check limits and encoding separately.")
    add("7252/7.2.1", "3597", "Discovery producer",
        "Multiple formats may share a quoted space-separated value. Use at most one ct attribute on the link.",
        "EID 5078 adds the uniqueness rule. Parser tolerance is distinct from link generation.", "5078")
    add("7959/2.2", "516", "Block2 requester and responder",
        "The requester clears M. The server ignores the received M bit.",
        "P-BLOCK2, I-BLOCK2 and loss variants inspect the sender. Dedicated paired receiver controls test the other obligation.")
    add("7959/2.2", "525 526", "UDP sender and request recipient",
        "Do not send SZX 7. Reject a request carrying it with 4.00.",
        "A 64-byte block trial gives no reserved-size credit. Separate reliable transports and BERT.")
    add("7641/4.5.1", "981", "Observe server", "Limit simultaneous outstanding notifications and responses to NSTART.",
        "OBS_11 is related. Inspect outstanding exchanges per client, including the NON waiting interval.")
    add("7641/4.5.1", "990 992 993", "Observe server",
        "Prefer at most one NON notification per client RTT on average. Without an estimate prefer at most one per three seconds and slower when feasible.",
        "The retained five-second diagnostic has no measured RTT. Do not promote the two-second pilot.")
    add("8974/2.2.2", "298 304", "UDP client", "Use a CON for trial support detection and avoid other possible format errors.",
        "P-EXT-TOKEN needs discovery evidence. A configured long-token success alone is insufficient.")
    add("8974/2.2.2", "331", "UDP client", "Avoid treating an address as proof of support indefinitely.",
        "Require cache lifetime and changed-address evidence. A one-shot request cannot test expiry.")
    limit = "Verify extension support and distinguish temporary pressure from permanent size limits."
    add("8974/2.2.2", "346", "UDP server",
        "When supporting extended tokens, never reject a message because the token length cannot be handled.", limit)
    add("8974/2.2.2", "349", "UDP server", "Prefer 5.03 for a temporary inability to handle the token.", limit)
    add("8974/2.2.2", "351", "UDP server", "Prefer 4.00 for a permanent inability to handle the token.", limit)
    return result


def records(audit):
    seen, counts = set(), Counter()
    for name, rows in audit["markers"].items():
        for section, line, col, term in rows:
            counts[name, line] += 1
            key = f"{name[3:]}-{line}-{counts[name, line]}"
            item = audit["readings"].get(key)
            if item:
                seen.add(key)
                require(item["section"] == name[3:]+"/"+section, "misplaced reading "+key)
            yield dict(marker=key, document=name, section=section or "front matter", line=line, column=col,
                       literal=term, review="Scoped interpretation" if item else "Unreviewed reference",
                       role=item["role"] if item else "", interpretation=item["expectation"] if item else "",
                       verified_correction=item["correction"] if item else None,
                       limitations=item["boundary"] if item else "",
                       source=f"https://www.rfc-editor.org/rfc/{name.lower()}.txt")
    require(seen == audit["readings"].keys(), "unknown review position")


def current():
    audit = dict(markers=load(), readings=review())
    list(records(audit))
    status = {r["errata_id"]: r for r in errata_review.expanded()["items"]}
    for item in audit["readings"].values():
        if correction := item["correction"]:
            require(correction in status, "unknown correction")
            row = status[correction]
            require(row["errata_status_code"] == "Verified"
                    and row["doc-id"][3:]+"/"+row["section"] == item["section"], "wrong correction")
    return audit


def check(saved):
    require(saved == current(), "changed requirement review")


def summary(audit):
    total = sum(map(len, audit["markers"].values()))
    reviews = len(audit["readings"])
    return (f"{total:,} markers in {len(audit['markers'])} original documents. "
            f"{reviews:,} have scoped interpretations. {total-reviews:,} remain unreviewed.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("originals", type=Path)
    args = parser.parse_args()
    audit = current()
    require(scan(args.originals) == audit["markers"], "different source positions")
    print(summary(audit))
