"""Locate normative language for review. A marker is neither a requirement nor a grade."""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import re

import case_sources
import block_readings
import qblock_readings
import tag_readings
import echo_readings
import response_readings
import extension_readings
import stream_readings
import problem_readings
import cbor_readings
import trace_readings
import combined_readings
import token_readings
import token_matching
import message_readings
import base_readings
import method_readings
import group_readings
import group_scope
import security_readings
import dtls_readings
import raw_key_readings
import lowpan_readings
import rd_readings
import edhoc_readings
import dtls13_readings
import extended_nd_readings
import lowpan_nd_readings
import ipv6_nd_readings
import group_oscore_readings
import oscore_readings
import oscore_roles
import proxy_readings
import discovery_readings
import observe_readings
import errata_review
import source_blocks
import combined_example
from replay import require

INDEX = Path(__file__).parent/"fixtures/language-20261216.json"
PIN = "d4f5c5593bb97a1099a0d1f9f8758049a8be225e67058d7fae3e70a39f5ab98e"
TERM = re.compile(r"\b(?:MUST|SHALL|SHOULD|REQUIRED|RECOMMENDED|MAY|OPTIONAL)\b")
NEGATIVE = INDEX.with_name("negation-20261216.json")
NEGATIVE_PIN = "9b5b8c28f00fa48c96209c1f1d52267fd198cb9bbbdff2c7680461cd409b3405"
TITLE = re.compile(r"^(?:Appendix )?((?:[A-Z]|\d+)(?:\.\d+)*)(?:\.(?:  |(?<=\d\.\d\.) )|(?<=^Appendix [A-Z]): )\S")
NOTE = ("The index locates upper-case words in the pinned text. Conventions, quotations and examples "
        "can contain these words. The phrase includes adjacent NOT, including across one line break. "
        "One sentence may impose several duties or none. Requirements can "
        "also appear without these words. Read each full section, updates and errata before grading. "
        "A related test can cover only part of a rule. No entry grants a pass or an exclusion.")


def negation(lines, line, col, term):
    """Locate an adjacent uppercase NOT token, including a single soft line break."""
    text=lines[line-1]
    end=col-1+len(term)
    require(text[col-1:end]==term,"term shifted in source")
    if term=="RECOMMENDED":
        left=text[:col-1]
        if re.search(r"\bNOT[ \t]+$",left):
            return line
        if line>1 and not left.strip() and re.search(r"\bNOT[ \t]*$",lines[line-2]):
            return line-1
    if term in ("MUST","SHALL","SHOULD"):
        right=text[end:]
        if re.match(r"^[ \t]+NOT\b",right):
            return line
        if line<len(lines) and not right.strip() and re.match(r"^[ \t]*NOT\b",lines[line]):
            return line+1
    return None


def negative_lines(directory,markers):
    result={}
    for doc,pin in case_sources.current()["originals"].items():
        raw=(directory/(doc.lower()+".txt")).read_bytes()
        require(sha256(raw).hexdigest()==pin["sha256"],"changed original "+doc)
        lines=raw.decode("utf-8-sig").split("\n")
        counts=Counter()
        for _,line,col,term in markers[doc]:
            counts[line]+=1
            if number:=negation(lines,line,col,term):
                result[f"{doc[3:]}-{line}-{counts[line]}"]=number
    return result


def negatives():
    raw=NEGATIVE.read_bytes().replace(b"\r\n",b"\n")
    require(sha256(raw).hexdigest()==NEGATIVE_PIN,"changed negation index")
    return json.loads(raw)


def populated(row,fields):
    return all(isinstance(row[name],str) and row[name].strip() for name in fields)


def passage_index(passages,documents):
    by_doc={name:{} for name in documents}
    for item in passages:
        number,section=item["section"].split("/")
        doc="RFC"+number
        first,last=item["first"],item["last"]
        require(doc in by_doc and section and type(first) is int and type(last) is int
                and 1<=first<=last and populated(item,("role","expectation","boundary")),
                "invalid supplementary reference")
        require(first not in by_doc[doc],"duplicate supplementary anchor")
        by_doc[doc][first]=(last,section)
    return by_doc


def check_ranges(doc,spans,sections,lines):
    def content(line):
        return line.strip() and not re.search(r"^RFC [0-9]+ |\[Page +[0-9]+\]",line)
    for first,(last,expected) in spans.items():
        require(last<=len(sections) and set(sections[first-1:last])=={expected},
                f"wrong section for {doc} lines {first}-{last}")
        require(any(content(line) for line in lines[first-1:last]),
                f"no source text for {doc} lines {first}-{last}")


def scan(directory,passages=()):
    result = {}
    originals=case_sources.current()["originals"]
    spans=passage_index(passages,originals)
    for name, item in originals.items():
        data = (directory/(name.lower()+".txt")).read_bytes()
        require(sha256(data).hexdigest() == item["sha256"], "changed original "+name)
        section = ""
        sections = []
        rows = []
        lines=data.decode("utf-8-sig").split("\n")
        for n, text in enumerate(lines, 1):
            title = TITLE.match(text)
            if title:
                section = title[1]
            elif text in ("Acknowledgements", "Acknowledgments", "Contributors", "Authors' Addresses", "Author's Address"):
                section = text
            sections.append(section)
            # Retain the literal positive word. A separate review identifies
            # negation, including wrapped prose, qualifications and exceptions.
            rows.extend([section, n, match.start()+1, match[0]] for match in TERM.finditer(text))
        check_ranges(name,spans[name],sections,lines)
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

    def add(ref, positions, role, expectation, boundary, correction=None, kind="Scoped interpretation"):
        for pos in positions.split():
            line, _, ordinal = pos.partition(".")
            key = ref.split("/")[0]+"-"+line+"-"+(ordinal or "1")
            require(key not in result, "duplicate reviewed position")
            result[key] = dict(section=ref, role=role, expectation=expectation,
                               boundary=boundary, correction=correction, kind=kind)

    def con(pos, role, test, scope):
        add("7252/4.2", pos, role, test, scope)
    con("1147", "CON recipient", "Acknowledge a valid CON or reject it with a matching Reset when context is missing.",
        "Location separate CON and CORE_31 cover distinct inputs. Malformed and unsupported classes remain separate.")
    con("1153 1154", "ACK sender", "Echo the CON message ID. Allow an Empty ACK or one carrying a response.",
        "GET timing and common requests check piggybacking. A separate CON response has a stricter Empty requirement.")
    con("1155 1156", "Reset sender", "An Empty Reset echoes the CON message ID.",
        "Location separate CON and CORE_31 are related. Matching only the message type is insufficient.")
    con("1160", "ACK or Reset recipient", "Never answer an ACK or Reset with an ACK or Reset.",
        "O-EMPTY-ACK and O-EMPTY-RST use unsolicited inputs. Silence alone cannot prove receipt.")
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
    add("7252/5.2.2", "1862", "Client", "A client acknowledging a separate CON response must send an Empty ACK.",
        "Check the Empty ACK and MID. A matching nonempty ACK still stops retries at the sender. Include the tagged A resumption.")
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
        "O-CRITICAL-CON checks server replies. Critical response option 65001 tests the opposite direction.")
    add("7252/5.4.1", "2058", "Non-proxy client", "Reject an unknown critical option in a separate CON or piggybacked response.",
        "Use critical 65001 in each form. Compare Empty Reset to silent rejection separately.")
    add("7252/5.4.1", "2062", "Non-proxy recipient of a NON message", "Reject a NON containing an unknown critical option.",
        "O-CRITICAL-NON checks requests separately from the NON Location response trials.")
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
    add("7252/4.4", "1302", "ACK or Reset sender", "Echo the received message ID.",
        "Match the message ID and source endpoint. The token identifies a different layer.")
    add("7252/4.4", "1305", "CON or NON sender", "Never reuse a message ID to the same endpoint within EXCHANGE_LIFETIME.",
        "Distinguish retransmissions, directional sender spaces and ACK or Reset echoes. Check the declared lifetime.")
    add("7252/5.4", "2039", "Option sender", "Omit options undefined for this method or response code.",
        "The 65001 negative requests are deliberate test inputs. The origin sender check inspects echoed options with 4.02.")
    add("7252/5.4", "2040", "Option recipient", "Treat options undefined for this method or response code as unrecognized.",
        "Determine whether an extension defines the option for this specific message before applying §5.4.1.")
    add("7252/5.4.3", "2118", "Request recipient", "Treat an out-of-range option length in a request as unrecognized.",
        "Test both critical and elective length limits. This clause is scoped to requests.")
    add("7252/5.4.4", "2124", "Option sender", "Prefer omitting the option when the default is intended.",
        "Requires a defined default and evidence of the intended value.")
    add("7252/5.4.4", "2126", "Option recipient", "Assume a defined default when the option is absent.",
        "Compare explicit and omitted values only when a default exists.")
    add("7252/5.4.5", "2144", "Option sender", "A repeatable option can be included multiple times.",
        "P-PATH and I-PATH use ordered segments. Check each option definition separately.")
    add("7252/5.4.5", "2145", "Option sender", "Never repeat a non-repeatable option.",
        "Check the occurrence limit of each option. Distinguish Block1 from Block2.")
    add("7252/5.4.5", "2150", "Option recipient", "Treat every occurrence after the allowed count as unrecognized.",
        "Exercise both critical and elective excess occurrences.")
    add("7252/5.5", "2207", "Body sender", "Omit payloads when the method or response code does not define one.",
        "Check the applicable method or response and its extensions. The fixture sends bodyless GET requests.")
    add("7252/5.5", "2208", "Body recipient", "Ignore an undefined payload for the method or response code.",
        "Require a paired input and observe the result outside the recipient.")
    add("7252/5.5.1", "2219", "Representation consumer", "Only attempt payload sniffing in the absence of a content type.",
        "Recommendation. Require application behavior evidence, including the declared type.")
    add("7252/5.5.1", "2224", "Implementation note", "Providing a content format whenever possible is a quality expectation here.",
        "The text expressly declines to make it a protocol SHOULD. Profiles can set their own requirements.",
        kind="Contextual recommendation")
    add("7252/5.5.2", "2252", "Error response sender", "Use UTF-8 Net-Unicode for diagnostics without a Content-Format.",
        "A partial block cannot establish the complete encoding. Review RFC 5198 separately for non-ASCII or control text.")
    add("7252/5.5.2", "2260", "Error response sender", "Prefer an empty payload when there is no additional diagnostic information.",
        "Check the specific recommendation for an unknown critical option and the diagnostic meaning separately.")
    add("7252/5.8.1", "2609", "GET server", "Prefer 2.05 or 2.03 for a successful GET.",
        "The ordinary /test fixture selects 2.05 and an exact body. Conditional ETag validation needs a separate request.")
    block_readings.populate(add)
    qblock_readings.populate(add)
    tag_readings.populate(add)
    echo_readings.populate(add)
    response_readings.populate(add)
    extension_readings.populate(add)
    stream_readings.populate(add)
    problem_readings.populate(add)
    cbor_readings.populate(add)
    trace_readings.populate(add)
    combined_readings.populate(add)
    token_readings.populate(add)
    token_matching.populate(add)
    message_readings.populate(add)
    base_readings.populate(add)
    method_readings.populate(add)
    group_readings.populate(add)
    group_scope.populate(add)
    security_readings.populate(add)
    dtls_readings.populate(add)
    raw_key_readings.populate(add)
    lowpan_readings.populate(add)
    rd_readings.populate(add)
    edhoc_readings.populate(add)
    dtls13_readings.populate(add)
    extended_nd_readings.populate(add)
    lowpan_nd_readings.populate(add)
    ipv6_nd_readings.populate(add)
    group_oscore_readings.populate(add)
    oscore_readings.populate(add)
    oscore_roles.populate(add)
    proxy_readings.populate(add)
    discovery_readings.populate(add)
    observe_readings.populate(add)
    add("9175/3.8", "995", "Protected Block2 server",
        "Use ETag with Block2 for protection equivalent to RFC 9175 §3.5.1.",
        "Do not apply this stronger condition to an ordinary unprotected Block2 transfer.")
    add("9175/3.8", "996", "Protected Block2 server",
        "For that protection level, never reuse an ETag for different representations of the resource.",
        "Exercise version changes across messages. A fixed representation is insufficient.")
    add("8974/2.2.2", "298", "UDP client", "Use a CON when detecting support by trial.",
        "P-EXT-TOKEN needs discovery evidence. A configured long-token success alone is insufficient.")
    add("8974/2.2.2", "304", "UDP client", "Prefer a probe with no other possible format error.",
        "The example GET is one choice. A Reset does not say which field caused the format error.")
    add("8974/2.2.2", "331", "UDP client", "Avoid treating an address as proof of support indefinitely.",
        "Require cache lifetime and changed-address evidence. A one-shot request cannot test expiry.")
    limit = "Verify extension support and distinguish temporary pressure from permanent size limits."
    add("8974/2.2.2", "346", "UDP server",
        "When supporting extended tokens, do not reject at the message layer for an unsupported length. "
        "A correlated error with the full token differs from Reset.", limit)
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
            negative = audit["negative_lines"].get(key)
            phrase = term if negative is None else "NOT "+term if term=="RECOMMENDED" else term+" NOT"
            if item:
                seen.add(key)
                require(item["section"] == name[3:]+"/"+section, "misplaced reading "+key)
            yield dict(marker=key, document=name, section=section or "front matter", line=line, column=col,
                       phrase=phrase, not_line=negative, literal=term, review=item["kind"] if item else "Unreviewed reference",
                       role=item["role"] if item else "", interpretation=item["expectation"] if item else "",
                       verified_correction=item["correction"] if item else None,
                       limitations=item["boundary"] if item else "",
                       source=f"https://www.rfc-editor.org/rfc/{name.lower()}.txt")
    require(seen == audit["readings"].keys(), "unknown review position")


def current():
    audit = dict(example=combined_example.inspect(combined_example.compose()),
                 blocks=source_blocks.pinned(),markers=load(), negative_lines=negatives(), readings=review(), context=block_readings.context()+qblock_readings.context()+tag_readings.context()+echo_readings.context()+token_readings.context()+token_matching.context()+message_readings.context()
                 +observe_readings.context()+method_readings.context()+group_readings.context()
                 +security_readings.context()+proxy_readings.context()+discovery_readings.context()
                 +response_readings.context()+extension_readings.context()
                 +stream_readings.context()+problem_readings.context()+cbor_readings.context()+trace_readings.context()
                 +combined_readings.context()+group_scope.context()+dtls_readings.context()+oscore_readings.context()+oscore_roles.context()+raw_key_readings.context()
                 +lowpan_readings.context()+rd_readings.context()+edhoc_readings.context()+dtls13_readings.context()
                 +extended_nd_readings.context()+lowpan_nd_readings.context()+ipv6_nd_readings.context()
                 +group_oscore_readings.context())
    passage_index(audit["context"],audit["markers"])
    # A same-section truncation can keep the heading but lose its condition after a page break.
    spans="\n".join(sorted(f"{r['section']} {r['first']} {r['last']}" for r in audit["context"]))
    require(sha256(spans.encode()).hexdigest()=="71975e12e007fd0ec4c0f69eb6455c4f3691b9f8e0aa1b06df33732ecb658a71",
            "recheck supplemental source ranges")
    rows=list(records(audit))
    require(all(populated(r,("role","interpretation","limitations","review"))
                and r["review"]!="Unreviewed reference" for r in rows),"missing marker review")
    status = {r["errata_id"]: r for r in errata_review.expanded()["items"]}
    require(not any(r["doc-id"]=="RFC9668" for r in status.values()),"revisit combined request errata")
    require(not any(r["doc-id"]=="RFC8974" for r in status.values()),"revisit extended token errata")
    require(status["8589"]["errata_status_code"] == "Verified"
            and (status["8589"]["doc-id"],status["8589"]["section"]) == ("RFC8949","5.6.1")
            and all(status[k]["errata_status_code"] == "Reported" for k in ("9408","9409")),
            "revisit CBOR key equivalence and extension scope")
    for doc,held,reported in (("RFC6655",{"3760"},{"3987","3990"}),
                              ("RFC6347",set(),{"3917","4103","4104","4105","4642","5026","5186","5903","8089"})):
        for k in held|reported:
            require(status[k]["doc-id"]==doc and status[k]["errata_status_code"]==
                    ("Reported" if k in reported else "Held for Document Update"),"revisit DTLS source rulings")
    for k,section,ruling in (("8229","7.3","Verified"),("8230","8.4","Held for Document Update")):
        require((status[k]["doc-id"],status[k]["section"],status[k]["errata_status_code"])==
                ("RFC8613",section,ruling),"revisit OSCORE source rulings")
    require((status["5013"]["doc-id"],status["5013"]["section"],status["5013"]["errata_status_code"])
            ==("RFC7250","7","Held for Document Update")
            and not any(r["doc-id"]=="RFC7251" for r in status.values()),"revisit raw key and CCM sources")
    require({k:(v["doc-id"],v["section"],v["errata_status_code"]) for k,v in status.items()
             if v["doc-id"] in ("RFC4944","RFC6282")} == {
                 "4359":("RFC4944","5.1","Verified"), "6194":("RFC4944","6","Verified"),
                 "4814":("RFC6282","1","Rejected")},"revisit link-layer errata")
    require(not any(r["doc-id"]=="RFC9176" for r in status.values()),"revisit Resource Directory errata")
    require({key:(r["section"],r["errata_status_code"]) for key,r in status.items()
             if r["doc-id"]=="RFC9528"} == {"8258":("C.2","Reported"),"8272":("5.4.2","Reported")},
            "revisit EDHOC errata")
    require({key:(r["section"],r["errata_status_code"]) for key,r in status.items()
             if r["doc-id"]=="RFC9147"} == {
                 "8100":("4.1","Verified"), "8141":("4","Reported"), "8066":("5","Reported"),
                 "8048":("5.2","Reported"), "8067":("5.3","Reported"), "8051":("6.1","Reported"),
                 "8107":("7","Reported"), "8108":("7.2","Reported"), "8047":("8","Reported"),
                 "8050":("8","Reported")}, "revisit DTLS 1.3 errata")
    require({key:(r["section"],r["errata_status_code"]) for key,r in status.items()
             if r["doc-id"]=="RFC8505"} == {
                 "5557":("Abstract","Held for Document Update"), "5574":("9.1.","Verified"),
                 "8433":("5.5","Verified"), "8484":("9.1","Verified")}, "revisit extended ND errata")
    require({key:(r["section"],r["errata_status_code"]) for key,r in status.items()
             if r["doc-id"]=="RFC6775"} == {"8338":("4.3","Verified")}, "revisit base ND errata")
    held="Held for Document Update"
    require({key:(r["section"],r["errata_status_code"]) for key,r in status.items()
             if r["doc-id"]=="RFC4861"} == {
                 "1317":("In Appendix F, it says:",held),"1595":("2.2","Verified"),
                 "2709":("Appendix C","Verified"),"2797":("Appendix C",held),
                 "3154":("6.2.1","Verified"),"3367":("4.2","Rejected"),
                 "3440":("3.1",held),"4461":("6.2.3","Verified"),"6983":("11.1","Verified"),
                 "7939":("7.1.1",held),"7940":("7.1.2",held),"7941":("6.1.1",held),
                 "7942":("6.1.2",held),"7943":("8.1",held),"8055":("4.2",held)},
            "revisit IPv6 ND errata")
    require(not any(r["doc-id"]=="RFC10021" for r in status.values()),"revisit Group OSCORE errata")
    for item in audit["readings"].values():
        if correction := item["correction"]:
            require(correction in status, "unknown correction")
            row = status[correction]
            require(row["errata_status_code"] == "Verified"
                    and row["doc-id"][3:]+"/"+row["section"] == item["section"], "wrong correction")
    return audit


def check(saved):
    require(source_blocks.encoded(saved)==source_blocks.encoded(current()), "changed requirement review")


def summary(audit):
    total = sum(map(len, audit["markers"].values()))
    indexed={(k[3:],row[1]) for k,rows in audit["markers"].items() for row in rows}
    shared=sum(any((p["section"].split("/")[0],line) in indexed for line in range(p["first"],p["last"]+1))
               for p in audit["context"])
    reviews = len(audit["readings"])
    duties = sum(r["kind"] == "Scoped interpretation" for r in audit["readings"].values())
    return (f"{total:,} markers in {len(audit['markers'])} original documents. "
            f"{duties:,} have scoped interpretations and {reviews-duties:,} are classified as context. "
            f"{total-reviews:,} keyword markers remain unclassified. Clause coverage outside the register remains open. Of {len(audit['context'])} additional passages, "
            f"{shared} overlap indexed lines. These counts describe source review only.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("originals", type=Path)
    args = parser.parse_args()
    audit = current()
    require(source_blocks.rebuild(args.originals,case_sources.current()["originals"],TITLE)==audit["blocks"],
            "different original text blocks")
    require(combined_example.verify_source(args.originals)==audit["example"],"published example mismatch")
    list(source_blocks.rows(audit))
    require(scan(args.originals,audit["context"]) == audit["markers"], "different source positions")
    require(negative_lines(args.originals,audit["markers"])==audit["negative_lines"],"different negation positions")
    print(summary(audit))
