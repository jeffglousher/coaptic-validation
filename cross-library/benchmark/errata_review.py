"""Compare scoped RFC Editor records without granting any implementation credit."""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import re
import urllib.request

from replay import require

HERE = Path(__file__).resolve().parent
FILE = "errata-catalog-1.json"
SEAL = "f2ca053926ab40113b281a96e817c5097213636a21ae7c9113f79f26914d8e1b"
URL = "https://www.rfc-editor.org/api/v1/errata.json"
MAXIMUM = 16 * 1024**2
KEYS = ("doc-id", "errata_id", "errata_status_code", "section", "errata_type_code", "update_date")
COUNTS = {"Verified": 8, "Reported": 13, "Held for Document Update": 4, "Rejected": 5}
# Notes are scoped interpretations. They do not expand a passing test.
REVIEW = {
    "4948": "Applies to caches. An origin-server result gives no cache credit.",
    "4949": "Reserved response options alongside Location-Path or Location-Query need a specific client test.",
    "4954": "Registry terminology only. No endpoint verdict changes.",
    "5078": "A produced link cannot repeat ct. Parser acceptance is a separate question.",
    "7523": "Example labels show byte sizes. Decode SZX as an exponent.",
    "8100": "DTLS 1.3 plaintext ACK uses 26. A DTLS 1.2 result gives no DTLS 1.3 credit.",
    "8229": "Request binding alone cannot establish that an OSCORE server is alive.",
    "8589": "NaN map-key equivalence matters only if the CBOR profile permits these keys.",
}
PENDING = {
    "8230": "The OSCORE fixture has no claim about context invalidation at key limits.",
    "8258": "No EDHOC CDDL compliance claim from these exchanges.",
    "8272": "Volatile EDHOC testing gives no identifier persistence credit.",
}


def scope():
    ids = [r["id"].replace(" ", "") for r in json.loads((HERE/"capabilities.json").read_bytes())["standards"]]
    require(len(ids) == len(set(ids)) and all(re.fullmatch(r"RFC[1-9]\d+", r) for r in ids),
            "unrecognized standards catalog")
    # Legacy group claims, DTLS 1.3, registry updates and EDHOC vectors.
    return sorted(set(ids) | {"RFC7390", "RFC9147", "RFC9423", "RFC9529", "RFC9876"})


def project(data, documents=None):
    require(isinstance(data, list) and data, "missing RFC Editor index")
    items = []
    ids = set()
    standards = set(scope() if documents is None else documents)
    for row in data:
        require(isinstance(row, dict) and re.fullmatch(r"RFC\d+", row["doc-id"]),
                "invalid RFC index row")
        if row["doc-id"] not in standards:
            continue
        item = {k: row[k] for k in KEYS}
        key = item["errata_id"]
        require(key.isascii() and key.isdecimal() and int(key)>0 and key not in ids,
                "duplicate or invalid erratum")
        ids.add(key)
        text = [row[k] for k in ("orig_text", "correct_text", "notes")]
        item["content_sha256"] = sha256(json.dumps(text, ensure_ascii=False, separators=(",", ":")).encode()).hexdigest()
        items.append(item)
    return sorted(items, key=lambda v: int(v["errata_id"]))


def load(folder):
    raw = (folder / FILE).read_bytes().replace(b"\r\n", b"\n")
    require(sha256(raw).hexdigest() == SEAL, "replaced errata record")
    doc = json.loads(raw)
    require(doc["url"] == URL and doc["scope"] == scope(), "unreviewed standards coverage")
    require(Counter(x["errata_status_code"] for x in doc["items"]) == COUNTS, "changed errata census")
    require({x["errata_id"] for x in doc["items"] if x["errata_status_code"] == "Verified"} == set(REVIEW),
            "missing correction review")
    for x in doc["items"]:
        k = x["errata_id"]
        x["url"] = "https://www.rfc-editor.org/errata/eid"+k
        x["effect"] = REVIEW.get(k, PENDING.get(k, "No change to the test oracle."))
    return dict(doc, evidence=FILE, evidence_sha256=SEAL, counts=COUNTS)


DELTA = "fixtures/errata-20261216.json"
DELTA_SEAL = "069c6264b5e00b8cc304762eedb271fd2b2b37e021499a424c1c456ff55fe884"
CBOR_REPORTS = {
    "9408": "Sections 2 and 2.1 discuss which extensions a data model uses. "
            "The fixed OSCORE and EDHOC vectors do not test arbitrary CBOR extensions.",
    "9409": "Section 3.4.3 discusses integer equivalence for tags 2 and 3. "
            "Keep exact vector bytes. No bignum equivalence claim follows.",
}


def current():
    """Overlay reported changes without rewriting the historical release or its verdicts."""
    base = load(HERE/"evidence/windows-20261211/extended")
    raw = (HERE/DELTA).read_bytes().replace(b"\r\n", b"\n")
    require(sha256(raw).hexdigest() == DELTA_SEAL, "changed errata supplement")
    delta = json.loads(raw)
    added = delta.pop("added")
    require(delta["base"] == base["evidence_sha256"] and delta["url"] == URL
            and [r["errata_id"] for r in added] == list(CBOR_REPORTS), "wrong errata base or additions")
    for r in added:
        require(r["doc-id"] == "RFC8949" and r["errata_status_code"] == "Reported", "recheck CBOR reports")
        r.update(url="https://www.rfc-editor.org/errata/eid"+r["errata_id"], effect=CBOR_REPORTS[r["errata_id"]])
    items = base["items"] + added
    return dict(delta, items=items, scope=base["scope"], evidence=DELTA, evidence_sha256=DELTA_SEAL,
                counts=dict(Counter(r["errata_status_code"] for r in items)))


TRANSPORT = "fixtures/errata-transport-20261216.json"
TRANSPORT_SEAL = "a4dcff26df8dcb1bb487d09a579bbf549fb92dc95c68132719e50bd8b4d82b70"
TRANSPORT_REVIEW = {
    "1595": "Terminology for asymmetric reachability. No inference from host loopback.",
    "2709": "Check neighbor state transitions with and without a target link-layer address.",
    "3154": "Router advertisement defaults depend on the maximum interval.",
    "3761": "In DTLS concatenate the 16-bit epoch and 48-bit sequence number in wire order.",
    "4359": "Use the corrected non-escape dispatch width when classifying captured frames.",
    "4461": "Match the router advertisement hop limit to the sending interface configuration.",
    "5574": "The first column describes bits. Also consult EID 8484 for the flags field.",
    "6194": "Check the universal/local bit for the pseudo-48-bit address derived from a 16-bit short address.",
    "6983": "Address the neighbor cache when reviewing neighbor advertisements.",
    "8338": "Do not invent reserved bits in the authoritative border router option.",
    "8433": "Identify the registering node and source link address separately with extended registration.",
    "8484": "Use the corrected flags field and two-bit I-field when testing extended registration.",
}
DTLS_REPORTS = {
    "5903": "Version terminology. Distinguish the negotiated wire version from a name.",
    "3987": "DHE-PSK report. The PSK fixture selects the non-DHE suite.",
    "3990": "AES-256 length report. The selected AES-128 profile gains no coverage.",
    "3917": "ClientHello extensions need explicit trace coverage.",
    "4103": "Record the HelloVerifyRequest version independently of the final negotiation.",
    "4104": "Epoch wrap remains outside the host handshake evidence.",
    "4105": "Check invalid-record behavior separately from successful handshake flights.",
    "4642": "Version representation. Keep raw packet fields in the evidence.",
    "5026": "Record size boundaries require dedicated tests.",
    "5186": "Track handshake message sequence and record sequence independently during cookie retries.",
    "8089": "Case ordering in the handshake description supplies no new wire verdict.",
}


def expanded():
    base = current()
    raw = (HERE/TRANSPORT).read_bytes().replace(b"\r\n", b"\n")
    require(sha256(raw).hexdigest() == TRANSPORT_SEAL, "changed transport errata projection")
    more = json.loads(raw)
    extra = more["items"]
    require(more["base"] == base["evidence_sha256"] and more["index"] == base["sha256"]
            and set(more["documents"]).isdisjoint(base["scope"])
            and {r["errata_id"] for r in extra if r["errata_status_code"] == "Verified"} == set(TRANSPORT_REVIEW)
            and {r["errata_id"] for r in extra if r["errata_status_code"] == "Reported"} == set(DTLS_REPORTS),
            "incomplete transport review")
    held = {
        "5013": "Held. Check the registered extension types 19 and 20 against the IANA TLS registry.",
        "3760": "Held. Check explicit nonce uniqueness against the published text.",
    }
    for row in extra:
        key = row["errata_id"]
        row.update(url="https://www.rfc-editor.org/errata/eid"+key,
                   effect=TRANSPORT_REVIEW.get(key, DTLS_REPORTS.get(key, held.get(key,
                       "No normative change adopted from this disposition."))))
    for item in base["items"]:
        if item["errata_id"] == "4949":
            item["effect"] = ("Reject unsupported reserved response options when Location is present. "
                              "See the independent Location campaign for separate CON, piggybacked ACK and separate NON responses.")
    items = sorted(base["items"]+extra, key=lambda r: int(r["errata_id"]))
    docs = sorted(base["scope"]+more["documents"])
    require(len(items) == len({r["errata_id"] for r in items}) == 69 and len(docs) == 34,
            "wrong standards and errata coverage")
    return dict(base, items=items, scope=docs, transport=TRANSPORT, transport_sha256=TRANSPORT_SEAL,
                counts=dict(Counter(r["errata_status_code"] for r in items)))


def check(data, doc):
    expected = {x["errata_id"]: {k:x[k] for k in (*KEYS, "content_sha256")} for x in doc["items"]}
    observed = {x["errata_id"]: x for x in project(data, doc["scope"])}
    changed = [k for k in expected.keys() | observed.keys() if expected.get(k) != observed.get(k)]
    require(not changed, "review changed errata "+", ".join(sorted(changed)))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--live", action="store_true", help="compare the current RFC Editor feed")
    group.add_argument("--index", type=Path, help="verify the exact retained full-index preimage")
    args = parser.parse_args()
    doc = expanded()
    if args.live:
        with urllib.request.urlopen(URL, timeout=25) as resp:
            require(resp.status == 200 and resp.geturl() == URL, "changed index endpoint")
            raw = resp.read(MAXIMUM+1)
    else:
        with args.index.open("rb") as f:
            raw = f.read(MAXIMUM+1)
        if sha256(raw).hexdigest() != doc["sha256"]:
            doc = load(HERE/"evidence/windows-20261211/extended")
        require(sha256(raw).hexdigest() == doc["sha256"], "different full index")
    require(0 < len(raw) <= MAXIMUM, "oversize index")
    data = json.loads(raw)
    check(data, doc)
    print(len(doc["scope"]), "RFCs", len(doc["items"]), "matching records", len(data),
          "total", sha256(raw).hexdigest())


if __name__ == "__main__":
    main()
