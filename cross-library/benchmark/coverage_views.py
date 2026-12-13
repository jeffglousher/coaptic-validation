"""Separate measured, source-only and historical populations."""
from collections import Counter

import check_scale
import lan_view
import edhoc_evidence
from replay import require

GAPS = {
    "P-OBSERVE": "Observe registration, reordering, cancellation, quiet and independent readback.",
    "P-EXT-TOKEN": "aiocoap manages its own tokens. Keep the forced selector separate from native origination.",
    "P-QBLOCK": "No native Q transfer in Go 3.6.0, coap-rs or Python here. The separate 3.9.2 supplement verifies both Go transfers. The six fragment controls and separate directed server tests include a matched Go refusal at 64 B. None completes both native 2,000-byte transfers for these peers. No approved exclusions.",
    "P-REQUEST-TAG": "Concurrent operations sharing one origin, tag selection, collision and subsequent reuse. A serial PUT is insufficient.",
    "S-OSCORE-KAT": "No C.1 provider in the selected Go 3.6.0 and coap-rs profiles. Native 3.9.2 client derivation is separate. Separate Aquilliam Go tests and protected roles do not add this feature to the original builds.",
    "S-OSCORE-INTEROP": "These directions include Go 3.6.0 or coap-rs. Go 3.9.2 native positive checks do not cover the full refusal sequence.",
    "S-EDHOC": "The shared-Lakers Coaptic and aiocoap controls are partial. Other native directions need matched method, suite and credentials. Independent libedhoc and Aquilliam controls remain separate.",
    "S-EDHOC-COAP": "Aquilliam and Coaptic exchanged protected data in both directions. The original five-stack directions still require compatible native implementations.",
    "S-EDHOC-COMBINED": "Optional combined request. Confirm compatible endpoint builds and prove the combined operation separately.",
    "S-PERSISTENCE": "Actual power interruption and durable-state recovery for each applicable role. Host restart is insufficient.",
    "R-CAPACITY": "No equivalent matched ceiling and recovery test for this role. Observe server and tagged client tests cover specific dimensions only.",
    "R-SOAK": "Timed client work throughout loss, admission pressure and reuse with timing drift and memory limits.",
}

BUILD_NOTES = {
    "RFC 9177": ["Enabled peer", "Enabled peer", "NOT IMPLEMENTED", "NOT IMPLEMENTED", "NOT IMPLEMENTED"],
    "RFC 8974": ["Wide build", "Context max 32", "NOT IMPLEMENTED", "NOT IMPLEMENTED", "Direct nibble only"],
    "RFC 9528": ["Lakers fork", "No matched build", "No matched build", "Optional Lakers", "Optional Lakers"],
}


def supplement(doc, base, current):
    gaps = Counter(r["case"] for r in doc["rows"] if r["scheduled"] and r["status"]=="NOT TESTED")
    require(gaps.keys() <= GAPS.keys(),"unexplained open obligation")
    doc["open"] = [dict(case=k, count=v, reason=GAPS[k]) for k,v in gaps.items()]
    doc["build_notes"] = {k:dict(zip(doc["versions"],v,strict=True)) for k,v in BUILD_NOTES.items()}
    doc["claims"] = {k:dict(source=v["source"],coverage=v["coverage"]) for k,v in
                     base["candidate_common"]["implementations"].items() if k in doc["versions"]}
    doc["memory"] = [{k:sample[k] for k in ("capacity","live","before","after","saved")}
                     for sample in check_scale.verify(base["replay_scale"])]
    doc["memory_builds"] = {k:v["revision"] for k,v in base["replay_scale"]["builds"].items()}
    edhoc_evidence.verify(base["edhoc"])
    doc["libedhoc"] = []
    for label, runs, pointer in (
            ("Candidate", current, "edhoc-current.json#/campaigns"),
            ("Earlier", base["edhoc"], "../results.json#/edhoc")):
        revisions = {r["binaries"]["libedhoc"]: r["native"]["source_revisions"]["libedhoc"]
                     for r in runs.values() if "native" in r}
        for kind, run in runs.items():
            for index, row in enumerate(run["rows"]):
                doc["libedhoc"].append(dict(
                    id=row["id"], campaign=f"{label} {kind}", source=run["sources"]["core"]["commit"],
                    peer=revisions[run["binaries"]["libedhoc"]], inputs=row["inputs"],
                    status=row["status"], evidence=f"{pointer}/{kind}/rows/{index}"))
    doc["lan"] = list(lan_view.results(base))


def sections(doc):
    lines=["## Unmeasured obligations in the original schedule","",
           "| Case | Cells | Remaining evidence or applicability decision |","|---|---:|---|"]
    for gap in doc["open"]:
        lines.append(f"| {gap['case']} | {gap['count']} | {gap['reason']} |")
    lines += ["", "Additional work outside this schedule includes the partial trials above, "
              "all eligible workload comparisons, source parity and physical deployment. "
              "See [the audit](../../../BATCH.md).", "",
              "## Capacity by role and measured boundary", "",
              "These profiles exercise different resources. Queued work, refusal, datagram "
              "limits and application slots cannot be ranked together. Follow each trial for its limits.", "",
              "| Stack | Role | Boundary | Trial | Reuse and observed behavior |",
              "|---|---|---|---|---|"]
    for r in doc["rows"]:
        if r["case"]=="R-CAPACITY":
            for t in r["trials"]:
                if t["status"]!="NOT TESTED":
                    lines.append(f"| {r['actor']} | {r['role']} | [{t['profile']}]({t['evidence']}) "
                                 f"| {t['status']} | {t['reason']} |")
    lines += ["", "## Coaptic duplicate history on Windows x64", "",
              "Source " + doc["memory_builds"]["base"][:9] + " to " + doc["memory_builds"]["candidate"][:9]
              + ". These are whole App bytes from [replay_scale](../results.json). "
              "The 256-entry rows describe the same capacity with different occupancy. "
              "This does not measure transfer buffers, process memory or an ESP32.",
              "", "| Capacity | Live | Baseline B | Candidate B | Saved B |","|---:|---:|---:|---:|---:|"]
    for r in doc["memory"]:
        lines.append("| "+" | ".join(map(str,r.values()))+" |")
    lines += ["","## Independent EDHOC method 3 by source revision", "",
              "Coaptic and libedhoc. These checks do not fill five-stack pair cells. "
              "The interactive view includes the pinned peer, inputs and pointers. "
              "See /edhoc_history in the base file for earlier failures.", "",
              "| Fixture | Core | Passed | Total |","|---|---|---:|---:|"]
    for name in dict.fromkeys(r["campaign"] for r in doc["libedhoc"]):
        subset=[r for r in doc["libedhoc"] if r["campaign"]==name]
        lines.append(f"| {name} | {subset[0]['source'][:9]} | {sum(r['status']=='PASS' for r in subset)} | {len(subset)} |")
    return lines+lan_view.markdown(doc["lan"])
