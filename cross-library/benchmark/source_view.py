"""Present scoped sources and overlaps separately from scored observations."""
from html import escape

import case_sources
import lowpan_cases
import requirement_language as language
from replay import require

NOTE = ("The section register checks source identity and traceability. It does not certify every "
        "normative clause. Related descriptions can share a method or an option while using different "
        "roles, resources or faults. They do not close a common case.")
DRAFT = ("The suite preserves the source descriptions and their historical references. "
         "For example, CORE_18 and CORE_19 exercise normal Location options. Use RFC 7252 "
         "section 5.10.7 for their semantics. They do not exercise EID 4949. "
         "For ND_06 and ND_07, RFC 4861 section 3.1 is background. Check multiple prefixes "
         "against host router advertisement processing. FORMAT_05 and FORMAT_06 use all-nodes "
         "multicast. RFC 4944 §3 describes the PAN broadcast. Section 8 covers unicast and "
         "section 9 applies only in a mesh. "+lowpan_cases.FRAGMENT)
DTLS = ("DTLS_01, 03, 04 and 07 name /secure but specify GET /test. Record the selected URI "
        "and the conflict for each reproduction. DTLS_04 through 07 share historical extension "
        "values 122 and 123. Use registered client and server certificate extensions 19 and 20 "
        "with certificate type 2 for raw public keys. The ECDHE-ECDSA AES-128 CCM_8 code is "
        "0xC0AE. Historical 0xC0AC selects CCM with a different tag length. "
        "These differences require trace review before an exact-match claim. "
        "DTLS_02 names decrypt_error. RFC 6347 section 4.1.2.7 generally recommends silent "
        "discard of invalid records. DTLS_05 and DTLS_06 specify certificate_unknown. "
        "Check server and client authentication separately. A missing named alert alone does "
        "not establish an RFC violation.")
REGISTRY = "https://www.iana.org/assignments/tls-extensiontype-values"


def check(doc):
    source = doc["basis"]
    require(source == case_sources.current(), "different requirement register")
    require({r["id"] for r in doc["plug"]["rows"]} == source["plug"].keys()
            and len(doc["plug"]["rows"]) == len(source["plug"]) == 88, "missing or duplicate test description")
    lowpan_cases.check(source["link"],doc["plug"]["rows"])
    require(doc["common"], "missing common register")
    for trial in doc["common"].values():
        require(trial["rules"].keys() == source["cases"].keys() and
                all(trial["rules"][k]["role"] == v["role"] for k, v in source["cases"].items()),
                "changed case register or role")


def cite(key):
    number, section = key.split("/")
    return f"RFC {number} §{section}"


def detail(basis, case):
    if not basis:
        return []
    rule = basis["cases"][case]
    return ["Reviewed sections · "+(", ".join(map(cite, rule["refs"])) or "Suite policy"),
            rule["limit"], "Related tests without grade transfer · "+(", ".join(rule["related"]) or "None")]


def links(basis, refs):
    return " · ".join(f'<a href="{case_sources.url(key)}">{cite(key)}</a> '
                      f'<small>Text line {basis["headings"][key]}</small>' for key in refs) or "Suite policy"


def language_table(audit, table):
    rows = []
    for r in language.records(audit):
        if not r["role"]:
            continue
        marker, correction = r["marker"], r["verified_correction"]
        source = r["document"][3:]+"/"+r["section"]
        if r["section"] in ("front matter","Acknowledgements"):
            label="Abstract" if marker=="7967-35-1" else r["section"]
            section=f'<a href="{r["source"]}">{r["document"][:3]} {r["document"][3:]} {label}</a>'
        else:
            section=f'<a href="{case_sources.url(source)}">{cite(source)}</a>'
        decision = (f'<a href="https://www.rfc-editor.org/errata/eid{correction}">EID {correction}</a>'
                    if correction else "Original")
        rows.append([f'<span id="marker-{marker}">{marker}</span>',
                     section, decision, escape(r["phrase"]), escape(r["review"]),
                     escape(r["role"]), escape(r["interpretation"]), escape(r["limitations"])])
    return ('<details id="language"><summary>RFC language and interpretation</summary><p>'+
            language.summary(audit)+'</p><p>'+language.NOTE+'</p>'
            '<p><a href="requirements.csv">Keyword register</a> · <a href="passages.csv">Additional passages</a>. '
            'Each marker gives the RFC number, line in the original text and occurrence on that line. '
            'In requirements.csv, literal is a search term. Phrase includes negation and not_line gives its line. Check the interpretation.</p>'+
            table(["Marker", "Section", "Basis", "Phrase", "Review", "Role", "Interpretation", "Related checks and limits"],
                  rows, "Reviewed passages · several markers may belong to one rule")+
            table(["Section", "Lines", "Role", "Interpretation", "Evidence needed"],
                  [[f'<a id="rfc{r["section"].split("/")[0]}-{r["first"]}" href="{case_sources.url(r["section"])}">{cite(r["section"])}</a>',
                    f'{r["first"]}–{r["last"]}', escape(r["role"]), escape(r["expectation"]),
                    escape(r["boundary"])] for r in audit["context"]],
                  "Additional passages and qualifications · no automatic grades")+'</details>')


def link_rows(doc):
    basis=doc["basis"]
    review=basis["link"]
    for i,row in enumerate(doc["plug"]["rows"]):
        if row["group"]=="6LoWPAN":
            key=row["id"]
            yield dict(case=key,status=row["cells"][0][0],**review["cases"][key],
                       prerequisite=review["requirements"],scope=review["scope"],
                       source=row["path"],line=row["line"],sha256_lf=review["sha256_lf"],
                       original=row["reference"],sections=", ".join(map(cite,basis["plug"][key])),
                       descriptor=f"#/plug/rows/{i}",rule="#/basis/link/cases/"+key)


def link_steps(doc):
    review=doc["basis"]["link"]
    for case,steps in review["steps"].items():
        for i,step in enumerate(steps):
            yield dict(case=case,ordinal=i+1,**step,source="6lowpan.yml",sha256_lf=review["sha256_lf"],
                       pointer=f"#/basis/link/steps/{case}/{i}")


def procedure(review,case):
    steps=review["steps"][case]
    items=[]
    for r in steps:
        anchor=f' · alias at {r["alias_line"]}' if r["alias_line"] else ""
        items.append(f'<li>{r["kind"]} · line {r["line"]}{anchor} · {escape(r["text"])}</li>')
    return ('<details><summary>'+escape(case.removeprefix(lowpan_cases.PREFIX))+
            f' · {len(steps)} source lines</summary><ol>'+"".join(items)+"</ol></details>")


def link_table(doc,table):
    policy=doc["basis"]["link"]
    data=[[procedure(policy,r["case"]),escape(r["setup"]),escape(r["stimulus"]),
           escape(r["oracle"]),escape(r["limits"])] for r in link_rows(doc)]
    return ('<details id="lowpan"><summary>29 open 6LoWPAN scenarios</summary><p>'+
            escape(policy["scope"]+" "+policy["requirements"])+
            ' Expand a scenario for the original sequence. The 306 instruction groups contain 390 source lines. '
            'Grouped instructions can span multiple lines. These are source descriptions, including their historical '
            'ambiguities. The adjacent columns explain the suite interpretation. '
            '<a href="lowpan.csv">Case register</a> · <a href="lowpan-steps.csv">All original steps</a></p>'+
            table(["Scenario","Setup","Stimulus","Required observations","Scope"],data,
                  "CoAP#4 link descriptions · all untested")+'</details>')


def render(doc, table):
    basis = doc["basis"]
    out = ['<section id="sources"><h2>Requirements and related tests</h2>',
           '<p>'+NOTE+'</p>',
           language.source_blocks.render(doc["language"],table),
           language.combined_example.render(doc["language"]["example"]),
           '<h3>RFC interpretation and case links</h3>',
           language_table(doc["language"], table),
           link_table(doc,table),
           table(["Common case", "Role", "Published sections", "Related CoAP#4 tests", "Coverage limit"],
                 [[escape(k), escape(v["role"]), links(basis, v["refs"]),
                   escape(", ".join(v["related"]) or "No direct mapping"), escape(v["limit"])]
                  for k, v in basis["cases"].items()], "Common cases · protocol and suite requirements"),
           '<details><summary>Original Plugtest references and published sections</summary><p>'+DRAFT+'</p>',
           f'<p>{DTLS} <a href="{REGISTRY}">IANA extension assignments</a></p>',
           table(["Description", "Original reference", "Reviewed sections", "Suite source"],
                 [[escape(r["id"]), escape(r["reference"]), links(basis, basis["plug"][r["id"]]),
                   escape(r["path"])+" · "+str(r["line"])] for r in doc["plug"]["rows"]],
                 "CoAP#4 descriptions · no transfer of grades"), "</details>",
           '<details><summary>Additional profiles and prerequisites</summary>',
           table(["Topic", "Sections", "Required context"],
                 [[escape(k), links(basis, v["refs"]), escape(v["prerequisite"])]
                  for k, v in basis["profiles"].items()], "Additional references · no test credit"), "</details>",
           '<details><summary>Source files and original hashes</summary>',
           table(["Document", "Bytes", "SHA-256"], [
               [f'<a href="https://www.rfc-editor.org/rfc/{name.lower()}.txt">{name}</a>', item["bytes"], item["sha256"]]
               for name, item in basis["originals"].items()], "Original RFC text files"), "</details></section>"]
    return "".join(out)


def markdown(doc):
    basis = doc["basis"]
    lines = ["", "## Requirements and related tests", "", NOTE, "", DRAFT, "", DTLS, "",
             f"[IANA extension assignments]({REGISTRY})", "",
             f'{len(basis["originals"])} original texts · {len(basis["headings"])} section locations · '
             f'{len(basis["plug"])} CoAP#4 descriptions · {len(doc["errata"]["items"])} scoped errata.', "",
             "[Original references](index.html#sources) · [Errata and dispositions](index.html#standards)", "",
             *language.source_blocks.markdown(doc["language"]),
             *language.combined_example.markdown(doc["language"]["example"]),
             "### RFC interpretation and case links","",
             language.summary(doc["language"]), "", language.NOTE, "",
             "[Keyword register](requirements.csv) · [Reviewed passages](index.html#language) · [Additional passages](passages.csv)", "",
             "| Case | Role | Sections | Related tests | Scope |", "|---|---|---|---|---|"]
    for key, v in basis["cases"].items():
        refs = " · ".join(f"[{cite(s)}]({case_sources.url(s)})" for s in v["refs"]) or "Suite policy"
        lines.append("| "+" | ".join([key, v["role"], refs, ", ".join(v["related"]) or "—", v["limit"]])+" |")
    lines.extend(["", "### Additional references without test credit", "",
                  "| Topic | Sections | Required context |", "|---|---|---|"])
    for key, v in basis["profiles"].items():
        refs = " · ".join(f"[{cite(s)}]({case_sources.url(s)})" for s in v["refs"])
        lines.append(f"| {key} | {refs} | {v['prerequisite']} |")
    policy=basis["link"]
    lines.extend(["","### Open 6LoWPAN scenarios","",policy["scope"],"",policy["requirements"],"",
                  "[29 descriptions with source locations](lowpan.csv) · [306 instruction groups on 390 lines](lowpan-steps.csv)","",
                  "| Untested scenario | Setup | Stimulus | Required observations | Scope |","|---|---|---|---|---|"])
    for row in link_rows(doc):
        lines.append("| "+" | ".join(row[k] for k in ("case","setup","stimulus","oracle","limits"))+" |")
    return lines
