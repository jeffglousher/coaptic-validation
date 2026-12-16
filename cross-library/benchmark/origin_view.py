"""Verify the frozen origin controls, then replay the envelope independently."""
from collections import Counter
from hashlib import sha256
from html import escape
import json

import origin_capture as acquisition
import origin_oracle as rules
import origin_problems as problems
from replay import require

LABEL = "Origin controls"
FINISH = "f4214abfb76ad2b5d23d213b7b964033ead34c32b93ce9c17b1854c7b1762252"
OBSERVER = "fbb7cf3ac0774fa660c15665bbe0ca5021c4debf"
SANITIZED = "2e486654debcd1d2f7d24f3afd465d34cd0db35de5c4781d935270cb22ce78c0"
METHOD = "origin-envelope-2"
PROBLEM = ("The diagnostic review applies only to matching errors. Format 257 checks cover a definite CBOR "
           "map with an optional plain title, response code and unprocessed option numbers. Match concerns "
           "only the embedded code. Text classification reports observed wording. No format is required "
           "by this review. The message verdict stands, including any failure to reject a NON request.")
NOTE = ("Two passes per origin, with each sequence bookended by a valid GET. The second reverses the "
        "ten interior inputs and server order. One second of wire observation per input. A matching wire "
        "reply can establish a violation. Silence leaves receipt unresolved. Controls cover the selected "
        "application and native server together. No client result or hardware grade follows.")
REVISION = ("The original reader recorded 70 passes, 17 failures and 33 partial results. It stopped decoding "
            "a coap-rs response at a reserved size field. Independent header replay across every server "
            "preserves the matching 2.05 instead of the required 4.00. One partial became a failure. "
            "The original outcomes and additional sender checks remain separate.")
EXTRA = ("Both libcoap replies to the critical CON request carried 4.02 and echoed option 65001. "
         "The code requirement is met. Full-message acceptance remains partial. The separate sender "
         "check finds two violations of RFC 7252 §5.4 under the fixture assumption that the experimental "
         "option has no definition for 4.02. The coap-rs reply that carried SZX 7 also violated the "
         "UDP sender rule. These retrospective observations do not add scheduled trials.")
SILENCE = ("Both Go passes emitted a tokenless CON 4.04 during the Empty NON and Reset windows. Both coap-rs "
           "passes emitted a tokenless NON 4.05 during the Empty NON window. Neither timing nor a numeric "
           "ID in the opposite direction establishes attribution. The aiocoap log reports ignoring the "
           "Empty NON in both passes. A log cannot replace the frozen wire oracle.")
NAMES = dict(start="Initial GET", recovery="Final GET")
MARKERS = {
    "start":"7252-2609-1", "recovery":"7252-2609-1",
    "elective-con":"7252-2049-1", "elective-non":"7252-2049-1", "plain-non":"7252-1883-1",
    "critical-con":"7252-2053-1", "critical-non":"7252-2062-1", "empty-non":"7252-1250-1",
    "empty-ack":"7252-1160-1", "empty-rst":"7252-1160-1", "block-seven":"7959-526-1",
    "block-control":"7959-662-1",
}


def freeze(obj):
    return sha256(acquisition.encoded(obj)).hexdigest()


def sanitize(raw):
    # The complete capture is replayed before removing stderr, PIDs and ephemeral ports.
    # Keep the original pins and all challenge bytes and clock observations.
    for run in raw["runs"]:
        for field in ("pid", "server_port", "client_port"):
            del run[field]
        run["diagnostic_digest"] = freeze(run.pop("diagnostics"))
    return raw


def load(folder, proof):
    raw = acquisition.review(folder, FINISH)
    require(raw["plan"]["proof"] == proof, "different origin images")
    result = sanitize(raw)
    result["review"] = adjudicate(result)
    check(result)
    return result


def check(data):
    raw = {k:v for k,v in data.items() if k != "review"}
    require(freeze(raw) == SANITIZED and data["sha256"] == FINISH
            and data["plan"]["observer"] == OBSERVER, "unreviewed origin source or data")
    acquisition.check_plan(data["plan"])
    require(freeze(data.get("review")) == freeze(adjudicate(raw)), "altered supplemental adjudication")
    for spec, row in zip(rules.schedule(),data["runs"],strict=True):
        require(spec == row["spec"] and rules.grade(spec,row["events"]) == row["result"],
                "origin schedule or original grades changed")


def number(b):
    return f"{b//32}.{b%32:02}"


def split_payload(raw, offset):
    # Independent TLV framing only. Leave unsupported values intact for diagnosis.
    result = []
    current = 0
    while offset < len(raw):
        header = raw[offset]
        offset += 1
        if header == 255:
            require(offset < len(raw), "trailing marker")
            break
        parts = []
        for n in divmod(header,16):
            require(n != 15, "reserved option header")
            width = max(0,n-12)
            require(offset+width <= len(raw), "truncated option field")
            parts.append((n if not width else (13 if width==1 else 269)
                          + int.from_bytes(raw[offset:offset+width],"big")))
            offset += width
        delta, length = parts
        current += delta
        require(current <= 65535 and offset+length <= len(raw), "invalid option")
        result.append((current,raw[offset:offset+length]))
        offset += length
    return result,raw[offset:]


def options(raw, offset):
    return split_payload(raw,offset)[0]


def envelope(event, original):
    """Preserve attributable codes even when a deeper value decoder refuses the reply."""
    request = bytes.fromhex(event["tx"])
    case = event["case"]
    token = request[4:4+(request[0]&15)]
    original_status = original["verdict"]
    status, reason = original_status, original["reason"]
    codes, findings, frames, sender = [], [], [], []
    diagnostics = []
    for index,arrival in enumerate(event["rx"]):
        raw = bytes.fromhex(arrival["data"])
        require(len(raw) >= 4 and raw[0]>>6 == 1 and (raw[0]&15)<=8
                and len(raw) >= 4+(raw[0]&15), "unreviewed envelope")
        msg_type = (raw[0]>>4)&3
        idx = 4+(raw[0]&15)
        fields,body = split_payload(raw, idx)
        tag = ("CON","NON","ACK","RST")[msg_type]
        code = number(raw[1])
        frames.append(f"{tag} {code} · MID {raw[2:4].hex()} · {len(raw)} bytes")
        if not (token and raw[4:idx] == token and raw[1]>>5 in (2,4,5)
                and arrival["source_match"] is True and event["start"] <= arrival["ns"] <= event["start"]+rules.NS
                and (msg_type in (0,1) or (msg_type==2 and raw[2:4]==request[2:4] and request[0]>>4==4))):
            continue
        codes.append(code)
        if raw[1]>>5 in (4,5):
            diagnostics.append(problems.inspect(index,raw[1],fields,body))
        for n,v in fields:
            if n in (65000,65001):
                sender.append("7252-2039-1")
                findings.append(f"RFC 7252 §5.4 · undefined option {n} sent with {code} under fixture assumptions")
            if n in (23,27) and len(v) <= 3 and int.from_bytes(v,"big") & 7 == 7:
                sender.append("7959-525-1")
                findings.append(f"RFC 7959 §2.2 · reserved UDP SZX 7 sent in option {n}")
    expected = {"critical-con":"4.02","block-seven":"4.00"}.get(case)
    if case in ("start","recovery","elective-con","elective-non","plain-non","block-control"):
        expected = "2.05"
    duty = "No response-code grade"
    if expected:
        if original["unresolved"]:
            duty = "Prerequisite unresolved"
        elif len(codes)==1:
            duty = f"Required {expected} · observed {codes[0]}"
            if codes[0] != expected and status != "FAIL":
                status, reason = "FAIL", duty+". Matching envelope survives an unsupported option value."
        else:
            duty = f"Required {expected} · no unique matching response"
    return dict(verdict=status, reason=reason, diagnostics=diagnostics, framing=frames, codes=codes, duty=duty, findings=findings,
                sender_markers=sender, sender_verdict="FAIL" if sender else "NOT GRADED",
                original=original_status, original_reason=original["reason"], changed=status!=original_status)


def adjudicate(data):
    return [[envelope(event, original)
             for event, original in zip(run["events"],run["result"],strict=True)] for run in data["runs"]]


def export(data):
    # Keep multi-value cells machine-readable, including an empty array.
    for row in records(data):
        yield {k:json.dumps(v,separators=(",",":")) if isinstance(v,list) else v for k,v in row.items()}


def records(data):
    for run, digest in zip(data["runs"],data["finish"]["runs"],strict=True):
        spec = run["spec"]
        for event, original in zip(run["events"],run["result"],strict=True):
            case = event["case"]
            i, pos = spec["index"], original["position"]
            require(case == original["case"], "incorrect case pointer")
            result = data["review"][i][pos]
            related = MARKERS[case]
            ref, expected = rules.CASES[case]
            yield dict(actor=spec["actor"], case=case, order=spec["turn"]+1, run=i, position=pos,
                       section=ref, marker=related, expected=expected, controls=original["controls"],
                       image=run["image"], source=digest, method=METHOD, tx=event["tx"],
                       observed_ns=event["end"]-event["start"],
                       receive_ns=[r["ns"]-event["start"] for r in event["rx"]],
                       rx=[r["data"] for r in event["rx"]], acks=[r["ack"] for r in event["rx"]],
                       review_pointer=f"#/origin/review/{i}/{pos}", pointer=f"#/origin/runs/{i}/events/{pos}", **result)


def detail(row):
    values = [row["reason"], "Original "+row["original"]+" · "+row["original_reason"],
              row["duty"], *row["framing"], *(f"Additional sender FAIL · {marker} · {finding}"
              for marker, finding in zip(row["sender_markers"],row["findings"],strict=True)),
              *("Error body · "+problems.describe(item) for item in row["diagnostics"]),
              "Supplemental review · "+row["review_pointer"],
              "Controls · "+(", ".join(row["controls"]) or "Bookend"),
              "Request · "+row["tx"], "Reply offsets in ns · "+str(row["receive_ns"])]
    return "\n".join(values)


def trials(data, entry):
    proof=data["plan"]["proof"]
    for r in records(data):
        who,case = r["actor"],r["case"]
        versions = proof["versions"][who]+" · "+r["image"]
        if who == "aiocoap":
            versions += " · package "+proof["package"]
        yield entry(LABEL, "O-"+case.upper(), "server", who, "", "Unprotected UDP · direct origin",
                    r["verdict"],detail(r),r["pointer"],suite=proof["suite"],collector=OBSERVER,core=proof["core"],
                    sample=f'Order {r["order"]} · input {r["position"]+1} · {case}', images={who:versions},
                    refs=["RFC "+r["section"].replace("/"," §"),r["marker"],*r["sender_markers"],
                          *(d["marker"] for d in r["diagnostics"] if d["marker"]),
                          *(["7252-2054-1"] if case=="critical-con" else []),rules.POLICY["references"]],
                    obligation=rules.POLICY["topology"]+" "+rules.POLICY["assumption"],
                    expected=r["expected"],oracle=METHOD+" · "+rules.POLICY["limit"],
                    evidence=f'{r["run"]:02}.json · {r["source"]} · seed {rules.POLICY["seed"]}',
                    limits=rules.POLICY["scope"]+" "+rules.POLICY["related"])


def by_case(data):
    out = {}
    for r in records(data):
        out.setdefault((r["actor"],r["case"]),[]).append(r)
    require(len(out)==60 and all([v["order"] for v in pair]==[1,2] for pair in out.values()),
            "incomplete origin matrix")
    return out


def summary(data):
    counts=Counter(r["verdict"] for r in records(data))
    return (f'{counts.total()} scheduled and observed · {counts["PASS"]} pass · {counts["FAIL"]} fail · '
            f'{counts["PARTIAL"]} partial. Read each cell from the first order to the reversed order.')


def errors(data):
    for row in records(data):
        for item in row["diagnostics"]:
            yield row,item,row["pointer"]+f'/rx/{item["arrival"]}/data'


def diagnostic_table(data,table):
    rows=[]
    for r,item,path in errors(data):
        key=item["marker"]
        reference=f'<a href="#marker-{key}">{key}</a>' if key else "Observation only"
        rows.append([escape(r["actor"]),r["order"],escape(r["case"]),number(item["code"]),
                     r["verdict"],reference,escape(problems.describe(item))+"<br>"+path])
    if not rows:
        return ""
    return ('<h3>Matching error bodies</h3><p>'+PROBLEM+
            ' See <a href="#marker-7252-2054-1">the CON recommendation</a> and '
            '<a href="#marker-9290-340-1">the unprocessed-option entry</a>.</p>'+
            table(["Server","Order","Input","Code","Message verdict","Body rule","Body observation and source"],
                  rows,"Matching error bodies · existing origin messages only"))


def render(data, table, verdict):
    grid = by_case(data)
    def two(actor, case):
        return "".join(verdict(r["verdict"], "\n".join([r["expected"], detail(r), r["pointer"], r["source"]]),
                               context=f'{actor} · {case} · order {r["order"]}') for r in grid[actor,case])
    rows = []
    for case in rules.CASES:
        label = escape(NAMES.get(case,case))
        if case in MARKERS:
            label = f'<a href="#marker-{MARKERS[case]}">{label}</a>'
        rows.append([label, *[two(actor,case) for actor in rules.PEERS]])
    return ('<section id="origin"><h2>Origin-server UDP controls</h2><p>'+summary(data)+'</p><p>'+NOTE+
            '</p><p>'+REVISION+'</p><p>'+EXTRA+'</p><p>'+SILENCE+
            '</p><p><a href="origin.csv">All requests, replies, grades and sender findings</a> · '
            '<a href="#trials">Filter individual observations</a></p>'+
            table(["Server input",*rules.PEERS],rows,"Origin controls · first and reversed orders")+
            table(["Server", "Order", "Input", "Requirement", "Sender verdict", "Observed"],
                  [[escape(r["actor"]), r["order"], escape(r["case"]),
                    f'<a href="#marker-{marker}">{marker}</a>', verdict(r["sender_verdict"]), escape(finding)]
                   for r in records(data) for marker, finding in zip(r["sender_markers"],r["findings"],strict=True)],
                  "Retrospective sender findings · same inputs, no additional trial credit")+diagnostic_table(data,table)+'</section>')


def markdown(data):
    grid = by_case(data)
    lines = ["","## Origin-server UDP controls","",summary(data),"",NOTE,"",REVISION,"",EXTRA,"",SILENCE,"",
             "[Per-input wire evidence](origin.csv) · [Individual outcomes](index.html#origin)","",
             "| Input | "+" | ".join(rules.PEERS)+" |", "|---|"+"---|"*5]
    for case in rules.CASES:
        cells=[" / ".join(r["verdict"] for r in grid[actor,case]) for actor in rules.PEERS]
        lines.append("| "+case+" | "+" | ".join(cells)+" |")
    lines.extend(["","### Separate sender findings on the same inputs",""])
    for r in records(data):
        for marker, finding in zip(r["sender_markers"],r["findings"],strict=True):
            lines.append(f'- {r["actor"]} · order {r["order"]} · **FAIL** · [{marker}](index.html#marker-{marker}) · {finding}')
    lines.extend(["","### Matching error bodies","",PROBLEM,"",
                  "| Server | Order | Input | Code | Message verdict | Body observation |",
                  "|---|---|---|---|---|---|"])
    for r,item,path in errors(data):
        lines.append(f'| {r["actor"]} | {r["order"]} | {r["case"]} | {number(item["code"])} | '
                     f'{r["verdict"]} | {problems.describe(item)} · {path} |')
    return lines
