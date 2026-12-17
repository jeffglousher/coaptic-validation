"""Historical fault injection and upload views, separated by fixture and acquisition."""
from html import escape
from statistics import median

from method_view import peer_ids
import network_archive as net


TITLES=("Drop the first CON GET","Drop the first piggybacked ACK","Inject the old Block2 ACK")
SCOPE=("Each acquisition scheduled three fixtures across all 20 directed pairs of distinct peers. "
       "Every case ran once per acquisition. All packets passed through a two-socket relay on Windows "
       "IPv4 loopback. This tests the five adapters on that host. No routed path, physical disruption, "
       "cloud, capacity or performance comparison.")
GRADES=("In each acquisition, 56 of 60 trials reached the planned fault. All 40 loss trials and "
        "12 stale-response transfers completed. Four Go requests set Block2 M before the stale ACK "
        "could be sent. Keep those failures separate from responses to the fault. Both acquisitions "
        "flagged four early exits by the same coap-rs build before NUM 2 was released. Only the repeat "
        "retained a pre-injection poll, exit code, timing and output classes. The change in grade "
        "reflects stronger evidence. The stop reason is unknown.")
FRESH=("All 120 follow-up GETs returned a verified 13-byte body. Each used a new client process "
       "and new relay sockets against the same server process. They test continued server availability. "
       "A fresh GET cannot establish recovery by the original client or completion of an interrupted download.")
INTERVAL=("Intervals are between the relay’s first and repeated request observations. The frozen "
          "fixture accepts 1–6 seconds, independent of the default timer parameters in RFC 7252 §§4.2 "
          "and 4.8. Each row pools eight observations per fault across four servers and two acquisitions. "
          "The ranges describe these observations only. No timer compliance or speed grade. "
          "Packet offsets start at the beginning of each leg. The quiet check and exit poll offsets "
          "start at old ACK submission. The poll gives an upper bound on when the process exited.")
TIMER=("Source reading · The v3.6.0 Go client defaults to a 2 s acknowledgement timeout and a 1.5 "
       "random factor. The default periodic runner sleeps four seconds between expiration checks. "
       "This adapter sets Blockwise options without replacing that runner. The 16 intervals near four "
       "seconds are consistent with that cadence. The relay did not observe timer draws or scheduler "
       "wakeups. A causal test would vary the checker cadence while holding the exchange fixed.")
IDENTITY=("The original adapter digests match the suite at e074b504 after reproducing checkout line "
          "endings. The aiocoap executable hash identifies its interpreter. Adapter hash and package "
          "version are separate. These source checks do not establish the contents of every prebuilt "
          "executable. See network_sources.py, the stored image digests and #/network/timer.")
ATOMIC=("A separate UDP fixture tested three server processes in each of two scenarios. It used "
        "coap 0.28.1 and the libcoap 4.3.5b fixture. The five-peer loss grid used coap 0.29.0 and "
        "libcoap 4.3.5. The two Rust servers share the suite upload handler. Counter pairs are accepted "
        "uploads and handler calls. A call can occur without acceptance. An Empty ACK alone does not "
        "establish a final result. A 2 s timeout leaves the operation’s effect unresolved without "
        "readback. The exact atomic fixture, including its Continue options, is stricter than a general "
        "Block1 interoperability check. Clearing M can indicate per-block handling under RFC 7959 §2.3. "
        "It does not meet this fixture’s atomic contract. In earlier-uploads.csv response fields follow "
        "packet order. Codes are raw integers. Block1 values encode NUM above bit 3, M in bit 3 and "
        "SZX in bits 0–2. Null means no option. The client_acked_separate_con field records "
        "the client’s ACK of a separate CON response. Server Empty ACKs have code 0.")
FILES=("loopback-faults.csv","loopback-packets.csv","earlier-uploads.csv")


def version(v):
    return (v["version"]+" · "+v["configuration"]+" · executable SHA256 "+v["image"]+
            " · "+v["path"]+" · "+v["newlines"]+" · SHA256 "+v["adapter"])


def actual(r):
    if not r["fault_reached"]:
        return "Block2 M set on the second GET. Rejected at the relay before stale ACK injection."
    if r["status"]=="PARTIAL":
        return "Old ACK submitted. Collector flagged early exit before the current reply. Incomplete exit receipt. No verified body."
    if r["status"]=="FAIL":
        return (f'Client observed running before injection. Exit 1 was observed by a poll {r["exit_observed_after_injection_ns"]/1e6:.3f} ms after old ACK submission, '
                'without a client result and before the current ACK was released. Cause unknown.')
    if r["retry_ns"] is not None:
        return (f'Identical CON GET after {r["retry_ns"]/1e6:.6f} ms. '
                'Verified 2.05 with 13 bytes at the relay and client.')
    return (f'Old ACK submitted. Quiet check ended {r["quiet_after_injection_ns"]/1e6:.3f} ms after old ACK submission. '
            'Current ACK released. All 16 blocks and 1,024 bytes verified.')


def server_result(r):
    x=r["result"]
    # The archived issue text lists several possible mismatches. Distinguish
    # the one observed at the wire before presenting the fixture failure.
    mismatch=[]
    issues=[]
    for n,t in x["issues"]:
        s=r["steps"][n]
        if (s["response_codes"]==[95] and s["response_body_lengths"]==[0] and s["request_block1"] & 8
                and s["response_block1"]==[s["request_block1"]-8]):
            mismatch.append(n)
        elif t=="expected 136 got 128":
            issues.append(f"Step {n} received 4.00 instead of 4.08.")
        else:
            issues.append(f"Step {n} · {t}.")
    if mismatch:
        issues.append(f"{len(mismatch)} empty-body 2.31 replies matched NUM and SZX but cleared M.")
    issues=" ".join(issues)
    return (f'{x["exchanges"]} exchanges. Counters '+" → ".join(x["counts"])+
            f'. Timeouts {x["timeouts"]}. '+issues).rstrip()


def trials(data,entry):
    images={name:version(v) for name,v in data["versions"].items()}
    policy=data["policy"]
    for run,r,ptr in net.indexed(data):
        case=r["case"]
        plan=policy["cases"][case]
        refs=[*plan["rfc"],"RFC 7252 §5.3.2"]
        if case!=net.driver.STALE:
            refs.append("RFC 7252 §4.8")
        profile=run["label"]+" · IPv4 UDP loopback"
        yield entry(net.LABEL,case,"pair",r["client"],r["server"],profile,r["status"],
                    actual(r)+" Follow-up GET verified with a new client.",ptr,suite=data["suite"],
                    core=data["core"],collector=run["runner"],refs=refs,obligation=policy["scope"]+" "+plan["procedure"],
                    expected=policy["obligation"],oracle=policy["oracle"]+" and check_link.verify",
                    evidence=r["evidence"]+" · SHA256 "+r["sha256"]+" · loopback-packets.csv",
                    limits=policy["limits"]+" "+IDENTITY+" "+FRESH,images=images,
                    stimulus="injected" if r["fault_reached"] else "not reached",sample=policy["seed"])
    uploads=data["atomic"]
    inputs=uploads["inputs"]
    builds=peer_ids(inputs)
    p=uploads["policy"]
    for j,r in enumerate(uploads["rows"]):
        name=r["server"]
        rev={"coaptic":inputs["build"],"coap-rs":inputs["controls"],"libcoap":inputs["c_fixture"]}[name]
        yield entry(net.ATOMIC,r["case"],"server",name,"","Process server · UDP",r["result"]["status"],
                    server_result(r),f"#/network/atomic/rows/{j}",suite=rev,core=inputs["core"],
                    collector=uploads["runner"],refs=p["rfc"],expected=p["requirement"]+" "+p[r["mode"]],
                    obligation=p["transport"],oracle="block1_server.verify and check_link.verify",
                    evidence=r["evidence"]+" · SHA256 "+r["sha256"]+" · earlier-uploads.csv",
                    limits=p["limits"]+" "+ATOMIC,images=builds,stimulus=r["mode"],sample="Fixed 2,000 B body")


def verdict(r):
    return r["status"]+(" before fault" if not r["fault_reached"] else "")


def cell(pair,html):
    first,second=pair
    summary=verdict(first[1])+" → "+verdict(second[1])
    if not html:
        return summary
    r=first[1]
    color={"PASS":"#e2f4ed","FAIL":"#fce6e0","PARTIAL":"#fff0cc"}[second[1]["status"]]
    parts=[f'<details><summary style="background:{color};color:#172c35;padding:4px">'+
           escape(summary)+'<span class="sr"> · '+escape(r["case"]+" · "+r["client"]+" to "+r["server"])+'</span></summary>']
    for run,x,ptr in pair:
        parts.append('<p>'+escape(run["label"]+" · "+run["runner"][:10]+" · "+actual(x))+
                     ' Fresh GET passed. <code>'+escape(ptr)+'</code></p>')
    return "".join(parts)+"</details>"


def grid(data,case,html):
    pairs={}
    for entry in net.indexed(data):
        _,r,_=entry
        if r["case"]==case:
            pairs.setdefault((r["client"],r["server"]),[]).append(entry)
    return [[client]+["Outside plan" if client==server else cell(pairs[client,server],html)
                      for server in net.PEERS] for client in net.PEERS]


def intervals(data):
    for client in net.PEERS:
        row=[client]
        for case in net.CASES[:2]:
            values=[r["retry_ns"]/1e6 for _,r,_ in net.indexed(data) if r["client"]==client and r["case"]==case]
            net.require(len(values)==8,"incomplete retry population")
            row.append(f'{median(values):.3f} [{min(values):.3f}, {max(values):.3f}]')
        yield row


def tables(data,html):
    for key,title in zip(net.CASES,TITLES,strict=True):
        yield title+" · first → repeat",["Client ↓ / server →",*net.PEERS],grid(data,key,html)
    yield ("First retry · median [min, max] ms",["Client","Request loss","ACK loss"],list(intervals(data)))
    rows=[]
    for j,r in enumerate(data["atomic"]["rows"]):
        rows.append([r["server"],r["case"],r["result"]["status"],server_result(r),f"#/network/atomic/rows/{j}"])
    yield "Separate atomic server fixture · zero-based steps",["Server","Case","Verdict","Evidence","Matrix pointer"],rows


def render(data,table):
    parts=['<section id="fault-grid"><h2>Historical loopback disruptions</h2>']
    for note in (SCOPE,GRADES,FRESH):
        parts.append("<p>"+escape(note)+"</p>")
    parts.append('<p>'+" · ".join(f'<a href="{f}">{f}</a>' for f in FILES)+'</p>')
    parts.append('<p>Read down the client column and across to a server. Expand a cell for each trial. '
                 'Shading follows the repeat. Both grades remain visible.</p>')
    for j,(title,head,rows) in enumerate(tables(data,True)):
        if j==3:
            parts.append('<p>'+escape(INTERVAL)+'</p>')
        if j==4:
            parts.append('<p>'+escape(TIMER)+'</p><p>'+escape(IDENTITY)+'</p><h3>Atomic uploads</h3><p>'+escape(ATOMIC)+'</p>')
        parts.append(table(head,rows,title))
    return "".join(parts)+"</section>"


def markdown(data):
    lines=["","## Historical loopback disruptions","",SCOPE,"",GRADES,"",FRESH,"",
           " · ".join(f"[{f}]({f})" for f in FILES),""]
    for j,(title,head,rows) in enumerate(tables(data,False)):
        if j==3:
            lines.extend([INTERVAL,""])
        if j==4:
            lines.extend([TIMER,"",IDENTITY,"",ATOMIC,""])
        lines.extend(["### "+title,"","| "+" | ".join(head)+" |","|"+"---|"*len(head)])
        lines.extend("| "+" | ".join(row)+" |" for row in rows)
        lines.append("")
    return lines
