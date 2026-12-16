"""Discovery comparison. Historical compact directories and typed fixture results stay separate."""
from html import escape

import link_evidence as ev
from replay import require

STACKS = ("coaptic","libcoap","go-coap","coap-rs","aiocoap")
LABEL = "LINK directory"
HISTORY = ("Archived workflow only. Uppercase names and empty rt do not satisfy the typed relation grammar. "
           "See separate captures for typed discovery.")
SCOPE = ("Unprotected IPv4 loopback, ephemeral ports. Both servers share the application filter. "
         "The coap-rs adapter uses Coaptic to encode requested Block2 values. "
         "No independent native parser, UI display, live type extraction or multicast claim. "
         "UDP 5683 is untested. DTLS 5684 is optional for unicast and forbidden for groups.")
TYPED = ("The typed fixture uses lowercase names and a nonmatching fourth type, other. "
         "LINK_04 and LINK_05 are adaptations. The historical empty rt and If* remain literal differences.")
SIZES = ("The /test size 123 is a synthetic estimate. The original directory advertises 1024 for the "
         "2000-byte /large representation. The typed directory advertises 2000.")
OBS = ("For both clients, the typed coap-rs server path returned 4.00 with Content-Format 40 then 0 "
       "on empty matches for sz=12 and sz=1024 with Block2. All four controls without Block2 returned empty 2.05. "
       "The duplicate violates the sender rule. No client defect follows from receiving it.")
CAUSE = ("Source inspection suggests an explanation. coap-lite 0.13.3 slices the body into chunks and returns "
         "a bad-request error if the requested chunk is missing. coap 0.28.1 applies the error to the existing "
         "response. Setting text/plain appends another format. The requests differ in their use of Block2. "
         "The experiment cannot isolate the individual library and adapter contributions.")
ADAPTER = ("The original Coaptic CLI rejected /.well-known/core before sending. A dedicated discovery "
           "adapter supplied all 28 Coaptic client workflows. The original CLI earns no delivery credit.")
FALLBACK = ("Filtering is optional. Full delivery when the server ignores a unicast filter satisfies the fallback. "
            "Only a filtered result demonstrates selection. Go and coap-rs serve application directories.")
LIMIT = ("Each observation covers its exact application workflow. Self-pairs are controls. The static schema "
         "checks fixture bytes only. The application log and sealed job bind the participants. A single tap "
         "cannot independently identify the other endpoint. Repeated bytes and ambiguous tap times are inconclusive.")
MARKERS = ["6690-580-1","6690-625-1","6690-652-1","6690-656-1","6690-483-1","7252-3597-1",
           "7252-3551-1","7252-3554-1","10020-1615-1","7252-2145-1","7252-2150-1","6690-543-1","7252-1302-1"]
VERSIONS = {"coaptic":"0.0.10","coap-rs":"0.28.1 · coap-lite 0.13.3"}
MODES = {"full":"Full directory","filtered":"Filtered","ignored":"Ignored"}


def pointer(label,i):
    source,profile = ev.RUNS[label]
    return f"#/discovery/builds/{source}/groups/{profile}/rows/{i}"


def expected(r):
    body = r["expected"] or "zero bytes"
    text = f'GET /.well-known/core{("?" + r["query"]) if r["query"] else ""}. 2.05 · {body}. '
    if r["case"].endswith("_09"):
        text += "Follow /path, verify both children and read /path/sub1. "
    return text+("No Block2." if r["profile"]=="plain" else "Request 64-byte blocks for the directory.")


def describe(r):
    label = r["issue"] or "Exact response"
    text = f'{label} · {len(r["steps"])} exchange(s) · {r["taps"]} tap coverage. '
    return text+" ".join(f'{s["path"]} ID {s["mid"]} · {s["code"]} · format {s["formats"]} · '
                         f'block {s["number"] if s["number"] is not None else "absent"} · '
                         f'{len(s["body"])} B.' for s in r["steps"])+" Directory response · "+(r["actual"] or "zero bytes")


def limits(r):
    rule = ("Historical fixture. Typed relation grammar unmet." if r["profile"]=="historical" else TYPED)
    return " ".join([rule,SIZES,SCOPE,LIMIT,OBS if r["issue"].startswith("4.00") and r["profile"]=="typed" else ""])


def trials(data,entry):
    for label,job,run in ev.groups(data):
        for i,r in enumerate(run["rows"]):
            case = r["case"]
            yield entry(label,case,"pair",r["client"],r["server"],LABEL,r["status"],describe(r),pointer(label,i),
                  suite=job["plan"]["suite"],core=ev.build.CORE,images=VERSIONS,
                  sample=f'Workflow {i+1} of {len(run["rows"])} · {r["profile"]}',
                  refs=["RFC 6690 §§2, 4.1","RFC 7252 §5.4.5",*MARKERS],expected=expected(r),
                  obligation="Filtering fixture. "+job["plan"]["policy"]["seed"],
                  oracle="link_wire.inspect and Rust application readback"+(" · link.yml" if case in ev.oracle.WORK
                         else " · supplemental size control"),
                  evidence=f'PCAP {r["pcap"]} · binary {job["executable"]} · receipt {job["receipt"]}',
                  limits=limits(r),related=["Plugtest App · "+case] if case in ev.oracle.WORK else ["LINK_06"])


def archived(data):
    for name in ev.ARCHIVES:
        job = data["archives"][name]
        for i,r in enumerate(job["rows"]):
            yield name,job,r,i,f"#/discovery/archives/{name}/rows/{i}"


def identities(job,r):
    client,server,_ = r["spec"]
    return " · ".join(f'{side} {who} {job["original"]["versions"][who]} {r["images"][side]}'
                      for side,who in [("client",client),("server",server)] if who!="reference")


def enrich(rows,data):
    """Attach verified packet references to the exact historical observation, never append it again."""
    by_key = {f"{n}.json#/rows/{i}":(job,r,p) for n,job,r,i,p in archived(data)}
    for row in rows:
        if row["evidence"] not in by_key:
            require(not any(row["evidence"].startswith(n+".json") for n in ev.ARCHIVES),"extra directory observation")
            continue
        job,r,p = by_key.pop(row["evidence"])
        client,server,query = r["spec"]
        require((row["client"] or "reference",row["server"],row["suite"],row["verdict"])==
                (client,server,job["suite"],r["verdict"]["status"]) and query in row["profile"],
                "historical discovery mapping")
        row.update(identities=identities(job,r),oracle=job["policy"]["oracle"],expected=job["policy"]["expected"],
                   applicability=job["policy"]["obligation"],limits=job["policy"]["limits"]+" "+FALLBACK,
                   collector=job["suite"],base_suite=job["original"]["original"],sample="Compact directory · "+job["policy"]["seed"],
                   evidence=f'{row["evidence"]} · {p} · trace {r["trace"]} · archive {job["digest"]}')
        if client=="coaptic":
            row["client_build"] = job["client_build"]["suite"]
            row["limits"] += " "+ADAPTER
        elif client in job.get("query_build",{}).get("images",{}):
            row["client_build"] = job["query_build"]["suite"]
    require(not by_key,"missing historical discovery observation")


def step_target(row,step):
    if step["path"]=="/path":
        return ev.oracle.CHILDREN
    if step["path"]=="/path/sub1":
        return "/path/sub1"
    require(step["path"]=="/.well-known/core","unexpected LINK path")
    body = row["expected"]
    if step["requested"] is not None:
        start = 64*step["requested"]
        body = body[start:start+64]
    return body


def export(data):
    for label,job,run in ev.groups(data):
        for i,r in enumerate(run["rows"]):
            for s in r["steps"]:
                target = step_target(r,s)
                yield dict(campaign=label,suite=job["plan"]["suite"],profile=r["profile"],order=i+1,
                           case=r["case"],client=r["client"],server=r["server"],workflow_verdict=r["status"],
                           workflow_issue=r["issue"],directory_expected=r["expected"] or "(zero bytes)",
                           expected_code="2.05",expected_body=target or "(zero bytes)",expected_body_bytes=len(target),
                           actual_body_bytes=len(s["body"]),taps=r["taps"],copies=r["copies"],
                           **{k:" ".join(map(str,v)) if isinstance(v,list) else v for k,v in s.items()},
                           executable=job["executable"],pcap=r["pcap"],receipt=job["receipt"],
                           pointer=pointer(label,i)+"/steps/"+str(s["index"]-1))


def compact_export(data):
    for name,job,r,i,p in archived(data):
        client,server,q = r["spec"]
        ref = client=="reference"
        for j in range(5 if ref else 1):
            packets = r["packets"][2*j:2*j+2] if ref else r["packets"]
            yield dict(archive=name,suite=job["suite"],order=i+1,read=j+1,client=client,server=server,
                query=["","href=/nested/test","href=/nested*","href=/nested",""][j] if ref else q,
                workflow=r["verdict"]["status"],workflow_mode=r["verdict"]["mode"],request=packets[0],
                relay_request="" if ref else packets[1],response=packets[-1],
                relay_response="" if ref else packets[2],client_result=r["receipt"],trace=r["trace"],
                images=identities(job,r),archive_sha256=job["digest"],pointer=p)


def compact(data):
    cells = {}
    for name,job,r,i,p in archived(data):
        client,server,query = r["spec"]
        mode = MODES[r["verdict"]["mode"]]
        detail = (f'{name} · {query or ("five reference reads" if client=="reference" else "baseline")} · '
                  f'{r["verdict"]["status"]} · {mode} · {r["verdict"]["bytes"]} B. {job["policy"]["expected"]} '
                  f'{identities(job,r)} · {p} · trace {r["trace"]}')
        cells.setdefault((client,server),[]).append((mode,detail))
    for client in ("reference",*STACKS):
        group = []
        for server in STACKS:
            items = cells.get((client,server),[])
            require(len(items)==(0 if client==server else 2 if client=="reference" else 7 if client=="coaptic" else 4),
                    "compact directory coverage")
            modes = {k for k,_ in items if k!="Full directory"}
            require(not items or len(modes)==1,"inconsistent search modes")
            if items:
                group.append((next(iter(modes))+" · "+str(len(items)),[detail for _,detail in items]))
            else:
                group.append(("Unscheduled",[]))
        yield client,group


def metrics(data):
    for label,_,run in ev.groups(data):
        rows = run["rows"]
        yield [label,len(rows),sum(len(r["steps"]) for r in rows),
               sum(r["status"]=="PASS" for r in rows),sum(r["status"]=="FAIL" for r in rows)]


def grid(data):
    lookup = {(label,r["case"],r["client"],r["server"]):(job,r,i) for label,job,run in ev.groups(data)
              for i,r in enumerate(run["rows"])}
    for case,client,server in ev.roster("typed"):
        direction = f"{client} → {server}"
        group = []
        for label in ev.RUNS:
            if label==ev.PLAIN and case not in ev.oracle.SIZE:
                group.append(None)
                continue
            job,r,i = lookup[label,case,client,server]
            detail = (f'{expected(r)} {describe(r)} {limits(r)} RFC 6690 §§2, 4.1 · RFC 7252 §5.4.5. '
                      f'Oracle link_wire.inspect. Suite {job["plan"]["suite"]} · {pointer(label,i)} · PCAP {r["pcap"]}')
            group.append((r["status"],detail))
        yield case,direction,group


def render(data,table,verdict):
    old = []
    for client,group in compact(data):
        cells = []
        for server,(label,detail) in zip(STACKS,group,strict=True):
            if detail:
                cells.append(f'<details><summary>{label}<span class="sr"> · {client} → {server}</span></summary>'+
                             "".join(f"<p>{escape(d)}</p>" for d in detail)+"</details>")
            else:
                cells.append(label)
        old.append([client,*cells])
    rows = []
    for case,direction,group in grid(data):
        cells = [verdict(*v,context=f"{case} {direction} {label}") if v else "Unscheduled"
                 for label,v in zip(ev.RUNS,group,strict=True)]
        rows.append([escape(case)+"<small>"+escape(direction)+"</small>",*cells])
    return ('<section id="discovery"><h2>Resource discovery</h2><h3>Five earlier implementations</h3>'
        '<p>Compact unicast GET on loopback. Rows are clients and columns are servers. The number counts '
        'workflows, including baselines. Each reference workflow has five reads. The 102 observations are '
        'already counted in Historical. Coaptic ran twelve extra query trials using its discovery client. '
        'This panel uses coap-rs 0.29.0.</p><p>'+escape(ADAPTER)+'</p><p>'+escape(FALLBACK)+'</p>'+
        table(["Client → server",*STACKS],old,"Observed query behavior and workflow count · two earlier campaigns")+
        '<p><a href="compact.csv">Compact directory reads</a> · <a href="#trials">Filter individual trials</a></p>'
        '<h3>CoAP#4 application fixture and size controls</h3>'
        '<p>Coaptic 0.0.10 and coap-rs 0.28.1 with coap-lite 0.13.3. Every scheduled workflow ran. '
        'The original and its repeat used the historical fixture. Repeat, typed and no-Block2 used one binary. '
        'Only the size controls ran without Block2. One request and response count as one exchange.</p>'+
        table(["Profile","Workflows","Exchanges","Pass","Fail"],list(metrics(data)),"Exact application workflow outcomes")+
        "".join("<p>"+escape(t)+"</p>" for t in [SCOPE,TYPED,SIZES,OBS,CAUSE,LIMIT])+
        '<p>Original results pass only against their fixture expectations. The historical size matcher '
        'includes 123 for the exact query 12 and misses the 12* prefix. '
        'Expand any verdict for its expected and observed values. IDs are hexadecimal. '
        '<a href="discovery.csv">Exchange bytes and relative tap times in microseconds</a>.</p>'+
        table(["Workflow and direction",*ev.RUNS],rows,"Application workflow only · size cases are supplemental")+'</section>')


def markdown(data):
    text = ["","## Resource discovery","","Earlier compact directory trials already counted in Historical. "
            "Numbers count workflows including baselines. Each reference workflow includes five reads.","",ADAPTER,"",FALLBACK,"",
            "| Client → server | "+" | ".join(STACKS)+" |","|---|---|---|---|---|---|"]
    for client,group in compact(data):
        text.append("| "+client+" | "+" | ".join(name for name,_ in group)+" |")
    text.extend(["","The compact profile uses coap-rs 0.29.0. The separate fixture below uses 0.28.1. "
                 "Every scheduled workflow ran. Passing the original fixture leaves typed grammar unmet.","",
                 "| Application profile | Workflows | Exchanges | Pass | Fail |","|---|---:|---:|---:|---:|"])
    text.extend("| "+" | ".join(map(str,row))+" |" for row in metrics(data))
    text.extend(["",SCOPE,"",TYPED,"",SIZES,"",OBS,"",CAUSE,"",LIMIT,"",
                 "[Directory reads](compact.csv) · [Fixture exchanges](discovery.csv) · [All directions](index.html#discovery)"])
    return text
