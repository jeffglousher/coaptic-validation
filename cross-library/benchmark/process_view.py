"""Export the historical catalog separately from independently graded trials."""
from collections import Counter
from html import escape

import process_inventory as inv
import separate_view as separate
import process_summary_view as field_view
import process_cap_view as cap_view
import process_qloss_view as q_view
import process_dtls_view as dtls_view
import process_protected_view as protected_view
from replay import require

QUALIFY = ("The original runner marked each entry passed. The review column shows how much can be "
           "checked independently here. Summary only means the saved fields lack the "
           "step evidence needed to replay the workflow. Other reviews cover just the indicated receipts, model or trace.")
SOURCE = ("The roles, protocols and proof requirements below come from the historical manifest. A named role "
          "can include a reference driver or shared application code. It cannot establish native capability. "
          "Declared images are campaign metadata, including where the Python driver sent the request. The case ID and indices point into the source archive.")
OVERLAP = ("Identical evidence means equal canonical JSON for the evidence object alone. Deterministic summaries "
           "can coincide across independent runs. Equal values do not prove copying. A different digest "
           "also cannot establish independent execution. Each linked trial already appears in Find a trial.")
TIMING = ("The two campaigns retain 60 paired request and process durations for ten directions per run. "
          "The request excludes process startup and the host total includes it. The host clock has a recorded "
          "100 ns resolution. A blank Rust request resolution means unknown. These are three serial samples "
          "per direction per run, with no matched endpoint CPU or uncertainty budget. They are unranked.")


PYTHON = {
    "block1_fault_workflow","smaller_block_upload","scaled_smaller_block","qblock1_upload",
    "qblock1_missing","qblock1_window","no_response_counter","no_response_not_found",
    "no_response_internal","discovery","separate_response","observe_counter",
    "conditional_workflow","empty_request_tag","problem_details_mix",
}
MIXED = {"merge_patch","json_patch"}
SENDERS = ("Python sent the requests in 38 entries despite the declared campaign client labels. "
           "Another 16 patch workflows used both the declared client and Python. "
           "In entries 168 and 349 a Python reference sender mixed Block1 with Q-Block1. "
           "The retained 4.02 (130) and readback 0:0 cannot independently establish the problem body. "
           "Additional sender notes identify IPv6 probes, Observe writers and concurrent clients. "
           "The client filter uses the original declarations. Blank sender notes mean this review did "
           "not independently map the sender.")


def sender(profile):
    path,_,fn=profile["executable"].partition(":")
    if path=="tools/interop/run.py" and fn in PYTHON:
        note="Python reference sender"
        if fn=="problem_details_mix":
            note+=" · Code 130 and readback 0:0 cannot verify problem body"
        return note
    if path=="tools/interop/run.py" and fn in MIXED:
        return "Declared client plus Python reference requests"
    if fn in {"method_workflow","main.ipv6_matrix","separate_ipv6_loss","qblock1_con_loss",
              "qblock2_con_loss","qblock2_ipv6_loss","workflow"} and (
            profile["address_family"]=="ipv6-loopback" and profile["transport"]=="udp"):
        return "Additional Python IPv6 GET probe before the named client workflow"
    if fn in ("observe_protected","observe_client","observe_values"):
        return "Named observer plus Coaptic writer"
    if fn=="concurrent_counter":
        return "Coaptic and coap-rs both POST"
    return ""


def summary(data):
    rows=data["rows"]
    totals=Counter(r["review"] for r in rows)
    shared=sum(len(r["matches"])>1 for r in rows)
    common=sum(a["sha256"]==b["sha256"] for a,b in zip(rows[:181],rows[181:],strict=True))
    require(totals=={inv.METHOD:40,inv.SUMMARY:121,inv.RELAY:30,inv.protected.STATE:6,inv.OBSERVE:1,inv.uploads.LABEL:40,inv.separate.LABEL:18,inv.fields.PROTECTED:8,
                     inv.fields.READY:20,inv.fields.PROBE:10,inv.cap.LABEL:4,inv.qloss.LABEL:16,inv.dtls.LABEL:28,
                     inv.protected.BLOCK:12,inv.protected.Q:2,inv.protected.FAULT:6}
            and shared==102 and common==50,"different historical review counts")
    models=sum(totals[k] for k in (inv.METHOD,inv.RELAY,inv.OBSERVE,inv.separate.LABEL,inv.cap.LABEL,inv.qloss.LABEL))
    return (f'All {len(rows)} scheduled entries have a result, 181 per Windows run. '
            f'{totals[inv.SUMMARY]} have summaries only. '
            f'{totals[inv.uploads.LABEL]} have partial upload receipts. '
            f'{totals[inv.fields.PROTECTED]} have partial protected receipts. '
            f'{totals[inv.fields.READY]} have server startup records only. '
            f'{totals[inv.fields.PROBE]} have IPv6 reference probes. '
            f'{models} have other model or trace checks. '
            '26 have OSCORE state, transfer or counter checks covering 60 observations. '
            f'{totals[inv.dtls.LABEL]} have partial DTLS record checks. '
            f'{shared} entries share their evidence with another entry. '
            f'{common} case IDs have identical evidence in the two runs.')


def pointers(data,r):
    root=r["linked"]
    groups={inv.separate.LABEL:("separate",(1,3)),inv.cap.LABEL:("cap",(4,)),
            inv.qloss.LABEL:("qloss",(1,3)),inv.protected.STATE:("protected",(1,)),
            inv.protected.FAULT:("protected",(1,)),inv.protected.BLOCK:("protected",(3,)),
            inv.protected.Q:("protected",(6,))}
    if r["review"] in groups:
        key,lengths=groups[r["review"]]
        index=int(root.rsplit("/",1)[1])
        require(0<=index<len(data[key]) and root==f"#/process/{key}/{index}","wrong process group pointer")
        group=data[key][index]
        require(group["name"]==r["name"] and group["archive"]==r["archive"] and len(group["cases"]) in lengths
                and data["rows"][group["process"]]==r,"mismatched process trial group")
        return [root+f"/cases/{i}" for i in range(len(group["cases"]))]
    return [root] if root else []


def check_links(data,events):
    counts=Counter(e["pointer"] for e in events)
    links=[ptr for r in data["rows"] for ptr in pointers(data,r)]
    require(len(links)==len(set(links))==325 and all(counts[ptr]==1 for ptr in links),
            "duplicate or unresolved process trial pointer")


def inventory(data):
    for i,r in enumerate(data["rows"]):
        p=data["manifest"]["cases"][r["schedule"]]
        b=data["builds"][r["archive"]]
        def image(role):
            return b["executables"][p[role]]
        links=pointers(data,r)+[""]*6
        group = [str(j+1) for j in r["matches"] if i!=j]
        yield dict(entry=i+1,archive=r["archive"],declared_case=r["name"],schedule_index=r["schedule"],
             capture_index=r["executed"],declared_client=p["client"],declared_server=p["server"],
             sender_note=sender(p),fixture=p["executable"],transport=p["transport"],protection=p["security"],family=p["address_family"],
             capabilities=" · ".join(p["requires"]),features=" · ".join(p["features"]),
             positive=" · ".join(p["positive_proof"]),negative=" · ".join(p["failure_proof"]),
             original=r["original"],review=r["review"],evidence_fields=" · ".join(r["keys"]),
             retained_summary=str(r["summary"]) if r["summary"] else "",same_evidence_entries=" ".join(group),runner=b["suite"],coaptic_build_suite=b["build"],
             campaign_core=b["core"],declared_client_campaign_image=image("client"),declared_server_campaign_image=image("server"),
             evidence_sha256=r["sha256"],archive_sha256=inv.old.ARCHIVE,source=r["pointer"],
             matrix=f"#/process/rows/{i}",linked_trial=links[0],second_trial=links[1],third_trial=links[2],fourth_trial=links[3],
             fifth_trial=links[4],sixth_trial=links[5])


def samples(data):
    for i,r in enumerate(data["rows"]):
        clock=r["timing"]
        if not clock:
            continue
        values=clock["samples"]
        profile=data["manifest"]["cases"][r["schedule"]]
        b=data["builds"][r["archive"]]
        for j,(request,host) in enumerate(zip(values["request"],values["host_total"],strict=True)):
            yield dict(entry=i+1,archive=r["archive"],case=r["name"],sample=j+1,request_ns=request,
                       host_total_ns=host,request_clock=clock["request_clock"]["name"],
                       request_resolution_ns=clock["request_clock"]["resolution_ns"],
                       host_clock=clock["host_clock"]["name"],host_resolution_ns=clock["host_clock"]["resolution_ns"],
                       eligible="UNRANKED",runner=b["suite"],coaptic=b["core"],
                       client_image=b["executables"][profile["client"]],server_image=b["executables"][profile["server"]],
                       matrix=f"#/process/rows/{i}/timing/samples",source=f'#/{r["archive"]}/capture/benchmarks/{clock["position"]}/samples_ns')


def gaps(data):
    for gap in data["manifest"]["gaps"]:
        yield dict(feature=gap["feature"],original_status=gap["status"],role=gap["role"],
                   security=gap["transport_security"],peers=gap["peers"],platforms=" · ".join(gap["platforms"]),
                   rationale=gap["reason"],historical_issue=gap["issue"],approved_exclusion="no")


def controls(data):
    def select(key,label,values):
        return (f'<label>{label}<select name="{key}"><option value="">All</option>'+
                "".join(f'<option>{escape(v)}</option>' for v in sorted(set(values)))+'</select></label>')
    profiles=data["manifest"]["cases"]
    return ('<form id="history-query" hidden><fieldset><legend>Filter the process inventory</legend><div class="fields">'+
        select("run","Run",data["builds"])+select("client","Declared client",(p["client"] for p in profiles))+
        select("server","Declared server",(p["server"] for p in profiles))+
        select("security","Declared protection",(p["security"] for p in profiles))+
        select("review","Review scope",(r["review"] for r in data["rows"]))+
        select("repeat","Same evidence",["shared","unique"])+
        '<label>Search cases, fields or revisions<input type="search" name="search"></label>'
        '<button type="reset">Clear inventory filters</button></div></fieldset></form>'
        '<p id="history-count" role="status">362 schedule entries</p>')


def render(data,table):
    rows=[]
    for r in inventory(data):
        repeat = r["same_evidence_entries"]
        keys = {"run":r["archive"],"client":r["declared_client"],"server":r["declared_server"],
                "security":r["protection"],"review":r["review"],"repeat":"shared" if repeat else "unique"}
        attrs = " ".join(f'data-{k}="{escape(v)}"' for k,v in keys.items())
        desc = f'Entry {r["entry"]} · {r["archive"]} · {r["declared_case"]}'
        detail="".join(f'<dt>{label}</dt><dd>{escape(str(r[k]))}</dd>' for k,label in [
            ("fixture","Runner function"),("sender_note","Request sender"),("features","Declared features"),("positive","Positive checks"),("negative","Failure checks"),
            ("capabilities","Build prerequisites"),("evidence_fields","Evidence fields"),("retained_summary","Selected summary fields"),("original","Original result"),
            ("runner","Runner"),("coaptic_build_suite","Campaign Coaptic build suite"),("campaign_core","Campaign core"),
            ("declared_client_campaign_image","Declared campaign client image"),("declared_server_campaign_image","Declared campaign server image"),("evidence_sha256","Evidence SHA-256"),
            ("schedule_index","Schedule index"),("capture_index","Capture index"),("source","Archive pointer"),
            ("matrix","Matrix pointer"),("linked_trial","Trial pointer"),
            ("second_trial","Second trial pointer"),("third_trial","Third trial pointer"),
            ("fourth_trial","Fourth trial pointer"),("fifth_trial","Fifth trial pointer"),
            ("sixth_trial","Sixth trial pointer")] if r[k]!="")
        rows.append([f'<span class="history-entry" {attrs}>{r["entry"]} · {escape(r["declared_case"])}</span>'
                     f'<small>{r["archive"]}</small>',
                     escape(r["declared_client"]+" → "+r["declared_server"])+
                     '<small>'+escape(" · ".join([r["transport"],r["protection"],r["family"]]))+'</small>',
                     escape(r["review"])+(("<small>"+escape(r["sender_note"])+"</small>") if r["sender_note"] else ""),("Also "+repeat if repeat else "Unique"),
                     '<details><summary>Review<span class="sr"> '+escape(desc)+'</span></summary><dl>'+detail+'</dl></details>'])
    missing=[[escape(r["feature"]),escape(r["original_status"]),escape(r["role"]),escape(r["rationale"])] for r in gaps(data)]
    return ('<section id="process"><h2>Historical process inventory</h2><p>'+summary(data)+'</p><p>'+QUALIFY+
        '</p><p>'+SOURCE+'</p><p>'+SENDERS+'</p><p>'+OVERLAP+'</p><p>'+TIMING+
        '</p><p><a href="process.csv">Inventory</a> · <a href="serial.csv">Serial timings</a> · '
        '<a href="#dtls-history">DTLS attempts</a> · <a href="#tls-references">TLS sources</a> · '
        '<a href="#process-gaps">Declared gaps</a> · <a href="#relay">Loss and repeats</a> · <a href="#separate-history">Separate responses</a> · <a href="#process-uploads">Upload receipts</a></p>'+
        field_view.render()+controls(data)+table(["Entry · ID","Declared direction","Review scope","Same evidence","Details"],
            rows,"Historical schedule · filter separately from trials · entries start at 1 and source indices at 0")+
        '<h3 id="process-gaps">Declared gaps</h3><p>These are historical prerequisites. Later evidence needs its own '
        'assessment. None is an approved exclusion. <a href="process-gaps.csv">Export gaps</a></p>'+
        table(["Feature","Original status","Role","Historical reason"],missing,"Unqualified or unsupported in the process schedule")+
        '</section>')


def markdown(data):
    return ["","## Historical process inventory","",summary(data),"",QUALIFY,"",SOURCE,"",SENDERS,"",OVERLAP,"",TIMING,"",
            "[All schedule positions](process.csv) · [Declared gaps](process-gaps.csv) · [Serial timings](serial.csv)","",
            *inv.relay.markdown(data["reliability"]),*inv.uploads.markdown(),*separate.markdown(),*field_view.markdown(),*cap_view.markdown(),*q_view.markdown(),*dtls_view.markdown(),*protected_view.markdown()]
