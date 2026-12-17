"""Resolve older host job receipts and fixture slots against the current comparison."""
from collections import Counter, defaultdict
from html import escape
import json
import re

import candidate_host as host
import host_labels
import physical_lan
import network_archive
import soak_history
import host_rotations
import grouped_replay
import wait_archive
import early_serial
import driver_sources
import boundary_archive
import client_lifetime
import edhoc_archive
import release_progress as progress
import sequential_view
import storage_view
from replay import require


JOBS="Earlier host jobs"
FIXTURE="Earlier CoAP#4 fixtures"
SMOKE="Earlier CORE_01 smoke"
LABELS=(JOBS,FIXTURE,SMOKE,storage_view.LABEL)
MAIN="candidate-host-1.json"
RETRY="esphome-recheck-1.json"
KINDS=("passed","failed","skipped")
SCOPE=("This Windows campaign used a prepared validation source with eight prepared files. "
       "The suite checkout reported changes. The product checkout was clean. Log digests and "
       "recorded names establish a roster, without proving individual binary identities or a fresh run. "
       "Each job verdict concerns its test process. Skipped functions leave a job partial.")
COUNT=("The first 30 jobs recorded 9,381 passing names, 30 skips and one import error. "
       "These are occurrences across overlapping profiles. Three names occur twice in the peers job. "
       "The outcome index preserves both occurrences without guessing the Cargo target. "
       "No prior listing establishes how many unreported methods existed.")
RECHECK=("The ESPHome host runner failed to import test_read_ack_wire. After isolating aiocoap 0.4.16 "
         "and package metadata, the recheck passed the original 35 methods and seven wire methods. "
         "The import error remains visible. Neither run used a device.")
COVER=("The 88 descriptions give 52 in-memory Engine positions, seven transport cases inapplicable "
       "to that Engine, 177 App directions and 29 untested link scenarios counted once each. "
       "One group assertion can cover several Engine descriptions. Three extra CORE_01 smoke checks "
       "are indexed separately. App assertions include skip checks. Passing a function does not "
       "establish a skipped direction. DTLS uses a shared adapter.")
OBS=("Twelve formerly untested App directions now have a result across eleven Observe descriptions. "
     "The fixture and sources changed. An earlier skip supplies no baseline for regression attribution. "
     "Failures belong to the observed direction. Coap-rs here refers to the 0.28.1 fixture.")
LINKS=("The release-file index checks all 51 pinned inputs against the original file manifest and links "
       "each to the trials citing its exact filename. A citation can point to supporting evidence. "
       "These links count neither independent executions nor complete coverage of each file. "
       "The file_core column is a manifest field. For attribution use the Coaptic revision at each trial "
       "pointer. The citing_cores array follows pointer order. Null means the trial supplies no revision.")
ROOT="#/earlier_host"


def exact(now,expected,why):
    sequential_view.direct.same(now,expected,why)


def collect(base,pin,local_jobs):
    scheduled=edhoc_archive.sealed(base/"progress.json",pin)
    files=scheduled["files"]
    require(set(files)=={key+".json" for key in progress.PINS} and len(files)==51,"release input manifest")
    records={}
    for file,stamp in files.items():
        name=file[:-5]
        require((stamp["sha256"],stamp["suite"])==progress.PINS[name],"detached release file")
        doc=progress.pinned(name,(base/file).read_bytes())
        if file in (MAIN,RETRY,storage_view.FILE,boundary_archive.FILE,"clients-1.json","clients-2.json"):
            records[file]=doc
    original,retry=records[MAIN],records[RETRY]
    # The original archive is the roster reference, never an alternative source of a grade.
    archive=progress.load_release()
    summary=host.view(original,archive)
    repeated=host.verify_retry(retry,original)
    layout=progress.body_layout(records[storage_view.FILE])
    for key,projection in (("candidate",summary),("recheck",repeated),("layout",layout)):
        exact(projection,scheduled[key],"changed historical projection "+key)
    rec=original["receipt"]
    jobs=[]
    for display in [*summary["jobs"],repeated]:
        name=display["name"]
        again=name==repeated["name"]
        raw=retry["result"] if again else rec["jobs"][name]
        origin=RETRY+"#/result" if again else MAIN+"#/receipt/jobs/"+name
        require(display["log"]==raw["log_sha256"] and display["passed"]==len(raw["passed"]),
                "unmatched historical log")
        jobs.append(dict(display,origin=origin,passed=raw["passed"],elapsed_ns=raw["elapsed_ns"],
                         reasons=raw.get("reasons",{}),units=raw.get("units",[])))
    source=rec["source"]
    require(source["suite"]["dirty"] is True and source["core"]["dirty"] is False
            and source["suite"]["prepared_checkpoint"]["verification"]["prepared_files"]==8,
            "changed preparation boundary")
    earlier=dict(files=files,progress_sha256=pin,core=summary["core"],suite=summary["suite"],
                 started=summary["started"],finished=summary["finished"],source=source,
                 toolchain={k:rec[k] for k in ("target","os","rustc","cargo","esphome","python","settings")},
                 fixtures=rec["fixtures"],rebuilt=original["rebuilt"],jobs=jobs,rows=summary["rows"],
                 pairs=summary["pairs"],app=rec["jobs"]["app"]["pairs"],engine=rec["jobs"]["engine"]["inventory"],
                 rerun={k:retry["result"][k] for k in ("started","finished","package","versions")},
                 adjustment=retry["adjustment"],admission=summary["admission"],idle=summary["idle"],
                 diagnostics=summary["trials"],limits=summary["limits"])
    earlier["labels"],earlier["changes"]=host_labels.compare(
        dict(earlier_host=earlier,local_jobs=local_jobs),names(earlier))
    storage=storage_view.collect(records[storage_view.FILE],layout,files[storage_view.FILE]["sha256"])
    rotations=host_rotations.collect(archive)
    return dict(earlier_host=earlier,storage=storage,lan=physical_lan.collect(archive,scheduled["lan"]),
                network=network_archive.collect(archive),lifetime=soak_history.collect(archive),
                rotations=rotations,early_serial=early_serial.collect(archive,rotations),
                groups=grouped_replay.collect(archive),
                adapter_wait=wait_archive.collect(archive),
                driver_inputs=driver_sources.collect(archive),
                boundaries=boundary_archive.collect(archive,records[boundary_archive.FILE]),
                client_lifetime=client_lifetime.collect(records,files))


def verdict(job):
    if job["exit"]:
        return "FAIL"
    return "PARTIAL" if job["skipped"] else "PASS"


def names(data):
    for i,job in enumerate(data["jobs"]):
        occurrences=Counter()
        for kind in KINDS:
            for j,name in enumerate(job[kind]):
                occurrences[name]+=1
                reason=job["reasons"].get(name,"")
                if kind=="skipped" and not reason:
                    reason="Skip reason unavailable in the retained outcome list"
                if kind=="failed":
                    reason="Import failure before the wire methods could run"
                yield dict(job=i,profile=job["name"],outcome=kind,index=j,test=name,
                           occurrence=occurrences[name],reason=reason,
                           pointer=f"{ROOT}/jobs/{i}/{kind}/{j}")


def slots(data,plug):
    require(data["pairs"]==host.existing.PAIRS and len(data["rows"])==88,"wrong schedule")
    actual={(g,case,pair):i for i,(g,case,pair,_,_) in enumerate(data["app"])}
    require(len(actual)==len(data["app"])==180,"changed App roster")
    for i,(r,later) in enumerate(zip(data["rows"],plug["rows"],strict=True)):
        exact({k:v for k,v in r.items() if k!="cells"},{k:v for k,v in later.items() if k!="cells"},
              "description drift")
        link=r["group"]=="6LoWPAN"
        require(len(r["cells"])==len(later["cells"])==4,"wrong case width")
        for j,(old,new) in enumerate(zip(r["cells"],later["cells"],strict=True)):
            if link and j:
                require(old==r["cells"][0] and new==later["cells"][0],"graded link placeholder")
                continue
            who="6LoWPAN" if link else "Engine" if not j else data["pairs"][j-1]
            src=MAIN+"#/receipt/jobs/"
            if link or old[0]=="NOT APPLICABLE":
                src="progress.json#/candidate/rows/"+str(i)+"/cells/"+str(j)
            elif j:
                src+="app/pairs/"+str(actual[r["group"],r["id"],who])
            else:
                src+="engine/inventory/"+str(data["engine"].index(r["id"]))
            yield dict(description=i,column=j,case=r["id"],role=who,original=old[0],current=new[0],
                       prior_reason=old[1],current_reason=new[1],source=src,
                       earlier=f"{ROOT}/rows/{i}/cells/{j}",later=f"#/plug/rows/{i}/cells/{j}",
                       earlier_core=data["core"],earlier_suite=data["suite"],later_core=plug["plan"]["core"],
                       later_suite=plug["plan"]["suite"])


def check(doc,base,pin):
    for key,expected in collect(base,pin,doc["local_jobs"]).items():
        exact(doc[key],expected,"different historical evidence "+key)
    data=doc["earlier_host"]
    require(sequential_view.digest(doc["plug"]["rows"])=="fe4ce1344fe8e28005addc5faef808c8c1db570395204beb3b5ff1c8ab86bc00"
            and doc["plug"]["plan"]["suite"]=="5f14eb56c3e1183563e9f1f2b41bbc292fc60b12"
            and doc["plug"]["plan"]["core"]==host_labels.NEW,"different later Plugtest source or outcomes")
    items=list(slots(data,doc["plug"]))
    require(len(items)==265 and Counter((s["original"],s["current"]) for s in items)=={
        ("PASS","PASS"):190,("NOT TESTED","NOT TESTED"):56,("NOT APPLICABLE","NOT APPLICABLE"):7,
        ("NOT TESTED","PASS"):8,("NOT TESTED","FAIL"):4},"unreconciled schedule")
    require(len({s["case"] for s in items if s["original"]!=s["current"]})==11 and
            all(s["case"].startswith("TD_COAP_OBS_") for s in items if s["original"]!=s["current"]),
            "changed Observe roster")
    require(Counter(r["outcome"] for r in names(data))=={"passed":9423,"failed":1,"skipped":30},
            "older host outcomes changed")


def backlinks(data,events):
    refs=defaultdict(list)
    cores=defaultdict(list)
    for event in events:
        for file in set(re.findall(r"(?<![\w.-])[\w-]+\.json(?![\w.-])",event["evidence"])):
            refs[file].append(event["pointer"])
            cores[file].append(event.get("coaptic_core") or None)
    for file,stamp in sorted(data["files"].items()):
        require(refs[file],"missing trial citation for "+file)
        yield dict(file=file,sha256=stamp["sha256"],suite=stamp["suite"],file_core=stamp.get("core"),
                   citing_rows=len(refs[file]),pointers=" ".join(refs[file]),
                   citing_cores=json.dumps(cores[file],separators=(",",":")))


def trials(doc,entry,notes):
    data=doc["earlier_host"]
    suite,core=data["suite"],data["core"]
    checkpoint=data["source"]["suite"]["prepared_checkpoint"]
    prepared="prepared report "+checkpoint["report_sha256"]
    main=data["files"][MAIN]["sha256"]
    for i,job in enumerate(data["jobs"]):
        label=job["name"]
        again=label=="esphome-recheck"
        original=label=="python-esphome"
        file=RETRY if again else MAIN
        result=(f'Exit {job["exit"]}. {len(job["passed"])} passed, {len(job["failed"])} failed, '
                f'{len(job["skipped"])} skipped.')
        if again or original:
            result+=" "+RECHECK
        pointer=f"{ROOT}/jobs/{i}"
        target="coaptic" if job["cwd"].split("/")[0]=="coaptic" else "validation suite"
        if "vendor/webrtc-dtls/Cargo.toml" in job["command"]:
            target="webrtc-dtls fixture"
        item=entry(JOBS,label,"local test",target,"",label,verdict(job),result,
                   pointer,suite=suite,collector=suite,refs="Earlier host roster · "+pointer,
                   obligation=job["cwd"]+" · "+job["command"],expected="Run the selected tests to completion without skips or errors.",
                   oracle="candidate_host.verify_retry" if again else "candidate_host.verify_jobs and existing.verify",
                   limits=SCOPE+" "+data["limits"],sample="Host job "+str(i),
                   images={target:prepared+" · log "+job["log"]},
                   evidence=job["origin"]+" · file "+data["files"][file]["sha256"]+" · earlier-methods.csv")
        item["coaptic_core"]=core  # The campaign input, including for validation runner jobs.
        yield item
    for x in slots(data,doc["plug"]):
        if x["role"]=="6LoWPAN":
            continue  # The single original link placeholder stays under Link.
        row=data["rows"][x["description"]]
        refs,limits=notes(row,doc["basis"])
        engine=x["column"]==0
        left,right=("coaptic","") if engine else x["role"].split("→")
        profile="In memory" if engine else "Shared DTLS adapter" if row["group"]=="DTLS" else "UDP loopback"
        if left==right:
            limits.append("Self-pair control.")
        yield entry(FIXTURE,x["case"],"engine" if engine else "pair",left,right,profile,x["original"],
                    x["prior_reason"],x["earlier"],suite=suite,collector=suite,core=core,
                    refs=refs,expected=row["objective"],obligation=row["group"]+" · "+profile,
                    oracle="Recorded CoAP#4 fixture · "+row["path"]+" line "+str(row["line"]),
                    evidence=x["source"]+" · host file "+main,limits=" ".join([*limits,COVER,SCOPE]),
                    images={"coaptic":prepared,"coap-rs":"0.28.1 · harness peer"},
                    related=["Later "+x["current"]+" "+x["later"]])
    for i,(group,case,pair,status,reason) in enumerate(data["app"]):
        if group!="CORE_01":
            continue
        yield entry(SMOKE,case,"pair",*pair.split("→"),"UDP loopback",status,
                    reason or "Smoke assertion accepted the loopback GET.",f"{ROOT}/app/{i}",
                    suite=suite,collector=suite,core=core,refs=notes(data["rows"][0],doc["basis"])[0],
                    expected=data["rows"][0]["objective"],obligation="Separate GET smoke control",
                    oracle="existing.app_observations",evidence=f"{MAIN}#/receipt/jobs/app/pairs/{i} · file "+main,
                    images={"coaptic":prepared,"coap-rs":"0.28.1 · harness peer"},limits=COVER+" "+SCOPE+(" Self-pair control." if pair=="coaptic→coaptic" else ""))
    yield from storage_view.trials(doc["storage"],entry)

def changes(data,plug):
    for row in slots(data,plug):
        if row["original"]!=row["current"]:
            yield [row["case"],row["role"],row["prior_reason"],row["current"],row["current_reason"]]


def job_cells(data):
    for i,job in enumerate(data["jobs"]):
        yield [str(i),job["name"],verdict(job),str(len(job["passed"])),str(len(job["failed"])),
               str(len(job["skipped"])),str(job["exit"])]


def label_cells(data):
    for r in data["labels"]:
        yield [r["profile"],r["later_core"][:12],str(r["earlier"]),str(r["later"]),str(r["shared"]),
               str(r["earlier_only"]),str(r["later_only"])]


def sections(doc):
    data=doc["earlier_host"]
    yield ("Earlier host jobs",SCOPE+" "+COUNT+" "+RECHECK,["Index","Job","Job verdict","Pass","Fail","Skip","Exit"],
           list(job_cells(data)),"Thirty jobs and one recheck · earlier Coaptic "+data["core"][:12])
    yield ("Test labels across revisions",host_labels.RULE+" "+host_labels.NOTE,
           ["Profile","Later Coaptic","Earlier","Later","Exact matches","Earlier only","Later only"],
           list(label_cells(data)),"Occurrences including repeats and skips · earlier Coaptic "+data["core"][:12])
    yield ("Observe coverage changes",COVER+" "+OBS,["CoAP#4","Direction","Earlier skip","Later","Later observation"],
           list(changes(data,doc["plug"])),"Coaptic "+data["core"][:12]+" to "+doc["plug"]["plan"]["core"][:12])


DOWNLOADS=(("Method outcomes","earlier-methods.csv"),("All description slots","earlier-plug.csv"),
           ("Profile match","host-profiles.csv"),("Unmatched or repeated labels","host-labels.csv"),
           ("Release file references","release-files.csv"))


def render(doc,table):
    parts=['<section id="earlier-host">']
    for title,context,header,records,caption in sections(doc):
        parts.append("<h2>"+title+"</h2><p>"+escape(context)+"</p>")
        parts.append(table(header,[[escape(v) for v in row] for row in records],caption))
    parts.append("<p>"+LINKS+"</p><p>"+" · ".join(f'<a href="{f}">{t}</a>' for t,f in DOWNLOADS)+"</p></section>")
    return "".join(parts)+storage_view.render(doc["storage"],table)


def markdown(doc):
    for title,context,header,records,caption in sections(doc):
        yield from ["","## "+title,"",context,"",caption,"","| "+" | ".join(header)+" |","|"+"---|"*len(header)]
        for row in records:
            yield "| "+" | ".join(escape(v).replace("|","&#124;") for v in row)+" |"
    yield from ["",LINKS,""," · ".join(f"[{t}]({f})" for t,f in DOWNLOADS),""]
    yield from storage_view.markdown(doc["storage"])


def schedule_export(doc,notes):
    data=doc["earlier_host"]
    for x in slots(data,doc["plug"]):
        refs,limits=notes(data["rows"][x["description"]],doc["basis"])
        if x["role"]=="6LoWPAN":
            link=doc["basis"]["link"]
            limits.extend([link["cases"][x["case"]]["limits"],link["requirements"]])
        elif x["role"]=="coaptic→coaptic":
            limits.append("Self-pair control.")
        yield dict(x,references=" · ".join(refs),scope=" ".join(limits))


def exports(doc,events,csv_text,notes):
    data=doc["earlier_host"]
    return {"earlier-methods.csv":csv_text(list(names(data))),
            "earlier-plug.csv":csv_text(list(schedule_export(doc,notes))),
            "host-profiles.csv":csv_text(data["labels"]),
            "host-labels.csv":csv_text(data["changes"]),
            "release-files.csv":csv_text(list(backlinks(data,events))),
            "storage.csv":csv_text(list(storage_view.rows(doc["storage"])))}
