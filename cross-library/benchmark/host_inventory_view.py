"""Present local unit evidence separately from endpoint and pair trials."""
from collections import Counter
from html import escape
from itertools import groupby

import host_inventory as inv
from replay import require

NOTE = ("One row groups a test name under its Cargo target in one attempt. Each profile has its own "
        "result and listing. A name seen elsewhere in this attempt is shown as NOT LISTED when the "
        "same target ran without it. This comparison covers only jobs that selected that target. "
        "Missing names receive no credit and no exclusion. A test name can describe a skip assertion "
        "or a group of scenarios. Passing that assertion cannot verify the scenarios themselves.")
HISTORY = ("The earlier Tokio test expected 4.08 and received 4.13. The subsequent test changed and added "
           "wire checks. The earlier peers job originally had an ambiguous parser result. Its 37 executions "
           "were recovered from the logs. The earlier admission listing and run both exited 101 because "
           "the Plugtest YAML was missing. There is no named execution from that blocked job.")
PROOF = ("The source of a local test is its target and profile. The peer and admission jobs also use a "
         "prepared validation checkout. An executable label hash identifies the recorded Cargo launch "
         "label. It cannot establish binary identity. See local-units.csv for log digests and empty targets. "
         "Job and unit numbers are zero-based. All results here are local and unranked.")


def summary(rows):
    counts=Counter(r["status"] for r in rows)
    linked=sum(bool(r["trial"]) for r in rows)
    empty=sum(r["empty_target"] for r in rows)
    missing=counts[inv.NO_LIST]
    return (f'{counts["PASS"]+counts["FAIL"]:,} named executions across three attempts. '
            f'{counts["PASS"]:,} passed and {counts["FAIL"]} failed. One job was blocked before listing. '
            f'{linked:,} executions already have individual trial links. '
            f'Of {missing:,} unlisted combinations, {empty:,} belong to targets with an empty listing '
            f'and {missing-empty:,} to targets that listed other tests.')


def totals(jobs,rows):
    by_job=Counter((r["job"],r["status"]) for r in rows)
    for j,job in enumerate(jobs):
        passed,failed,gaps=(by_job[j,s] for s in ("PASS","FAIL",inv.NO_LIST))
        if job["blocked"]:
            require(passed+failed+gaps==0,"invented execution in blocked job")
            yield [str(j),job["source"],job["profile"],"BLOCKED","—","—","—","—"]
            continue
        empty=sum(not (u["passed"] or u["failed"]) for u in job["units"])
        yield [str(j),job["source"],job["profile"],"FAIL" if failed else "PASS",
               str(passed),str(failed),str(empty),str(gaps)]


HEADERS=["Job","Attempt","Profile","Job result","Passed","Failed","Empty targets","Not listed"]


def markdown(doc):
    jobs=doc["local_jobs"]
    rows=list(inv.roster(doc))
    lines=["","## Named local tests","",summary(rows),"",NOTE,"",HISTORY,"",PROOF,"",
           "[Filter local tests](index.html#local) · [Test index](local-tests.csv) · [Target receipts](local-units.csv)","",
           "| "+" | ".join(HEADERS)+" |","|---:|---|---|---|---:|---:|---:|---:|"]
    lines.extend("| "+" | ".join(row)+" |" for row in totals(jobs,rows))
    return lines


def filters(jobs,rows):
    def select(field,label,choices):
        opts="".join(f'<option value="{escape(k)}">{escape(v)}</option>' for k,v in choices)
        return (f'<label>{label}<select name="{field}"><option value="">All</option>{opts}</select></label>')
    def choices(key):
        return [(s,s) for s in sorted({j[key] for j in jobs})]
    return ('<form id="local-query" hidden><fieldset><legend>Filter named tests</legend><div class="fields">'+
            select("source","Attempt",choices("source"))+select("core","Coaptic revision",choices("core"))+
            select("suite","Suite runner",choices("suite"))+
            select("owner","Cargo target",[(s,s) for s in sorted({r["owner"] for r in rows})])+
            select("profile","Profile",choices("profile"))+
            select("status","Named result",[(s,s) for s in ("PASS","FAIL",inv.NO_LIST)])+
            select("linked","Individual trial link",[("yes","Linked"),("no","No link")])+
            '<label>Test name contains<input name="search" type="search"></label>'
            '<button type="reset">Clear filters</button></div></fieldset></form>'
            '<p id="local-count" role="status"></p>')


def job_table(jobs,rows,table):
    data=[]
    for j,row in enumerate(totals(jobs,rows)):
        job=jobs[j]
        detail=[f'Coaptic {job["core"]}',f'Runner {job["suite"]}']
        if job["prepared"]:
            detail.append("Prepared suite "+job["prepared"])
        detail.extend(["Features "+(", ".join(job["features"]) or "none"),
                       "List "+" ".join(job["commands"]["list"]),"Run "+" ".join(job["commands"]["run"]),
                       f'List exit {job["listing"]["exit"]} · {job["listing"]["sha256"]}',
                       f'Run exit {job["run"]["exit"]} · {job["run"]["sha256"]}',
                       f'Receipt {job["receipt"]}',f'#/local_jobs/{j}'])
        if job["original_error"]:
            detail.append("Original reader · "+job["original_error"])
        identity=f'{job["source"]} · {job["profile"]} · job {j}'
        evidence=(f'<details><summary>Evidence<span class="sr"> for {escape(identity)}</span></summary>'+
                  "<br>".join(map(escape,detail))+"</details>")
        row[0]=f'<span id="local-job-{j}">{j}</span>'
        data.append([*row,evidence])
    return table(HEADERS+["Receipt and commands"],data,"All local jobs · unaffected by the name filters")


def listing(jobs,rows,table):
    def key(row):
        return jobs[row["job"]]["source"],row["owner"],row["test"]
    table_rows=[]
    for (source,owner,name),group in groupby(rows,key):
        entries=list(group)
        job=jobs[entries[0]["job"]]
        require(all((jobs[e["job"]]["suite"],jobs[e["job"]]["core"])==(job["suite"],job["core"])
                    for e in entries),"test row over different revisions")
        attrs=dict(source=source,owner=owner,core=job["core"],suite=job["suite"])
        labels=" ".join(f'data-{k}="{escape(v)}"' for k,v in attrs.items())
        name_cell=f'<span class="local-name" {labels}>{escape(name)}</span>'
        items=[]
        for e in entries:
            j=e["job"]
            profile=jobs[j]["profile"]
            status=e["status"]
            link="yes" if e["trial"] else "no"
            value=(" · empty target" if e["empty_target"] else "")
            if e["listed_as"] and e["listed_as"]!=name:
                value+=" · listed as "+escape(e["listed_as"])
            if e["trial"]:
                value+=" · trial "+e["trial"]
            if e["related_cases"]:
                value+=" · related "+escape(e["related_cases"])
            pointer=e["execution"] or f'#/local_jobs/{j}/units/{e["unit"]}'
            items.append(f'<li data-profile="{escape(profile)}" data-status="{status}" data-linked="{link}">'
                         f'<a href="#local-job-{j}">{escape(profile)} · job {j}</a> · '
                         f'<b data-grade="{status}">{status}</b>{value}<small>{pointer}</small></li>')
        table_rows.append([name_cell,escape(source),escape(owner),'<ul>'+"".join(items)+'</ul>'])
    return table(["Test name","Attempt","Target","Profile results and source positions"],table_rows,
                 "Named tests · matching profiles only")


def render(doc,table):
    jobs=doc["local_jobs"]
    rows=list(inv.roster(doc))
    return ('<section id="local"><h2>Named local tests</h2><p>'+summary(rows)+'</p><p>'+NOTE+
            '</p><p>'+HISTORY+'</p><p>'+PROOF+
            '</p><p><a href="local-tests.csv">Test index</a> · <a href="local-units.csv">Target receipts</a> · '
            '<a href="#local-names">Find a named test</a></p>'+job_table(jobs,rows,table)+
            '<h3 id="local-names">Names and results</h3><p>Filters apply to individual profiles in the table below. '
            'Select a job link for its receipts. The blocked admission attempt appears only in the job table.</p>'+
            filters(jobs,rows)+'<div id="local-roster">'+listing(jobs,rows,table)+'</div></section>')
