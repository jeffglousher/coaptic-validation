"""Compare literal host labels. Verify selected moved or rewritten labels from Git objects."""
from collections import Counter,defaultdict
from hashlib import sha256
from pathlib import Path
import subprocess
import sys

import host_inventory
from replay import require


OLD="25207ace119e793bd552b4d88f49561c1dea8190"
NEW="80d08de0f3d9f64d9e2566e06165135d431de912"
OUTGOING=r"src\app\client.rs - app::client::Outgoing (line 1218)"
METRICS=(r"src\app\mod.rs - app::App<P,T,N,BLOCK_WISE,S,DEFERRED,CALLS,REQUESTS,"
         "ASSOCIATIONS>::metrics (line 1922)")
REFUSAL="app::tests::qblock2_without_etag_is_refused_before_sending_or_retaining_body"
# Inclusive lines of the original Git blob, through closing fence or function brace.
SOURCES={
    OUTGOING:("src/app/client.rs",OUTGOING.replace("1218","1271"),
              (1218,1241,"097e8a2e2cb4f224f3b719b956b5c85a6dec1693299a7ef7014072e71bb45d3f"),
              (1271,1294,"097e8a2e2cb4f224f3b719b956b5c85a6dec1693299a7ef7014072e71bb45d3f")),
    METRICS:("src/app/mod.rs",METRICS.replace("1922","1932"),
             (1922,1944,"18cde160902e2d953df1a10e1e4e9cd56e9ea14dbe430e14d1510906a1ffc539"),
             (1932,1954,"18cde160902e2d953df1a10e1e4e9cd56e9ea14dbe430e14d1510906a1ffc539")),
    REFUSAL:("src/app/tests.rs",REFUSAL.replace("_without","_transfer_without"),
             (7148,7185,"ed63e221419b825811bdb99e3aa6d69d4c9bd13db6f12ee961b564e64b21cbd9"),
             (7510,7555,"91f54c93b8e1764a90cdac375f783f98fbbfcd25262eb54a452dc5008df88c76")),
}
NOTE=("Six core profiles each have three earlier-only labels. Two fenced examples moved with "
      "identical bytes. The Q-Block2 refusal test changed its input cases as well as its name. "
      "These source annotations are separate from the recorded results. Compare the original "
      "spans with host_labels.py and a repository containing both input revisions.")
RULE=("Match the exact profile and full printed test name, including line numbers. Preserve "
      "multiplicity, including skips. No matching of API behavior or verdicts follows. "
      "The later Features and Host adapters jobs use different revisions. Only profiles present "
      "in both inventories are compared.")


def verify(repository):
    for name,(file,other,left,right) in SOURCES.items():
        for rev,item,label in ((OLD,left,name),(NEW,right,other)):
            blob=subprocess.check_output(["git","-C",str(repository),"show",rev+":"+file],timeout=15)
            start,end,digest=item
            lines=blob.splitlines(keepends=True)
            require(0<start<=end<=len(lines) and sha256(b"".join(lines[start-1:end])).hexdigest()==digest,
                    "changed label source "+label)
            if name==REFUSAL:
                require(lines[start-1].startswith(("fn "+label.split("::")[-1]+"()").encode()),"wrong function")
            else:
                require(label.endswith(f"(line {start})") and b"```" in lines[start-1]
                        and b"```" in lines[end-1],"wrong example")


def compare(doc,records):
    earlier=defaultdict(Counter)
    for r in records:
        earlier[r["profile"]][r["test"]]+=1
    data=doc["earlier_host"]
    jobs=doc["local_jobs"]
    later=defaultdict(Counter)
    for (i,_,label) in host_inventory.occurrences(jobs):
        later[i][label]+=1
    summary=[]
    changed=[]
    for i,job in enumerate(jobs):
        key=job["profile"]
        if job["source"] not in ("Features","Host adapters") or key not in earlier:
            continue
        a,b=earlier[key],later[i]
        overlap=a&b
        old,new=a-b,b-a
        summary.append(dict(profile=key,earlier=a.total(),later=b.total(),shared=overlap.total(),
                            earlier_only=old.total(),later_only=new.total(),later_source=job["source"],
                            earlier_suite=data["suite"],earlier_core=data["core"],
                            later_suite=job["suite"],later_core=job["core"],job=i))
        if key.startswith("core-"):
            require(data["core"]==OLD and job["core"]==NEW and old==Counter(SOURCES.keys())
                    and all(new[item[1]]==1 for item in SOURCES.values()),"different earlier labels")
        for name in sorted(a.keys() | b.keys()):
            if a[name]==b[name]==1:
                continue
            file,other,left,right=SOURCES.get(name,("","",None,None))
            diff="earlier only" if not b[name] else "later only" if not a[name] else "repeated"
            changed.append(dict(profile=key,label=name,earlier=a[name],later=b[name],difference=diff,
                                related_later=other,source=file,earlier_span=span(left),later_span=span(right),
                                source_review=("moved example" if left[2]==right[2] else "changed test") if file else ""))
    require(len(summary)==len({r["profile"] for r in summary})==16,"missing common profile")
    return summary,changed


def span(item):
    return f"{item[0]}-{item[1]} SHA256 {item[2]}" if item else ""


if __name__=="__main__":
    verify(Path(sys.argv[1]))
    print("Verified six original spans across both input revisions.")
