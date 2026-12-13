"""Cross-check the isolated table-header experiment against the original workload."""
import json

import development_replay as dev
from replay import require

SUITE="370ffd46056981993009337b8ae2470cebc04684"
PLAN="{\"id\":\"ALLOC-UNPINNED-HEADER-1\",\"core\":\"6b539f1e973ce1141f57dea1e4b5731778fffbca\",\"suite\":\"370ffd46056981993009337b8ae2470cebc04684\",\"host\":\"Windows x64\",\"workload\":\"development_suite.py version 3 with the same before client on both source builds\",\"budget\":\"One complete before and one after, 60 seconds per prepared run. No individual retries. Retain every failure. All 32 socket cells, nine reliability phases, two Observe proofs and six separate core probes required.\",\"expected\":\"Remove one empty vector header from each of three unpinned tables. Save 72 inline bytes on both allocated Service server modes. Keep all fixed server sizes, requested pool sizes, storage dimensions and client images unchanged. No peak, CPU or timing qualification. Report all median timing movements.\",\"limits\":\"The allocated client is frozen as a control. Its measurement cannot establish a benefit for a client rebuilt against the change. Keep borrowed futures separate and compare sizes.\"}\n"
FOLLOW_UP="After the before run and before building the candidate, add a diagnostic for the Windows residency loss at 42be1f7. Keep the signed post-read server working set and private commit changes and image file sizes in bytes for each pair, separately from inline and pool accounting. Do not adopt on process regressions or inconclusive evidence. A single fixed-order pair per profile cannot resolve residency or throughput. No ranking or threshold adjustment.\n"
BEFORE=dev.Run(result="1c5dd083a4a5ba86ff0f67c6f191114bcafe948e026f7aff06ae512486088d0e",
               prepared="ef9fb40dc995a51551a26f1dfaedbb892baa11bac7e57e5765d42eee45487028",
               build="cc536fcdbedfbcee35b0d306096d2fd62860c4a2c557c1bcf0309bdca9208b0d",
               suite=SUITE,cached=True,name="pins-before.json",
               pin="aa916d5280f0b226050418f07b8ffaa1eb7a3e6575c83f83c90309787b4cdd0a")
AFTER=dev.Run(result="8d324e00e6eb631d05a56eb4d87f6d9899dee5b13c75354536e3b2dc265c22d4",
              prepared="67e4d84afc6a91d282bb8f449025be9900d3b06bf66461174b042bbda19059a3",
              build="badb02a94f363804b82f0dd752fcb724eda91876f3517849214d2d40f0e455f1",
              suite=SUITE,core="f26e66a15a2fd4f4a49bc2851cef217166903d44",
              client=BEFORE.prepared,name="pins-after.json",
              pin="14558fcdf23d28695bd8877899ed96a34265740b2640adb72c55145f042fa319")

def counters(m):
    require(all(type(m[k]) is int and m[k]>0 and m[k]%4096==0
                for k in ("rss","wset","peak_wset","private","pagefile","peak_pagefile","vms"))
            and m["rss"]==m["wset"]<=m["peak_wset"] and m["vms"]==m["private"]==m["pagefile"]<=m["peak_pagefile"],
            "inconsistent Windows process memory")


def memory(cell):
    start,end=(cell["socket"][key]["server"]["memory"] for key in ("before","after"))
    counters(start)
    counters(end)
    require(all(start[k]<=end[k] for k in ("peak_wset","peak_pagefile","num_page_faults")),
            "server lifetime counters fell")
    return end["rss"],end["private"]


def controls(reference,before,after):
    orig,left,right=[x["preparation"] for x in (reference,before,after)]
    require(left["sources"]["core"]["tree"]!=right["sources"]["core"]["tree"]
            and reference["host"]["platform"].startswith("Windows-")
            and dev.exact(reference["host"],before["host"]),"wrong host or source contrast")
    for a,b in zip(reference["cells"],before["cells"],strict=True):
        require(dev.exact(a["socket"]["server_resources"],b["socket"]["server_resources"]),
                "identical baseline with changed ledger")
    require(dev.exact(orig["binaries"],left["binaries"]) and
            dev.exact(orig["sources"]["core"],left["sources"]["core"]) and
            dev.exact(orig["harness"],left["harness"]),"baseline cache has no matching fresh build")
    require(dev.exact(after["frozen_client"],dict(prepared=BEFORE.prepared,binary=left["binaries"]["client"]))
            and left["binaries"]["server"]["sha256"]!=right["binaries"]["server"]["sha256"],
            "wrong client or server contrast")
    for k in ("compiler","cargo","tools","build_command","build_profile","flags","native_manifest_sha256",
              "server_manifest_sha256","harness","lock"):
        require(dev.exact(orig[k],left[k]) and dev.exact(left[k],right[k]),"different build input "+k)
    require(dev.exact(left["sources"]["suite"],right["sources"]["suite"])
            and dev.exact(before["host"],after["host"]),"different fixture tree or host")


def grade(reference,before,after):
    dev.grade(reference)
    controls(reference,before,after)
    a=dev.grade(before,BEFORE)
    b=dev.grade(after,AFTER)
    rows=[]
    for x,y,c,d in zip(a["rows"],b["rows"],before["cells"],after["cells"],strict=True):
        shared=("profile","security","kind","size","concurrency","sent","received","completed","peak",
                "client_app","client_pool","verification","timing","core")
        require(all(dev.exact(x[k],y[k]) for k in shared),"changed client, verified work or mode")
        field="app_including_adapter_bytes"
        old,new=(dict(item["socket"]["server_resources"]) for item in (c,d))
        delta=new.pop(field)-old.pop(field)
        require(dev.exact(old,new),"changed server resources")
        rss,private=memory(c)
        rss2,private2=memory(d)
        rows.append(dict(**{k:x[k] for k in shared},inline=[x["app"],y["app"]],pool=x["pool"],
                         future=x["future"],representation=x["representation"],delta=delta,
                         expected=-72 if x["profile"]=="service-allocated" else 0,
                         rss=[rss,rss2],private=[private,private2],median_ns=[x["median_ns"],y["median_ns"]],
                         evidence=[x["evidence"],y["evidence"]]))
    return dict(rows=rows,plan=json.loads(PLAN),follow_up=FOLLOW_UP.strip(),
                before=BEFORE.core,after=AFTER.core,suite=SUITE,
                prepared=[a["prepared_seconds"],b["prepared_seconds"]],seconds=[a["seconds"],b["seconds"]],
                server_bytes=[v["preparation"]["binaries"]["server"]["bytes"] for v in (before,after)],
                status="PASS" if all(r["expected"]==r["delta"] for r in rows) else "FAIL",
                qualification="PARTIAL")

def load(root):
    return grade(*(dev.read(root,r) for r in (dev.Run(),BEFORE,AFTER)))


def markdown(g):
    lines=["# Allocated table pin experiment","","**Withheld.** Inline size check "+g["status"]+
           ". Process memory and timing qualification "+g["qualification"]+".","",
           f"Baseline [{g['before']}](pins-before.json) and experiment [{g['after']}](pins-after.json). "
           f"Validation {g['suite']}. The same baseline client ran both campaigns. "
           "The baseline used the exact executables of the previous fresh development build. "
           "All four candidate binaries and Coaptic rebuilt. Both campaigns verified 1,024 CON GETs "
           "each, plus nine reliability phases, two synchronous Observe proofs and six core probes.","",
           g["plan"]["budget"],"",g["plan"]["expected"],"",g["plan"]["limits"],"",g["follow_up"],"",
           f"Server image on disk {g['server_bytes'][0]:,} → {g['server_bytes'][1]:,} B. "
           "After each measured window we sampled the server working set and private commit. "
           "These are overlapping process observations, separate from the App sizes and the image file. "
           "A positive change means the experiment used more. Unchanged fixed layouts provide a check "
           "on process variation across builds. The earlier 42be1f7 working set loss in 32 of 32 pairs "
           "used a different build and workload. See Coaptic architecture/requirements/TABLE-PINS-WINDOWS-20261130.md.","",
           "| Profile | Mode | Protection | App B | Pool B | Future B | Working set B | Change B | Private B | Change B | Median µs | Change µs |",
           "|---|---|---|---|---:|---:|---|---:|---|---:|---|---:|"]
    for r in g["rows"]:
        x,y=r["evidence"]
        u,v=r["median_ns"]
        lines.append(f"| [{r['profile']}]({x}) | [{r['kind']}]({y}) | {r['security']} | "
                     f"{r['inline'][0]} → {r['inline'][1]} | {r['pool']} | {r['future'] or '—'} | "
                     f"{r['rss'][0]} → {r['rss'][1]} | {r['rss'][1]-r['rss'][0]:+} | "
                     f"{r['private'][0]} → {r['private'][1]} | {r['private'][1]-r['private'][0]:+} | "
                     f"{u/1000:.2f} → {v/1000:.2f} | {(v-u)/1000:+.2f} |")
    return "\n".join(lines)+"\n"
