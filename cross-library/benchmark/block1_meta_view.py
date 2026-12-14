"""Compare the two pairs of builds, distinct capacities and all 28 service trials."""
from datetime import datetime, timezone
from pathlib import Path

import block1_meta as study
from block1_meta import DEPTH, FOUR, earlier, baseline, hold, original, prior, require, x
from block1_reclaim_view import checks, digest, phase

CORE = "1efed8b86be1bf9380de3fc3862292826501db95"
SUITE = "1b806014d49e7de0240c8c45ad269c55c412b82d"
SOURCES = {"PLAN.md":"285d10230dff6a7d23a05ff9a794afcfdd9af8f02f58a5268d0b38f5457635dd",
           "src/storage/block.rs":"3778893026358795289e9119030ee02a47e46611daaff83e55bbb88e4dbf0117"}
FILES = {k:f"block1-meta-{k}.json.gz" for k in study.ARMS}
BUILDS = {DEPTH:"26faaf6ea1d3de0dac34f1f66edfc0a8f392a3d77d7ec460f2fb4084802cbe76",
          FOUR:"962ccf20cbfed1b431b12a1cd19464533753cdc7ee608092f7b7733beda448d3"}
END = {DEPTH:"7a72557f28f00a38d4534f65d8ed16ac493d1c4880e73274a60d2079c915ba2e",
          FOUR:"3fdb8189a3f7171fa68254a9171ac682fec30c06b761d1aa72469d1d5acc245d"}
PACKED = {DEPTH:"6121d633369f521b895f1a463b7eddc6c930c61feeb6a5471dd4eab18e76d325",
          FOUR:"5f88d7790ee9560e71ee3f3ee3f95e8736ae629e02cd0970b113f5432e564692"}


def check_build(group, build, old, first):
    fixture = study.ARMS[group]
    seal = baseline.current.BUILD if group==DEPTH else prior.BUILD
    require(digest(old)==seal and build["original"]==seal and build["group"]==group
            and build["suite"]==SUITE and build["core"]==CORE and build["changed"]==SOURCES
            and build["builder"]==x.c.observe.digest(Path(study.__file__)), "changed sources")
    for key in ("lock","args","rust","cargo","source","jobs","incremental","modes"):
        x.equal(build[key],old[key],"changed release input "+key)
    require(set(build["sizes"])==set(fixture.MODES)
            and set(build["units"])=={"coaptic",fixture.NAME}
            and all(type(v) is int and v>0 for v in build["sizes"].values()),"profile coverage")
    for name in ("coaptic",fixture.NAME):
        unit,control = build["units"][name],old["units"][name]
        require(unit["files"]!=control["files"] and unit["profile"]==control["profile"]
                and unit["features"]==control["features"],"unchanged image or changed configuration")
        if group==FOUR and name=="coaptic":
            require(unit["files"]==first["units"][name]["files"] and
                    build["sizes"]["three"]==first["sizes"]["three"],"different library or control")
        else:
            require(unit["fresh"] is False,"stale build")
    require(build["binary"]==build["units"][fixture.NAME]["files"][0] and
            digest(build)==BUILDS[group],"unsealed build")


def compare(group,rows,raw,old,previous,sizes):
    profile = study.ARMS[group].MODES
    saved = {m:old["sizes"][m]-sizes[m] for m in profile}
    target = {m:8*(rx+1) for m,(rx,_) in profile.items()}
    for now,then,trial,ref in zip(rows,old["rows"],raw,previous,strict=True):
        keys = ("actor","arm","index","lanes","requests","held","refused","early","release",
                "fresh","survivors","m_clear","counts","targets")
        now["matched"] = all(now[k]==then[k] for k in keys) and prior.wire(trial)==prior.wire(ref)
        now["evidence"] = FILES[group]+f"#/windows/{now['index']}"
    same = sum(r["matched"] for r in rows)
    ok = same==14 and all(saved[k]>=target[k] for k in target)
    return dict(rows=rows, sizes=sizes, saved=saved, required=target, same=same,
                exchanges=sum(r["requests"] for r in rows),
                identical=sum(r["requests"] for r in rows if r["matched"]),
                status="PASS" if ok else "FAIL")


def verify(records,root):
    require(set(records)==set(study.ARMS),"both series required")
    release = baseline.current
    build0 = phase.read(root/release.FILE,release.PACKED)["plan"]["build"]
    first = records[DEPTH]["plan"]["build"]
    results = {}
    last = None
    for group,fixture in study.ARMS.items():
        ref = study.REFERENCE[group]
        refdata = phase.read(root/ref.FILE,ref.PACKED)
        control = ref.verify(refdata,root)
        old = refdata["plan"]
        record = records[group]
        plan,end,raw = (record[k] for k in ("plan","finish","windows"))
        build = plan["build"]
        check_build(group,build,build0 if group==DEPTH else old["build"],first)
        images = dict(old["images"],coaptic=build["binary"])
        wanted = dict(policy=dict(study.POLICY,modes=fixture.MODES),order=old["order"],
                      baseline=ref.PACKED,build=build,images=images,
                      source=x.c.observe.digest(Path(original.__file__)),harness=hold.source(),
                      versions=old["versions"],python=old["python"],started=plan["started"])
        x.equal(plan,wanted,"changed schedule or peers")
        start,finish = map(datetime.fromisoformat,(plan["started"],end["finished"]))
        require(start.tzinfo==finish.tzinfo==timezone.utc and start<finish and
                datetime.fromisoformat(refdata["finish"]["finished"])<start and
                (last is None or last<start),"campaign order")
        last = finish
        require(len(raw)==14 and set(record)=={"plan","finish","windows"} and
                digest(plan)==end["plan"] and [digest(r,True) for r in raw]==end["hashes"],
                "missing or altered window")
        active = dict(server=images,python_image=plan["python"])
        rows,span = checks.trials(record,active,fixture.MODES,earlier.replay)
        changes = compare(group,rows,raw,control,refdata["windows"],build["sizes"])
        require(digest(end)==END[group],"unsealed run")
        results[group] = dict(core=CORE,suite=SUITE,policy=plan["policy"],versions=plan["versions"],
            points=earlier.POINTS,span_s=span,evidence=FILES[group],sha256=PACKED[group],**changes)
    return results


def load(root):
    return verify({k:phase.read(root/name,PACKED[k]) for k,name in FILES.items()},root)


def markdown(groups):
    lines = ["## Retained metadata across both builds","",study.POLICY["acceptance"],"",
             "Each configuration includes one transmit slot. App savings include the slot "
             "savings. The two three-slot controls at 4,096 B describe the same profile.","",
             "| Schedule | RX slots × B | Before B | After B | Saved B | Required B |",
             "|---|---:|---:|---:|---:|---:|"]
    for tag,d in groups.items():
        for arm,size in d["sizes"].items():
            rx,cap = d["policy"]["modes"][arm]
            saved = d["saved"][arm]
            lines.append(f"| {tag} | {rx} × {cap} | {size+saved} | {size} | {saved} | {d['required'][arm]} |")
    for tag,d in groups.items():
        lines += ["",f"**{tag} · {d['status']}** for the change. {d['same']}/14 matching trials. "
                  f"{d['identical']} of {d['exchanges']} exchanges in matching trials. "
                  "The service grades below include unchanged failures.","",
                  earlier.markdown(d).replace("## Reuse after a single release",
                                             "### Candidate schedule "+tag,1)]
    return "\n".join(lines)
