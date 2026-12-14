"""Validate the frozen capacity treatments, exact build and both service guarantees."""
from pathlib import Path
import block1_depth as study
import block1_hold_view as base
from block1_hold_view import digest, phase, require, x, u

FILE = "block1-depth.json.gz"
PACKED = "61d05f82e83edf5f27d45d53c82106cf61e8f7aa9d262a4446f13fd1df2b7633"
END = "557ceef12aa324375521b3e9bfd4b1a86c09ce41428cfc8b29aa5e319b3cdda1"
SUITE = "b71ef1156846069b613b08d213a873c46c1c6af9"
BUILDER = "3e17f098254d5b2347572b302dfb1ec0a4af96ef"
CORE = "9b7fe6d1a7f095d54e0193eec460dae75a122636"


def verify_build(build, old):
    fixture = study.build
    app = build["units"][fixture.NAME]
    original = old["units"][fixture.ref.build.NAME]
    require(build["suite"]==BUILDER and build["core"]==CORE and build["control"]==phase.REUSE_SHA
            and build["builder"]==x.c.observe.digest(Path(fixture.__file__))
            and build["source"]==x.c.observe.digest(fixture.SOURCE)
            and build["previous"]==x.c.observe.digest(fixture.ref.build.SOURCE)
            and build["args"]==fixture.ARGS and build["modes"]==fixture.MODES
            and build["jobs"]==2 and build["incremental"] is False, "changed build policy")
    require(dict(build["units"]["coaptic"],fresh=False)==old["units"]["coaptic"]
            and app["fresh"] is False and app["features"]==original["features"]
            and app["profile"]==original["profile"] and app["files"][0]==build["binary"]
            and build["sizes"]["two"]==old["sizes"]["ready"], "different library code or example")
    require(digest(build)==study.BUILD, "different release build")


def grade(row):
    return "PASS" if (row["status"]=="PASS" and row["held"]==row["complete"]==3
                      and row["reused"] and not row["m_clear"] and not row["refusal"]
                      and not row["early"]) else "FAIL"


def verify(record, control):
    plan, end, rows = (record[k] for k in ("plan","finish","windows"))
    active, old = control["active"], control["build"]
    build = plan["build"]
    verify_build(build,old)
    reference = dict(policy=study.hold.POLICY,control=phase.REUSE_SHA,order=study.hold.order(),
                     suite=SUITE,core=old["core"],source=study.hold.source(),images=active["server"],
                     versions=u.VERSIONS,python_worker=active["python_image"])
    expected = dict(policy=study.POLICY, reference=reference, source=study.sources(),
                    build=build, order=study.order(), started=plan["started"])
    x.equal(plan,expected,"changed offer or controls")
    require(len(rows)==len(plan["order"])==14 and digest(end)==END and digest(plan)==end["plan"]
            and [digest(r,True) for r in rows]==end["hashes"],"incomplete depth receipt")
    actual = dict(active,server=dict(active["server"],coaptic=build["binary"]))
    results,elapsed = base.trials(record,actual,study.build.MODES)
    for r,(arm,_) in zip(results,study.order(),strict=True):
        r.update(arm=arm, three=grade(r))
    return dict(rows=results,core=CORE,suite=SUITE,builder=BUILDER,evidence=FILE,policy=study.POLICY,
                sizes=build["sizes"],modes=build["modes"],versions=u.VERSIONS,span_s=elapsed)


def load(root):
    return verify(phase.read(root/FILE,PACKED),phase.read(root/phase.REUSE_ARCHIVE,phase.REUSE_SHA)["plan"])


def markdown(data):
    p = data["policy"]
    lines = ["## Two and three upload service", "",
             f"Validation {SUITE}. Build {BUILDER}. Coaptic {CORE}. "
             f"[Wire trace, build and both memory counters]({FILE}). Duration {data['span_s']:.3f} seconds.",
             "", "The only core change after 472b188 was PLAN.md. Both compiled library file hashes "
             "matched the verified release build. Separate worker for each row. Units for the "
             "bound App are bytes. The handler accepts only the exact 1 KiB body. The larger "
             "configured limit does not demonstrate a 4 KiB service. Server private KiB is sampled after the third offer. "
             "Final peak working set is in KiB.", ""]
    for key in ("obligation","setup","procedure","expected","memory","limits"):
        lines.extend([p[key], ""])
    return "\n".join(lines)+"\n"+table(data)


def table(data):
    lines = []
    lines.extend(["| Server | Port order | Prefixes acknowledged | Confirmed | Fresh write | M clear | Two | Three | App B | Private KiB | Peak KiB |",
                  "|---|---|---:|---:|---|---:|---|---|---:|---:|---:|"])
    for r in data["rows"]:
        mode = r["arm"]
        if mode in data["modes"]:
            k,n = data["modes"][mode]
            name = f"Coaptic {k} x {n} B"
        else:
            label = data["versions"][mode]
            name = label if label.startswith(mode) else mode+" "+label
        lines.append(f"| [{name}]({data['evidence']}#/windows/{r['index']}) | {r['lanes']} | {r['held']} | "
                     f"{r['complete']} | {'yes' if r['reused'] else 'no'} | {r['m_clear']} | "
                     f"{r['status']} | {r['three']} | {data['sizes'].get(mode,'—')} | "
                     f"{r['private'][3]/1024:g} | {r['peak'][-1]/1024:g} |")
    return "\n".join(lines)+"\n"
