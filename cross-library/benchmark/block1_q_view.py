"""Match the compact receipt release build against the exact frozen depth controls."""
from pathlib import Path
import block1_q_receipt as q
from block1_depth_view import base, digest, phase, require, x

FILE = "block1-q-receipt.json.gz"
PACKED = "07ee4f142f6a69b31e16b5433ee865adc7745c26e89a92ece4e7e2b3e8f4648c"
END = "cf294b9982fcb266191322c012436f93d344d59f18eb438d7d137ff11333800d"
BUILD = "722fe1a22efcb43c14fc9d7d868948d2195b9b6031651232058f6584ce8f5942"
SUITE = "63d9c4cf18816a9eae39d9f59a02cae41bd0cfa8"
CORE = "1e43e5129076c8dc650d0ac5868d9eacc092ea2b"


def matches(a, b):
    def service(r):
        return {k:v for k,v in r.items() if k not in ("private", "peak")}
    return service(a) == service(b)


def identical_exchanges(events, control):
    # Compare each lane and both datagrams. Timestamps and ports vary.
    return sum((a[0], a[2], a[4]) == (b[0], b[2], b[4]) for a, b in zip(events, control))


def verify_build(build, baseline):
    require(build["original"] == q.ref.study.BUILD and build["core"] == CORE
            and build["suite"] == SUITE and sorted(build["changed"]) == q.EXPECTED
            and build["builder"] == x.c.observe.digest(Path(q.__file__)), "source binding")
    for k in ("lock", "args", "rust", "cargo", "source", "jobs", "incremental", "modes"):
        x.equal(build[k], baseline[k], "changed release control "+k)
    for name in ("coaptic", q.build.NAME):
        old, new = baseline["units"][name], build["units"][name]
        require(new["fresh"] is False and new["features"] == old["features"]
                and new["profile"] == old["profile"] and new["files"] != old["files"],
                "stale or unmatched unit")
    require(build["binary"] == build["units"][q.build.NAME]["files"][0]
            and digest(build) == BUILD, "different executable or build receipt")


def verify(record, original, control):
    prior = q.ref.verify(original, control)
    plan, finish, rows = (record[k] for k in ("plan", "finish", "windows"))
    build = plan["build"]
    verify_build(build, original["plan"]["build"])
    expected = dict(original["plan"], policy=q.POLICY, build=build, started=plan["started"],
                    reference=dict(original["plan"]["reference"], suite=SUITE))
    x.equal(plan, expected, "different experiment or peer")
    require(len(rows) == 14 and digest(finish) == END and digest(plan) == finish["plan"]
            and [digest(r,True) for r in rows] == finish["hashes"], "incomplete compact receipt run")
    old = control["active"]
    active = dict(old, server=dict(old["server"], coaptic=build["binary"]))
    results, elapsed = base.trials(record, active, q.build.MODES)
    for row, before, (arm, _) in zip(results, prior["rows"], q.order(), strict=True):
        row.update(arm=arm, three=q.ref.grade(row))
        row["matched"] = matches(row, before)
    identical = sum(identical_exchanges(r["events"], o["events"])
                    for r, o in zip(rows, original["windows"], strict=True))
    saved = {arm:prior["sizes"][arm]-build["sizes"][arm] for arm in q.build.MODES}
    same = all(r["matched"] for r in results)
    return dict(core=CORE, suite=SUITE, rows=results, span_s=elapsed, policy=q.POLICY,
                identical=identical, exchanges=sum(r["requests"] for r in results),
                modes=q.build.MODES, versions=prior["versions"], evidence=FILE,
                sizes=build["sizes"], before=prior["sizes"], saved=saved, unchanged=same,
                status="PASS" if same and min(saved.values()) > 0 else "FAIL")


def load(root):
    return verify(phase.read(root/FILE, PACKED), phase.read(root/q.ref.FILE, q.ref.PACKED),
                  phase.read(root/phase.REUSE_ARCHIVE, phase.REUSE_SHA)["plan"])


def markdown(data):
    lines = ["## Compact Q-Block receipt storage with the same classic upload workload", "",
             f"Validation {SUITE}. Coaptic {CORE} against {q.ref.CORE}. "
             f"[Complete build and wire observations]({FILE}).", "",
             data["policy"]["acceptance"], "",
             f"Storage regression target **{data['status']}**. "
             f"{sum(r['matched'] for r in data['rows'])} of 14 service results matched. "
             f"{data['identical']} of {data['exchanges']} request and response pairs matched byte for byte "
             "in the same lane and position. The build field identifies the new producer. "
             "The reference field points to earlier controls. "
             "A matching product failure stays a failure. The App owns one transmit slot in "
             "addition to the listed receive slots. Slot and pool savings are already included. "
             "This measures a classic Block1 workload using shared storage. No Q-Block wire, "
             "peak memory, embedded target or CPU comparison follows.", "",
             "| Receive slots | Earlier App B | Current App B | Saved B |", "|---|---:|---:|---:|"]
    for k, (n, size) in data["modes"].items():
        lines.append(f"| {n} × {size} | {data['before'][k]} | {data['sizes'][k]} | {data['saved'][k]} |")
    return "\n".join(lines) + "\n\n" + q.ref.table(data)
