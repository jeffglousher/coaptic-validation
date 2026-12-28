"""Offline reader for paired explicit and Reset Observe cancellation controls."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re

from native_observe import Counter, NS, ORDER, diagnostic
from native_replay import same
from observe_block_replay import document
from replay import require
import wire


SCOPE = ("Unprotected loopback counter adapters, including application behavior. "
         "Five seconds of silence cannot establish permanent removal or receipt of a Reset. "
         "Explicit cancellation adds a GET. Separate CON and NON notifications. "
         "No ranking, historical grade change or product qualification. "
         "A supplemental attempt cannot restore the original rotation. "
         "Worker images come from process receipts. A separate launcher digest is plan-only.")
ARMS = ("explicit", "reset")


def load(path, pin, binary=False):
    require(not path.is_symlink() and path.is_file() and path.stat().st_size <= 80_000, "missing or large input")
    raw = path.read_bytes()
    require(sha256(raw).hexdigest() == pin, "changed input")
    return None if binary else document(raw)


def positions():
    for rotation, actors in enumerate((ORDER, ORDER[::-1])):
        for index, actor in enumerate(actors):
            for arm in ARMS[::-1] if (rotation + index) % 2 else ARMS:
                yield actor, arm


def lifecycle(row):
    """Vary cancellation, keeping values, registration, writes and readback fixed."""
    c = Counter(row)
    first = c.request(64, 0xb1, b"0", 0)
    c.request(65, 0xb0, b"")
    raw = c.packet("watch", "receive", wait=5)
    note, serial = c.read(raw, c.prefix + b"\xb1", b"1", True)
    require(note.type in (wire.CON, wire.NON) and 0 < (serial - first) % (1 << 24) < 1 << 23,
            "invalid counter notification")
    require(row["arm"] in ARMS, "unexpected cancellation")
    if row["arm"] == "reset":
        c.packet("watch", "send", expected=wire.header(wire.RST, 0, note.mid))
        c.reset = note.mid.hex()
    else:
        if note.type == wire.CON:
            c.packet("watch", "send", expected=wire.header(wire.ACK, 0, note.mid))
        c.request(66, 0xb1, b"1", 1)
    c.silence(67)
    c.request(68, 0xb3, b"2")
    require(c.index == len(row["events"]) and c.end <= row["ns"] <= c.end + NS, "extra traffic or duration")
    return dict(missing=c.missing, registrations=c.registrations, notification="CON" if note.type == wire.CON else "NON",
                mid=note.mid.hex(), serials=[first, serial], reset=c.reset, final="2", sizes=c.sizes)


def check_trial(row, runtime, seen, launcher=None):
    owner = row["owner"]
    require(not row.get("extra_stdout") and all("extra" not in event for event in row["events"]), "extra traffic")
    observation = lifecycle(row)
    require(same(row["observation"], observation), "incorrect observations")
    port = row["window"]["ports"]["watch"][1]
    require(owner["port"] == port and owner["worker_image"] == runtime
            and type(owner["worker"]) is int and owner["worker"] > 0
            and type(owner["start"]) in (int, float)
            and owner["bindings"].count(["127.0.0.1", port]) == 1
            and all(host in ("127.0.0.1", "::1") for host, _ in owner["bindings"]), "counter owner")
    require(row["end"] - row["begin"] >= row["ns"] + row["window"]["ns"], "short process span")
    if launcher is not None:
        require(type(owner["launcher"]) is int and owner["launcher"] > 0
                and (owner["launcher"] != owner["worker"] or launcher == runtime), "wrong launcher")
    created = round(owner["start"] * NS)
    require(row["begin"] - NS // 50 <= created <= row["end"] - row["ns"] - row["window"]["ns"] + NS // 50,
            "worker outside trial")
    origin = row["events"][0]["at"]
    pattern = tuple((e["at"] - origin, e["end"] - origin) for e in row["events"])
    for key in ((owner["worker"], owner["start"]), pattern):
        require(key not in seen, "reused process or timings")
        seen.add(key)
    log = diagnostic(row, owner, observation["reset"])
    grade = "FAIL" if observation["missing"] else "PASS" if log == "empty" else "PARTIAL"
    require(same(row["result"], dict(grade=grade, diagnostic=log)), "wrong strict result")
    launcher_evidence = "plan only" if owner.get("launcher") != owner["worker"] else "same process"
    return dict(grade=grade, diagnostic=log, launcher_evidence=launcher_evidence, missing=observation["missing"],
                registration=observation["registrations"][0], notification=observation["notification"],
                serials=observation["serials"], readback=observation["final"],
                size2_without_block2=observation["sizes"])


def check_plan(plan):
    require(type(plan["version"]) is int and plan["version"] == 1, "wrong protocol")
    for group in ("versions", "images", "workers", "runtime"):
        require(set(plan[group]) == set(ORDER), "incomplete server roster")
    require(all(re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", v) for v in plan["versions"].values()), "version")
    for group in ("images", "workers", "runtime"):
        pins = list(plan[group].values())
        require(len(set(pins)) == len(ORDER) and all(re.fullmatch("[0-9a-f]{64}", v) for v in pins), "image pins")
    for actor in ORDER:
        require(plan["runtime"][actor] == plan["images"][actor]
                and (actor == "aiocoap" or plan["workers"][actor] == plan["images"][actor]), "runtime identity")
    for key in ("script", "observer", "wheel"):
        require(re.fullmatch("[0-9a-f]{64}", plan[key]), "missing acquisition identity")
    for key in ("suite", "core", "builder", "observer", "script", "driver", "build"):
        length = 40 if key in ("suite", "core", "builder", "observer") else 64
        require(re.fullmatch("[0-9a-f]{%d}" % length, plan["sources"][key]), "missing build identity")
    return {k: plan[k] for k in ("revision", "sources", "observer", "wheel", "versions", "images", "runtime", "workers")}


def setup_error(row):
    # Only the sealed pre-exchange ownership check has this shape.
    keys = {"slot", "actor", "arm", "nonce", "image", "begin", "end", "error",
            "events", "owner", "stream", "diagnostics"}
    require(set(row) == keys and row["error"] == "AssertionError" and row["events"] == []
            and same(row["owner"], {"stderr": "", "bytes": 0})
            and diagnostic(row, row["owner"], None) == "empty", "unresolved attempt")
    return dict(grade="SETUP ERROR", error=row["error"], diagnostic="empty")


def batch(folder, plan_pin, finish_pin, seen, previous=None):
    require(not folder.is_symlink(), "linked batch")
    plan = load(folder / "plan.json", plan_pin)
    finish = load(folder / "finish.json", finish_pin)
    start = load(folder / "started.json", finish["start"])
    require(start["plan"] == plan_pin and type(start["when"]) is int and start["when"] > 0, "unbound start")
    identity = check_plan(plan)
    require(re.fullmatch("[0-9a-f]{40}", identity["revision"]), "source pin")
    load(folder / ("worker.py" if previous else "counter.py"), plan["script"], binary=True)
    schedule = list(positions())
    indices = list(range(len(schedule)))
    if previous:
        indices = [r["slot"] for r in previous["trials"] if r["grade"] == "SETUP ERROR"]
        require(indices and same(plan["slots"], indices) and plan["prior"] == previous["finish"]
                and identity == previous["identity"] and start["when"] >= previous["end"], "wrong supplement")
    require(len(plan["schedule"]) == len(finish["rows"]) == len(indices)
            and {p.name for p in folder.glob("trial-*")} == {f"trial-{i:02d}.json" for i in range(len(indices))},
            "wrong trial inventory")
    last = start["when"]
    trials = []
    for i, slot in enumerate(indices):
        actor, arm = schedule[slot]
        name, method, nonce = plan["schedule"][i]
        require((name, method) == (actor, arm) and re.fullmatch("[0-9a-f]{12}", nonce) and nonce not in seen,
                "changed position or repeated nonce")
        seen.add(nonce)
        digest = finish["rows"][i]
        row = load(folder / f"trial-{i:02d}.json", digest)
        require(type(row["slot"]) is int and row["slot"] == i and (row["actor"], row["arm"], row["nonce"])
                == (actor, arm, nonce) and row["image"] == identity["images"][actor], "substituted trial")
        require(type(row["begin"]) is type(row["end"]) is int and last <= row["begin"] < row["end"], "overlap")
        last = row["end"]
        if "error" in row:
            require(not previous, "failed supplement")
            details = setup_error(row)
        else:
            details = check_trial(row, identity["runtime"][actor], seen, identity["workers"][actor])
        trials.append(dict(slot=slot, actor=actor, arm=arm, capture=digest, **details))
    require(type(finish["when"]) is int and finish["when"] >= last, "premature finish")
    return dict(plan=plan_pin, finish=finish_pin, identity=identity, end=finish["when"], trials=trials)


def audit(root, plan, finish, supplement=None):
    seen = set()
    runs = [batch(root, plan, finish, seen)]
    if supplement:
        runs.append(batch(root / "supplement", *supplement, seen, runs[0]))
    return dict(schema="counter-cancel/1", scope=SCOPE, runs=runs)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("plan", help="SHA-256 of the original plan")
    parser.add_argument("finish", help="SHA-256 of the original finish receipt")
    parser.add_argument("--supplement", nargs=2, metavar=("PLAN", "FINISH"))
    args = parser.parse_args()
    try:
        result = audit(args.root, args.plan, args.finish, args.supplement)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, OverflowError, wire.Mismatch) as exc:
        parser.exit(2, f"Cannot verify cancellation evidence ({type(exc).__name__}).\n")
    print(json.dumps(result, indent=2, sort_keys=True))
    return int(any(r["grade"] != "PASS" for run in result["runs"] for r in run["trials"]))


if __name__ == "__main__":
    raise SystemExit(main())
