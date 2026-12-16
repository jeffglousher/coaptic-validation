"""Repeat every client setting with opaque Request-Tags and an independent final challenge."""
from pathlib import Path

import roles_watch_run as run
from roles_watch_run import profile,build,require,read

POLICY = dict(profile.POLICY,id="counter-clients-2",initial=run.FIRST_PIN,
              correction="Accept an optional opaque Request-Tag list on every counter GET. Preserve the list "
              "exactly on cancellation. Never infer a sender violation from the absence of a Block option alone. "
              "Use an independent final challenge suffix. Check receipt timing only for the corresponding output.",
              reporting="Keep stale callback, cancellation mechanism, termination, late-message reactions and "
              "readback separate. The immediate RST objective applies to reactive cancellation only. Record both "
              "reactions on every arm. No combined endpoint ranking.")


def inputs(stage,roles,folder,observer=None):
    plan,clients,servers=run.inputs(stage,roles,folder,observer)
    require(plan["observer"]!=run.FIRST,"wrong repeat observer")
    plan.update(policy=POLICY,repeat=build.pins.code_hash(Path(__file__)))
    return plan,clients,servers


def distinct(first,current):
    rows=first["rows"]+current["rows"]
    require(len({r["nonce"] for r in rows})==len(rows)==len({
        tuple((e["at"],e["end"]) for e in r["events"]) for r in rows}),"copied client observations")


def verify(first,out,plan,pin):
    current=run.verify(out,plan,pin,script=profile.repeat)
    require(first["plan"]["hashes"]==plan["hashes"] and first["plan"]["proof"]==plan["proof"],
            "unmatched clients")
    distinct(first,current)
    return current


def main():
    cli=run.argparse.ArgumentParser(description=__doc__)
    for key in ("stage","roles","folder","out"):
        cli.add_argument(key,type=Path)
    mode=cli.add_mutually_exclusive_group()
    mode.add_argument("--verify")
    mode.add_argument("--preflight",action="store_true")
    args=cli.parse_args()
    paths=(args.stage.resolve(),args.roles.resolve(),args.folder.resolve())
    out=args.out.resolve()
    first=run.verify(paths[2]/"clients-1",run.inputs(*paths,run.FIRST)[0],run.FIRST_PIN)
    setup=inputs(*paths,read(out/"plan.json")["observer"] if args.verify else None)
    if args.preflight:
        print(setup[0]["hashes"])
    elif args.verify:
        data=verify(first,out,setup[0],args.verify)
        print([(r["client"],r["mode"],r["result"]["status"]) for r in data["rows"]])
    else:
        data=run.acquire(paths,out,setup,prepare=inputs,script=profile.repeat)
        distinct(first,data)


if __name__=="__main__":
    main()
