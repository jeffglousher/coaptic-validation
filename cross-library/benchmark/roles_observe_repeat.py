"""Repeat every Observe direction with the ETag cancellation exception and original server findings."""
from pathlib import Path
import argparse

import roles_observe_pairs as pairs
from roles_observe_pairs import run,require
from roles_watch_repeat import distinct

POLICY=dict(pairs.POLICY,id="counter-pairs-2",initial=pairs.FIRST_PIN,
            correction="Allow the explicit cancellation ETag set to change per RFC 7641 section 3.6. Check the "
            "other options independently. Forward the original bytes, including the ETags. Preserve any missing "
            "Empty ACK or reused server MID. Check the registration ACK deadline from original dispatch.",
            pace="Only the writer POSTs are paced. Do not delay an explicit cancellation after a NON.")


def inputs(stage,roles,folder,observer=None):
    plan,clients,commands=pairs.inputs(stage,roles,folder,observer)
    require(plan["observer"]!=pairs.FIRST,"wrong repeat observer")
    plan.update(policy=POLICY,reader=run.build.pins.code_hash(Path(__file__)))
    return plan,clients,commands


def verify(first,out,plan,pin):
    data=run.verify(out,plan,pin,pairs.SCHEDULE,pairs.corrected)
    require(all(first["plan"][name]==plan[name] for name in ("servers","hashes","proof","watch","role_build")),
            "different endpoints")
    distinct(first,data)
    return data


def main():
    cli=argparse.ArgumentParser(description=__doc__)
    for key in ("stage","roles","folder","out"):
        cli.add_argument(key,type=Path)
    mode=cli.add_mutually_exclusive_group()
    mode.add_argument("--verify")
    mode.add_argument("--preflight",action="store_true")
    args=cli.parse_args()
    paths=(args.stage.resolve(),args.roles.resolve(),args.folder.resolve())
    out=args.out.resolve()
    first=run.verify(paths[2]/"pairs-1",pairs.inputs(*paths,pairs.FIRST)[0],pairs.FIRST_PIN,
                     pairs.SCHEDULE,pairs.exercise)
    setup=inputs(*paths,run.read(out/"plan.json")["observer"] if args.verify else None)
    if args.preflight:
        print(len(pairs.SCHEDULE),setup[0]["hashes"])
    elif args.verify:
        data=verify(first,out,setup[0],args.verify)
        print([(r["client"],r["mode"],r["result"]["status"]) for r in data["rows"]])
    else:
        data=run.acquire(paths,out,setup,inputs,pairs.SCHEDULE,pairs.corrected)
        distinct(first,data)


if __name__=="__main__":
    main()
