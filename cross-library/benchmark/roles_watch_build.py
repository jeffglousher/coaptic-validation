"""Build a libcoap /counter watcher with the unchanged static host library."""
import argparse
from pathlib import Path
import re
import subprocess

import roles_build as build
from fresh_sources import digest,read,run,save
from roles_view import BUILD
from replay import require

HERE = Path(__file__).parent
SOURCE = HERE.parent/"peers/watch-c"
BUDGET = 12*1024*1024
PROGRAM = "watch-libcoap.exe"
GENERATOR = "Visual Studio 17 2022"


def inputs(stage,roles,observer=None):
    plan,_ = build.verify(stage,roles,BUILD)
    prior = read(stage/"libcoap.json")
    require(prior["library"]==read(roles/"c.json")["archive"],"different static library")
    rev = observer or run(build.src.SUITE,"git","rev-parse","HEAD")
    require(re.fullmatch("[a-f0-9]{40}",rev) and int(rev,16)>0,"bad revision")
    return dict(role_build=BUILD,source=plan["inputs"]["source"],observer=rev,libcoap=build.src.LIBCOAP,
                archive=prior["library"],headers=plan["inputs"]["headers"],cmake=prior["cmake"],
                generator=GENERATOR,profile="Release x64 static unprotected",
                configuration="COAP_BLOCK_USE_LIBCOAP for coap_cancel_observe",
                version=plan["inputs"]["proof"]["versions"]["libcoap"],
                driver=build.pins.code_hash(Path(__file__)),
                files={name:build.pins.code_hash(SOURCE/name) for name in ("watch.c","CMakeLists.txt")})


def commands(stage,out):
    folder = str(out/"cbuild")
    return [["-S",str(SOURCE),"-B",folder,"-G",GENERATOR,"-A","x64","-DCLEAN_STAGE="+str(stage)],
            ["--build",folder,"--config","Release","--parallel","2"]]


def identity(stage,out,plan):
    image = out/"cbuild/Release"/PROGRAM
    require(sum(p.stat().st_size for p in out.rglob("*") if p.is_file())<=BUDGET,"build budget")
    text=(out/"cmake.log").read_text(encoding="utf8",errors="replace")
    require("MSVC 19.44.35228.0" in text and "Building Custom Rule" in text and "watch.c" in text and PROGRAM in text and
            "warning C" not in text and "error C" not in text,"build log needs review")
    project=(out/"cbuild/watch-libcoap.vcxproj").read_text(encoding="utf8").replace("\\","/").lower()
    require(str(stage/"cbuild/libcoap/Release/coap-3.lib").replace("\\","/").lower() in project
            and str(SOURCE/"watch.c").replace("\\","/").lower() in project,
            "unexpected library or fixture input")
    require(run(out,image,"version",timeout=10)==plan["version"],"wrong library version")
    return dict(plan=digest(out/"plan.json"),image=digest(image),commands=commands(stage,out),
                log=digest(out/"cmake.log"),project=digest(out/"cbuild/watch-libcoap.vcxproj"))


def verify(stage,out,plan,receipt):
    require(read(out/"plan.json")==plan and digest(out/"build.json")==receipt,"wrong build receipt")
    data = read(out/"build.json")
    require(digest(out/"cbuild/Release"/PROGRAM)==data["image"],"unverified program")
    require(data==identity(stage,out,plan),"changed build")
    return data


def compile_client(stage,roles,out,cmake):
    plan = inputs(stage,roles)
    build.src.clean(build.src.SUITE,plan["observer"])
    require(run(stage,cmake,"--version")==plan["cmake"],"unmatched CMake")
    out.mkdir()
    save(out/"plan.json",plan)
    with (out/"cmake.log").open("xb") as log:
        for args in commands(stage,out):
            subprocess.run([cmake,*args],stdout=log,stderr=subprocess.STDOUT,cwd=out,check=True,timeout=120)
    require(inputs(stage,roles)==plan,"inputs changed")
    build.src.clean(build.src.SUITE,plan["observer"])
    save(out/"build.json",identity(stage,out,plan))
    pin = digest(out/"build.json")
    print(pin,verify(stage,out,plan,pin)["image"])


if __name__=="__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for key in ("stage","roles","out"):
        cli.add_argument(key,type=Path)
    mode = cli.add_mutually_exclusive_group(required=True)
    mode.add_argument("--cmake",type=Path)
    mode.add_argument("--verify")
    mode.add_argument("--preflight",action="store_true")
    args=cli.parse_args()
    stage,roles,out = args.stage.resolve(),args.roles.resolve(),args.out.resolve()
    if args.preflight:
        print(inputs(stage,roles))
    elif args.verify:
        plan=inputs(stage,roles,read(out/"plan.json")["observer"])
        print(verify(stage,out,plan,args.verify)["image"])
    else:
        compile_client(stage,roles,out,args.cmake.resolve(strict=True))
