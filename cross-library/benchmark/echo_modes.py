"""Matched libcoap diagnostic. Reuse the original static library and one switchable executable."""
import argparse
from datetime import datetime, timezone
from pathlib import Path

import echo_campaign as live
import echo_reader as reader
import echo_replay as replay
import fresh_sources as src
from replay import require

MODES = ("default","managed")
POLICY = dict(live.POLICY, id="P-ECHO-MODE",
    budget="Two rounds with eight cases in both modes, alternating the first mode by case and round. "
           "32 process launches. "+live.POLICY["budget"].split("eight cases. ")[1],
    eligibility="Same mode and round bare 2.01 and bare 4.01 controls. Require both before crediting that mode.",
    parameter="One libcoap executable, same Release archive as the original five-client cohort. "
              "Default leaves context settings untouched. Managed calls coap_context_set_block_mode "
              "with COAP_BLOCK_USE_LIBCOAP before session creation. No manual Echo handling.",
    scope="A libcoap configuration diagnostic only. Preserve all default client results independently. "
          "Matching exact retries and delivery in both rotations qualifies this fixture only. "
          "Count a second challenge only if issued. Keep lost or mismatched retries and timeout ambiguity.")
PROJECT = """cmake_minimum_required(VERSION 3.20)
project(echo_mode C)
add_executable(echo-mode client.c)
target_include_directories(echo-mode PRIVATE "${NATIVE}" "${NATIVE}/include" "${STOCK}/include")
target_compile_definitions(echo-mode PRIVATE LIBCOAP_PACKAGE_BUILD="4.3.5")
target_link_libraries(echo-mode PRIVATE "${NATIVE}/Release/coap-3.lib" ws2_32 bcrypt)
"""
SWITCH = """    if (argc != 3) return 2;
    int managed = !strcmp(argv[1], "managed");
    if (!managed && strcmp(argv[1], "default")) return 2;"""
ENABLE = """    if (managed) coap_context_set_block_mode(ctx, COAP_BLOCK_USE_LIBCOAP);
"""


def adapter(loc):
    text = (loc/"suite/cross-library/peers/location/client.c").read_text(encoding="utf8")
    for key in ("    if (argc != 2) return 2;", "strtoul(argv[1]", "    coap_register_response_handler("):
        require(text.count(key) == 1, "unexpected client source")
    return (text.replace("    if (argc != 2) return 2;",SWITCH)
            .replace("strtoul(argv[1]", "strtoul(argv[2]")
            .replace("    coap_register_response_handler(",ENABLE+"    coap_register_response_handler("))


def schedule():
    rows = []
    for rnd in range(2):
        for i,name in enumerate(live.CASES):
            order = MODES if (i+rnd)%2 == 0 else MODES[::-1]
            for mode in order:
                rows.append(dict(slot=len(rows),actor="libcoap",round=rnd+1,case=name,mode=mode))
    return rows


def grades(rows, original):
    used = set()
    for row in original:
        replay.seeds(row,used)
    controls, results = {}, []
    require(len(rows) == 32, "incomplete mode matrix")
    for row,case in zip(rows,schedule(),strict=True):
        require(all(type(row[k]) is type(v) and row[k] == v for k,v in case.items()),"wrong mode or order")
        replay.seeds(row,used)
        result = replay.outcome(row)
        key = (row["mode"],row["round"])
        if row["case"] in live.CONTROLS:
            controls.setdefault(key,[]).append(result["status"])
        elif controls[key] != ["PASS","PASS"]:
            result.update(status="BLOCKED",reason="Same-mode control missing. "+result["reason"])
        results.append(dict(**case,**result))
    return results


def image(folder):
    return folder/"build/Release/echo-mode.exe"


def build_inputs(loc, folder):
    native = loc/"build/native/libcoap"
    command = ["-S",".","-B","build","-G","Visual Studio 17 2022","-A","x64",
               "-DNATIVE="+native.as_posix(),"-DSTOCK="+(loc/"stock").as_posix()]
    target = ["--build","build","--config","Release","--parallel","2","--target","echo-mode"]
    library = src.digest(native/"Release/coap-3.lib")
    require(library == src.read(loc/"build.json")["c"]["library"]
            and (folder/"client.c").read_bytes() == adapter(loc).encode()
            and (folder/"CMakeLists.txt").read_bytes() == PROJECT.encode(), "altered switch or library")
    headers = {p.relative_to(native).as_posix():src.digest(p) for p in sorted(native.rglob("*.h"))}
    require("coap_config.h" in headers and "include/coap3/coap_defines.h" in headers,"missing generated headers")
    return dict(configure=command,build=target,library=library,headers=headers,
                adapter=src.digest(folder/"client.c"),project=src.digest(folder/"CMakeLists.txt"),
                runner=live.client.pins.code_hash(Path(__file__)),
                campaign=live.client.pins.code_hash(Path(live.__file__)))


def built(loc, folder):
    project = folder/"build/echo-mode.vcxproj"
    require("coap-3.lib" in project.read_text(encoding="utf-8-sig"), "stock archive absent")
    def compiler(base):
        path, = (base/"build/CMakeFiles").glob("*/CMakeCCompiler.cmake")
        return path.read_text(encoding="utf8").splitlines()[:4]
    tools = compiler(folder)
    require(tools == compiler(loc) and tools[2] == 'set(CMAKE_C_COMPILER_ID "MSVC")',
            "compiler differs from original")
    return dict(inputs=build_inputs(loc,folder),exe=src.digest(image(folder)),compiler=tools[2:],
                generated=src.digest(project),log=src.digest(folder/"compile.log"))


def collect(stage, folder, cmake):
    observer = src.run(src.SUITE,"git","rev-parse","HEAD")
    src.clean(src.SUITE,observer)
    live.client.fresh_campaign.verify(stage,live.client.pins.RECEIPT)
    loc = stage/"location-1"
    _, env, proof = live.inputs(stage)
    folder.mkdir()
    for name,text in (("CMakeLists.txt",PROJECT),("client.c",adapter(loc))):
        with (folder/name).open("xb") as out:
            out.write(text.encode())
    inputs = build_inputs(loc,folder)
    require(src.digest(cmake) == "ab8247ca4554871e5d75c0ee118ee8663727bd6fdf37ad76b17e9cc8d5f286a8",
            "unreviewed CMake")
    log = [src.run(folder,cmake,*inputs[k]) for k in ("configure","build")]
    (folder/"compile.log").write_bytes(("\n".join(log)+"\n").encode())
    build = built(loc,folder)
    require(inputs == build["inputs"] and build["exe"] != proof["images"]["libcoap"],
            "unexpected diagnostic build")
    plan = dict(observer=observer,policy=POLICY,schedule=schedule(),build=build,original=proof,cmake=src.digest(cmake))
    out = folder/"trials"
    out.mkdir()
    src.save(out/"plan.json",plan)
    rows = []
    for case in schedule():
        row = live.probe(case,[str(image(folder)),case["mode"]],env)
        src.save(out/f'{case["slot"]:03}.json',row)
        rows.append(row)
    src.clean(src.SUITE,observer)
    require(live.inputs(stage)[2] == proof and built(loc,folder) == build, "changed trial inputs")
    path = out/"record.json"
    src.save(path,dict(plan=plan,rows=rows,finished=datetime.now(timezone.utc).isoformat()))
    require(path.stat().st_size <= 2*1024**2, "capture budget exceeded")
    print("Plan",src.digest(out/"plan.json"),"record",src.digest(path),"image",build["exe"],flush=True)


def review(raw, default, observer, receipt, plan_sha):
    plan = raw["plan"]
    require(reader.digest(raw) == receipt and reader.digest(plan) == plan_sha
            and plan["observer"] == observer and plan["policy"] == POLICY and plan["schedule"] == schedule()
            and plan["original"] == default["plan"]["inputs"]
            and plan["build"]["inputs"]["runner"] == live.client.pins.code_hash(Path(__file__))
            and plan["build"]["inputs"]["campaign"] == default["plan"]["collector"]
            and plan["build"]["exe"] != plan["original"]["images"]["libcoap"], "changed mode capture")
    return grades(raw["rows"],default["rows"])


def load(stage, folder, default, observer, receipt, plan_sha):
    out = folder/"trials"
    names = {"plan.json","record.json"} | {f"{slot:03}.json" for slot in range(32)}
    require({p.name for p in out.iterdir()} == names and src.digest(out/"record.json") == receipt
            and src.digest(out/"plan.json") == plan_sha, "changed diagnostic receipts")
    raw = src.read(out/"record.json")
    require(built(stage/"location-1",folder) == raw["plan"]["build"], "different diagnostic adapter")
    results = review(raw,default,observer,receipt,plan_sha)
    for i,row in enumerate(raw["rows"]):
        require((out/f"{i:03}.json").read_bytes() == reader.canonical(row), "changed mode trial")
    return dict(raw=raw,rows=results)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage",type=Path)
    parser.add_argument("output",type=Path)
    parser.add_argument("cmake",type=Path)
    args = parser.parse_args()
    collect(args.stage.resolve(),args.output.resolve(),args.cmake.resolve())
