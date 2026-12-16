"""Rebuild and replay the two-mode Echo finding without any prior captures or product checkout."""
import argparse
from collections import Counter
from datetime import datetime, timezone
import os
from pathlib import Path
import sys

import echo_diagnosis as diag
import echo_modes as modes
import echo_reader as reader
import echo_tagged as tagged
import fresh_sources as src
from replay import require

PROJECT = """cmake_minimum_required(VERSION 3.20)
project(echo_reproduction C)
set(BENCH_ENABLE_SECURITY OFF CACHE BOOL "" FORCE)
add_subdirectory("${SUITE}/tools/benchmark/peers/libcoap" native EXCLUDE_FROM_ALL)
add_executable(echo-mode client.c)
target_link_libraries(echo-mode PRIVATE coap-3 ws2_32 bcrypt)
"""
SWITCHED = "31d8e23cf63590870da9741ffcbe91da93782463aca237c41321011c48b5954a"
GIT_INPUTS = {"cross-library/peers/location/client.c":"cf3342c2e7c3cff7d78ccca661e5641854085987",
              "tools/benchmark/peers/libcoap/CMakeLists.txt":"4fa7dd47fb520ca1cddc7cbd4e449c063fb0287d",
              "tools/benchmark/peers/libcoap/win32_compat.h":"2ee9d1aecf2654e537399bb85a78c01e76fa1136"}
BUILD = ["--build","build","--config","Release","--parallel","2","--target","echo-mode"]
CONDITIONS = dict(tagged.POLICY,
    id="P-ECHO-STOCK",
    correction="Use the tag-aware rule in both modes. No private pilot, peer binaries or historic receipt required.",
    parameter="One fresh Release binary linked to a new build of the pinned archive. "
              "Compare the untouched context and COAP_BLOCK_USE_LIBCOAP before session creation.",
    reproduce="Require six exact delivery controls per mode, all eight managed single retries with exact "
              "receipts, ten default challenge deliveries without retry, and two managed second challenges "
              "with old and new Echo in one request and one byte-identical repeat per trial. Match the tag "
              "and fresh MIDs. This reproduces a sender failure. Never upgrade client or suite readiness.")


def verify_source(path, revision):
    src.clean(path,revision)
    for name, wanted in GIT_INPUTS.items():
        require(src.run(path,"git","rev-parse","HEAD:"+name) == wanted,"unverified adapter source")


def configure(folder):
    return ["-S",".","-B","build","-G","Visual Studio 17 2022","-A","x64",
            "-DSUITE="+src.SUITE.as_posix(),"-DLIBCOAP_SOURCE="+(folder/"stock").as_posix()]


CMAKE = "ab8247ca4554871e5d75c0ee118ee8663727bd6fdf37ad76b17e9cc8d5f286a8"
HEADERS = {"coap_config.h":"39623cf31b48d6050bd28d4e7ea1ac7c69c78d03ee21f59c31f616abdfba7939",
           "include/coap3/coap_defines.h":"f68cdc1548cb0d0f6e61321394c4c66d877e1da3094bfaeffdf98f1061cc0f4b"}


def verify_outputs(image, archive):
    offset = int.from_bytes(image[60:64],"little")
    require(len(image) >= 4096 and image.startswith(b"MZ") and 64 <= offset <= len(image)-24
            and image[offset:offset+6] == b"PE\0\0\x64\x86"
            and b"managed\0" in image and b"NO_RESULT\0" in image, "not the switchable x64 client")
    require(archive.startswith(b"!<arch>\n") and len(archive) >= 4096 and
            all(name in archive for name in (b"coap_context_set_block_mode",b"coap_new_client_session",
                                             b"coap_session_new_token")), "missing stock C archive")


def validate_project(folder, project, native):
    from xml.etree import ElementTree
    target = ElementTree.parse(project)
    def includes(name):
        return {Path(x.attrib["Include"]).resolve() for x in target.findall(".//{*}"+name)
                if "Include" in x.attrib}
    require(includes("ClCompile") == {folder/"client.c"}
            and native/"coap-3.vcxproj" in includes("ProjectReference"),"incorrect client dependency")
    release = "'$(Configuration)|$(Platform)'=='Release|x64'"
    deps = [d for g in target.findall(".//{*}ItemDefinitionGroup") if g.get("Condition") == release
            for d in g.findall("{*}Link/{*}AdditionalDependencies")]
    expected = (r"native\libcoap\Release\coap-3.lib;ws2_32.lib;bcrypt.lib;kernel32.lib;user32.lib;"
                "gdi32.lib;winspool.lib;shell32.lib;ole32.lib;oleaut32.lib;uuid.lib;comdlg32.lib;advapi32.lib")
    require(len(deps) == 1 and not deps[0].attrib and deps[0].text == expected,"unexpected Release link")
    target = ElementTree.parse(native/"coap-3.vcxproj")
    names = ("address asn1 async block cache debug dtls encode event hashkey io layers mem net netif "
             "notls option oscore pdu prng proxy resource session sha1 str subscribe tcp threadsafe "
             "time uri ws").split()
    require({folder/"stock/src"/("coap_"+n+".c") for n in names} == includes("ClCompile"),
            "different stock C compilation units")


def check_log(text, tools, folder):
    require(tools == ['set(CMAKE_C_COMPILER_ID "MSVC")','set(CMAKE_C_COMPILER_VERSION "19.44.35228.0")'],
            "unexpected compiler")
    lines = [line.strip() for line in text.splitlines()]
    require("-- The C compiler identification is MSVC 19.44.35228.0" in lines and
            {"coap_block.c","coap_net.c","client.c"} <= set(lines),"incomplete C compile")
    for target,expected in (("coap-3",folder/"build/native/libcoap/Release/coap-3.lib"),
                            ("echo-mode",modes.image(folder))):
        label = target+".vcxproj -> "
        require([Path(line[len(label):]).resolve() for line in lines if line.startswith(label)] == [expected],
                "missing or wrong Release output for "+target)


def verify_receipt(record):
    require(record["plan"].get("cmake") == CMAKE,"different CMake tool")
    require(isinstance(record.get("finished"),str) and
            datetime.fromisoformat(record["finished"]).tzinfo == timezone.utc,"missing UTC finish")


def artifacts(folder):
    require(src.digest(folder/"client.c") == SWITCHED
            and (folder/"CMakeLists.txt").read_bytes() == PROJECT.encode(), "unexpected adapter configuration")
    project = folder/"build/echo-mode.vcxproj"
    native = folder/"build/native/libcoap"
    compiler, = (folder/"build/CMakeFiles").glob("*/CMakeCCompiler.cmake")
    tools = compiler.read_text(encoding="utf8").splitlines()[2:4]
    validate_project(folder,project,native)
    verify_outputs(modes.image(folder).read_bytes(),(native/"Release/coap-3.lib").read_bytes())
    check_log((folder/"compile.log").read_text(encoding="utf8"),tools,folder)
    require(all(src.digest(native/k) == h for k,h in HEADERS.items()),"changed library configuration")
    return dict(library=src.digest(native/"Release/coap-3.lib"),image=src.digest(modes.image(folder)),
                target=src.digest(project),stock_target=src.digest(native/"coap-3.vcxproj"),
                log=src.digest(folder/"compile.log"),compiler=tools,
                source=SWITCHED,project=src.digest(folder/"CMakeLists.txt"),
                config=src.digest(native/"coap_config.h"),defines=src.digest(native/"include/coap3/coap_defines.h"))


def build(folder, stock, cmake):
    # The helper expects a location stage. Reproduce just its single source input.
    original = "cross-library/peers/location/client.c"
    dest = folder/"suite"/original
    dest.parent.mkdir(parents=True)
    dest.write_bytes((src.SUITE/original).read_bytes())
    (folder/"client.c").write_bytes(modes.adapter(folder).encode())
    (folder/"CMakeLists.txt").write_bytes(PROJECT.encode())
    require(src.digest(folder/"client.c") == SWITCHED,"different adapter translation")
    src.run(folder,"git","clone","--no-tags","--quiet","--no-checkout","--shared","--template=",
            "--",stock,folder/"stock")
    src.run(folder/"stock","git","checkout","--quiet","--detach",src.LIBCOAP)
    src.clean(folder/"stock",src.LIBCOAP)
    require(not any(os.environ.get(k) for k in ("CL","_CL_","LINK","_LINK_","CFLAGS","LDFLAGS",
            "CMAKE_TOOLCHAIN_FILE","CMAKE_PROJECT_INCLUDE")), "unexpected build override")
    cmds = [configure(folder),BUILD]
    log = [src.run(folder,cmake,*cmd) for cmd in cmds]
    (folder/"compile.log").write_bytes(("\n".join(log)+"\n").encode())
    src.clean(folder/"stock",src.LIBCOAP)
    return artifacts(folder)


def matches_mode(mode, packets):
    """Check a configuration signature of this empty POST on pinned libcoap only.

    coap_net.c inserts the minimal uint32 tx_rtag in the managed path.
    This is independent of the 0–8 byte domain of the protocol option.
    """
    if not packets:
        return False
    if mode == "default":
        return all(not p["tags"] for p in packets)
    first = packets[0]["tags"]
    return (mode == "managed" and len(first) == 1 and len(first[0]) <= 8
            and not first[0].startswith("00") and all(p["tags"] == first for p in packets))


def analyze(rows):
    results = tagged.grades(rows,{"rows":[]},{"rows":[]})
    hits, controls, singles, baseline, resolved = [], 0, 0, 0, 0
    for row,result in zip(rows,results,strict=True):
        try:
            packets = diag.observed(row)
        except (modes.live.wire.Mismatch,ValueError):
            # Malformed traffic remains in the raw event list. Never infer option
            # order from a partial decode or drop the rest of the acquisition.
            packets = []
            result.update(wire="Packet outside the structural decoder. Inspect retained bytes.")
        if row["case"] in ("created","unauthorized","success-echo"):
            controls += result["status"] == "PASS"
        elif row["mode"] == "default":
            baseline += (result["status"] == "PARTIAL" and result["retries"] == 0
                         and result["application"] == "4.01 receipt" and result["requests"] == 1)
        elif row["case"] != "twice":
            singles += result["status"] == "PASS" and result["retries"] == 1
        elif (result["status"] == "PASS" and result["retries"] == 2 and len(packets) == 3
              and result["application"] == "2.01 receipt"):
            resolved += 1
        elif (result["status"] == "FAIL" and result["replies"] == 2 and result["retries"] == 1
              and not result["late"] and all(e["rx_ns"] < row["ended_ns"] for e in row["events"])
              and result["application"] == "no result" and len(packets) == 4
              and [p["challenges"] for p in packets] == [[],[1],[1,2],[1,2]]
              and [p["repeat"] for p in packets] == [None,None,None,2]
              and packets[2]["options"] == [11,252,252,292]
              and len({p["mid"] for p in packets}) == 3
              and len({e["port"] for e in row["events"]}) == 1
              and all(p["tags"] == packets[0]["tags"] and len(p["tags"]) == 1 for p in packets)):
            hits.append(row["slot"])
            resolved += 1
        result.update(packets=packets,tags=[p["tags"] for p in packets])
    attributed = all(matches_mode(r["mode"],r["packets"]) for r in results)
    complete = attributed and (controls,singles,baseline,resolved) == (12,8,10,2)
    disposition = ("INCONCLUSIVE" if not complete or any(r["late"] or not r["packets"] for r in results)
                   else "FAILURE REPRODUCED" if len(hits) == 2
                   else "PATTERN NOT REPRODUCED")
    return dict(results=results,summary=dict(disposition=disposition,duplicate_slots=hits,
                controls=controls,managed_single=singles,default_returned=baseline,
                counts=dict(Counter(r["status"] for r in results))))


def verify(folder, receipt):
    path, out = folder/"record.json",folder/"trials"
    require(src.digest(path) == receipt and path.stat().st_size <= 2*1024**2, "changed reproduction record")
    record = src.read(path)
    verify_receipt(record)
    capture = {key:record[key] for key in ("plan","rows","finished")}
    require((folder/"capture.json").read_bytes() == reader.canonical(capture),"changed capture")
    plan = record["plan"]
    verify_source(src.SUITE,plan["suite"])
    src.clean(folder/"stock",src.LIBCOAP)
    require(plan["stock"] == src.LIBCOAP and plan["files"] == GIT_INPUTS and plan["build"] == artifacts(folder)
            and plan["schedule"] == modes.schedule() and plan["policy"] == CONDITIONS
            and plan["configure"] == configure(folder) and plan["target"] == BUILD
            and (folder/"plan.json").read_bytes() == reader.canonical(plan), "different build or plan")
    require({p.name for p in out.iterdir()} == {f"{i:03}.json" for i in range(32)},"wrong receipt roster")
    for i,row in enumerate(record["rows"]):
        require((out/f"{i:03}.json").read_bytes() == reader.canonical(row),"changed trial")
    analysis = analyze(record["rows"])
    require(reader.canonical(analysis) == reader.canonical(record["analysis"]),"changed interpretation")
    return analysis["summary"]


def collect(folder, stock, cmake):
    require(sys.platform == "win32" and cmake.is_file() and stock.is_dir(),"Windows, cmake.exe and local stock Git required")
    require(src.digest(cmake) == CMAKE,"different build driver")
    revision = src.run(src.SUITE,"git","rev-parse","HEAD")
    verify_source(src.SUITE,revision)
    folder.mkdir()
    before = build(folder,stock,cmake)
    plan = dict(policy=CONDITIONS,schedule=modes.schedule(),stock=src.LIBCOAP,suite=revision,files=GIT_INPUTS,
                configure=configure(folder),target=BUILD,cmake=src.digest(cmake),build=before)
    src.save(folder/"plan.json",plan)
    out = folder/"trials"
    out.mkdir()
    rows = []
    for case in plan["schedule"]:
        row = tagged.probe(case,modes.image(folder),dict(os.environ))
        rows.append(row)
        src.save(out/f'{case["slot"]:03}.json',row)
    require(artifacts(folder) == before,"build drift")
    src.clean(folder/"stock",src.LIBCOAP)
    verify_source(src.SUITE,revision)
    path = folder/"record.json"
    capture = dict(plan=plan,rows=rows,finished=datetime.now(timezone.utc).isoformat())
    src.save(folder/"capture.json",capture)
    src.save(path,dict(**capture,analysis=analyze(rows)))
    return src.digest(path)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("folder",type=Path)
    mode = cli.add_mutually_exclusive_group(required=True)
    mode.add_argument("--collect",nargs=2,type=Path,metavar=("LOCAL_LIBCOAP","CMAKE"))
    mode.add_argument("--verify",metavar="RECORD_SHA256")
    args = cli.parse_args()
    destination = args.folder.resolve()
    pin = args.verify or collect(destination,*(p.resolve() for p in args.collect))
    print("Record",pin,flush=True)
    summary = verify(destination,pin)
    print(summary)
    # A reproduced defect never gives a successful endpoint qualification exit.
    raise SystemExit(1 if summary["disposition"] == "FAILURE REPRODUCED" else 3)
