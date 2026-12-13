"""Build the two unprotected MSVC libcoap adapters from the pinned Git commit.

From cross-library/benchmark run
  python -B bootstrap_limit.py NEW_STAGE --libcoap-source PATH
  python -B bootstrap_limit.py NEW_STAGE --check
Instead of a local Git checkout, --fetch explicitly allows the pinned public fetch.
Use the normal build lease on a shared host. Raw logs and the build tree stay local.
"""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path, PureWindowsPath
import re
import shutil
import subprocess

ROOT = Path(__file__).resolve().parents[2]
URL = "https://github.com/obgm/libcoap.git"
REVISION = "851533c3cf63d16984d370ce39d586ecb3694971"
TREE = "39de87551c2915cbe2af63fe69c06a1445dff2ab"
GENERATOR = "Visual Studio 17 2022"
CMAKE = "4.4.3"
COMPILER = "MSVC 19.44.35228.0"
LIMIT = "cross-library/peers/limit-c/"
COMMON = "tools/benchmark/peers/libcoap/"
BINARIES = ("limit-libcoap", "common-libcoap")
ARCHIVE = "native/libcoap/Release/coap-3.lib"
VERSION = "libcoap 4.3.5"
CACHE = {
    "BENCH_COMMON_PEER": "ON", "BENCH_ENABLE_SECURITY": "OFF",
    "ENABLE_OSCORE": "OFF", "ENABLE_DTLS": "OFF", "BUILD_SHARED_LIBS": "OFF",
    "ENABLE_SERVER_MODE": "ON", "ENABLE_CLIENT_MODE": "ON", "ENABLE_IPV4": "ON",
    "ENABLE_THREAD_SAFE": "ON", "ENABLE_SMALL_STACK": "OFF", "ENABLE_Q_BLOCK": "ON",
    "ENABLE_DOCS": "OFF", "ENABLE_EXAMPLES": "OFF", "ENABLE_TESTS": "OFF",
    "CMAKE_GENERATOR": GENERATOR, "CMAKE_GENERATOR_PLATFORM": "x64",
    "CMAKE_C_FLAGS": "/DWIN32 /D_WINDOWS", "CMAKE_C_FLAGS_RELEASE": "/O2 /Ob2 /DNDEBUG",
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(path, text=False):
    data = path.read_bytes()
    return sha256(data.replace(b"\r\n", b"\n") if text else data).hexdigest()


def sources(root):
    files = [LIMIT+"CMakeLists.txt", LIMIT+"limit-libcoap.c", COMMON+"CMakeLists.txt",
             COMMON+"win32_compat.h", "cross-library/peers/common-libcoap.c"]
    return {**{f: digest(root/f, True) for f in files},
            "cross-library/benchmark/bootstrap_limit.py": digest(Path(__file__), True)}


def run(cwd, *command, log=None):
    # Keep MSVC environment flags outside the recorded command from overriding
    # the profile. Ignore parent repository hints and disable credential prompts.
    env = {k: v for k, v in os.environ.items()
           if not k.upper().startswith(("CMAKE_", "GIT_")) and
           k.upper() not in ("CC", "CXX", "CL", "_CL_", "CFLAGS", "LINK", "_LINK_", "LDFLAGS")}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
               GIT_TERMINAL_PROMPT="0", GIT_NO_REPLACE_OBJECTS="1", GIT_OPTIONAL_LOCKS="0")
    result = subprocess.run(command, cwd=cwd, env=env, capture_output=True, timeout=300)
    output = result.stdout.decode(errors="replace").replace("\r\n", "\n")
    errors = result.stderr.decode(errors="replace").replace("\r\n", "\n")
    if log:
        print("$", subprocess.list2cmdline(list(map(str, command))), file=log)
        print(output, errors, sep="", end="", file=log, flush=True)
    if result.returncode:
        raise ValueError(f"{command[0]} exited {result.returncode}. {(errors or output)[-300:]}")
    return output.strip()


def verify_source(source, *, configured):
    require(run(source, "git", "rev-parse", "HEAD", "HEAD^{tree}").splitlines() == [REVISION, TREE],
            "unexpected libcoap commit or tree")
    entries = run(source, "git", "status", "--porcelain", "--ignored", "--untracked-files=all")
    require(entries == ("!! tests/test_common.h" if configured else ""), "changed stock source")


def checkout(stage, local):
    source = stage/"stock"
    if local:
        require(run(local, "git", "rev-parse", "HEAD") == REVISION, "wrong local checkout")
    # CMake writes a generated header into tests/ even when tests are off.
    # Keep the user's checkout untouched. No tags, submodules or mutable branch.
    run(stage, "git", "init", "--quiet", "--template=", str(source))
    protocol = "file" if local else "https"
    run(source, "git", "-c", "protocol.allow=never", "-c", f"protocol.{protocol}.allow=always",
        "-c", "fetch.fsckObjects=true", "fetch", "--quiet", "--no-tags", "--no-recurse-submodules",
        "--depth=1", local.as_uri() if local else URL, REVISION)
    run(source, "git", "-c", "core.autocrlf=false", "-c", "core.symlinks=false", "checkout",
        "--quiet", "--detach", REVISION)
    verify_source(source, configured=False)
    return source


def check_cache(stage):
    lines = (stage/"CMakeCache.txt").read_text(encoding="utf-8-sig").splitlines()
    expected = {**CACHE, "LIBCOAP_SOURCE": (stage/"stock").as_posix()}
    for key, value in expected.items():
        actual = [s.partition("=")[2] for s in lines if s.startswith(key+":")]
        require(actual == [value], "unexpected cache setting "+key)
    require(not any(s.startswith("LIBCOAP_UPLOAD_BUILD:") for s in lines), "imported archive")
    # Pin generated content, including disabled security and the literal
    # COAP_THREAD_SAFE ON. This cache switch is not a threaded-code claim.
    for path, expected in HEADERS.items():
        require(digest(stage/path, text=True) == expected, "unexpected generated header "+path)


# LF-normalized output of the pinned Windows SDK profile.
HEADERS = {
    "native/libcoap/coap_config.h": "f305d42768bf53cd96e879ab6207d094229a9839305debfa13bf3cb7001d6382",
    "native/libcoap/include/coap3/coap_defines.h":
        "d02e26a12202dc3f16391c4a0e18d14fc26e749fba7507feea2074ea462f0e93",
}
UNITS = ("address asn1 async block cache debug dtls encode event hashkey io layers mem net "
         "netif notls option oscore pdu prng proxy resource session sha1 str subscribe tcp "
         "threadsafe time uri ws").split()


def profile_actions(stage, root):
    """The entire pinned CL, librarian and linker argument lists, including input order.

    MSBuild prints literal quotes for arguments containing paths. Require this
    format, so an extra flag, response file or second /OUT cannot override it.
    """
    native = stage/"native/libcoap"
    includes = " ".join(f'/I"{p}"' for p in (native, native/"include", stage/"stock/include"))
    base = (f'/c {includes} /nologo /W1 /WX- /diagnostics:column /O2 /Ob2 '
            r'/D _MBCS /D WIN32 /D _WINDOWS /D NDEBUG /D "LIBCOAP_PACKAGE_BUILD=\"851533c\""')
    release = r'/D "CMAKE_INTDIR=\"Release\"" /MD'
    shim = (root/COMMON/"win32_compat.h").as_posix()
    units = " ".join(f'"{stage / "stock/src" / ("coap_"+u+".c")}"' for u in UNITS)
    yield "cl.exe", (f'{base} /D _CRT_SECURE_NO_WARNINGS {release} '
                     rf'/Fo"coap-3.dir\Release\\" /Fd"{native}\Release\coap-3.pdb" '
                     f'/external:W1 /TC /FI"{shim}" /errorReport:queue {units}')
    objects = " ".join(rf'"coap-3.dir\Release\coap_{u}.obj"' for u in UNITS)
    yield "lib.exe", f'/OUT:"{stage/ARCHIVE}" /NOLOGO /MACHINE:X64  /machine:x64 {objects}'

    for name, directory, fixture in (
        ("limit-libcoap", stage, root/LIMIT/"limit-libcoap.c"),
        ("common-libcoap", stage/"native", root/"cross-library/peers/common-libcoap.c"),
    ):
        objdir = name+r".dir\Release"
        yield "cl.exe", (rf'{base} {release} /Fo"{objdir}\\" /Fd"{objdir}\vc143.pdb" '
                         f'/external:W1 /TC /errorReport:queue "{fixture}"')
        # The common project runs in native/. Both links must resolve to the
        # single archive produced by the librarian, relative to that project.
        archive = (stage/ARCHIVE).relative_to(directory)
        exe = stage/"Release"/name
        implib = directory/"Release"/(name+".lib")
        yield "link.exe", (f'/OUT:"{exe}.exe" /INCREMENTAL:NO /NOLOGO "{archive}" '
                           'ws2_32.lib bcrypt.lib kernel32.lib user32.lib gdi32.lib winspool.lib '
                           'shell32.lib ole32.lib oleaut32.lib uuid.lib comdlg32.lib advapi32.lib '
                           '/MANIFEST /MANIFESTUAC:"level=\'asInvoker\' uiAccess=\'false\'" '
                           f'/manifest:embed /PDB:"{exe.as_posix()}.pdb" /SUBSYSTEM:CONSOLE '
                           f'/TLBID:1 /IMPLIB:"{implib.as_posix()}" /MACHINE:X64  /machine:x64 '
                           rf'"{objdir}\{name}.obj"')


def logged_actions(lines):
    compilers = [PureWindowsPath(m[1]) for line in lines
                 if (m := re.fullmatch(r"-- CMAKE_C_COMPILER:\.+(.+)", line))]
    require(len(compilers) == 1 and compilers[0].is_absolute()
            and compilers[0].name.lower() == "cl.exe", "unexpected C compiler path")
    it = iter(lines)
    for line in it:
        command = re.fullmatch(r"\s*([A-Z]:[\\/].+[\\/](?:cl|lib|link)\.exe) +(.*)", line, re.I)
        if not command:
            require(not re.search(r'(?:^|\s)[/-]out:|\bcl\.exe"?\s+[/-]c\b', line, re.I)
                    and not re.fullmatch(r'\s*".*\.obj"', line, re.I), "orphan output or object")
            continue
        path = PureWindowsPath(command[1])
        require(path.parent == compilers[0].parent, "mismatched tools")
        tool, args = path.name.lower(), command[2]
        # MSBuild lists the remaining archive members on continuation lines.
        if tool == "lib.exe":
            args += " " + " ".join(next(it, "").strip() for _ in UNITS[1:])
        yield tool, args


def check_log(lines, inputs, files, stage, root):
    stage, root = PureWindowsPath(stage), PureWindowsPath(root)
    require(stage.is_absolute() and root.is_absolute(), "absolute build paths required")
    for expected in ("cmake version "+CMAKE, "-- The C compiler identification is "+COMPILER,
                     "Source SHA256 "+inputs[LIMIT+"limit-libcoap.c"],
                     "CMake SHA256 "+inputs[LIMIT+"CMakeLists.txt"],
                     "Executable SHA256 "+files["Release/limit-libcoap.exe"],
                     "Common executable SHA256 "+files["Release/common-libcoap.exe"],
                     f"-- Built stock libcoap {REVISION}, archive SHA256 {files[ARCHIVE]}"):
        require(lines.count(expected) == 1, "missing or stale receipt "+expected)
    require([s for s in lines if s.startswith("-- PACKAGE SOURCE")] ==
            ["-- PACKAGE SOURCE...................851533c"], "wrong package source")
    require(lines.count("Build succeeded.") == 2 and
            not any("error MSB" in line or "Build FAILED" in line for line in lines),
            "unsuccessful native build")
    require(list(logged_actions(lines)) == list(profile_actions(stage, root)),
            "unexpected compiler, archive or linker arguments")
    require(lines.count(VERSION) == 2, "missing native version")
    for name in BINARIES:
        command = "$ " + subprocess.list2cmdline([str(stage/"Release"/(name+".exe")), "version"])
        require(lines.count(command) == 1, "missing or repeated version command "+name)
        i = lines.index(command)
        require(i+1 < len(lines) and lines[i+1] == VERSION, "wrong version from "+name)


def evidence(stage, root):
    verify_source(stage/"stock", configured=True)
    check_cache(stage)
    inputs = sources(root)
    paths = [ARCHIVE, *HEADERS,
             "Release/common-libcoap.exe", "Release/limit-libcoap.exe", "build.log", "CMakeCache.txt"]
    files = {f: digest(stage/f) for f in paths}
    lines = (stage/"build.log").read_text(encoding="utf-8-sig").splitlines()
    check_log(lines, inputs, files, stage, root)
    return dict(schema="libcoap-source-build/1", revision=REVISION, tree=TREE, sources=inputs,
                cmake=CMAKE, compiler=COMPILER, cache=CACHE, files=files, version=VERSION)


def verify(stage, root=ROOT):
    """Check the private stage before and after acquisition. No build or network."""
    stage = stage.resolve()
    receipt = json.loads((stage/"source-build.json").read_bytes())
    require(receipt == evidence(stage, root), "changed build inputs, outputs or receipt")
    return receipt


def build(stage, root, local, cmake):
    require(os.name == "nt", "Windows x64 MSVC profile only")
    require(not stage.is_relative_to(root) and not (local and stage.is_relative_to(local)),
            "choose a new stage outside both checkouts")
    before = sources(root)
    stage.mkdir()  # Never accept stale cache entries or reuse unverified output.
    source = checkout(stage, local)
    with (stage/"build.log").open("x", encoding="utf-8", newline="\n") as log:
        version = run(source, cmake, "--version", log=log)
        require(version.splitlines()[0] == "cmake version "+CMAKE, "wrong CMake")
        # Upstream runs git describe with no explicit working directory.
        run(source, cmake, "-S", root/LIMIT, "-B", stage, "-G", GENERATOR, "-A", "x64",
            "-DLIBCOAP_SOURCE="+source.as_posix(), "-DBENCH_ENABLE_SECURITY=OFF",
            "-DBENCH_COMMON_PEER=ON", "-DCMAKE_RUNTIME_OUTPUT_DIRECTORY_RELEASE="+(stage/"Release").as_posix(),
            log=log)
        check_cache(stage)
        # Visual Studio needs the project path for the EXCLUDE_FROM_ALL subdirectory.
        run(source, cmake, "--build", stage, "--config", "Release", "--target",
            "limit-libcoap", "native/common-libcoap",
            "--parallel", "1", "--verbose", log=log)
        require(before == sources(root), "fixture changed during the build")
        verify_source(source, configured=True)
        for name in BINARIES:
            require(run(stage, stage/"Release"/(name+".exe"), "version", log=log) == VERSION,
                    "wrong native version")
        print(f"-- Built stock libcoap {REVISION}, archive SHA256 {digest(stage/ARCHIVE)}", file=log)
        print("Source SHA256", before[LIMIT+"limit-libcoap.c"], file=log)
        print("CMake SHA256", before[LIMIT+"CMakeLists.txt"], file=log)
        print("Executable SHA256", digest(stage/"Release/limit-libcoap.exe"), file=log)
        print("Common executable SHA256", digest(stage/"Release/common-libcoap.exe"), file=log)
    receipt = evidence(stage, root)
    with (stage/"source-build.json").open("x", encoding="utf-8", newline="\n") as out:
        print(json.dumps(receipt, sort_keys=True, indent=2), file=out)
    return verify(stage, root)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", type=Path)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--cmake", default="cmake")
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--libcoap-source", type=Path)
    action.add_argument("--fetch", action="store_true")
    action.add_argument("--check", action="store_true")
    args = parser.parse_args()
    stage, root = args.stage.resolve(), args.root.resolve()
    if args.check:
        receipt = verify(stage, root)
    else:
        cmake = shutil.which(args.cmake)
        require(cmake, "CMake unavailable")
        local = args.libcoap_source.resolve(strict=True) if args.libcoap_source else None
        receipt = build(stage, root, local, cmake)
    print(json.dumps(receipt, sort_keys=True))
