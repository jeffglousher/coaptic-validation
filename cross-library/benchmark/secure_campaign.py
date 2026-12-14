"""Paced complete-operation screen. Loopback only. Never awards qualification."""
import argparse
from dataclasses import dataclass
from datetime import datetime, timezone
import gzip
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from time import perf_counter_ns as now
from unittest.mock import patch

import psutil
import secure_grade as grade
from replay import require
import development_suite as dev
import native_diagnostic as native

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
RUST = "coaptic-async"
C = "libcoap"
HOST = "127.0.0.1"
KINDS = dict(A=RUST,B=C,C=RUST,D=C)
ORDERS = ("ABDC","BCAD","CDBA","DACB")
# A and C share one binary, B and D the other. Each label occupies every
# position, every directed adjacent pair occurs once per payload.
POLICY = dict(schema="established-screen/1", case="HOST-OSCORE-400", transport="IPv4 UDP loopback",
    references=["7252#section-5.2.2","7959#section-2.4","8613#section-7.4","8613#section-8"],
    profile="Volatile established OSCORE AES-CCM-16-64-128, HKDF SHA256, replay 32. "
            "One outstanding CON GET /bench, empty ACK, separate CON, final ACK. "
            "64 B control or 4096 B via four 1024 B blocks. Same native spin client.",
    expected="Check every response code, complete byte pattern, format and ETag outside the server. "
             "One bootstrap, optional authenticated C Echo retry, 32 warmups and 1 s idle precede "
             "each fresh timed window. No setup cost mixed into measured work.",
    limits="Same Coaptic client and security lineage. An independent relay checks separate samples. "
           "No per-packet independent witness during timing. Different cache retention and runtime "
           "reservations preclude capacity, memory and product ranking. Idle is OS-accounted, "
           "not sub-tick precision. The phase timer combines setup and warmup.",
    decision="Assess payloads separately. Require all verified windows, both endpoints >=20 CPU ticks, "
             "durations within 1%, starts and completions missing one 2.5 ms period each below 1%, "
             "maximum scheduled time under 1 s. Compare paired four-label round means. "
             "Require all four signed server CPU differences to clear both the largest absolute "
             "same-binary repeat difference and two clock ticks per window, with cycle sign agreement. "
             "Keep every round and every failed window. Diagnostic direction only.",
    eligible="Coaptic async and stock libcoap only for this separate CON profile. Piggybacked "
             "OSCORE and the 64-slot Go composite do not match. All C trials include stock cache.",
    ops=6400, warmup=32, rate=400, tick_ns=15_625_000, min_ticks=20, timeout_ms=1000,
    phase_timeout_seconds=45, concurrency=1, block=1024, arms=KINDS, orders=list(ORDERS),
    budgets="32 windows, one attempt each, no replacement. 1 MiB compressed per window, "
            "24 MiB per completed campaign. Max outbound datagrams 60000 including setup.")
CORE="2bcc976d29f089107fd540587a6a479b10e6a3cb"
BUILT="822ad6426b5fcd7069495e7c5594e541c50a942c"
LIB="851533c3cf63d16984d370ce39d586ecb3694971"
HASHES={RUST:"aff180f3d8c7441e795bf7328d298a378af2a54f3b2db7eac7f3e6c9781cd3df",
        "client":"7d3022f0644c8b80509166af8354620090d90107e68db7b6ad3f156d061f567c",
        C:"25352bab688d52954de5cf54d1aa6af80ba6f012a3cab79f7f086331fb3a9ec1"}
BUILD={
    "secure-window-build/prepared.json":"0d5c1ab3596b9b387b442422afff45cd0d88bf88bde2b65f6bb9829fb9ae390e",
    "secure-window-build/build.log":"704ef1b773a55248fc8bdf00ac41d6cf9b98913016fd094789703b9d67abf39a",
    "compile-mode.log":"a6dcbef84b79fb7749c535095900b585f91ade21e1d6567857a34f5dbbbcaff8",
    "configure-mode-2.log":"5c1bac17e0fe6795704a0d7d4fa453190d698a3080603c5c2c239be060304f32",
    "mode-build/CMakeCache.txt":"17820365e37598c390f735b833a8e6cd1fb693e8af91fd0461a5cc546b65f8e2",
    "mode-build/libcoap/Release/coap-3.lib":"7d6f6fda86e4503758c707c4dbb6d1d1c4d06c32ea7a64f560ae37cab0c4da6e",
    "mode-build/libcoap/coap_config.h":"39623cf31b48d6050bd28d4e7ea1ac7c69c78d03ee21f59c31f616abdfba7939"}
CRYPTO={"mbedtls.lib":"40fb7109a7664ea27072fd853b9bd716242439f653aa74bf6a541dcc3c56facf",
        "mbedx509.lib":"11e7f8fe17c92ae480a1939e06aa6fd15440482cf8b6da9af7d6411623ee92bd",
        "mbedcrypto.lib":"41e3e50c2a57002ffdb93ab4a568694b97ae2f9ecfa15104ecc4da1e7492fe4a"}
MIB=1024**2

CLOCK = "5e42b61a6d12c029bb62b5b539f6ca0b6f3840bf0364c71ff27143e4c6bf0c4c"
CLOCK_SOURCE = "1c1a066ea7db4f84778ed889e42b4b94c16ceda4a311ec4fb05738a1276582f2"
PUBLIC_BUILD = "9ce5337904ed893871b5f18df9be74d77efae78966efac2cd59fe2051faeb141"
LAYOUT = {
    (RUST,64):"d981d07e96a3fc17acff6fbfc0a029954f68dedcd2f8fd5dda9ae75447779847",
    (C,64):"faba6594f86f50da4071659e06062cea705cb3d5c4f78ea6ec9f92787f95cabb",
    (RUST,4096):"9c1c2bd7d1e4217a34296f09b08f4c369d6cf545dc540404c329022528d1ef40",
    (C,4096):"f788d1444bad951ea021e3ce57bc493bffd85292341aa08940107d926004b491"}
POLICY.update(timer="6,400 absolute releases at 2.5 ms without sockets. Run before each round "
              "and after the last. Host context only. No subtraction, eligibility adjustment or attribution.",
              timer_compiler="rustc 1.99.0 --edition=2024 -C opt-level=3 -C lto=thin "
                             "-C codegen-units=1 -C debuginfo=0 -C strip=symbols",
              timer_exe=CLOCK, timer_source=CLOCK_SOURCE)



RESOLUTION_HEAD = "a3a1c4a3b8376638a9e4d8a3832f86a2cc92634d"
RESOLUTION_POLICY = dict(POLICY,case="HOST-OSCORE-400-64-40",ops=grade.LONG_OPS,
    profile=POLICY["profile"].replace(" or 4096 B via four 1024 B blocks",""),
    budgets="16 windows, one attempt each, no replacement. 1 MiB compressed per window, "
            "16 MiB per completed campaign. Max outbound datagrams 60000 including setup.")
RESOLUTION_LAYOUT = {
    (RUST,64):"7df4f8c355951607af488fd60417ac66d6ac9eb2b8542c240e30f5441cbe787f",
    (C,64):"4df544f45db6cc732cd43b338cac8c5d06b9e227f57d498b5028057596ef3719"}


@dataclass(frozen=True)
class Build:
    directory: str
    core: str
    suite: str
    inputs: dict
    binaries: dict
    public_digest: str


ORIGINAL = Build("secure-window-build", CORE, BUILT, BUILD, HASHES, PUBLIC_BUILD)
CANDIDATE = Build(
    "secure-25207ac-built",
    "25207ace119e793bd552b4d88f49561c1dea8190",
    "9290ee13359fd3d256fde931417a91beed977062",
    {**{k:v for k,v in BUILD.items() if not k.startswith(ORIGINAL.directory+"/")},
     "secure-25207ac-built/prepared.json":"922ba1404a5e19c777de8e63af5a7040c5720f42dfec680c7ce2df1bc5f7a350",
     "secure-25207ac-built/build.log":"8b748dffcddb46d31d6912826e8005b6d74dad5aa2764188a20f102536dda8cd"},
    {C:HASHES[C],
     RUST:"0e2162979c37831591404a4ee37606aa51c80c08cf82b85bbb20e18f376502d3",
     "client":"27939e83f9fe5dd85f96b87f44ba82a9300ab7d6af606fa014834e3574b6b324"},
    "c1519c3c4d21eb27073040af8a2941e39ee06d243d18b79cbf9a35f605d90d69")


METADATA = Build(
    "secure-1cb9dfc-built",
    "1cb9dfc9f31354cb34c130694131c815645267b3",
    "7b203e037aba3c84875ef62bf68747f9b9014893",
    {**{k:v for k,v in BUILD.items() if not k.startswith(ORIGINAL.directory+"/")},
     "secure-1cb9dfc-built/prepared.json":"a2d33583ffb12b1a82a75039b283a4c8e6d8deef618109e02ad01670db4b24d6",
     "secure-1cb9dfc-built/build.log":"42bcddb2128bfba61cf88e36f03c21c67a4512164af6788526f61f715aecc386"},
    {C:HASHES[C],
     RUST:"b55bb3f819aefacd4b99d5263a50cfa63ed0088ca75ac6516067aaa6b4ae7c5c",
     "client":"55ff92001eb521b2157c0a87789cd6ba415ebad7f925e69ae6d47f7b3901d5b5"},
    "2ab00a50b5f7eeef29f549ffd2155e5eb68c22fe7a05685a8164860d0e465446")

# Ungraded setup probe on the two current executables. Each timing array
# holds 6,400 elements in the full run. The historical layouts stay pinned.
METADATA_LAYOUT = {
    (RUST,64):"22c0b67f872fa108b08710ba0dae3724068cbc4ab68c216c2954f6a42afef4ec",
    (C,64):"419af5cd0d9b9ae0561471d9d77259ec9fe85588b2a7658b8c84e37e1cd63731",
    (RUST,4096):"009c964bdaa4fb86a7338ba9a559865045515ec95da70598c7e5eca04e34ac35",
    (C,4096):"79d359ad20a2df6ab87e6dfbf600b8ce1a2c269287a42f7da2f7cb3c7cda2a4f"}


def needs_control(pins, pilot, resolution):
    require(pins in (ORIGINAL,CANDIDATE,METADATA), "unknown protected build")
    require(not resolution or pins == CANDIDATE, "unsupported 40 s revision")
    require(not pilot or pins == ORIGINAL, "pilot is historical only")
    return pins != ORIGINAL


def source():
    files = [Path(__file__),HERE/"paced_clock.rs",HERE/"secure_grade.py", HERE/"check_performance.py",HERE/"replay.py",
             *(dev.HERE/name for name in dev.SOURCES),
             *(dev.HERE/"peers/libcoap"/name for name in ("CMakeLists.txt","server.c","win32_compat.h"))]
    return {p.relative_to(ROOT).as_posix():sha256(p.read_bytes().replace(b"\r\n",b"\n")).hexdigest()
            for p in files}


def schedule(pilot, resolution=False):
    require(not (pilot and resolution), "no resolution pilot")
    rows=[]
    for turn,order in enumerate(ORDERS):
        for size in ((64,4096) if turn%2==0 else (4096,64)):
            if resolution and size != 64:
                continue
            for label in order:
                if pilot and (turn or label not in "AB"):
                    continue
                rows.append(dict(slot=len(rows), turn=turn, arm=label, server=KINDS[label],size=size))
    return rows


def tool_inputs(stage, pins=ORIGINAL):
    directory=stage/pins.directory
    require({p:native.digest(stage/p) for p in pins.inputs}==pins.inputs, "build receipt changed")
    # Capture and preparation can use different suite commits. Bind both.
    raw=(directory/"prepared.json").read_bytes()
    require(sha256(raw).hexdigest()==pins.inputs[pins.directory+"/prepared.json"],"changed build receipt")
    build,binaries=dev.verify_prepared_images(directory,json.loads(raw))
    rust, client = Path(binaries["server"]), Path(binaries["client"])
    paths = {RUST:rust, "client":client, C:stage/"mode-build/Release/bench-libcoap.exe"}
    require({k:native.digest(p) for k,p in paths.items()}==pins.binaries,"wrong endpoint binary")
    require(json.loads(subprocess.check_output([str(paths[C]),"--security-profile"],timeout=5))
            =={"dtls":True,"oscore":True},"C configuration")
    cache = (stage/"mode-build/CMakeCache.txt").read_text()
    def variable(name):
        found = re.findall("^"+name+":[^=]+=(.+)$",cache,re.M)
        require(len(found)==1, "CMake cache input")
        return found[0]
    lib = Path(variable("LIBCOAP_SOURCE"))
    require(native.source_identity(lib)["revision"]==LIB and not dev.git(lib,"status","--porcelain")
            and variable("ENABLE_OSCORE")=="ON" and variable("BENCH_DTLS_BACKEND")=="mbedtls"
            and variable("CMAKE_C_FLAGS_RELEASE")=="/O2 /Ob2 /DNDEBUG", "different libcoap source/build")
    crypto = Path(variable("MBEDTLS_LIBRARY")).parent
    require({k:native.digest(crypto/k) for k in CRYPTO}==CRYPTO,"different crypto archive")
    sources={k:dict(commit=v["commit"],tree=v["tree"]) for k,v in build["sources"].items()}
    require(sources["core"]["commit"]==pins.core and sources["suite"]["commit"]==pins.suite
            and not dev.git(ROOT,"diff","--name-only",pins.suite,"HEAD","--","tools/benchmark/native",
                            "tools/benchmark/peers/libcoap"),"native sources changed")
    require(not dev.git(ROOT,"diff","--name-only","f601feb24ad80bc8f131ea407909b6f3ab40e376",
                        pins.suite,"--","tools/benchmark/peers/libcoap"), "C fixture mismatch")
    rebuilt={}
    for line in (directory/"build.log").read_text().splitlines():
        if not line.startswith("{"):
            continue
        event=json.loads(line)
        if event.get("reason")!="compiler-artifact":
            continue
        name=event["target"]["name"]
        if name in ("coaptic","coaptic_tokio","bench-native-client","bench-rust-server"):
            require(name not in rebuilt and event["fresh"] is False and event["profile"]["opt_level"]=="3",
                    "missing rebuild")
            rebuilt[name]=event["features"]
    require(rebuilt=={"coaptic":["alloc","oscore","std"],"coaptic_tokio":[],
                      "bench-native-client":[],"bench-rust-server":[]},"wrong native build")
    host=dict(build["host"])
    del host["hostname"]
    public=dict(sources=sources, host=host, tools={k:v["sha256"] for k,v in build["tools"].items()},
                cargo=build["cargo"],compiler=build["compiler"],profile=build["build_profile"],
                lock=build["lock"]["selected_sha256"],features=rebuilt, inputs=pins.inputs, binaries=pins.binaries,
                libcoap=LIB, crypto=CRYPTO, crypto_version="Mbed TLS 3.6.7",
                c_build="VS 2022 x64, MSVC 19.44.35228.0 /O2 /Ob2 /DNDEBUG, static stock 4.3.5b",
                driver=native.digest(Path(sys.executable)))
    require(sha256(encoded(public)).hexdigest()==pins.public_digest, "changed public build, driver or host")
    return paths,public


def identity(stage, pins=ORIGINAL, resolution=False):
    paths,build=tool_inputs(stage,pins)
    current={name:native.source_identity(root) for name,root in
             (("core",ROOT/"coaptic"),("suite",ROOT))}
    head = pins.core
    policy = POLICY
    if resolution:
        # Keep the actual checkout and the distinct compiled source in the record.
        head, policy = RESOLUTION_HEAD, RESOLUTION_POLICY
        require(pins == CANDIDATE and dev.git(ROOT/"coaptic","diff","--name-only",pins.core,head)=="PLAN.md",
                "runtime source changed since build")
    require(not any(r["status"] for r in current.values()) and current["core"]["revision"]==head,
            "dirty or changed checkout")
    return paths,dict(build=build, checkouts=current, sources=source(),policy=policy)


def identify_process(proc, binary):
    require(proc.is_running() and proc.ppid()==os.getpid() and
            Path(proc.exe()).samefile(binary),"unrelated process")
    bound=proc.net_connections(kind="udp4")
    require(len(bound)==1 and bound[0].laddr.ip==HOST,"not a single loopback owner")
    marker=sha256(f"{proc.pid}/{proc.create_time()}".encode()).hexdigest()
    return dict(port=bound[0].laddr.port,owner=marker,image=native.digest(Path(proc.exe())))


def measure(paths, spec, bindings, ops):
    startup = native.server_resources
    server = paths[spec["server"]]
    client = paths["client"]
    def observe(*args,**kwargs):
        result=startup(*args,**kwargs)
        # Attach once after setup and before idle. Leave both timed gates unchanged.
        children=psutil.Process().children()
        clients=[p for p in children if Path(p.exe()).samefile(client)]
        require(len(clients)==1,"client process identity")
        proc=psutil.Process(kwargs["server"].pid)
        bindings["server"]=identify_process(proc,server)
        bindings["client"]=identify_process(clients[0],client)
        require(str(bindings["server"]["port"])==clients[0].cmdline()[1],"different destination")
        return result
    with patch.object(native,"server_resources",observe):
        return native.measure(server,client,spec["size"],ops,32,1000,"spin","oscore",
                              server_kind=spec["server"],rate=400,cpu_gated=True,phase_timeout_seconds=45,
                              windows_process_cycles=True,expect_exchange="separate-con",sample_idle=True)


def check_window(row,spec,info,owners,samples,pins=ORIGINAL,*,ops=grade.OPS):
    raw=row["raw"]
    kind=spec["server"]
    require(grade.same(row["spec"],spec) and set(row)=={"spec","start","end","bindings","raw"},
            "wrong window")
    opts=info["checkouts"]
    env=info["build"]["host"]
    require(grade.same(raw["observed_sources"],opts) and raw["python"]==env["python"]
            and raw["platform"]==env["platform"] and raw["psutil_version"]==env["psutil"]
            and raw["server_sha256"]==pins.binaries[kind] and raw["client_sha256"]==pins.binaries["client"]
            and raw["source_identity_limit"]=="checkout observations, not an independent binary build attestation",
            "runtime or binary mismatch")
    observations=row["bindings"]
    require(set(observations)=={"client","server"} and
            observations["server"]["port"]!=observations["client"]["port"],"missing or same socket")
    for role,event in observations.items():
        tag=event["owner"]
        require(set(event)=={"owner","image","port"} and event["image"]==raw[role+"_sha256"]
                and re.fullmatch("[a-f0-9]{64}",tag) and tag not in owners
                and type(event["port"]) is int and 0<event["port"]<=65535, "endpoint substitution")
        owners.add(tag)
    result=grade.grade(raw,kind,spec["size"],ops=ops)
    report=raw["report"]
    require(report["pending_call_metadata_bytes"]==352, "different client layout")
    fingerprint=sha256(json.dumps([report[k] for k in ("latencies_ns","start_delays_ns")]).encode()).digest()
    require(fingerprint not in samples, "reused samples")
    samples.add(fingerprint)
    require(all(type(row[k]) is int and row[k]>0 for k in ("start","end"))
            and 0<round(raw["phase_durations_seconds"]["total"]*1e9)<=row["end"]-row["start"]<=180*10**9,
            "window outside host envelope")
    grade.controls.validate_ledger(raw,dict(host=env,sources={k:dict(commit=v["revision"],tree=v["tree"])
                                                         for k,v in opts.items()}),kind,"separate-con")
    return result


def encoded(value):
    return (json.dumps(value,sort_keys=True,separators=(",",":"),allow_nan=False)+"\n").encode()


def save(path,data):
    with path.open("xb") as stream:
        stream.write(data)



def check_timer(values,elapsed):
    require(len(values)==6400 and all(type(t) is int and i*grade.PERIOD<=t<=elapsed
            for i,t in enumerate(values)) and all(a<=b for a,b in zip(values,values[1:]))
            and type(elapsed) is int and elapsed<=45*grade.NS,"timer releases")
    delays=[t-i*grade.PERIOD for i,t in enumerate(values)]
    p50,p99,maximum=grade.summary(delays)
    return dict(missed=sum(d>=grade.PERIOD for d in delays),p50_ns=p50,p99_ns=p99,max_ns=maximum)


def check_layout(row,*,ops=grade.OPS,pins=ORIGINAL):
    raw=row["raw"]
    layout=dict(server=raw["server_resources"],client={k:v for k,v in raw["report"].items()
                                                      if k.endswith("_bytes")})
    key=(row["spec"]["server"],row["spec"]["size"])
    layouts = RESOLUTION_LAYOUT if ops == grade.LONG_OPS else LAYOUT
    if pins == METADATA:
        require(ops == grade.OPS,"different metadata window length")
        layouts = METADATA_LAYOUT
    require(ops in (grade.OPS, grade.LONG_OPS) and key in layouts and
            sha256(encoded(layout)).hexdigest()==layouts[key],"changed application layout")


def verify_wire(proof, pins, suite):
    import secure_wire
    # The relay observes its own processes. Bind those observations to the
    # separately prepared binaries before they can authorize a timed trial.
    return secure_wire.verify(proof, {k:pins.binaries[k] for k in (RUST,C)},
                              pins.binaries["client"], suite)


def control_wire(stage, out, pins, resolution):
    import secure_wire
    paths, info = identity(stage, pins, resolution)
    servers = {k:paths[k] for k in (RUST,C)}
    proof = secure_wire.acquire(servers, paths["client"], info["checkouts"]["suite"]["revision"])
    verify_wire(proof, pins, info["checkouts"]["suite"]["revision"])
    require(grade.same(identity(stage,pins,resolution)[1],info), "changed inputs during control")
    data = gzip.compress(encoded(proof),mtime=0)
    require(len(data)<=MIB, "wire budget")
    save(out,data)
    fingerprint = sha256(data).hexdigest()
    print(out.name,fingerprint,flush=True)
    return fingerprint


def capture(stage,out,pilot,pins=ORIGINAL,*,resolution=False):
    checked=needs_control(pins,pilot,resolution)
    plan=schedule(pilot,resolution)
    paths,info=identity(stage,pins,resolution)
    if checked:
        require(not out.exists() and not pilot, "expected a new full campaign")
        wire = out.with_name(out.name+"-wire.json.gz")
        fingerprint = control_wire(stage,wire,pins,resolution)
        require(grade.same(identity(stage,pins,resolution)[1],info),"source changed before capture")
        info = dict(info, wire_sha256=fingerprint)
    timer=stage/"secure-windows-clock.exe"
    require(native.digest(timer)==CLOCK and
            info["sources"]["cross-library/benchmark/paced_clock.rs"]==CLOCK_SOURCE,"timer inputs")
    ops=info["policy"]["ops"]
    out.mkdir()
    doc=dict(info=info,plan=plan,diagnostic=pilot,start=now(),receipts=[],timers=[])
    used,seen=set(),set()
    size=0
    bad=False

    def write(name,data):
        nonlocal size
        size+=len(data)
        require(len(data)<=MIB and size<=(16 if resolution else 24)*MIB,"campaign size limit")
        save(out/name,data)
        return sha256(data).hexdigest()

    def control():
        begin=now()
        result=subprocess.run([str(timer)],timeout=44,capture_output=True,check=True)
        end=now()
        require(not result.stderr and len(result.stdout)<200000 and native.digest(timer)==CLOCK,"timer")
        values=json.loads(result.stdout)
        metrics=check_timer(values,end-begin)
        digest=write(f"clock-{len(doc['timers'])}.json.gz",gzip.compress(encoded(values),mtime=0))
        doc["timers"].append(dict(start=begin,end=end,sha256=digest,metrics=metrics))
        print("Timer",len(doc["timers"]),metrics,flush=True)

    write("plan.json",encoded(doc))
    turn=None
    for spec in plan:
        if spec["turn"]!=turn:
            turn=spec["turn"]
            control()
        row=dict(spec=spec,bindings={},start=now())
        index=spec["slot"]
        try:
            row["raw"]=measure(paths,spec,row["bindings"],ops)
            row["end"]=now()
            metrics=check_window(row,spec,info,used,seen,pins,ops=ops)
            check_layout(row,ops=ops,pins=pins)
        except Exception as exc:
            # Never substitute a repeat for an interrupted window.
            error=dict(error=type(exc).__name__,window=row,
                       reason=str(exc)[:1024],diagnostic=getattr(exc,"diagnostic",None))
            data=gzip.compress(encoded(error),mtime=0)
            if len(data)>MIB:
                data=encoded(dict(error=type(exc).__name__,oversize=sha256(data).hexdigest()))
            digest=write(f"{index:02}.incomplete.json.gz",data)
            doc["receipts"].append(dict(slot=index,incomplete=digest))
            bad=True
            print(index,"incomplete",type(exc).__name__,flush=True)
            if pilot:
                raise
            continue
        digest=write(f"{index:02}.json.gz",gzip.compress(encoded(row),mtime=0))
        doc["receipts"].append(dict(slot=index,sha256=digest,metrics=metrics))
        print(index,spec["arm"],spec["size"],metrics["completed"],
              metrics["server"]["ticks"],metrics["client"]["ticks"],metrics["scheduled_misses"],
              metrics["timing_eligible"],flush=True)
    control()
    after = identity(stage,pins,resolution)[1]
    if checked:
        after["wire_sha256"] = native.digest(wire)
    require(grade.same(after,info),"source or control changed during capture")
    doc.update(end=now(),finished=datetime.now(timezone.utc).isoformat())
    name="incomplete.json" if bad else "campaign.json"
    print(name,write(name,encoded(doc)),flush=True)
    require(not bad,"retain interrupted windows for diagnosis")


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage",type=Path)
    parser.add_argument("output",type=Path)
    group=parser.add_mutually_exclusive_group()
    group.add_argument("--pilot",action="store_true")
    group.add_argument("--candidate",action="store_true")
    group.add_argument("--resolution",action="store_true")
    group.add_argument("--metadata",action="store_true")
    args=parser.parse_args()
    require(not args.output.resolve().is_relative_to(ROOT),"store raw trials outside the suite")
    pins=METADATA if args.metadata else CANDIDATE if args.candidate or args.resolution else ORIGINAL
    capture(args.stage.resolve(),args.output.resolve(),args.pilot,pins,resolution=args.resolution)
