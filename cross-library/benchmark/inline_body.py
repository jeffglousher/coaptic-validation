"""Compare two source-matched fixed storage layouts. No speed or peer ranking."""
import argparse
from copy import deepcopy
from datetime import datetime, timezone
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import zipfile

from replay import require

HERE = Path(__file__).resolve().parent
PROBE = HERE/"inline_body.rs"
REVS = dict(before="72ef786a9b5ef310c33806b33c8f20236cb66834",
            candidate="25207ace119e793bd552b4d88f49561c1dea8190")
ARCHIVES = dict(before="62c4f3e3c2c88d2fa3bac2844bec67bbd3d0b4d50427f8a50f18f943e9679315",
                candidate="fc6f6eb209a6b3c20e1f43fa2409932e0edfd7e562308bb3bef2ab4029edbe08")
LOCK = "c507b3d8d6695eaab854dc903cd04075198675771953644499cfb2785e59e18b"
# The earlier candidate pilot supplied only this dependency graph, no observations.
UNITS = [['aead', 'aead@0.6.1', [], '3'],
 ['aes', 'aes@0.9.4', ['zeroize'], '3'],
 ['block_buffer', 'block-buffer@0.12.1', [], '3'],
 ['build-script-build', 'proc-macro2@1.0.107', ['default', 'proc-macro'], '0'],
 ['build-script-build', 'quote@1.0.47', ['default', 'proc-macro'], '0'],
 ['ccm', 'ccm@0.6.1', [], '3'],
 ['cfg_if', 'cfg-if@1.0.4', [], '3'],
 ['cipher', 'cipher@0.5.2', ['block-buffer', 'stream-wrapper'], '3'],
 ['cmov', 'cmov@0.5.4', [], '3'],
 ['coaptic', '0.0.10', ['oscore', 'std'], '3'],
 ['coaptic_io', '0.0.10', [], '0'],
 ['cpubits', 'cpubits@0.1.1', [], '3'],
 ['cpufeatures', 'cpufeatures@0.3.1', [], '3'],
 ['crypto_common', 'crypto-common@0.2.2', [], '3'],
 ['ctr', 'ctr@0.10.1', [], '3'],
 ['ctutils', 'ctutils@0.4.2', [], '3'],
 ['digest', 'digest@0.11.3', ['block-api', 'default', 'mac'], '3'],
 ['hkdf', 'hkdf@0.13.0', [], '3'],
 ['hmac', 'hmac@0.13.0', [], '3'],
 ['hybrid_array', 'hybrid-array@0.4.15', [], '3'],
 ['inout', 'inout@0.2.2', [], '3'],
 ['proc_macro2', 'proc-macro2@1.0.107', ['default', 'proc-macro'], '0'],
 ['quote', 'quote@1.0.47', ['default', 'proc-macro'], '0'],
 ['sha2', 'sha2@0.11.3', [], '3'],
 ['syn',
  'syn@3.0.10',
  ['clone-impls',
   'default',
   'derive',
   'extra-traits',
   'full',
   'parsing',
   'printing',
   'proc-macro',
   'visit-mut'],
  '0'],
 ['typenum', 'typenum@1.20.1', ['const-generics'], '3'],
 ['unicode_ident', 'unicode-ident@1.0.24', [], '0'],
 ['zeroize', 'zeroize@1.9.0', [], '3']]
MODES = ["unprotected","oscore"]
ORDER = [[arm,mode] for arm in REVS for mode in MODES]
PLAN = ORDER+ORDER[::-1]
CARGO = ["cargo","build","--release","--lib","--no-default-features","--features","std,oscore",
         "--locked","--offline","--message-format=json-render-diagnostics"]
RUSTC = ["rustc","--edition=2024","-Copt-level=3","-Dwarnings"]
FILES = ["src","Cargo.toml","Cargo.lock","README.md","crates/coaptic-io","examples","tests"]
CAPACITY = dict(routes=4,calls=1,deferred=0,contexts_reserved=1,bindings_per_context=4,
                rx_datagrams=2,tx_datagrams=2,datagram_bytes=1152,rx_bodies=1,tx_bodies=1,
                rx_body_bytes=4096,tx_body_bytes=4096,dedup_entries=4,observe_entries=2)
POLICY = dict(
    case="HOST-SMALL-BLOCK2",role="Coaptic client and server",obligation="Fixed storage diagnostic",
    rfc=["7252#section-4.5","7959#section-2.4","8613#section-7.4","8613#section-8.4"],
    requirement="Two exact UDP GET /large bodies, one short output refusal without writes, "
                "then complete pickup, immediate release and a fresh transfer in the same Apps.",
    profile="Windows x64 UDP loopback. Constrained pools, SmallDevice with Block2, one Call. "
            "Identical executable across modes. One OSCORE context reserved even when unprotected.",
    seed="Public deterministic fixture only. Body i in round r is (i + r) mod 251, r = 0 then 1.",
    procedure="Try a 1999-byte slice of one 2000-byte output. Retry pickup with the full slice. "
              "Verify each byte, code, format, peer, token, sender progression and slot release. "
              "Start the second GET with a different token. Poll at most 1000000 pairs and under "
              "two seconds per polling loop after send. Run the four source/mode combinations forward and backward.",
    oracle="Rust assertions and mirrored packet counters, then independent Python byte sums, "
           "resource accounting, order and binary checks. No expected improvement in the oracle.",
    limits="Self-pair, one retained response at a time. No injected duplicate. OSCORE counters and recovered bytes do not "
           "independently prove protected wire encoding. Totals exclude the observer, its copies, "
           "other locals, stack high-water, heap, code, runtime and kernel. No peak RAM, independent "
           "peer comparison, device, timing, persistent security or sustained load claim.",
    capacities=CAPACITY, plan=PLAN, cargo=CARGO, rustc=RUSTC, files=FILES)


def sha(path):
    return sha256(path.read_bytes()).hexdigest()


def source(path):
    return sha256(path.read_bytes().replace(b"\r\n",b"\n")).hexdigest()


def encode(value):
    return json.dumps(value,sort_keys=True,separators=(",",":"),allow_nan=False)


def same(a,b,why):
    require(encode(a)==encode(b),why)


def header(suite):
    require(re.fullmatch("[a-f0-9]{40}",suite),"suite revision")
    return dict(schema="body-layout/1",suite=suite,core=REVS["candidate"],
                sources={p.name:source(p) for p in (PROBE,Path(__file__))},policy=deepcopy(POLICY))


def check_row(row,mode):
    protected = int(mode=="oscore")
    sizes = row["bytes"]
    keys = ("server_app client_app static_body output scoped_total "
            "server_bound_transport_in_app client_bound_transport_in_app "
            "server_remainder client_remainder scratch_in_each_transport witness_instance_bytes")
    require(set(sizes)==set(keys.split()) and all(type(x) is int and 0<x<2**32 for x in sizes.values()),
            "byte fields")
    require(sizes["server_app"]%8==0 and sizes["server_bound_transport_in_app"]==1168
            and sizes["witness_instance_bytes"]==72, "x64 adapter, observer or alignment")
    require(sizes["scratch_in_each_transport"]==1153 and sizes["static_body"]==2001
            and sizes["output"]==2000 and sizes["server_app"]==sizes["client_app"]
            and sizes["server_bound_transport_in_app"]==sizes["client_bound_transport_in_app"]
            and sizes["scoped_total"]==sum(sizes[k] for k in ("server_app","client_app","static_body","output")),
            "duplicate or missing memory")
    for side in ("server","client"):
        adapter=sizes[side+"_bound_transport_in_app"]
        require(1153 < adapter and sizes[side+"_app"]==sizes[side+"_remainder"]+adapter
                and sizes[side+"_remainder"]>=4*1152+2*4096, "nested transport and storage")
    expected = dict(schema="inline-body/2",mode=mode,profile="SmallDevice/Constrained",block_bytes=1024,
                    installed_per_app=protected,bytes=sizes,each_app=CAPACITY,attempts=2,
                    verified_bodies=2,useful_bytes=4000,datagrams=8,too_small=1,available=1999,
                    required=2000,unchanged=True,block2_assembled=4,server_saturated=0,client_saturated=0)
    for i,name in enumerate(("recovered","reuse")):
        polls = row[name]["poll_pairs"]
        require(type(polls) is int and 2<=polls<=1_000_000,"poll budget")
        expected[name] = dict(weighted=sum((j+1)*((i+j)%251) for j in range(2000)),poll_pairs=polls,
                              handler_calls=2,requests=2,responses=2,server_rx=2,client_rx=2,
                              request_bytes=68 if protected else 40,response_bytes=2056 if protected else 2034,
                              oscore_requests=2*protected,oscore_responses=2*protected,
                              sender_seq_before=2*i*protected,sender_seq_after=2*(i+1)*protected)
    same(row,expected,"transfer, feature, body, sequence, release or capacity mismatch")
    return sizes


def verify(doc,suite):
    same({k:v for k,v in doc.items() if k not in ("builds","host","rows","finished")},
         header(suite),"source or plan")
    require(datetime.fromisoformat(doc["finished"]).tzinfo==timezone.utc,"clock")
    host=doc["host"]
    require(set(host)=={"rustc","cargo","cpu","python","os"} and
            all(type(v) is str and v.strip() for v in host.values()), "host fields")
    require("host: x86_64-pc-windows-msvc" in host["rustc"] and host["os"].startswith("Windows-")
            and host["rustc"].startswith("rustc 1.99.1 ") and host["cargo"].startswith("cargo 1.99.1 "),
            "toolchain or platform")
    before,after=[doc["builds"][k] for k in REVS]
    require(set(doc["builds"])==set(REVS) and before["lock"]==after["lock"] and
            all(before[k]!=after[k] for k in ("archive","library","image")),"build control")
    same(before["units"],after["units"],"different dependency features")
    require(["coaptic","0.0.10",["oscore","std"],"3"] in before["units"] and
            ["coaptic_io","0.0.10",[],"0"] in before["units"], "missing source units")
    same(before["units"],UNITS,"unrecognized dependency graph")
    for arm,build in doc["builds"].items():
        require(set(build)==set("revision archive lock library image features fresh profile units".split())
                and build["archive"]==ARCHIVES[arm] and build["lock"]==LOCK, "wrong source archive")
        same(build["profile"],dict(opt_level="3",debuginfo=0,debug_assertions=False,overflow_checks=False,test=False),
             "release profile")
        require(build["revision"]==REVS[arm] and build["fresh"] is False
                and build["features"]==["oscore","std"] and all(re.fullmatch("[0-9a-f]{64}",build[k]) for k in ("lock","archive","library","image")),
                "build provenance")
    sizes = {}
    for i,((arm,mode),trial) in enumerate(zip(PLAN,doc["rows"],strict=True)):
        require(set(trial)==set("index arm mode image exit observation".split()), "trial schema")
        same([i,arm,mode,doc["builds"][arm]["image"],0],
             [trial[k] for k in ("index","arm","mode","image","exit")],"wrong trial")
        result=check_row(trial["observation"],mode)
        same(sizes.setdefault(arm,result),result,"layout changed between executions")
    return sizes


def command(cwd,*args):
    return subprocess.check_output(args,cwd=cwd,timeout=180,text=True,encoding="utf8").strip()


def compile_arm(root,out,arm):
    revision=REVS[arm]
    raw=subprocess.check_output(["git","archive","--format=zip",revision,*FILES],cwd=root)
    require(sha256(raw).hexdigest()==ARCHIVES[arm],"source archive digest")
    folder=out/arm
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        require(sum(f.file_size for f in z.infolist())<32*1024**2,"source budget")
        z.extractall(folder)
    manifest=folder/"Cargo.toml"
    events=[json.loads(s) for s in command(root,*CARGO,"--manifest-path",manifest).splitlines()]
    require(events[-1]==dict(reason="build-finished",success=True),"incomplete build")
    units=[u for u in events if u["reason"]=="compiler-artifact"]
    unit,=(u for u in units if u["target"]["name"]=="coaptic")
    require(unit["fresh"] is False and Path(unit["manifest_path"]).samefile(manifest),
            "core must rebuild from the selected archive")
    library,=(Path(p) for p in unit["filenames"] if p.endswith(".rlib"))
    digest=sha(library)
    image=out/(arm+".exe")
    command(root,*RUSTC,"--extern","coaptic="+str(library),"-L","dependency="+str(library.parent/"deps"),
            PROBE,"-o",image)
    require(digest==sha(library),"library changed during link")
    def package(u):
        suffix=u["package_id"].split("#")[-1]
        # Cargo can add the package name when the export folder has a different basename.
        return suffix.removeprefix("coaptic@") if u is unit else suffix
    graph=sorted([u["target"]["name"],package(u),u["features"],
                  u["profile"]["opt_level"]] for u in units)
    return dict(revision=revision,archive=sha256(raw).hexdigest(),lock=sha(folder/"Cargo.lock"),
                library=digest,image=sha(image),features=unit["features"],fresh=unit["fresh"],
                profile=unit["profile"],units=graph)


def capture(root,out):
    require(not any(k.startswith("CARGO_PROFILE_RELEASE_") or k in ("RUSTFLAGS","CARGO_ENCODED_RUSTFLAGS")
                    for k in os.environ), "unrecorded flags")
    def state():
        require(not command(HERE,"git","status","--porcelain","-uall"),"clean validation source required")
        return header(command(HERE,"git","rev-parse","HEAD"))
    doc=state()
    out.mkdir(exist_ok=False)
    doc.update(host=dict(os=platform.platform(),cpu=platform.processor(),python=platform.python_version(),
                         rustc=command(root,"rustc","-vV"),cargo=command(root,"cargo","-V")))
    (out/"plan.json").write_text(encode(doc))
    doc["builds"]={arm:compile_arm(root,out,arm) for arm in REVS}
    (out/"builds.json").write_text(encode(doc["builds"]))
    doc["rows"]=[]
    for i,(arm,mode) in enumerate(PLAN):
        path=out/(arm+".exe")
        digest=sha(path)
        require(digest==doc["builds"][arm]["image"],"changed image")
        result=subprocess.run([path,mode],cwd=out,capture_output=True,timeout=10)
        (out/f"trial-{i}.out").write_bytes(result.stdout)
        (out/f"trial-{i}.err").write_bytes(result.stderr)
        require(result.returncode==0 and not result.stderr and sha(path)==digest,"fixture failure")
        doc["rows"].append(dict(index=i,arm=arm,mode=mode,image=digest,exit=result.returncode,
                                observation=json.loads(result.stdout)))
    doc["finished"]=datetime.now(timezone.utc).isoformat()
    same(state(),header(doc["suite"]),"source changed")
    verify(doc,doc["suite"])
    path=out/"record.json"
    path.write_bytes((encode(doc)+"\n").encode())
    print(doc["suite"],sha(path),verify(doc,doc["suite"]))


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("core",type=Path)
    parser.add_argument("out",type=Path)
    args=parser.parse_args()
    capture(args.core.resolve(),args.out.resolve())
