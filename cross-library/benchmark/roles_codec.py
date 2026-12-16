"""Decode each token-campaign datagram offline with the precise linked coap-lite rlib."""
import argparse
from collections import Counter
from hashlib import sha256
import os
from pathlib import Path
import re
import shutil
import subprocess

from fresh_sources import clean, digest, read, save
from replay import require
import roles_token_evidence as ev
from roles_token_evidence import pairs, runtime
import wire

src = runtime.rs.src
BUILD = runtime.rs.pins
PROBE = Path(__file__).with_name("token_decode.rs")
INPUT = "token-codec-1"
FIRST = "ddd9ebad07eb2e78d579e2c86c1a606ac305f732"
FIRST_PIN = "05e53ce2d6d0303e18b144e6856e25ca6baa90f59f2c4a00f744e78b5f7324a3"
FIRST_DRIVER = "b6ccba6b50fdf0ec50d294c8acf85b88d20228d82a7a385eebef9dd7d43ebe56"
FLAGS = ["--edition=2021","--target",src.TARGET,"-Copt-level=3","-Cdebuginfo=0","--crate-name","token_decode"]
POLICY = dict(id=INPUT,source=ev.DIRECTIONS,tool=ev.CLIENT_BUILD,
              census="Every client or native server datagram once per occurrence. Include the injected replies "
              "and wrong suffixes. Do not double count the forwarded copies. Preserve all retries separately.",
              expected="Recover the code, message ID, token and body of each valid input. Record native errors, "
              "rejections of extended lengths, malformed stimuli and any changed fields separately.",
              limits="Direct codec observation only. No peer, timing, retransmission, every-option or causal claim.",
              flags=FLAGS,max_input=262144,max_rows=1024,budget=12*1024**2)


def oracle(raw):
    try:
        token,tail = pairs.srv.token(raw)
        wire.check(raw[1]!=0 or len(raw)==4,"nonempty Empty message")
        if raw[0]>>4==4 and raw[1]==1 and tail==b"\x50":
            body = b""  # The original GET reader excludes this critical discovery option.
        else:
            body = wire.decode(bytes([raw[0]&240])+raw[1:4]+tail).body
        return dict(length=len(token),value=f"OK {raw[1]} {raw[2:4].hex()} {token.hex()} {body.hex()}")
    except wire.Mismatch:
        return dict(length=None,value=None)


def corpus(data):
    for i,row in enumerate(data["rows"]):
        require(not row["window"]["extra"],"unaccounted traffic")
        for j,e in enumerate(row["events"]):
            fields = ["packet"]
            if row["profile"]=="fixture":
                fields.extend(k for k in ("wrong","sent") if e[k] is not None)
            for field in fields:
                packet = e[field]
                yield dict(slot=i,event=j,field=field,source=e["side"] if field=="packet" else "fixture",
                           client=row["client"],server=row["server"],raw=packet,expected=oracle(bytes.fromhex(packet)))


def wire_input(rows):
    text = "".join(r["raw"]+"\n" for r in rows).encode("ascii")
    require(0<len(text)<POLICY["max_input"] and len(rows)<=POLICY["max_rows"] and
            all(8<=len(r["raw"])<=2048 and bytes.fromhex(r["raw"]).hex()==r["raw"] for r in rows),"codec budget")
    return text


def interpret(rows,output):
    lines = output.decode("ascii").splitlines()
    require(len(lines)==len(rows),"wrong decoder output count")
    results = []
    for i,(r,line) in enumerate(zip(rows,lines,strict=True)):
        prefix = f'{i} {r["raw"]} '
        require(line.startswith(prefix),"missing, reordered or changed codec input")
        actual = line[len(prefix):]
        error = bool(re.fullmatch(r"ERR [A-Za-z0-9_]+",actual))
        require(error or re.fullmatch(r"OK [0-9]{1,3} [0-9a-f]{4} (?:[0-9a-f]{2})* (?:[0-9a-f]{2})*",actual),
                "unrecognized codec output")
        if r["expected"]["value"] is None:
            observation = "malformed rejected" if error else "malformed accepted"
        elif error:
            observation = "valid rejected"
        elif r["expected"]["value"]==actual:
            observation = "fields match"
        else:
            observation = "fields differ"
        results.append(dict(actual=actual,observation=observation))
    return results


def inputs(stage,roles,more,previous,revision=None):
    plan,_,_,prior = runtime.inputs(stage,roles,ev.BUILD,more,ev.CLIENT_BUILD,previous,ev.OBSERVER)
    controls = runtime.verify(more/"pairs-1",plan,ev.DIRECTIONS,prior)
    proof = ev.rs_length_audit.reviewed(stage,more/"matched",ev.CLIENT_BUILD)
    rows = list(corpus(controls))
    rev = revision or src.run(src.SUITE,"git","rev-parse","HEAD")
    require(re.fullmatch("[0-9a-f]{40}",rev),"observer revision")
    return dict(policy=POLICY,observer=rev,crate=proof["records"]["coap_lite"],compiler=proof["rustc"],
                file=proof["dependencies"]["coap_lite"]["artifact"],probe=BUILD.code_hash(PROBE),
                driver=FIRST_DRIVER if revision==FIRST else BUILD.code_hash(Path(__file__)),reader=BUILD.code_hash(Path(wire.__file__)),
                input=sha256(wire_input(rows)).hexdigest(),rows=rows)


def invoke(exe,rows):
    result = subprocess.run([str(exe)],input=wire_input(rows),capture_output=True,check=True,timeout=10)
    require(not result.stderr,"unexpected decoder diagnostics")
    return result.stdout


def verify(out,plan,pin):
    if plan["observer"]==FIRST:
        require(pin==FIRST_PIN,"wrong original decoder receipt")
    require(digest(out/"record.json")==pin and read(out/"plan.json")==plan,"wrong codec input")
    record = read(out/"record.json")
    names = {"plan.json","record.json","token_decode.rs","token_decode.exe","samples.txt","observed.txt"}
    if record["symbols"] is not None:
        require(digest(out/"token_decode.pdb")==record["symbols"],"unexpected symbols")
        names.add("token_decode.pdb")
    require({p.name for p in out.iterdir()}==names and sum(p.stat().st_size for p in out.iterdir())
            <=POLICY["budget"],"unexpected decoder output")
    require(record["plan"]==digest(out/"plan.json") and record["image"]==digest(out/"token_decode.exe")
            and BUILD.code_hash(out/"token_decode.rs")==plan["probe"] and digest(out/"samples.txt")==plan["input"]
            and digest(out/"observed.txt")==record["log"],"wrong decoder identity")
    output = (out/"observed.txt").read_bytes()
    require(interpret(plan["rows"],output)==record["results"],"wrong codec observations")
    summary = Counter(("invalid" if r["expected"]["length"] is None else
                       "ordinary" if r["expected"]["length"]<=8 else "extended",s["observation"])
                      for r,s in zip(plan["rows"],record["results"],strict=True))
    print(len(plan["rows"]),len(set(r["raw"] for r in plan["rows"])),dict(summary))
    return record


def leased(paths,out,plan):
    lane = Path(os.environ["CARGO_TARGET_DIR"]).resolve(strict=True)
    require(not out.exists() and not out.is_relative_to(lane) and not out.is_relative_to(src.SUITE),"private output")
    clean(src.SUITE,plan["observer"])
    deps = lane/src.TARGET/"release/deps"
    lib = deps/plan["file"]
    require(lib.parent==deps and digest(lib)==plan["crate"]["sha256"]
            and src.run(src.SUITE,"rustc","-vV")==plan["compiler"],"wrong retained codec artifact or rustc")
    out.mkdir()
    save(out/"plan.json",plan)
    shutil.copyfile(PROBE,out/"token_decode.rs")
    (out/"samples.txt").write_bytes(wire_input(plan["rows"]))
    cmd = ["rustc",*FLAGS,"--extern","coap_lite="+str(lib),"-L","dependency="+str(deps),
           "token_decode.rs","-o","token_decode.exe"]
    process = subprocess.run(cmd,cwd=out,capture_output=True,timeout=90)
    require(process.returncode==0 and not process.stderr and not process.stdout,
            "probe compilation failed "+process.stderr.decode("utf8","replace")[:300])
    image = digest(out/"token_decode.exe")
    observed = invoke(out/"token_decode.exe",plan["rows"])
    (out/"observed.txt").write_bytes(observed)
    result = interpret(plan["rows"],observed)
    require(digest(lib)==plan["crate"]["sha256"] and inputs(*paths)==plan,"changed crate, harness or input")
    clean(src.SUITE,plan["observer"])
    save(out/"record.json",dict(plan=digest(out/"plan.json"),image=image,log=digest(out/"observed.txt"),results=result,
                                symbols=digest(out/"token_decode.pdb") if (out/"token_decode.pdb").exists() else None))
    pin = digest(out/"record.json")
    print("Retain separately",pin)
    verify(out,plan,pin)


if __name__=="__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for key in ("stage","roles","more","previous","out"):
        cli.add_argument(key,type=Path)
    mode = cli.add_mutually_exclusive_group(required=True)
    mode.add_argument("--leased",action="store_true")
    mode.add_argument("--verify")
    mode.add_argument("--preflight",action="store_true")
    args = cli.parse_args()
    paths = tuple(p.resolve() for p in (args.stage,args.roles,args.more,args.previous))
    out = args.out.resolve()
    plan = inputs(*paths,read(out/"plan.json")["observer"] if args.verify else None)
    if args.preflight:
        print(len(plan["rows"]),plan["file"],plan["crate"]["sha256"])
    elif args.verify:
        verify(out,plan,args.verify)
    else:
        leased(paths,out,plan)
