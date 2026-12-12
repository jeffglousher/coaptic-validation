"""Re-run the volatile OSCORE state campaign on three independent CoAP stacks."""
from argparse import ArgumentParser
import asyncio
from datetime import datetime, timezone
from hashlib import sha256
from importlib.metadata import version
import json
from pathlib import Path
import platform
import subprocess
import sys

import benchmark as b
from audit_release import load_archive
from replay import require
sys.path.insert(0, str(b.SUITE.parent/"tools/interop"))
import aiocoap_client_state
import aiocoap_state
import check_aiocoap_client_state
import check_aiocoap_state
import process_audit
import run
import oscore_qblock1

POLICY = dict(case="S-OSCORE-INTEROP", rfc=["8613#section-7.4","8613#section-8.1",
              "8613#section-8.2","8613#section-8.3","8613#section-8.4"],
              requirement="Independent volatile pairwise OSCORE endpoints using public C.1 material.",
              applicability="Three OSCORE-enabled builds. UDP IPv4 loopback. No DTLS. Both directions.",
              procedure="Read, write alpha, attempt wrong-key overwrite, read, attempt plaintext "
                        "overwrite, read. Distinct fresh clients. One live server per direction. "
                        "Client sequence bases 0,100,200,300,400.",
              expected="Authenticated GET, 2.01 update, both attempted overwrites refused and "
                       "two authenticated readbacks of alpha. No substituted response body.",
              limits="One serial lifecycle per direction, application-managed Python server wrapper. "
                     "No persistence, exhaustion, setup cost or sustained throughput claim. "
                     "Trace verification shares aiocoap crypto on its directions.",
              oracle="process_audit.verify_state and check_aiocoap_state / check_aiocoap_client_state")
NATIVE = ("coaptic","libcoap")
CORE = "da69b4973f02807067f0b7eb7ea4aca2ad68c89e"
BUILD = "f5314ec3b9ac9aa43a30d04d57320c34fb3979da"
LOCK = "fd1fd2e52adbb36a9423fa40a0dea4c4cecbd71c43bd1e415933a1988dcc854b"


def sources():
    paths = [Path(m.__file__) for m in (aiocoap_client_state,aiocoap_state,check_aiocoap_client_state,
             check_aiocoap_state,process_audit,run,oscore_qblock1)]+[Path(__file__)]
    return {p.relative_to(b.SUITE.parent).as_posix():
            sha256(p.read_bytes().replace(b"\r\n",b"\n")).hexdigest() for p in paths}


def native(client, server):
    with run.Server(server, "oscore") as service:
        events = dict(server=service.ready, traces=[], results=[])
        for n,(method,path,body,code,_) in enumerate(process_audit.STEPS):
            if n == 4:
                with run.Proxy(service.number, "dtls-reconnect") as relay:
                    events["plaintext_refusal"] = run.request(client, "udp", relay.number,
                                                              path="methods",method="PUT",payload=b"poison")
                events["plaintext"] = relay.trace
            kwargs = dict(path=path,method="GET" if method==1 else "PUT",sequence=n*100)
            if body:
                kwargs["payload"] = body
            if code is None:
                kwargs.update(key="incorrect",timeout=1500)
            with run.Proxy(service.number, "dtls-reconnect") as relay:
                events["results"].append(run.request(client,"oscore",relay.number,**kwargs))
            events["traces"].append(relay.trace)
        require(service.proc.poll() is None, "OSCORE server exited")
        return events


def verify(data,base):
    hashes = data["hashes"]
    expected = sources()
    if data["suite"] == "1fbcbe5e6e9546517328fbd3a0ea1b76ba8da091":
        # Earlier source checked for a fixed-size C tag. Keep the acquisition
        # identities, then revalidate the sealed observations with the corrected oracle.
        expected.update({
            "cross-library/benchmark/check_aiocoap_state.py":
                "dbfdefb998c3cd6ef033664a5d8b3e69a27c50b59213268e1c623b03d25ccf68",
            "cross-library/benchmark/process_audit.py":
                "dbe4c148952d547c97a02cd2ef356933431c6b0306c65691ac0b4cf70818b03f",
            "cross-library/benchmark/protected_pairs.py":
                "1c7fe3596747b45e1fc1fb34c25bd6190a5aa427e4aac75b83aef5291d69f3c7",
        })
    require(data["policy"] == POLICY and data["sources"] == expected and data["core"] == CORE
            and data["build"] == BUILD and data["lock"] == LOCK and set(hashes) == set(NATIVE)
            and hashes["libcoap"] == base["candidate_process"]["capture"]["executables"]["libcoap"]["sha256"]
            and data["dependencies"]["aiocoap"] == "0.4.16", "unexpected protected inputs")
    expected = [f"{a}->{s}" for a in (*NATIVE,"aiocoap") for s in (*NATIVE,"aiocoap") if a != s]
    rows = data["rows"]
    require(set(rows) == set(expected), "wrong direction set")
    check_aiocoap_state.verify({k:rows[k+"->aiocoap"] for k in NATIVE}, hashes)
    check_aiocoap_client_state.verify({k:rows["aiocoap->"+k] for k in NATIVE}, hashes)
    signatures = set()
    for direction,row in rows.items():
        client,server = direction.split("->")
        signature = tuple(p["time_ns"] for trace in row["traces"] for p in trace)
        require(signature and signature not in signatures,"reused transcript")
        signatures.add(signature)
        if "aiocoap" not in (client,server):
            process_audit.verify_state(row,server,client)
            put,ack,reply = check_aiocoap_state.plaintext_exchange(row,client)
            require(int(ack.code)==129 and row["plaintext_refusal"]["payload_hex"] == ack.payload.hex(),
                    "wrong plaintext receipt")
    require(data["grades"] == dict.fromkeys(expected,"PASS"), "wrong verified status")


def collect(stage, base):
    prepared = stage/"scaled-replay/plug"
    exes = {"coaptic":stage/"upload-rust/protected/peer-coaptic.exe",
            "libcoap":b.SUITE/"target/interop-stock/Release/peer-libcoap.exe"}
    def identity():
        require(b.git(prepared,"rev-parse","HEAD") == BUILD and b.git(prepared/"coaptic","rev-parse","HEAD") == CORE
                and b.git(prepared/"coaptic","status","--porcelain") == "" and b.digest(prepared/"Cargo.lock") == LOCK,
                "different prepared inputs")
        suite = b.git(b.SUITE,"rev-parse","HEAD")
        files = sources()
        for name,digest in files.items():
            src = subprocess.check_output(["git","show",f"{suite}:{name}"],cwd=b.SUITE)
            require(sha256(src.replace(b"\r\n",b"\n")).hexdigest()==digest,"changed runner")
        return dict(core=CORE,build=BUILD,lock=LOCK,suite=suite,sources=files,
                    hashes={k:b.digest(v) for k,v in exes.items()})
    info = identity()
    require(info["hashes"]["libcoap"] == base["candidate_process"]["capture"]["executables"]["libcoap"]["sha256"],
            "changed C fixture")
    records = [json.loads(s) for s in (exes["coaptic"].parent/"build.log").read_text().splitlines() if s.startswith("{")]
    rust = {r["target"]["name"]:dict(fresh=r["fresh"],features=r["features"],profile=r["profile"])
            for r in records if r["reason"]=="compiler-artifact" and r["target"]["name"] in ("coaptic","peer-coaptic")}
    require(records[-1].get("success") is True and len(rust)==2 and all(not r["fresh"] for r in rust.values()),
            "missing Rust rebuild")
    data = dict(**info,policy=POLICY,rows={},python=sys.version,system=platform.platform(),rust=rust,
                flags="Rust 1.99.0 MSVC dev profile, codegen-units 14 on peer-coaptic and coaptic. "
                      "C stock peer as in candidate_process. See process_campaign.build.",
                dependencies={k:version(k) for k in ("aiocoap","cbor2","cryptography")})
    for k in NATIVE:
        other = NATIVE[1-NATIVE.index(k)]
        for name, execute in ((k+"->"+other, lambda: native(exes[k],exes[other])),
                (k+"->aiocoap",lambda: asyncio.run(aiocoap_state.measure(exes[k],info["hashes"][k]))),
                ("aiocoap->"+k,lambda: asyncio.run(aiocoap_client_state.measure(exes[k],info["hashes"][k])))):
            data["rows"][name] = execute()
            print(name, "collected",flush=True)
    require(info==identity(),"changed binaries")
    data["finished"]=datetime.now(timezone.utc).isoformat()
    return json.loads(json.dumps(data,allow_nan=False))


if __name__ == "__main__":
    parser=ArgumentParser(description=__doc__)
    parser.add_argument("record",type=Path)
    parser.add_argument("--capture",type=Path)
    args=parser.parse_args()
    base=load_archive()
    if args.capture:
        require(not args.record.exists(), "select new capture")
        data=collect(args.capture,base)
        # Preserve the full observation before attempting any grades, including a failed replay.
        with args.record.with_suffix(".observed.json").open("x",encoding="utf8",newline="\n") as raw:
            json.dump(data,raw,indent=2)
        data["grades"]=dict.fromkeys(data["rows"],"PASS")
        verify(data,base)
        with args.record.open("x",encoding="utf8",newline="\n") as out:
            json.dump(data,out,indent=2)
            out.write("\n")
    else:
        verify(json.loads(args.record.read_bytes()),base)
    print("Authenticated state checks passed for six directions.")
