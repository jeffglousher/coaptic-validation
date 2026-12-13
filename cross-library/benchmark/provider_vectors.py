"""Pinned provider unit tests. No native transport grade or key dump."""
import argparse
from collections import Counter
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess

import benchmark as b
import observe_peer
from replay import require

MOD = """module validation-vectors

go 1.26.0

require (
    github.com/aquilliam/edhoc v1.0.2
    github.com/aquilliam/oscore v1.0.2
    github.com/pion/dtls/v4 v4.0.2
    golang.org/x/crypto v0.59.0
    golang.org/x/sys v0.50.0
)
"""
SUM = """github.com/aquilliam/edhoc v1.0.2 h1:qOaHaItU8ocs8SMgc2tcJQjmtALvriW3LZ477vsYTxc=
github.com/aquilliam/edhoc v1.0.2/go.mod h1:DYAPWHf56cxxoUPBTUyQD87Ij7C7lJA/G/02rofxikg=
github.com/aquilliam/oscore v1.0.2 h1:YHII6b2qzn31XDxL/Tl0RZUKkswSsG8RchRbjikKpXA=
github.com/aquilliam/oscore v1.0.2/go.mod h1:5/zobA4UJsWpDrUR6la3Ucvfp3gEahsaHp7LMKUHnog=
github.com/pion/dtls/v4 v4.0.2 h1:BOUlZEl/AOvKMQlnC0VWvh8LHQznTs0ziBfwLaywOxU=
github.com/pion/dtls/v4 v4.0.2/go.mod h1:2fJZQvjuB/GlMwrtZQiSdJpWhhsxA5w8urFV00aum9E=
golang.org/x/crypto v0.59.0 h1:xS2jhqYbzNrpvkWP2YTDf4TJwBy3ykR03i8vFDxEc7c=
golang.org/x/crypto v0.59.0/go.mod h1:veDyUwATGs3c+vN3VfTbzViMGXeTBk3WyhBOkn+F/4U=
golang.org/x/sys v0.50.0 h1:dkKZEFTEKaLr1sjhs0WiKqoi8Jj5nHbS3Njmx1UoMJs=
golang.org/x/sys v0.50.0/go.mod h1:hNLxWAXmnKAxqDtdwIYC4bM9oQPEecfsnNMuSxOs3og=
"""
VERSIONS={"oscore":"275616a07cf56485de99268ec1a2614a3267b65f",
          "edhoc":"18d559f35101492d3a2149c0e5e540610aff5caf"}
EXPECTED={
    "oscore":{"TestKeyDerivationVectors":{f"C.{context}.{role}":f"8613#appendix-C.{context}.{role}"
              for context in range(1,4) for role in (1,2)},
              "TestRequestVectors":{f"C.{i}":f"8613#appendix-C.{i}" for i in (4,5,6)},
              "TestResponseVectors":{f"C.{i}":f"8613#appendix-C.{i}" for i in (7,8)}},
    "edhoc":{"TestTrace1":{"":"9529#section-2"},"TestTrace2":{"":"9529#section-3"}}}
GO_SHA256 = "5b25a4a434c7bbba11112a94c3fa9c1502c0f377bd971705ee8e07b8e3c12620"
POLICY=dict(schema="go-security-vectors/1",
    rfc={pkg:[ref for tests in groups.values() for ref in tests.values()] for pkg,groups in EXPECTED.items()},
    version="v1.0.2",commits=VERSIONS,
    requirement="Exact reproduction of published OSCORE and EDHOC examples through upstream tests.",
    procedure="Check pinned module sums before and after each uncached Go test run. Require exactly "
              "one run and terminal result for every named test, subtest, parent and package.",
    limits="Provider tests. No plgd or UDP claim. Key comparisons use test-side HKDF on checked "
           "info. The common IV, nonce, request and response paths also exercise production code. "
           "C.7/C.8 set the private freshness flag. EDHOC injects trace keys and the responder "
           "receives the published unsupported-suite first attempt. No first-attempt initiator "
           "comparison. No direct observation of cleared keys. No credentials or raw failure text kept.",
    toolchain="go version go1.26.9 windows/amd64",env=dict(GOTOOLCHAIN="local",GOWORK="off",
             GOOS="windows",GOARCH="amd64",GOAMD64="v1",GOFLAGS="",GOMAXPROCS="2",GOENV="off",CGO_ENABLED="0",GOPROXY="off"),
    module=MOD,checksums=SUM)


def command(package):
    names="|".join(EXPECTED[package])
    return ["test","-mod=readonly","-count=1","-json","-p=1","-run","^("+names+")$",
            "github.com/aquilliam/"+package]


def commitment(events):
    return sha256(json.dumps(events,separators=(",",":"),allow_nan=False).encode()).hexdigest()


def replay(package,job):
    require(set(job)=={"args","events","exit","events_sha256"} and job["args"]==command(package)
            and type(job["exit"]) is int and job["exit"] in (0,1)
            and job["events_sha256"]==commitment(job["events"]),"unexpected test command")
    tests=EXPECTED[package]
    cases={k+("/"+sub if sub else ""):ref for k,d in tests.items() for sub,ref in d.items()}
    required=set(cases)|set(tests)|{""}
    opened,closed,stack,durations=set(),{},[],{}
    for event in job["events"]:
        require(type(event) is list and len(event)==3,"bad event")
        action,name,elapsed=event
        require(name in required and name not in closed,"unknown or repeated test")
        parent=name.partition("/")[0] if "/" in name else ""
        require(not name or (parent in opened and parent not in closed),"orphan test")
        if action==("run" if name else "start"):
            require(name not in opened and elapsed is None,"duplicate start")
            require(stack==([] if not name else (["",parent] if parent else [""])), "parallel case")
            stack.append(name)
            opened.add(name)
        else:
            require(action in ("pass","fail") and name in opened
                    and type(elapsed) in (float,int) and 0<=elapsed<=120,"skip, timeout or unmatched result")
            children=[x for x in required if x and (x.startswith(name+"/") if name else "/" not in x)]
            require(all(x in closed for x in children) and
                    (not children or (action=="pass")==all(closed[x]=="pass" for x in children)), "bad parent result")
            require(stack and stack.pop()==name, "out-of-order end")
            # Go rounds test reports to 0.01 seconds. Allow one quantum per
            # child and parent, but no elapsed time fabricated outside them.
            require(sum(durations[x] for x in children)<=elapsed+0.01*(len(children)+1),
                    "child time exceeds parent")
            durations[name]=elapsed
            closed[name]=action
    require(set(closed)==required and (job["exit"]==0)==(closed[""]=="pass"),"incomplete suite")
    return [dict(id=package+"/"+name,rfc=ref,status=closed[name].upper()) for name,ref in cases.items()]


def verify(doc,suite):
    require(set(doc)=={"suite","runner","go","policy","diagnostic","jobs","finished","cases"}
            and doc["suite"]==suite and re.fullmatch("[0-9a-f]{40}",suite)
            and doc["policy"]==POLICY and doc["diagnostic"] is False
            and doc["runner"]==observe_peer.digest(Path(__file__))
            and doc["go"]==GO_SHA256 and set(doc["jobs"])==set(EXPECTED)
            and datetime.fromisoformat(doc["finished"]).tzinfo==timezone.utc,"different profile")
    rows=[case for pkg in EXPECTED for case in replay(pkg,doc["jobs"][pkg])]
    require(rows==doc["cases"],"changed result")
    return rows


def capture(stage,go,pilot):
    suite=b.git(b.SUITE,"rev-parse","HEAD")
    require(suite and (pilot or b.git(b.SUITE,"status","--porcelain")==""),"dirty suite")
    stage.mkdir(exist_ok=False)
    (stage/"go.mod").write_bytes(MOD.encode())
    (stage/"go.sum").write_bytes(SUM.encode())
    env={k:v for k,v in os.environ.items() if not k.upper().startswith("GO") or
         k.upper() in ("GOCACHE","GOMODCACHE","GOPATH")}
    env.update(POLICY["env"])
    require(b.digest(go)==GO_SHA256,"different compiler driver")
    def run(*args):
        return subprocess.run([str(go),*args],cwd=stage,env=env,capture_output=True,timeout=120)
    def check():
        require(run("version").stdout.decode().strip()==POLICY["toolchain"],"wrong Go")
        for line in SUM.splitlines():
            module,version,checksum=line.split()
            if version.endswith("/go.mod"):
                continue
            info=run("list","-mod=readonly","-m","-json",module)
            require(info.returncode==0,"missing module")
            resolved=json.loads(info.stdout)
            require(resolved.get("Path")==module and resolved.get("Version")==version
                    and "Replace" not in resolved and resolved.get("Sum")==checksum,"different dependency")
        verified=run("mod","verify")
        require(verified.returncode==0 and verified.stdout.strip()==b"all modules verified"
                and (stage/"go.mod").read_bytes()==MOD.encode() and
                (stage/"go.sum").read_bytes()==SUM.encode(),"wrong modules")
    check()
    doc=dict(suite=suite,runner=observe_peer.digest(Path(__file__)),go=b.digest(go),
             policy=POLICY,diagnostic=pilot,jobs={},cases=[])
    for name in EXPECTED:
        args=command(name)
        proc=run(*args)
        data=dict(args=args,exit=proc.returncode,events=[])
        if proc.stderr:
            raise ValueError("unexpected Go stderr digest "+sha256(proc.stderr).hexdigest())
        for line in proc.stdout.splitlines():
            obj=json.loads(line)
            require(obj.get("Package")==args[-1],"unexpected package")
            require("(cached)" not in obj.get("Output",""),"unexpected cached result")
            if obj["Action"]!="output":
                data["events"].append([obj["Action"],obj.get("Test",""),obj.get("Elapsed")])
        data["events_sha256"]=commitment(data["events"])
        doc["jobs"][name]=data
        doc["cases"].extend(replay(name,data))
        check()
    require(doc["go"]==b.digest(go) and doc["runner"]==observe_peer.digest(Path(__file__))
            and suite==b.git(b.SUITE,"rev-parse","HEAD") and
            (pilot or b.git(b.SUITE,"status","--porcelain")==""),"changed inputs")
    doc["finished"]=datetime.now(timezone.utc).isoformat()
    if not pilot:
        verify(doc,suite)
    path=stage/"providers-1.json"
    path.write_bytes((json.dumps(doc,indent=2)+"\n").encode())
    print(Counter(r["status"] for r in doc["cases"]),b.digest(path))


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage",type=Path)
    parser.add_argument("--go",type=Path,required=True)
    parser.add_argument("--diagnostic",action="store_true")
    args=parser.parse_args()
    capture(args.stage,args.go,args.diagnostic)
