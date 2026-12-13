"""Rebuild both supplemental peers, pin the complete resolved graph and compare binary bytes."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess

import provider_vectors as vectors

PEERS = Path(__file__).resolve().parents[1] / "peers"
PINS = {"aq-edhoc":"e4d21b1fea81df0858b4b24a2d62a4b666dbd2056903128ee530253c8f929fb9",
        "aq-oscore":"6960dfaf6087abf7ebb18ffd7da32ca7e1f2b707578e384ae250c2ff342ae4cc"}
EXTRA = {"aq-edhoc":"udp.go","aq-oscore":"main_test.go"}
ENV = dict(vectors.POLICY["env"], GOSUMDB="off")
TESTS = ["TestAuthenticationAndReplayDoNotWrite", "TestSecondProtectedRequestCarriesEcho"]


def require(ok, why):
    if not ok:
        raise ValueError(why)


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def check_graph(text, sums, peer):
    dependencies = []
    for line in text.splitlines():
        fields = line.split()
        if fields[:1] == ["dep"]:
            require(len(fields)==4, "dependency without checksum")
            dependencies.append(" ".join(fields[1:]))
        require(fields[:1] != ["=>"], "local replacement")
    wanted = [line for line in sums.splitlines() if "/go.mod " not in line]
    require(len(wanted)==len(set(wanted)) and len(wanted)==(5 if peer=="aq-edhoc" else 6)
            and sorted(dependencies)==sorted(wanted), "compiled dependencies differ from go.sum")
    return sorted(dependencies)


def results(text):
    seen = []
    for line in text.splitlines():
        row = json.loads(line)
        action = row["Action"]
        if action in ("fail", "skip"):
            raise ValueError("Go adapter test failed or skipped")
        if action == "pass":
            seen.append(row.get("Test"))
    require(seen==[*TESTS,None], "missing tests or package exit")
    return seen[:-1]


def verify_receipt(info, name):
    directory = PEERS/name
    sources = {f:sha256((directory/f).read_bytes().replace(b"\r\n",b"\n")).hexdigest()
               for f in ("main.go",EXTRA[name],"go.mod","go.sum")}
    modules = check_graph(info["metadata"],(directory/"go.sum").read_text(),name)
    flags = ["-mod=readonly","-trimpath","-buildvcs=false"]
    jobs = [["version"],["mod","verify"],["build",*flags,"-ldflags=-s","-o",name+".exe","."],
            ["version","-m",name+".exe"]]
    if name=="aq-oscore":
        jobs.append(["test",*flags,"-count=1","-json","."])
    expected = dict(name=name, executable=PINS[name], environment=ENV, go=vectors.GO_SHA256,
                    jobs=jobs+[["mod","verify"]], sources=sources, modules=modules,
                    metadata=info["metadata"], tests=TESTS if name=="aq-oscore" else [])
    require(info==expected, "Go receipt does not describe the installed adapter")


def build(stage, driver):
    require(digest(driver)==vectors.GO_SHA256, "wrong Go 1.26.9 driver")
    env = {k:v for k,v in os.environ.items() if not k.upper().startswith("GO") or
           k.upper() in ("GOCACHE","GOMODCACHE","GOPATH")}
    env.update(ENV)
    stage.mkdir()
    for name, pin in PINS.items():
        target = stage/name
        target.mkdir()
        files = ["main.go",EXTRA[name],"go.mod","go.sum"]
        inputs = {f:(PEERS/name/f).read_bytes() for f in files}
        for f,data in inputs.items():
            (target/f).write_bytes(data)
        history = []

        def run(*args):
            p = subprocess.run([str(driver), *args], cwd=target, env=env, timeout=120,
                               stdin=subprocess.DEVNULL, capture_output=True)
            require(p.returncode==0 and not p.stderr, "failed go "+" ".join(args))
            history.append(list(args))
            return p.stdout.decode("utf8").replace("\r\n","\n").strip()

        require(run("version")==vectors.POLICY["toolchain"], "Go version")
        require(run("mod","verify")=="all modules verified", "module cache")
        exe = name+".exe"
        flags = ["-mod=readonly","-trimpath","-buildvcs=false"]
        run("build",*flags,"-ldflags=-s","-o",exe,".")
        require(digest(target/exe)==pin,"different executable")
        info = run("version","-m",exe)
        modules = check_graph(info,inputs["go.sum"].decode(),name)
        tested = results(run("test",*flags,"-count=1","-json",".")) if name=="aq-oscore" else []
        require(run("mod","verify")=="all modules verified" and digest(driver)==vectors.GO_SHA256
                and digest(target/exe)==pin and all(data==(target/f).read_bytes()==(PEERS/name/f).read_bytes()
                                                     for f,data in inputs.items()), "changed inputs")
        receipt = dict(name=name, executable=pin, environment=ENV, go=vectors.GO_SHA256, jobs=history,
                       sources={f:sha256(data).hexdigest() for f,data in inputs.items()},
                       modules=modules, metadata=info, tests=tested)
        verify_receipt(receipt,name)
        with (target/"rebuild.json").open("x", encoding="utf8", newline="\n") as stream:
            json.dump(receipt,stream,sort_keys=True,indent=2)
            stream.write("\n")
        print(name, pin, digest(target/"rebuild.json"), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage",type=Path)
    parser.add_argument("--go",required=True,type=Path)
    args = parser.parse_args()
    build(args.stage.resolve(),args.go.resolve())
