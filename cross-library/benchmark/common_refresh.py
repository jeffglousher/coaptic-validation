"""Re-execute the original common cases against the exact five Block2 campaign images."""
from collections import Counter
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import sys
from time import perf_counter_ns

import blocks_current as current
from blocks_current import b, run, require
from release_inventory import STACKS

POLICY=dict(id="COMMON-UDP-392",scope="Same five images as blocks-current. IPv4 UDP loopback. "
            "New native processes per common case. No codec or repeat arm. Unprotected traffic. "
            "Only published C.1 derivation uses cryptographic inputs. No timing or qualification grade.",
            procedure="Verify all artifacts and versions twice. Require a fresh unpredictable client "
            "receipt control on each executable before proceeding. Run the original catalog once, in order. "
            "Keep every case, including unsupported and not reached. Never substitute older trials.",
            limits="The common adapter does not expose every feature in its library. The role under "
            "test is the client, server or directed pair. The independent relay stops at a wire violation. "
            "An aborted request does not establish server failure or a successful fault injection.",
            budget="One run of 370 scheduled cells. No retries beyond protocol behavior. "
            "At most 600 s excluding identity checks, 4 MiB for the complete receipt.")


def sources():
    return {p.name:run.observe_peer.digest(p) for p in [
        Path(__file__),*(b.HERE/name for name in ("cases.json","benchmark.py","wire.py",
                                                 "discovery.py","blocks_current.py","release_inventory.py"))]}


def images(stage,native):
    rust=stage/"blocks-dc685f9-1"
    binary=rust/"coaptic-udp.exe"
    commands={"coaptic":[binary],"repeat":[binary],"libcoap":[native/"common-libcoap.exe"],
              "go-coap":[stage/"plgd-392/common-coap.exe"],"coap-rs":[stage/"five-release/fixed-rs.exe"],
              "aiocoap":[Path(sys._base_executable),"-I","-B",b.PEERS/"aiocoap_peer.py"]}
    meta=current.identity(commands,run.load_archive(),rust/"build.json")
    commands.pop("repeat")
    require(tuple(commands)==STACKS,"changed role order")
    require({k:b.capture([*cmd,"version"]) for k,cmd in commands.items()}==meta["versions"],
            "different endpoint versions")
    return commands,meta


def collect(stage,native,target):
    require(not target.exists() and not target.with_suffix(".incomplete.json").exists(),"new path required")
    commands,meta=images(stage,native)
    inventory={}
    for k,command in commands.items():
        item=dict(id=k,command=command,adapter="READY",bundled_adapter=True,
                  executable_sha256=meta["hashes"][k])
        if k=="aiocoap":
            item["bundled_adapter_source_sha256"]=b.digest(command[-1])
        inventory[k]=item
    cases=b.load(b.HERE/"cases.json")["cases"]
    b.validate_catalog(cases)
    doc=dict(policy=POLICY,inputs=meta,sources=sources(),started=datetime.now(timezone.utc).isoformat(),
             controls={},results=[])
    start=perf_counter_ns()
    try:
        for key,item in inventory.items():
            control=item["receipt_control"]=doc["controls"][key]=b.receipt_control(item)
            require(control["status"]=="PASS","missing fresh receipt control "+key)
        previous=None
        for row in b.run_cases(cases,inventory):
            doc["results"].append(row)
            if previous!=row["case"]:
                previous=row["case"]
                print(previous,row["status"],flush=True)
            require(perf_counter_ns()-start<=600*10**9,"campaign time limit")
        doc.update(elapsed_ns=perf_counter_ns()-start,finished=datetime.now(timezone.utc).isoformat())
        require(len(doc["results"])==370 and images(stage,native)==(commands,meta)
                and sources()==doc["sources"],"inputs changed or incomplete run")
        encoded=(json.dumps(doc,ensure_ascii=True,separators=(",",":"),allow_nan=False)+"\n").encode()
        require(len(encoded)<=4*1024**2,"receipt budget")
    except Exception as exc:
        with target.with_suffix(".incomplete.json").open("x",encoding="utf8") as out:
            json.dump(dict(**doc,issue=type(exc).__name__),out)
        raise
    with target.open("xb") as out:
        out.write(encoded)
    print(sha256(encoded).hexdigest(),len(encoded),Counter(r["status"] for r in doc["results"]))


if __name__=="__main__":
    collect(*map(Path,sys.argv[1:]))
