"""Bind each new conditional attempt to the offline build and independently decoded PCAPs."""
from hashlib import sha256
import json
from pathlib import Path
import re

import conditional_capture as capture
import conditional_wire as wire
from replay import require

BEFORE = "Conditional original"
FIX = "Conditional adapter fix"
CHECK = "Conditional grader recheck"
CLOCK = "Conditional timing recheck"
FOLDERS = {BEFORE:"conditional-2",FIX:"conditional-3",CHECK:"conditional-4",CLOCK:"conditional-5"}
LINKS = {CLOCK:"e6dd139ae273ac933395def33d1d90da2f94d7e2e53c49e2a7a3dd9ab66fbdea",
         BEFORE:"5de9b4010ae3cce9d17002571e0d737961852602469aeb4d552b9f9a651d2d75",
         FIX:"32fe4c473b0b2302074d5c11ebcf48ff9af720b6e5d4709e9c95d9abb50f0fc9",
         CHECK:"8a96167650c8eb100ce6965a51f0b3e9ef379e3de143e86a6adda5569dc67eb4"}
REVS = {CLOCK:"045541a2a3b797b082e858b25e675f6891598bb0",
        BEFORE:"1c79caf0776cb0d11ea2abbd3b30a89a7b7c8f71",
        FIX:"e9a541161c2d26b3fab6de568e363d48a793491b",
        CHECK:"4714bc819076701bd329a4ffd950c574e9f04b44"}
CLEAN = "191d0f8cb023ed69a24cb536a7ddcbac2a0c2028ada0844eb987f794ecea9150"
ORDER = [(c,client,server) for c in wire.WORK for client,server in
         [("coap-rs","coaptic"),("coaptic","coap-rs"),("coaptic","coaptic"),("coap-rs","coap-rs")]]


def receipts(folder):
    return {k:folder/path/"record.json" for k,path in FOLDERS.items()}


def fingerprint(value):
    return sha256(json.dumps(value,sort_keys=True,allow_nan=False,separators=(",",":")).encode()).hexdigest()


def coverage(rows):
    require([(r["case"],r["client"],r["server"]) for r in rows]==ORDER,"missing, repeated or reordered run")
    require(all(a["end"]<b["start"] for a,b in zip(rows,rows[1:])),"overlapping case windows")
    require(sorted(capture.name(key) for key in ORDER)==sorted(capture.name(key) for key in capture.CASES),
            "execution roster differs from inventory")
    require(len({r["pcap"] for r in rows})==len(rows),"repeated PCAP")


def result(log,rows,exit_code):
    coverage(rows)
    failed = [r for r in rows if r["status"]!="PASS"]
    require(log.count("running 1 test")==1 and log.count("test result:")==1 and
            f"test {capture.TEST} ... "+("FAILED" if failed else "ok") in log,"wrong test")
    expected = ["conditional checked TD_COAP_CORE_"+r["case"]+" "+r["client"]+" "+r["server"]
                for r in rows if r["status"]=="PASS"]
    require([line for line in log.splitlines() if line.startswith("conditional checked ")]==expected,
            "Rust and independent verdicts disagree")
    if failed:
        require(len(failed)==1 and failed[0]["case"]=="20" and exit_code==101 and
                f'TD_COAP_CORE_20 {failed[0]["client"]}→{failed[0]["server"]}: CORE20 negotiated representation' in log
                and "test result: FAILED. 0 passed; 1 failed;" in log,"unaccounted fixture failure")
    else:
        require(exit_code==0 and "test result: ok. 1 passed; 0 failed;" in log,"missing successful result")


def load_one(folder,label):
    path = folder/"record.json"
    require(capture.digest(path)==LINKS[label],"changed conditional receipt")
    data = json.loads(path.read_bytes())
    names = [capture.name(case) for case in capture.CASES]
    expected = {"cargo.log","test.log","plan.json","inputs.json"}|{"captures/"+name for name in names}
    require(data["files"]==capture.files(folder) and expected==set(data["files"]),"missing or changed conditional evidence")
    plan = data["plan"]
    inputs = data["inputs"]
    require(plan==json.loads((folder/"plan.json").read_bytes()) and plan["policy"]==capture.RULE and
            plan["schema"]=="coap4-conditionals/1" and plan["cases"]==names and
            plan["driver"]==capture.source_hash(capture.__file__) and plan["build"]==capture.command()
            and plan["args"]==["--test-threads=1","--show-output","--exact",capture.TEST],
            "wrong driver, original schedule or invocation")
    require(inputs==json.loads((folder/"inputs.json").read_bytes()) and
            inputs["core"]["commit"]==plan["core"]==capture.CORE and
            inputs["suite"]["commit"]==inputs["catalog"]["commit"]==plan["suite"]==REVS[label] and
            inputs["selected_lock_sha256"]==capture.prep.SELECTED and inputs["source_lock_sha256"]==capture.prep.SOURCE
            and inputs["catalog"]["inputs"]==list(capture.TD)
            and inputs["suite"]["inputs"]==list(capture.prep.SUITE_INPUTS),"wrong input snapshot")
    tree,_,units = capture.artifacts((folder/"cargo.log").read_bytes())
    require(tree.parent.parent.name==FOLDERS[label] and units==data["units"]
            and re.fullmatch("[a-f0-9]{64}",data["executable"]),"wrong runner")
    rows = [wire.decode((folder/"captures"/capture.name(k)).read_bytes(),data,k) for k in ORDER]
    result((folder/"test.log").read_text(encoding="utf8"),rows,data["exit"])
    # The historical manifest is an inventory in product order. The Rust
    # entry point runs mixed pairs first. Check that sequence against the
    # captures and logged outcomes instead of rewriting the pinned inputs.
    return dict(receipt=LINKS[label],rows=rows,execution=[capture.name(k) for k in ORDER],**{k:data[k] for k in
                ("plan","inputs","units","executable","start_ns","end_ns","exit","files")})


def check(data):
    require(fingerprint(data)==CLEAN and list(data)==list(FOLDERS),"changed conditional controls")
    wire.distinct_exchanges(r for run in data.values() for r in run["rows"])
    seen = set()
    previous = 0
    for label,run in data.items():
        coverage(run["rows"])
        require(run["inputs"]["core"]==data[BEFORE]["inputs"]["core"]
                and run["plan"]["suite"]==REVS[label] and run["start_ns"]>previous,"source or chronology")
        previous = run["end_ns"]
        for row in run["rows"]:
            require(row["pcap"] not in seen,"repeated evidence")
            seen.add(row["pcap"])


def assemble(folder):
    return {k:load_one(path.parent,k) for k,path in receipts(folder).items()}


def load(folder):
    data = assemble(folder)
    check(data)
    return data
