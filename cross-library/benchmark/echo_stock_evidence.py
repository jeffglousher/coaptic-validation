"""Reconcile the clean stock repeat without importing or running code from its archive."""
import echo_diagnosis as original
import echo_reader as reader
import echo_stock as stock
import fresh_sources as src
from replay import require

LABEL = "Echo stock rebuild"
SUITE = "dcf101620097be61838528f736c7721103a0a93c"
RECORD = "0bc976e21edf516cf3f72504c2aafcfb8bffa1bbc9f96c8ea6b0c532fa92c0f9"
PLAN = "7ed8b937ec19e4d4b2a16992380cdc7553022d20836dd6adf177cd352cf0b793"
CAPTURE = "5fe7076bc7c7e22d17583350cdaebeee5a2542aa6bd6b312cec51f73556afbad"
PORTABLE = "a28b7a8b0b14d707647813be65c3d6cb65f5e36c9b96bc22bb73b13c15a33eba"
LINKS = {LABEL+" record":RECORD, LABEL+" plan":PLAN, LABEL+" capture":CAPTURE}


def corroborate(data, fresh):
    # Use the same stock-only check for the original and both paired cohorts.
    # Already drawn but never issued values must also remain independent.
    draws = set()
    for raw in (data["raw"],data["modes"]["pilot"],data["modes"]["current"],fresh):
        for row in raw["rows"]:
            stock.modes.replay.seeds(row,draws)
            if row["actor"] == "libcoap":
                require(stock.matches_mode(row.get("mode","default"),original.observed(row)),
                        "libcoap mode label inconsistent with captured option pattern")
    prior = data["modes"]["pilot"]["plan"]["build"]
    build = fresh["plan"]["build"]
    require(build["image"] != prior["exe"] and build["library"] != prior["inputs"]["library"]
            and build["source"] == prior["inputs"]["adapter"] == stock.SWITCHED,
            "unverified fresh binary or different client source")


def project(record, data):
    require(reader.digest(record) == PORTABLE,"changed path-sanitized stock record")
    plan = record["plan"]
    stock.verify_receipt(record)
    require(plan["suite"] == SUITE and plan["stock"] == src.LIBCOAP and plan["policy"] == stock.CONDITIONS
            and plan["files"] == stock.GIT_INPUTS and plan["schedule"] == stock.modes.schedule()
            and plan["target"] == stock.BUILD,"different stock experiment")
    corroborate(data,record)
    results = stock.analyze(record["rows"])
    require(reader.canonical(results) == reader.canonical(record["analysis"]) and
            results["summary"] == dict(disposition="FAILURE REPRODUCED",duplicate_slots=[14,31],
                                       controls=12,managed_single=8,default_returned=10,
                                       counts={"PASS":20,"PARTIAL":10,"FAIL":2}),"stock outcome mismatch")
    rows = [original.inspect(raw,r) for raw,r in zip(record["rows"],results["results"],strict=True)]
    prior = data["modes"]["rows"][32:]
    fields = ("case","slot","round","mode","actor","replies","requests","application",
              "status","retries","reused_token","late")
    for first,current in zip(prior,rows,strict=True):
        require(all(first[k] == current[k] for k in fields),"stock repeat differed from corrected run")
    return rows


def load(root,data):
    suite = root/"validation"
    folder = root/"new"
    for name in ("plan","capture","record"):
        require(src.digest(folder/(name+".json")) == LINKS[LABEL+" "+name],"changed stock "+name)
    raw = src.read(folder/"record.json")
    inputs = {key:raw[key] for key in ("plan","rows","finished")}
    require(reader.digest(inputs) == CAPTURE and reader.digest(raw["plan"]) == PLAN,
            "different stock collection and replay inputs")
    stock.verify_source(suite,SUITE)
    src.clean(folder/"stock",src.LIBCOAP)
    plan = raw["plan"]
    require(stock.artifacts(folder) == plan["build"] and
            plan["configure"] == stock.configure(folder)[:-2]+["-DSUITE="+suite.as_posix(),
                "-DLIBCOAP_SOURCE="+(folder/"stock").as_posix()], "different fresh build")
    directory = folder/"trials"
    require({p.name for p in directory.iterdir()} == {f"{i:03}.json" for i in range(32)},
            "different stock receipt roster")
    for i,row in enumerate(raw["rows"]):
        require((directory/f"{i:03}.json").read_bytes() == reader.canonical(row),"stock receipt changed")
    plan["configure"][-2:] = ["-DSUITE=<checkout>", "-DLIBCOAP_SOURCE=<stock>"]
    return dict(raw=raw,rows=project(raw,data))


def check(data):
    saved = data["stock"]
    require(reader.canonical(saved["rows"]) == reader.canonical(project(saved["raw"],data)),
            "changed stock repeat projection")
