"""Bind supporting token diagnostics to the reviewed client trials without regrading them."""
from collections import Counter
from hashlib import sha256
import re

from replay import require
import roles_adapter_run as arms
import roles_codec as codec
import roles_reset as reset
import roles_token_evidence as ev

CLIENT_SOURCE = "1f3e7464a0fd024bb4fc01610e84d9ed3809339b"
BUILD = "c94c32dfa50de855340effb07f58672520d43367c63728bc8a99d0b39a95c66b"
RECHECK = "0a61b2aeb4fe779b83429fea04428210895442c4fc0f2778ec29905485a75b9c"
REVISION = "592187aa2c9b58eebb94d045558d7d8ab2bb2cb4"
CLEAN = "fab3d47e4d7073fb4c7cb28a7b710d749548cf7bf1f2a417db8dba7ada6d2708"
CLIENT = "Reset diagnostic"
REPEAT = "Adapter recheck"
DECODE = "Standalone decoder"
BINARIES = "Adapter pair"
LINKS = {CLIENT:reset.FIRST_PIN,DECODE:codec.FIRST_PIN,BINARIES:BUILD,REPEAT:RECHECK}


def category(row,streams):
    """Render only these bounded observations. Keep paths and raw error text private."""
    stdout,stderr = streams
    text = stderr.decode("utf8","replace").replace("\r\n","\n")
    who = row["client"]
    if who=="coaptic" and row["exit"]==101 and "GET result: Reset\n" in text and not stdout:
        return "Reset error at API boundary. Original adapter panicked"
    if who=="coaptic" and row["exit"]==4 and stdout.replace(b"\r\n",b"\n")==b"ERROR Reset\n" and not stderr:
        return "Revised adapter reported the Reset error"
    if who=="libcoap":
        hits = re.findall(r"got RST for mid=0x([0-9a-fA-F]+)",text)
        mids = [int(e["rx"][4:8],16) for e in row["events"] if e["rx"] and e["rx"].startswith("7000")]
        if mids and [int(h,16) for h in hits]==mids and row["killed"]:
            return "Matching Reset logged. Observer stopped the client at five seconds before its ten-second limit"
    if who=="go-coap" and text.strip()=="context deadline exceeded":
        return "Client deadline error"
    if who=="aiocoap" and text.strip().endswith("aiocoap.error.MessageError: Network error: MessageError"):
        return "Client reported a network error"
    if who=="coap-rs" and stdout.strip()==b"TIMEOUT":
        return ("Identical GET repeated after the first Reset write. Client timed out" if row["result"]["resets"]==2
                else "Malformed GET withheld. No Reset sent. Client timed out")
    return "Unclassified diagnostic"


def redact(standalone,reset_data,rechecks,root):
    for key,data in (("reset",reset_data),("paired",rechecks)):
        for i,row in enumerate(data["rows"]):
            ev.aliases([row["window"]])
            if key=="reset":
                streams = reset.files(root/"reset-1",f"reset-{i:02}")
            elif row["server"]==arms.RESET:
                streams = reset.files(root/"recheck-1",f"arm-{i:02}")
            else:
                continue
            row["explanation"] = category(row,streams)
    return dict(codec=standalone,reset=reset_data,paired=rechecks)


def assemble(stage,roles,more,previous):
    paths = stage,roles,more,previous
    decode = codec.inputs(*paths,codec.FIRST)
    result = codec.verify(more/"codec-1",decode,codec.FIRST_PIN)
    settings,_,prior = reset.inputs(*paths,reset.FIRST)
    first = reset.verify(more/"reset-1",settings,reset.FIRST_PIN,prior)
    plan,_,_,controls = arms.inputs(*paths,BUILD,REVISION)
    second = arms.verify(more/"recheck-1",plan,RECHECK,controls)
    return redact(dict(plan=decode,record=result),first,second,more)


def load(stage,roles,more,previous,extension):
    data = assemble(stage,roles,more,previous)
    check(data,extension)
    return data


def check(data,extension):
    require(ev.fingerprint(data)==CLEAN,"changed supporting token evidence")
    plan,record = data["codec"]["plan"],data["codec"]["record"]
    original = extension["directions"]
    require(original["plan"]["client_source"]==CLIENT_SOURCE and plan["rows"]==list(codec.corpus(original)) and plan["policy"]==codec.POLICY
            and plan["crate"]==extension["build"]["records"]["coap_lite"]
            and sha256(codec.wire_input(plan["rows"])).hexdigest()==plan["input"]
            and ev.fingerprint(plan)==record["plan"] and ev.fingerprint(record)==codec.FIRST_PIN,
            "codec input substitution")
    for part in ("reset","paired"):
        group = data[part]
        settings = group["plan"]
        if part=="reset":
            require(settings["observer"]==reset.FIRST and settings["policy"]==reset.POLICY
                    and settings["images"]==original["plan"]["client"] and
                    [(r["client"],r["length"]) for r in group["rows"]]==reset.SLOTS,"changed Reset roster")
            for row in group["rows"]:
                require(row["controls"]==reset.reference(original,row["client"],row["length"]),"wrong baseline")
        else:
            require(settings["observer"]==REVISION and settings["policy"]==arms.POLICY and
                    settings["build"]==BUILD and settings["inputs"]["library"]==arms.build.LIB and
                    settings["inputs"]["macro_digest"]==arms.build.MACRO,"wrong matched build")
            for slot,row in zip(arms.SCHEDULE,group["rows"],strict=True):
                expected = arms.identity(settings,slot)
                require({k:row[k] for k in expected}==expected,"mismatched arm")
                if row["server"]!=arms.RESET:
                    require(arms.answer(row)==row["result"],"wrong completion after adapter change")
    require(all(r["explanation"]!="Unclassified diagnostic" for r in data["reset"]["rows"]),"unclassified observation")


def codec_rows(data):
    bundle = data["codec"]
    plan,record = bundle["plan"],bundle["record"]
    for i,(sample,result) in enumerate(zip(plan["rows"],record["results"],strict=True)):
        yield dict(index=i,origin_slot=sample["slot"],event=sample["event"],field=sample["field"],
                   scheduled_client=sample["client"],scheduled_server=sample["server"],emitter_role=sample["source"],
                   raw=sample["raw"],token_length=sample["expected"]["length"],expected=sample["expected"]["value"],
                   actual=result["actual"],observation=result["observation"],oracle="roles_codec.oracle",
                   library=plan["crate"]["package"],rlib=plan["crate"]["sha256"],image=record["image"],
                   collector=plan["observer"],source=plan["probe"],scope=plan["policy"]["limits"],
                   pointer=f'#/extensions/directions/rows/{sample["slot"]}/events/{sample["event"]}/{sample["field"]}')


def routes(data,original):
    """Describe relay writes separately from any assertion of reception."""
    for row in codec_rows(data):
        trial = original["rows"][row["origin_slot"]]
        e = trial["events"][row["event"]]
        client,server = row["scheduled_client"],row["scheduled_server"]
        side = row["emitter_role"]
        fixture = trial["profile"]=="fixture"
        require((client,server)==(trial["client"],trial["server"]) and e[row["field"]]==row["raw"],
                "decoder origin mismatch")
        if side=="client":
            target = server
            if fixture:
                action = "fixture received" if e["sent"] else "fixture received, no reply"
            else:
                action = "relay wrote to server" if e["sent"] else "relay withheld"
        else:
            require(side==("fixture" if fixture else "server"),"unexpected response source")
            target = client
            action = "fixture wrote to client" if fixture else "relay wrote to client"
        yield dict(row,profile=trial["profile"],intended_destination=target,action=action)


def classes(data):
    result = {}
    for r in codec_rows(data):
        n = r["token_length"]
        name = "Malformed" if n is None else "Ordinary" if n<=8 else "Extended"
        row = result.setdefault(name,dict(count=0,unique=set(),results=Counter()))
        row["count"]+=1
        row["unique"].add(r["raw"])
        row["results"][r["observation"]]+=1
    return result
