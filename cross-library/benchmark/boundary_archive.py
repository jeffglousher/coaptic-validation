"""Reconcile earlier volatile state and token fixtures without exporting raw datagrams."""
from hashlib import sha256

import check_aiocoap_client_state
import check_aiocoap_state
import check_reverse
import check_tokens
import process_inventory
import profile_history
import protected_pairs
import release_progress
from historical_methods import ARCHIVES, C_SOURCE
from replay import require
from scope_gate import seal
from selector_history import C_FIXTURE

FILE="protected-1.json"
EARLY,REVERSE=ARCHIVES
SERVER="aiocoap_state"
CLIENT="aiocoap_client_state"
TOKEN="process_tokens"
POST="reverse_tokens"
PINS={
    SERVER:"4efcfde1c09ab53a1bad3c75e53a82879a862bc8df66beb087d2167a0edd0715",
    CLIENT:"8a760f6382242cb6eefb0d0c3484e77cf34a905715b444311e55166350dc0f08",
    TOKEN:"0b0dd46f2ce6725ee4c7cb88e48bbd4adbdce81c485528e58527c261b06e451d",
    POST:"1aafa1cdca801ef8257420580e13935a00e837c54d3c9f1290dddd26cd922f08",
    FILE:"3ecf0fd470db8aa64b8421a3c9d397cdd80228e44b568685ea0e683bc35f7179",
}
BUILD_PIN="dc3bfea9822e2a82a94331f2f9e4d59d185e3eaf39b516aa53c9a96a49cfa697"
NATIVE_PINS={EARLY:"3bd5090d0af2c4f9abdefd6ee2d1e87f951121375086e702495c58ab88024f33",
             REVERSE:"28791a02c163833e9aacbaad6e4ffac65d0eeff4d019d6422300e861d4774921"}
AIO="aiocoap@0.4.16"
AIO_LIMIT="Python package version recorded. No wheel hash for this execution."
STATE="Volatile state"
ORDINARY="Extended GET"
COUNTER="Extended counter"
WIRE="unprotected 4.00"
QUIET="no reply captured"
STEPS=("Initial GET","Protected PUT","Wrong key","Read after wrong key","Unprotected PUT","Final read")


def code(n):
    return f"{n>>5}.{n&31:02d}" if n else "empty ACK"


def unique(trace,seen):
    # Ignore absolute time and ports when detecting copies. A one-packet
    # trace has no interval fingerprint. Check its wire bytes regardless.
    stamps=[p["time_ns"] for p in trace]
    require(stamps and all(type(t) is int and t>prev for t,prev in zip(stamps,[0]+stamps)),
            "invalid exchange chronology")
    wire=seal([[p["direction"],p["hex"],p["forwarded_hex"]] for p in trace])
    signatures=[("wire",wire),("clock",tuple(stamps))]
    if len(stamps)>1:
        signatures.append(("interval",tuple(t-stamps[0] for t in stamps)))
    for signature in signatures:
        require(signature not in seen,"duplicate archived exchange "+signature[0])
        seen.add(signature)
    return wire


def previous_tokens(seen):
    name="original-profiles"
    p=profile_history
    meta=p.read(p.ROOT/p.SPEC,p.PIN)["receipts"][name]
    doc=p.read(p.ROOT/meta["path"],meta["sha256"])
    p.source(name,meta,doc)
    case=doc["cases"][6]
    series=case["evidence"]["cases"]
    require(case["id"]=="protected-token-boundary:libcoap->coaptic" and len(series)==4,
            "missing independent counter control")
    return dict(source=name,case=case["id"],receipt=meta["sha256"],index=6,
                wire=[unique(r["trace"],seen) for r in series])


def native_controls(archive,seen):
    # Existing native state sequences have client-only evidence for the
    # unprotected step. Compare their five recorded traces, with no new credit.
    controls=[]
    for name in ARCHIVES:
        cases=[c for c in archive[name]["capture"]["cases"] if c["name"].startswith("oscore-state:")]
        require(len(cases)==3 and seal(cases)==NATIVE_PINS[name],"changed native comparison")
        for c in cases:
            traces=c["evidence"]["traces"]
            require(len(traces)==5,"incomplete native comparison")
            controls.append(dict(source=name,case=c["name"],wire=[unique(t,seen) for t in traces]))
    return controls


def observed(trace,result,name,expected,wire,seen,start,previous):
    signature=unique(trace,seen)
    require(trace[0]["time_ns"]>previous,"overlapping steps")
    packets=[]
    for p in trace:
        a,b=bytes.fromhex(p["hex"]),bytes.fromhex(p["forwarded_hex"])
        require(a.hex()==p["hex"] and b.hex()==p["forwarded_hex"] and
                p["direction"] in ("request","response") and len(a)==len(b) and
                ((a==b and p["action"]=="forward") or
                 (a!=b and p["action"]=="tamper-tag")),"unverified archived forwarding")
        first,end=check_tokens.run.token_bounds(a)
        packets.append(dict(direction=p["direction"],action=p["action"],ns=p["time_ns"]-start,
                            outer=code(a[1]),message_type=("CON","NON","ACK","RST")[(a[0]>>4)&3],
                            length=len(a),token_bytes=end-first,
                            received_sha256=sha256(a).hexdigest(),sent_sha256=sha256(b).hexdigest()))
    client=code(result["code"]) if result["event"]=="response" else result["message"]
    return dict(step=name,expected=expected,wire=wire,client=client,packet_count=len(packets),
                receipt=seal(result),trace=seal(trace),wire_sha256=signature,packets=packets)


def check_plain(row):
    # Recheck the binding on the two native-to-native acknowledgements too.
    a,b=[bytes.fromhex(p["hex"]) for p in row["plaintext"]]
    size=a[0]&15
    require(size<=8 and b[:4+size]==bytes([0x60+size,129])+a[2:4+size],
            "unbound unprotected acknowledgement")


def state(row,server,seen):
    check_plain(row)
    traces=row["traces"].copy()
    results=row["results"].copy()
    traces.insert(4,row["plaintext"])
    results.insert(4,row["plaintext_refusal"])
    start=traces[0][0]["time_ns"]
    previous=0
    steps=[]
    for i,(t,event,name) in enumerate(zip(traces,results,STEPS,strict=True)):
        if i==2:
            expected="Stop processing. Check subsequent read."
            wire=QUIET if len(t)==1 else WIRE
        elif i==4:
            expected="Refuse by fixture policy"
            wire="unprotected 4.01"
        else:
            expected=("Initial fixture body" if i==0 else "Store alpha" if i==1 else "Read alpha")
            wire="protected "+code(event["code"])
            if server=="libcoap":
                wire+=(" after Echo" if i==0 else "")+" · separate CON"
        steps.append(observed(t,event,name,expected,wire,seen,start,previous))
        previous=t[-1]["time_ns"]
    return steps


def tokens(row,client,size,kind,seen,origin,previous):
    trace=row["trace"]
    read=row["compact"]
    plain=kind==ORDINARY
    probe=client=="libcoap"
    changed=any(p["action"]=="tamper-tag" for p in trace)
    if plain:
        title="GET"
        wire="unprotected 2.05"
        expected="Exact token, MID and fixture body"
    elif size==64:
        title="Probe only"
        wire="protected 4.00 · no application POST"
        expected="Refuse probe with full token and preserve counter"
    elif changed:
        title="Changed tag"
        wire=QUIET if probe else WIRE
        expected="Preserve counter"
    else:
        title="POST"
        wire="protected 2.04"
        expected="One increment"
    if probe and size!=64:
        wire=("unprotected 4.04" if plain else "protected 4.04")+" probe then "+wire
    if not probe and not plain and not changed:
        wire+=(" after Echo" if len(trace)==6 else "")+" · separate CON"
    first=observed(trace,row["result"],title,expected,wire,seen,origin,previous)
    content="unprotected 2.05" if plain else "protected 2.05 · counter "+bytes.fromhex(
        row["fresh"]["payload_hex"]).decode("ascii")
    last=observed(read,row["fresh"],"Compact GET","Fixture body" if plain else "Check counter",
                  content,seen,origin,trace[-1]["time_ns"])
    require(first["packets"][0]["token_bytes"]==size and last["packets"][0]["token_bytes"]==(1 if probe else 8),
            "wrong extended or compact request")
    return [first,last]


def sources(archive,extra):
    builds={k:process_inventory.inputs(archive,k) for k in ARCHIVES}
    builds[FILE]=dict(core=extra["core"],build=extra["build"],executables=extra["hashes"],
                      lock=extra["lock"],flags=extra["flags"],dependencies=extra["dependencies"])
    require(seal(builds)==BUILD_PIN,"changed inherited build evidence")
    c_image=archive[EARLY]["build"]["binary_hashes"]["libcoap"]
    for k in ARCHIVES:
        capture=archive[k]["capture"]
        require(capture["libcoap_source"]==C_SOURCE and capture["libcoap_patch"] is None and
                builds[k]["c_fixture"]==C_FIXTURE and builds[k]["executables"]["libcoap"]==c_image,
                "wrong libcoap origin")
    require(builds[FILE]["executables"]["libcoap"]==c_image,"unmatched stock C executable")
    sources={}
    for name,pin in PINS.items():
        d=extra if name==FILE else archive[name]
        require(seal(d)==pin,"changed archived source "+name)
        p=d.get("policy",d)
        key=FILE if name==FILE else REVERSE if name==POST else EARLY
        sources[name]=dict(case=p.get("case",p.get("id")),runner=d.get("runner",d.get("suite")),
                           source=pin,build=key,refs=p["rfc"],oracle=p["oracle"],
                           scope=p.get("scope",p.get("applicability")),limits=p.get("limits",p.get("limitations")),
                           expected=p["expected"],files=d.get("sources",{}))
    return builds,sources


def collect(archive,extra):
    builds,inputs=sources(archive,extra)
    require(archive[TOKEN]["status"]=="PASS" and all(
        archive[k]["verdict"]==dict.fromkeys(("coaptic","libcoap"),"PASS") for k in (SERVER,CLIENT)),
        "unmatched historical verdicts")
    hashes=archive[EARLY]["build"]["binary_hashes"]
    check_aiocoap_state.verify(archive[SERVER]["rows"],hashes)
    check_aiocoap_client_state.verify(archive[CLIENT]["rows"],hashes)
    check_tokens.verify_record(archive)
    check_reverse.verify(archive[POST],archive)
    protected_pairs.verify(extra,archive)
    seen=set()
    controls=native_controls(archive,seen)
    other=previous_tokens(seen)
    rows=[]

    def append(source,path,r,client,server,kind,steps,size=None,position=None):
        origin=(FILE+"#" if source==FILE else "../results.json#/"+source)+path
        require(r.get("server",{}).get("peer",server)==server,"wrong responder")
        rows.append(dict(source=source,origin=origin,client=client,server=server,kind=kind,token=size,
                         position=position,steps=steps,receipt=seal(r),indexed=source==FILE))

    for name in (SERVER,CLIENT,FILE):
        d=extra if name==FILE else archive[name]
        for key,r in d["rows"].items():
            client,server=(key.split("->") if name==FILE else
                           (key,"aiocoap") if name==SERVER else ("aiocoap",key))
            append(name,"/rows/"+key,r,client,server,STATE,state(r,server,seen))
    raw=archive[TOKEN]["rows"]
    for key,r in raw.items():
        if key=="protected":
            continue
        client,n=key.split("-")
        server=r["ready"]["peer"]
        steps=tokens(r,client,int(n),ORDINARY,seen,r["trace"][0]["time_ns"],0)
        append(TOKEN,"/rows/"+key,r,client,server,ORDINARY,steps,int(n))
    for name,series,path,sizes,client in (
        (TOKEN,raw["protected"],"/rows/protected/cases/",(32,64,32,32),"libcoap"),
        (POST,archive[POST],"/cases/",(9,12,13,32,32,32),"coaptic")):
        origin=series["cases"][0]["trace"][0]["time_ns"]
        previous=0
        for i,(r,n) in enumerate(zip(series["cases"],sizes,strict=True)):
            steps=tokens(r,client,n,COUNTER,seen,origin,previous)
            append(name,path+str(i),r,client,series["ready"]["peer"],COUNTER,steps,n,i+1)
            previous=r["compact"][-1]["time_ns"]
    ops=[step for r in rows for step in r["steps"]]
    require(len(rows)==28 and len(set(r["origin"] for r in rows))==28 and len(ops)==96
            and sum(s["packet_count"] for s in ops)==256,"missing boundary observation")
    return dict(rows=rows,inputs=inputs,builds=builds,controls=controls,previous=other,
                file_sha256=release_progress.PINS["protected-1"][0])
