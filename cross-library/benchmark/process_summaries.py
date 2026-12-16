"""Bound the original roster claims to the actual fields retained by each runner."""
from collections import Counter
from subprocess import check_output
from pathlib import Path

import process_uploads as uploads
from historical_methods import ARCHIVES,DIRECTIONS,old
from replay import require

READY="Server startup"
PROBE="IPv6 reference probe"
PROTECTED="Protected receipts"
SUMMARY="Summary only"
SOURCES={"03403bb63f8d9ba563e955c634c0b77ecec79781":"a4161f7cbbc869f55e3c8990534a4f362fbf8b0d",
         "fd13ceb2bf5ded8a5000068a523fcf1b84ae90e5":"ec6084a4edf0dd6a0647d6bebedc4ece2cd4d8b1"}
CONDITIONAL=[
    ["PUT If-Match empty on a missing resource",140],
    ["PUT If-None-Match on a missing resource",65],
    ["PUT If-None-Match on an existing resource",140],
    ["PUT If-Match with a stale ETag",140],
    ["PUT If-Match with the current ETag",68],
    ["DELETE If-Match with the old ETag",140],
    ["DELETE If-Match with the current ETag",66],
]
LINKS=(r'</test>,</large>,</counter>,</upload>,</methods>,</separate>,</fail>,'
       r'</sensor>;rt="temperature-c sensor";if="sensor";ct="0 50";sz=96;obs;title="Room \"one\"",'
       r'</escaped/a%2Fb>,</obs-large>,</obs-selected>,</obs-q>,</patch>,</cond>')
FIXED={
    "block1_fault_workflow":dict(codes={"incomplete":136,"continue":95,"too_large":141},
                                 body_limit=4096,final=dict(code=69,payload="0:0")),
    "scaled_smaller_block":dict(first_bytes=64,next_num=4,next_bytes=16,readback="0:1"),
    "smaller_block_upload":dict(szx=4,block_bytes=256,blocks=8,length=2000,readback="1:1"),
    "qblock1_upload":dict(blocks=2,block_bytes=1024,length=2000,readback="1:1"),
    "qblock1_missing":dict(missing=1,reported_format=272,length=40,readback="0:1"),
    "qblock1_window":dict(window=10,continue_num=9,length=168,readback="0:1"),
    "qblock1_interop":dict(post_datagrams=2,readback="1:1"),
    "qblock2_interop":dict(gets=1,blocks=2,szx=6,length=2000),
    "qblock2_reorder":dict(order=[1,0]),
    "qblock2_window":dict(continue_num=10,blocks=16,length=2000),
    "empty_request_tag":dict(readback="0:1"),
    "discovery":dict(links=LINKS),
    "observe_counter":dict(observe=[0,1,2],final="5"),
    "oscore_server_echo":dict(echo_retries=1,readback="1"),
    "oscore_replay_restore":dict(restored="0:1",sender_seq=1,refused_sequence=0),
    "conditional_workflow":dict(steps=CONDITIONAL),
    "concurrent_counter":dict(posts=2,readback="2"),
}
PAIR=("main.matrix","main.ipv6_matrix")
UPLOAD=("oscore_upload_workflow","oscore_qblock1_upload")
SAVED=set(FIXED)|set(PAIR)|set(UPLOAD)|{"observe_protected"}


def verify_sources(builds):
    require(set(builds)==set(ARCHIVES) and [builds[k]["suite"] for k in ARCHIVES]==list(SOURCES),
            "unexpected historical sender revision")
    for commit,blob in SOURCES.items():
        obj=check_output(["git","rev-parse",commit+":tools/interop/run.py"],cwd=Path(__file__).parent,text=True)
        require(obj.strip()==blob,"changed runner source")


def same(data,expected):
    return old.digest(data)==old.digest(expected)


def ready(p,e):
    client,server=p["client"],p["server"]
    transport=p["transport"]
    secure=transport=="dtls"
    v6=p["executable"].endswith(":main.ipv6_matrix")
    stack={"coaptic":"webrtc-dtls 0.12.0" if secure else "coaptic UDP",
           "coap-rs":"coap 0.28.1 / webrtc-dtls 0.12.0","libcoap":"libcoap 4.3.5b"}
    require((client,server) in DIRECTIONS and transport in (("udp",) if v6 else ("udp","dtls"))
            and p["id"]==("ipv6-" if v6 else "")+f"{transport}:{client}->{server}"
            and p["security"]==("psk-dtls" if secure else "none")
            and p["address_family"]==("ipv6-loopback" if v6 else "ipv4-loopback")
            and p["requires"]==(["libcoap-dtls"] if secure and "libcoap" in (client,server) else [])
            and p["features"]==["get","block2","not-found"]+([] if v6 else ["fresh-client-timing"]),
            "different GET workflow")
    port=e["server"]["port"]
    expected=dict(event="ready",peer=server,schema="coaptic-peer/2",transport=transport,stack=stack[server])
    if server=="libcoap":
        expected["libcoap_patch_sha256"]="none"
    require(type(port) is int and 0<port<=65535 and same(e["server"],dict(expected,port=port)),
            "different startup message")
    if not v6:
        require(set(e)=={"server"},"different startup evidence")
        return READY,expected
    probe=e["ipv6_socket_probe"]
    require(set(e)=={"server","address","ipv6_socket_probe"} and e["address"]=="::1"
            and set(probe)=={"sender","request_hex","response_hex"} and same(probe["sender"],["::1",port,0,0]),
            "different IPv6 response owner")
    get=bytes.fromhex(probe["request_hex"])
    ack=bytes.fromhex(probe["response_hex"])
    body=b"\xffcore-test-payload"
    options=ack[5:-len(body)]
    require(get==b"\x41\x01\x76\x60\x8d\xb4test" and ack[:5]==b"\x61\x45"+get[2:5]
            and options in (b"",b"\xc1\x2a\x21\x3c") and ack[5+len(options):]==body,
            "different IPv6 probe or response")
    return PROBE,dict(server=expected,sender="::1",port_matched=True,request=probe["request_hex"],
                      response=probe["response_hex"],format=42 if options else None,max_age=60 if options else None)


def protected(p,e,fn):
    q=fn=="oscore_qblock1_upload"
    endpoints=p["client"],p["server"]
    require(endpoints in DIRECTIONS and "coap-rs" not in endpoints and p["security"]=="oscore"
            and p["address_family"]=="ipv4-loopback" and p["transport"]=="udp"
            and p["features"]==["oscore","q-block1" if q else "block1","upload","handler-effect"]
            and p["requires"]==(["libcoap-oscore"] if "libcoap" in endpoints else [])
            and (not q or endpoints==("coaptic","coaptic"))
            and p["id"]==("oscore-qblock1:coaptic" if q else "oscore-upload:"+"->".join(endpoints)),
            "changed protected upload workflow")
    require(set(e)==({"readback","wrong_key"} if q else {"readback","wrong_key","sha256"})
            and (q or e["sha256"]==uploads.HASHES),"different protected upload fields")
    uploads.relay.response(e["readback"],p["client"],69,b"2:3")
    timeout=e["wrong_key"]
    uploads.relay.process_time(timeout,500)
    require(set(timeout)=={"event","message","schema","exit_code","host_total_ns","host_total_us"}
            and timeout["schema"]=="coaptic-peer/2" and timeout["event"]=="error"
            and timeout["message"]=="request timed out" and type(timeout["exit_code"]) is int
            and timeout["exit_code"]==1 and timeout["host_total_ns"]>=500_000_000,
            "different protected upload timeout")
    return PROTECTED,dict(readback_position="after" if q else "before",**e)


def assess(p,e):
    path,_,fn=p["executable"].partition(":")
    require(path=="tools/interop/run.py" and fn in SAVED,"unrecognized process summary")
    if fn in PAIR:
        return ready(p,e)
    if fn in UPLOAD:
        return protected(p,e,fn)
    if fn=="observe_protected":
        kind=p["features"][-1]
        require(kind in ("oscore","dtls") and p["security"]==("psk-dtls" if kind=="dtls" else kind)
                and p["transport"]==("dtls" if kind=="dtls" else "udp")
                and set(e)=={"transport","responses","bodies"} and e["transport"]==kind and e["bodies"]=="0,1,2"
                and type(e["responses"]) is int and e["responses"] in ((3,5) if kind=="oscore" else (6,8)),
                "different protected observation counts")
    else:
        require(same(e,FIXED[fn]),"different historical "+fn+" summary")
    return SUMMARY,e


def review(data,records):
    verify_sources(data["builds"])
    counts=Counter()
    for i,r in enumerate(data["rows"]):
        p=data["manifest"]["cases"][r["schedule"]]
        fn=p["executable"].partition(":")[2]
        if fn not in SAVED or r["review"]=="Counter trace":
            continue
        raw=records[r["archive"]]["capture"]["cases"][r["executed"]]
        require(r["review"]=="Roster only" and not r["linked"] and raw["name"]==r["name"]==p["id"]
                and old.digest(raw["evidence"])==r["sha256"],"different historical summary join")
        r["review"],r["summary"]=assess(p,raw["evidence"])
        if r["review"] in (PROBE,PROTECTED):
            r["linked"]=f"#/process/rows/{i}/summary"
        counts[r["review"]]+=1
    require(counts=={PROBE:10,PROTECTED:8,READY:20,SUMMARY:65},"different summary population")
    return counts
