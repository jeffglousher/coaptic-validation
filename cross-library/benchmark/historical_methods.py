"""Independent state model for the archived /methods process receipts."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import re

from replay import require
import response_evidence as old
import host_contracts

C_SOURCE = "851533c3cf63d16984d370ce39d586ecb3694971"
RUST_CRATE = "285987a185119925a75fdcc04c626820eec3e2427c6f70baae7841a34f5d4273"
ARCHIVES = ("process_campaign","candidate_process")
DIRECTIONS = (("coaptic","coaptic"),("coaptic","coap-rs"),("coap-rs","coaptic"),
              ("coaptic","libcoap"),("libcoap","coaptic"))
TYPES = ("methods-udp","methods-dtls","methods-ipv6-udp","methods-ipv6-dtls")
PATCH = ("merge-patch","json-patch")
PATCH_DIRECTIONS = (DIRECTIONS[0],DIRECTIONS[3],DIRECTIONS[4],DIRECTIONS[1])
FAMILIES = (*TYPES,*PATCH)
TRACE = "fixture octet-stream: PATCH +suffix; IPATCH =replacement"
CAP = 64
COMMANDS = (
    ("GET",b""),("PUT",b"alpha"),("GET",b""),("PUT",b"a"),("GET",b""),("POST",b"b"),("GET",b""),
    ("PATCH",b"+c"),("GET",b""),("PATCH",b"+c"),("GET",b""),("IPATCH",b"=final"),("GET",b""),
    ("IPATCH",b"=final"),("GET",b""),("FETCH",b"value"),("FETCH",b"wrong"),("GET",b""),
    ("PATCH",b"wrong"),("GET",b""),("IPATCH",b"wrong"),("GET",b""),("PUT",b"x"*65),("GET",b""),
    ("POST",b"x"*60),("GET",b""),("DELETE",b""),("GET",b""),("DELETE",b""))
LOCAL_PATTERN = re.compile(r"(?:^|::|_)(?:fetch|ipatch|patch|hop_limit|overload)(?:_|$)")
LOCAL_COUNTS = {"core-all":81,"core-alloc,oscore":80,"core-oscore":73,"core-alloc":67,"core-std":62,"core-minimal":61}
LOCAL_PIN = "0c69b7f5da48de326b485131ed8996c022962e9688d0e4fdbfce562350768d4d"
CASES_PIN = "edc42d902a5607defe114676be150f2973dfb5b5de70277fd16d576f0a632178"


def transition(before,method,payload):
    if method=="PUT":
        if len(payload)>CAP:
            return 141,None,before
        return (65 if before is None else 68),b"",payload
    if before is None:
        return 132,None,None
    if method=="DELETE":
        return 66,b"",None
    if method=="GET" or (method=="FETCH" and payload==b"value"):
        return 69,before,before
    if method=="POST":
        candidate = before+payload
    elif method=="PATCH" and payload.startswith(b"+"):
        candidate = before+payload[1:]
    elif method=="IPATCH" and payload.startswith(b"="):
        candidate = payload[1:]
    else:
        return 128,None,before
    if len(candidate)>CAP:
        return 141,None,before
    return 68,b"",candidate


def process_clock(timing,client):
    expected = (dict(name="QueryPerformanceCounter",resolution_ns=100) if client=="libcoap"
                else dict(name="std::time::Duration",resolution_ns=None))
    require(old.digest(timing)==old.digest(expected),"unexpected client clock")


def receipt_metadata(event,client,*,echo_retries=0):
    process_clock(event.get("clock"),client)
    if client=="libcoap":
        valid="echo_retries" not in event
    elif client=="coap-rs":
        valid="echo_retries" in event and event["echo_retries"] is None
    else:
        valid=client=="coaptic" and type(event.get("echo_retries")) is int and event["echo_retries"]==echo_retries
    require(valid and type(event["elapsed_us"]) in (int,float) and event["elapsed_us"]==event["elapsed_ns"]/1000
            and type(event["host_total_us"]) in (int,float) and event["host_total_us"]==event["host_total_ns"]/1000,
            "inconsistent retry counter or duration units")


def replay(steps,seen,client):
    state = None
    verified = []
    require(len(steps)==len(COMMANDS)==29,"method step count")
    for i,((method,value),step) in enumerate(zip(COMMANDS,steps,strict=True)):
        before = state
        expected,body,state = transition(before,method,value)
        # The initial missing-resource check requires an empty payload.
        # Other error diagnostics were explicitly outside the historical oracle.
        if i==0:
            body = b""
        require(step["method"]==method and step["request_hex"]==value.hex() and
                type(step["expected_code"]) is int and step["expected_code"]==expected and
                step["expected_payload_hex"]==(body.hex() if body is not None else None),
                "changed schedule or historical expectation")
        answer = step["response"]
        receipt_metadata(answer,client)
        fingerprint = old.digest(answer)
        require(fingerprint not in seen,"reused process receipt")
        seen.add(fingerprint)
        require(answer["schema"]=="coaptic-peer/2" and answer["event"]=="response"
                and type(answer["exit_code"]) is int and answer["exit_code"]==0
                and type(answer["code"]) is int and answer["code"]==expected
                and type(answer["elapsed_ns"]) is type(answer["host_total_ns"]) is int
                and 0<answer["elapsed_ns"]<=answer["host_total_ns"],"different process outcome")
        raw = bytes.fromhex(answer["payload_hex"])
        require(raw.hex()==answer["payload_hex"] and (body is None or body==raw),"incorrect process response body")
        verified.append(dict(index=i,method=method,request=value.hex(),code=answer['code'],expected_code=expected,reply=raw.hex(),
                      expected=None if body is None else body.hex(),receipt=fingerprint,
                      before=before.hex() if before is not None else None,
                      after=state.hex() if state is not None else None))
    return verified


def transport(group,server,e):
    ipv6 = "ipv6" in group
    protected = group.endswith("dtls")
    require(e["transport"]==("dtls" if protected else "udp") and
            e["address_family"]==("ipv6" if ipv6 else "ipv4") and
            e["state_limit_bytes"]==CAP and e["patch_format"]==TRACE,"wrong method profile")
    refusal = e["wrong_key_result"]
    if protected:
        require(refusal["schema"]=="coaptic-peer/2" and refusal["event"]=="error"
                and type(refusal["exit_code"]) is int and refusal["exit_code"]==1
                and refusal["message"] in {"Alert is Fatal or Close Notify","request timed out"},"missing refusal receipt")
    else:
        require(refusal is None,"unexpected protected observation")
    probe = e["ipv6_socket_probe"]
    if ipv6 and not protected:
        options = "c12a213c" if server=="libcoap" else ""
        require(probe["sender"][0]=="::1" and probe["request_hex"]=="410176608db474657374" and
                probe["response_hex"]==f"614576608d{options}ff636f72652d746573742d7061796c6f6164","missing IPv6 control")
    else:
        require(probe is None,"unrelated transport probe")
    traces = e["ipv6_dtls_traces"]
    require(len({old.digest(t) for t in traces})==len(traces)==(30 if protected and ipv6 else 0) and all(
            {x["direction"] for x in trace}=={"request","response"} and
            all(x["action"]=="forward" and x["forwarded_hex"]==x["hex"] and bytes.fromhex(x["hex"]) for x in trace) for trace in traces),
            "incorrect opaque trace inventory")
    return dict(probe=probe["response_hex"] if probe else None,refusal=old.digest(refusal) if protected else None,
                opaque_traces=len(traces),trace_digest=old.digest(traces) if traces else None)


def schedule():
    return {f"{group}:{client}->{server}":(group,client,server)
            for group in FAMILIES for client,server in (DIRECTIONS if group in TYPES else PATCH_DIRECTIONS)}


def project(key,source,seen):
    capture = source["capture"]
    registry = capture["coverage"]["cases"]
    actual = capture["cases"]
    plan = schedule()
    require(len(actual)==len({r["name"] for r in actual})==181 and capture["coverage"]["enabled_cases"]==181
            and capture["coverage"]["complete"] is True and capture["dirty"] is capture["suite_dirty"] is False
            and capture["libcoap_patch"] is None and capture["libcoap_source"]==C_SOURCE,
            "ambiguous process inventory")
    def selected(name):
        return name.startswith(("methods-","merge-patch:","json-patch:"))
    require(Counter(r["case"] for r in registry if selected(r["case"]))==Counter(plan.keys())
            and {r["name"] for r in actual if selected(r["name"])}==set(plan),"different method schedule")
    slots = {r["case"]:(i,r["status"]) for i,r in enumerate(registry)}
    out = []
    for i,row in enumerate(actual):
        if row["name"] not in plan:
            continue
        name = row["name"]
        group,client,server = plan[name]
        pos,status = slots[name]
        require(status=="passed" and row["passed"] is True,"different original result")
        e = row["evidence"]
        if group in TYPES:
            facts = transport(group,server,e)
            steps = replay(e["steps"],seen,client)
        else:
            summary = {"merge-patch":dict(replaced="1",deleted=True,refused_format=42),
                       "json-patch":dict(replaced="3",removed=True)}[group]
            require(old.digest(e)==old.digest(summary),"wrong patch summary")
            facts,steps = e,[]
        out.append(dict(archive=key,name=name,group=group,client=client,server=server,
                  case_index=i,coverage_index=pos,original=status,core=capture["source"],
                  suite=capture["suite_source"],executables={p:capture["executables"][p]["sha256"]
                        for p in sorted({client,server})},manifest=capture["capability_manifest"]["sha256"],
                  steps=steps,facts=facts,trace=old.digest(row),pointer=f"#/{key}/capture/cases/{i}"))
    return out


def archive():
    path = Path(__file__).parent/"evidence/windows-20261211/results.json"
    raw = path.read_bytes()
    require(sha256(raw.replace(b"\r\n",b"\n")).hexdigest()==old.ARCHIVE,"changed method archive")
    records = json.loads(raw)
    seen = set()
    out = []
    first = records["process_campaign"]
    for key in ARCHIVES:
        src = records[key]
        prep = first["prepared"] if key==ARCHIVES[0] else records["selected_observe"]["fixed"]["prepared"]
        capture = src["capture"]
        builds = first["build"]
        images = dict(builds["binary_hashes"],coaptic=records["selected_observe"]["fixed"]["binary_hashes"]["coaptic"]
                      if key==ARCHIVES[1] else builds["binary_hashes"]["coaptic"])
        require(capture["executables"]=={p:dict(sha256=h) for p,h in images.items()} and
                prep["core"]["commit"]==capture["source"] and builds["coap_rs"]=="0.28.1" and
                (prep["suite"]["commit"]==capture["suite_source"] if key==ARCHIVES[0] else
                 src["build_tree"]==src["run_tree"] and src["build_archive"]==prep["suite"]["archive_sha256"]),
                "different method build evidence")
        for r in project(key,src,seen):
            out.append(dict(r,build=prep["suite"]["commit"],lock=prep["selected_lock_sha256"],
                            controls=first["prepared"]["suite"]["commit"],c_fixture=builds["c_fixture"],
                            control_lock=first["prepared"]["selected_lock_sha256"],
                            capture=src.get("capture_sha256",src.get("sha256"))))
    require(len(out)==56 and len(seen)==1160,"wrong historical method population")
    return out


def check(data,response):
    require(set(data)=={"cases","local"} and old.digest(data["cases"])==CASES_PIN and
            old.digest(data["local"])==LOCAL_PIN,"different method coverage or provenance")
    require(data["cases"]==archive(),"changed archive replay")
    def identities(rows):
        return {(r["profile"],r["owner"],r["name"]) for r in rows}
    require(not identities(data["local"]) & identities(response["local"]),"repeated local test")


def collect(host,response):
    declared = {n for req in host_contracts.catalog() if req["rfc"] in (8132,8516,8768) for n in req["tests"]}
    selected = old.local_tests(host,lambda owner,name: name in declared or LOCAL_PATTERN.search(owner)
                               or LOCAL_PATTERN.search(name),LOCAL_COUNTS,81)
    result = dict(cases=archive(),local=selected)
    check(result,response)
    return result
