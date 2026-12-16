"""Partial reconstruction of the two original Block1 process schedules."""
from hashlib import sha256

import historical_methods as methods
import process_reliability as relay
from replay import require

LABEL = "Upload receipts"
SCOPE = ("The original runner asserted successful POSTs and intermediate counts. Only the wrong-byte response "
         "and final readback have retained client receipts. Digests describe the intended inputs. "
         "Request datagram counts do not identify Block1 NUM, size, ordering, contents or distinct effects. "
         "DTLS relay counts can also include handshake traffic. Coaptic and coap-rs servers share "
         "the suite UploadResource handler. The libcoap server uses a separate C handler.")
LENGTHS = (2000,4096)
HASHES = {str(n):sha256(bytes(i%251 for i in range(n))).hexdigest() for n in LENGTHS}


def plan():
    return {f"upload-{prefix}{transport}:{client}->{server}":(client,server,transport,family)
            for prefix,family in (("","ipv4"),("ipv6-","ipv6"))
            for transport in ("udp","dtls") for client,server in methods.DIRECTIONS}


def assess(profile,evidence,seen):
    client,server,transport,family = plan()[profile["id"]]
    dtls = transport == "dtls"
    require((profile["client"],profile["server"],profile["transport"],profile["address_family"])
            == (client,server,transport,family+"-loopback")
            and profile["security"] == ("psk-dtls" if dtls else "none")
            and profile["requires"] == (["libcoap-dtls"] if dtls and "libcoap" in (client,server) else [])
            and profile["features"] == (["block1","upload","content-format","handler-effect"]
                                        + (["psk-dtls"] if dtls else []) + (["ipv6"] if family=="ipv6" else []))
            and profile["executable"] == "tools/interop/run.py:upload_workflow",
            "different upload workflow")
    require(set(evidence) == {"transport","family","lengths","sha256","request_datagrams","wrong_byte","readback"}
            and (evidence["transport"],evidence["family"]) == (transport,family)
            and evidence["lengths"] == list(LENGTHS) and all(type(n) is int for n in evidence["lengths"])
            and evidence["sha256"] == HASHES,"different upload fixture or input digests")
    counts = evidence["request_datagrams"]
    require(type(counts) is dict and counts.keys()==HASHES.keys() and all(type(v) is int and v>=2 for v in counts.values()),
            "missing requests or wrong datagram count")
    for key,code,payload in (("wrong_byte",128,b""),("readback",69,b"2:3")):
        event = evidence[key]
        relay.response(event,client,code,payload,6500)
        clocks = (event["elapsed_ns"],event["host_total_ns"])
        require(clocks not in seen,"repeated upload timing pair")
        seen.add(clocks)
    return dict(request_datagrams=counts,wrong_byte=evidence["wrong_byte"],readback=evidence["readback"])


def review(data,records):
    expected = plan()
    seen,rows = set(),[]
    for archive in methods.ARCHIVES:
        matched = set()
        for j,item in enumerate(data["rows"]):
            if item["archive"] != archive or item["name"] not in expected:
                continue
            name = item["name"]
            profile = data["manifest"]["cases"][item["schedule"]]
            raw = records[archive]["capture"]["cases"][item["executed"]]
            require(item["review"] == "Roster only" and not item["linked"] and len(item["matches"])==1
                    and name == profile["id"] == raw["name"] and name not in matched
                    and item["sha256"] == methods.old.digest(raw["evidence"]),"unmatched upload records")
            matched.add(name)
            evidence = assess(profile,raw["evidence"],seen)
            rows.append(dict(process=j,archive=archive,name=name,index=len(rows),**evidence))
        require(matched == expected.keys(),"unreconciled upload schedule")
    require(len(seen) == 80,"missing upload receipt")
    return rows


GROUP = "Process upload history"
EXPECTED = ("POST 2000 bytes → 2.01 then 1:1. Flip the last bit → empty 4.00 then 1:2. "
            "POST 4096 bytes → 2.01 then 2:3. Counters are accepted bodies and handler calls.")
MARKERS = ["7959-773-1"]
OVERVIEW = ("Each of the two Windows runs covered five directions, IPv4 and IPv6, UDP and PSK-DTLS. "
            "All 40 workflows remain partial. All 80 saved receipts match the fixture. "
            "Counts in each row refer to the two intended successful uploads, in order. "
            "Receipt timings are unranked.")


def parts(data):
    for t in data["uploads"]:
        r = data["rows"][t["process"]]
        p = data["manifest"]["cases"][r["schedule"]]
        yield t,r,p,data["builds"][t["archive"]]


def profile(p):
    return ("IPv6" if p["address_family"]=="ipv6-loopback" else "IPv4") + (
        " PSK-DTLS" if p["transport"]=="dtls" else " unprotected UDP")


def observed(t):
    counts = t["request_datagrams"]
    return f'{counts["2000"]} and {counts["4096"]} request datagrams. Empty 4.00 and 2.05 with 2:3.'


def trials(data,entry):
    for t,r,p,b in parts(data):
        yield entry(GROUP,"POST /upload","pair",p["client"],p["server"],profile(p),"PARTIAL",observed(t),
                    r["linked"],suite=b["build"],collector=b["suite"],core=b["core"],
                    refs=["Local fixture", "RFC 7959 §2.5 (block sequence unverified)",*MARKERS],
                    obligation="Archived Windows loopback application workflow",expected=EXPECTED,
                    oracle="process_uploads.assess",limits=SCOPE,sample=f'Entry {t["process"]+1} · {t["archive"]}',
                    evidence=f'Archive {methods.old.ARCHIVE} · {r["pointer"]} · evidence SHA-256 {r["sha256"]}',
                    images=relay.peer_ids(b))


def export(data):
    for t,r,p,b in parts(data):
        for key,code,payload in (("wrong_byte",128,b""),("readback",69,b"2:3")):
            response = t[key]
            yield dict(entry=t["process"]+1,archive=t["archive"],case=t["name"],client=p["client"],
                       server=p["server"],profile=profile(p),workflow="PARTIAL",receipt=key,
                       expected_code=code,observed_code=response["code"],expected_hex=payload.hex(),
                       observed_hex=response["payload_hex"],request_ns=response["elapsed_ns"],
                       host_total_ns=response["host_total_ns"],clock=response["clock"]["name"],
                       resolution_ns=response["clock"]["resolution_ns"],eligible="UNRANKED",
                       intended_2000_sha256=HASHES["2000"],intended_4096_sha256=HASHES["4096"],
                       requests_2000=t["request_datagrams"]["2000"],requests_4096=t["request_datagrams"]["4096"],
                       runner=b["suite"],campaign_core=b["core"],client_image=b["executables"][p["client"]],
                       server_image=b["executables"][p["server"]],case_evidence=r["sha256"],
                       pointer=r["linked"]+"/"+key,source=r["pointer"]+"/evidence/"+key,limits=SCOPE)


def render(data,table):
    rows = [[str(t["process"]+1),t["archive"],p["client"]+" → "+p["server"],profile(p),observed(t)]
            for t,r,p,b in parts(data)]
    return ('<section id="process-uploads"><h2>Historical upload receipts</h2><p>'+OVERVIEW+
            '</p><p>'+EXPECTED+'</p><p>'+SCOPE+'</p><p><a href="process-uploads.csv">Client receipts</a> · '
            '<a href="#marker-7959-773-1">Block sequence guidance</a></p>'+
            table(["Entry","Run","Client → server","Loopback profile","Retained observations"],rows,
                  "POST /upload · partial workflows · counts for 2000 and 4096 bytes")+'</section>')


def markdown():
    return ["","### Historical upload receipts","",OVERVIEW,"",EXPECTED,"",SCOPE,"",
            "[Client receipts](process-uploads.csv) · [Inspect the workflows](index.html#process-uploads)",""]
