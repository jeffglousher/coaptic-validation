"""Source-matched storage runs. Count bytes once, independent of security mode."""
from html import escape
from hashlib import sha256

import inline_body
from replay import require

LABEL="Block2 storage and reuse"
FILE="body-layout-1.json"
NAME=FILE[:-5]
CAPACITY=("Each App has four routes, one Call, no deferred slot, two Observe and four deduplication "
          "entries. One security context with four bindings is reserved even in unprotected mode. "
          "Each direction has two 1,152-byte datagrams and one 4,096-byte retained body slot. "
          "Block2 uses 1,024-byte blocks.")
SCOPE=("Two builds of a Coaptic self-pair on Windows x64 loopback. The eight archived positions "
       "contain four distinct records. Each mirrored pair is identical after removing the index, "
       "including the poll counts. There is no independent receipt for each repetition. The original "
       "fixture passed. All eight positions remain diagnostic here. Count each distinct record once. "
       "Both modes use the same image within a build. Sizes alone cannot explain the change or rank peers.")
TOTAL=("The total counts both Apps, one 2,001-byte static backing array and one 2,000-byte output. "
       "Each App already includes a 1,168-byte transport with 1,153 bytes of scratch. The 72-byte "
       "observer instance is outside this sum. Runtime, other locals, heap, peak stack and kernel costs "
       "are unmeasured. Do not add modes or repetitions.")
RECOVERY=("All four records report that the 1,999-byte output was refused and left unchanged. The original assertions "
          "checked the retained response, pickup into 2,000 bytes, immediate release and another GET with "
          "a different token and body. Each distinct record reports two verified bodies. The replay checks byte sums and "
          "counters. It cannot independently verify protection on the wire or repeat a byte comparison.")
HEADER=["Coaptic","Mode","Positions","Client B","Server B","Total B","Bodies","CoAP bytes"]


def content(row):
    value={k:v for k,v in row.items() if k!="index"}
    return sha256(inline_body.encode(value).encode("ascii")).hexdigest()


def rows(data):
    raw=data["record"]
    normalized=list(map(content,raw["rows"]))
    require(len(normalized)==8 and len(set(normalized))==4 and normalized==normalized[::-1],
            "unrecognized storage repetition pattern")
    for r in raw["rows"]:
        arm=r["arm"]
        build=raw["builds"][arm]
        o=r["observation"]
        size=o["bytes"]
        total=size["client_app"]+size["server_app"]+size["output"]+size["static_body"]
        require(total==size["scoped_total"],"double-counted storage")
        index=r["index"]
        peer=raw["rows"][7-index]
        require((arm,r["mode"],r["image"])==(peer["arm"],peer["mode"],peer["image"]),
                "unmatched storage repetition")
        yield dict(index=index,repeat_index=7-index,content_sha256=normalized[index],
                   original="PASS",verdict="DIAGNOSTIC",mode=r["mode"],arm=arm,core=build["revision"],
                   suite=raw["suite"],image=r["image"],library=build["library"],**size,
                   required=o["required"],available=o["available"],unchanged=o["unchanged"],
                   verified_bodies=o["verified_bodies"],useful_bytes=o["useful_bytes"],
                   datagrams=o["datagrams"],coap_bytes=sum(o[k]["request_bytes"]+o[k]["response_bytes"]
                                                          for k in ("recovered","reuse")),
                   recovered_sum=o["recovered"]["weighted"],reuse_sum=o["reuse"]["weighted"],
                   recovered_polls=o["recovered"]["poll_pairs"],reuse_polls=o["reuse"]["poll_pairs"],
                   receipt=FILE+f"#/rows/{index}",file_sha256=data["pin"],
                   pointer=f"#/storage/record/rows/{index}")


def trials(data,entry):
    policy=data["record"]["policy"]
    for row in rows(data):
        mode=row["mode"]
        build=data["record"]["builds"][row["arm"]]
        result=(f'One untouched short output, two bodies reported exact at collection, {row["datagrams"]} datagrams. '
                f'{row["client_app"]} B per App. Scoped total {row["scoped_total"]} B.')
        yield entry(LABEL,policy["case"],"pair","coaptic","coaptic","SmallDevice/Constrained · "+mode,
                    row["verdict"],"Original PASS. "+result,row["pointer"],sample=f'Position {row["index"]}, matched {row["repeat_index"]}',
                    suite=row["suite"],collector=row["suite"],core=row["core"],refs=policy["rfc"],
                    obligation=policy["obligation"]+". "+policy["profile"]+" "+CAPACITY,
                    expected=policy["requirement"],stimulus=policy["seed"],oracle=policy["oracle"],
                    limits=SCOPE+" "+policy["limits"]+" "+RECOVERY,
                    evidence=row["receipt"]+" · file "+data["pin"]+" · "+policy["procedure"],
                    images={"coaptic":"image "+row["image"]+" library "+row["library"]+
                            " archive "+build["archive"]+" lock "+build["lock"]})


def reviewed(data):
    all_rows=list(rows(data))
    for group in data["original_summary"]["rows"]:
        match=[r for r in all_rows if (r["arm"],r["mode"])==(group["arm"],group["mode"])]
        require(len(match)==2 and [r["receipt"] for r in match]==group["evidence"]
                and all(sum(r[k] for r in match)==group[k] for k in ("datagrams","coap_bytes","useful_bytes"))
                and sum(r["verified_bodies"] for r in match)==group["bodies"],"changed layout group")
        first,second=match
        require(first["content_sha256"]==second["content_sha256"],"different mirrored positions")
        yield dict(core=group["core"],mode=group["mode"],positions=[r["index"] for r in match],
                   content_sha256=first["content_sha256"],verdict=first["verdict"],bytes=group["bytes"],
                   useful_bytes=first["useful_bytes"],bodies=first["verified_bodies"],
                   coap_bytes=first["coap_bytes"],datagrams=first["datagrams"])


def collect(record,original,pin):
    data=dict(record=record,original_summary=original,pin=pin)
    distinct=list(reviewed(data))
    require(len({row["content_sha256"] for row in distinct})==len(distinct)==4,"missing structural record")
    old,new=[next(r["bytes"] for r in distinct if r["core"]==inline_body.REVS[arm])
             for arm in ("before","candidate")]
    data["summary"]=dict(rows=distinct,scope=SCOPE,limits=TOTAL,diagnostic=RECOVERY,
                         normalization="SHA256 of sorted compact ASCII JSON excluding index, without final LF",
                         per_app_change_bytes=new["client_app"]-old["client_app"],
                         total_change_bytes=new["scoped_total"]-old["scoped_total"])
    return data


def totals(data):
    for group in data["summary"]["rows"]:
        size=group["bytes"]
        yield [group["core"][:12],group["mode"]," and ".join(map(str,group["positions"])),
               str(size["client_app"]),str(size["server_app"]),str(size["scoped_total"]),
               str(group["bodies"]),str(group["coap_bytes"])]


def difference(data):
    old,new=[inline_body.REVS[k][:12] for k in ("before","candidate")]
    delta=data["summary"]["per_app_change_bytes"]
    both=data["summary"]["total_change_bytes"]
    return (f"Measured change from {old} to {new} in either mode is {delta:+d} B per App "
            f"and {both:+d} B for the scoped total. Each row counts one distinct record with 4,000 useful bytes. "
            "CoAP bytes include requests and responses, without UDP or IP headers.")


def render(data,table):
    return ('<section id="storage"><h2>'+LABEL+'</h2><p>'+SCOPE+'</p><p>'+CAPACITY+'</p>'+
            table(HEADER,list(totals(data)),"One distinct record per build and mode · traffic counted once")+
            '<p>'+escape(difference(data))+'</p><p>'+TOTAL+'</p><p>'+RECOVERY+'</p>'
            '<p><a href="storage.csv">Eight positions and build identities</a></p></section>')


def markdown(data):
    yield from ["","## "+LABEL,"",SCOPE,"",CAPACITY,"","| "+" | ".join(HEADER)+" |","|"+"---|"*len(HEADER)]
    for row in totals(data):
        yield "| "+" | ".join(row)+" |"
    yield from ["",difference(data),"",TOTAL,"",RECOVERY,"","[Eight storage positions](storage.csv)",""]
