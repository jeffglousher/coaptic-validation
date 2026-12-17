"""Source-matched storage runs. Count bytes once, independent of security mode."""
from html import escape

import inline_body
from replay import require

LABEL="Block2 storage and reuse"
FILE="body-layout-1.json"
NAME=FILE[:-5]
CAPACITY=("Each App has four routes, one Call, no deferred slot, two Observe and four deduplication "
          "entries. One security context with four bindings is reserved even in unprotected mode. "
          "Each direction has two 1,152-byte datagrams and one 4,096-byte retained body slot. "
          "Block2 uses 1,024-byte blocks.")
SCOPE=("These are two builds of a Coaptic self-pair on Windows x64 loopback. Each row represents two "
       "runs in opposite halves of the same rotation. Both modes use the same image within a build. "
       "Sizes are structural. The difference between builds cannot identify a cause or a winner.")
TOTAL=("The total counts both Apps, one 2,001-byte static backing array and one 2,000-byte output. "
       "Each App already includes a 1,168-byte transport with 1,153 bytes of scratch. The 72-byte "
       "observer instance is outside this sum. Runtime, other locals, heap, peak stack and kernel costs "
       "are unmeasured. Do not add modes or repetitions.")
RECOVERY=("All eight runs refused the 1,999-byte output without changing it. The original assertions "
          "checked the retained response, pickup into 2,000 bytes, immediate release and another GET with "
          "a different token and body. Each run verified two bodies. The replay checks byte sums and "
          "counters. It cannot independently verify protection on the wire or repeat a byte comparison.")
HEADER=["Coaptic","Mode","Positions","Client B","Server B","Total B","Bodies","CoAP bytes"]


def rows(data):
    raw=data["record"]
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
        yield dict(index=index,repeat_index=7-index,mode=r["mode"],arm=arm,core=build["revision"],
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
        result=(f'One untouched short output, two exact bodies at collection, {row["datagrams"]} datagrams. '
                f'{row["client_app"]} B per App. Scoped total {row["scoped_total"]} B.')
        yield entry(LABEL,policy["case"],"pair","coaptic","coaptic","SmallDevice/Constrained · "+mode,
                    "PASS",result,row["pointer"],sample=f'Position {row["index"]}, matched {row["repeat_index"]}',
                    suite=row["suite"],collector=row["suite"],core=row["core"],refs=policy["rfc"],
                    obligation=policy["obligation"]+". "+policy["profile"]+" "+CAPACITY,
                    expected=policy["requirement"],stimulus=policy["seed"],oracle=policy["oracle"],
                    limits=policy["limits"]+" "+RECOVERY,
                    evidence=row["receipt"]+" · file "+data["pin"]+" · "+policy["procedure"],
                    images={"coaptic":"image "+row["image"]+" library "+row["library"]+
                            " archive "+build["archive"]+" lock "+build["lock"]})


def totals(data):
    all_rows=list(rows(data))
    for group in data["summary"]["rows"]:
        match=[r for r in all_rows if (r["arm"],r["mode"])==(group["arm"],group["mode"])]
        require(len(match)==2 and [r["receipt"] for r in match]==group["evidence"]
                and all(sum(r[k] for r in match)==group[k] for k in ("datagrams","coap_bytes","useful_bytes"))
                and sum(r["verified_bodies"] for r in match)==group["bodies"],"changed layout group")
        size=group["bytes"]
        yield [group["core"][:12],group["mode"]," and ".join(str(r["index"]) for r in match),
               str(size["client_app"]),str(size["server_app"]),str(size["scoped_total"]),
               str(group["bodies"]),str(group["coap_bytes"])]


def difference(data):
    old,new=[inline_body.REVS[k][:12] for k in ("before","candidate")]
    delta=-data["summary"]["saved"]
    return (f"Measured change from {old} to {new} in either mode is {delta:+d} B per App "
            f"and {2*delta:+d} B for the scoped total. Each row counts 8,000 useful bytes. "
            "CoAP bytes include requests and responses, without UDP or IP headers.")


def render(data,table):
    return ('<section id="storage"><h2>'+LABEL+'</h2><p>'+SCOPE+'</p><p>'+CAPACITY+'</p>'+
            table(HEADER,list(totals(data)),"One layout per build and mode · traffic summed over two runs")+
            '<p>'+escape(difference(data))+'</p><p>'+TOTAL+'</p><p>'+RECOVERY+'</p>'
            '<p><a href="storage.csv">Eight runs and build identities</a></p></section>')


def markdown(data):
    yield from ["","## "+LABEL,"",SCOPE,"",CAPACITY,"","| "+" | ".join(HEADER)+" |","|"+"---|"*len(HEADER)]
    for row in totals(data):
        yield "| "+" | ".join(row)+" |"
    yield from ["",difference(data),"",TOTAL,"",RECOVERY,"","[Eight storage runs](storage.csv)",""]
