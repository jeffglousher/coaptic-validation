"""Private, offline reconciliation of the two historical Ethernet captures."""
from collections import Counter
from hashlib import sha1
from pathlib import Path
from statistics import median

from edhoc_archive import ARCHIVE
import lan_view
from replay import require
from sequential_view import direct


LABEL = "Physical LAN reads"
MONITOR = "LAN management"
CODEC = "Python socket + aiocoap codec"
SERVER = "612d07920802e85ce6c357e291503b2d8ffa4bc5"
SERVER_PATH = "tools/esphome/components/libcoap_benchmark/libcoap_benchmark.cpp"
SOURCES = {
    SERVER_PATH: "b5f26cb03b6ffa3a6f5c8ee387dc57d0cf86eef9",
    "cross-library/benchmark/lan_client.py": "2316c6fc13983be152daee2404ca4fc5f7a9bf4f",
    "tools/esphome/read_ack_wire.py": "10d7c17af8379a267db0dd53393ffa7fa7b0867c",
}
IMAGE = "../results.json#/ethernet_trial/capture/images/0"
END = 30_000_000_000


def bursts(run, socket):
    """Count actual wire events independently from the device handler counter."""
    capture = run["capture"]
    seen = set()
    for index,group in enumerate(capture["groups"]):
        raw = [(d,bytes.fromhex(s)) for _,d,s in group["trace"]]
        lengths = Counter((d,p[0],p[1]) for d,p in raw)
        expected = ({("send",70,1):50,("recv",102,69):26,("recv",70,69):24,
                     ("send",96,0):24,("recv",96,0):24} if socket else
                    {("send",72,1):32,("recv",104,69):32})
        require(lengths==expected,"unexpected CoAP header or direction")
        # Each separate response triggers a second server_get invocation.
        requests = sum(d=="send" and p[1]==1 for d,p in raw)
        separate = sum(d=="recv" and p[:2]==b"\x46\x45" for d,p in raw)
        mids = [p[2:4] for d,p in raw if d=="recv" and p[:2]==b"\x46\x45"]
        require(len(mids)==len(set(mids))==separate,"reused separate CON within a group")
        ops = group["result"]["operations"] if socket else group["rows"][1:-1]
        signature = tuple(o["elapsed_ns"] for o in ops)
        require(signature not in seen and len(ops)==(32 if socket else 24),"duplicated or missing burst")
        seen.add(signature)
        # Preserve ordinals and durations. Exclude identifiers, packet fields and timestamps.
        pos = 2 if socket else 0
        samples = []
        prefix = run["evidence"]+"/capture/groups/"+str(index)
        for j,o in enumerate(ops):
            mode = o["exchange"] if socket else "piggyback"
            blocks = 2 if o["path"]=="large" else 1
            last = pos+blocks*(4 if mode=="separate-con" else 2)
            segment = raw[pos:last]
            elapsed = o["elapsed_ns"]
            span = group["trace"][last-1][0]-group["trace"][pos][0]
            require(0<span<=elapsed and sum(p[1]==69 for _,p in segment)==blocks,
                    "packet interval detached from read")
            if socket:
                require([len(p) for _,p in segment]==[n for b in o["blocks"] for n in b["wire_bytes"]],
                        "direct wire lengths")
            source = prefix+("/result/operations/"+str(j) if socket else "/rows/"+str(j+1))
            samples.append(dict(burst=index+1,ordinal=j+1,path=o["path"],mode=mode,blocks=blocks,
                body=o["verified_bytes" if socket else "bytes"],elapsed_ns=elapsed,trace_span_ns=span,
                first_trace_index=pos,datagrams=len(segment),sent_bytes=sum(len(p) for d,p in segment if d=="send"),
                received_bytes=sum(len(p) for d,p in segment if d=="recv"),origin=source))
            pos=last
        require(pos+(2 if socket else 0)==len(raw),"unaccounted wire events")
        omitted = group["result"]["identity_checks"] if socket else 0
        require(omitted==(2 if socket else 0) and sum(s["blocks"] for s in samples)+omitted==requests,
                "GET or identity count")
        yield dict(burst=index+1,reads=len(ops),excluded_identity=omitted,gets=requests,
                   separate_responses=separate,datagrams=len(raw),useful_bytes=sum(s["body"] for s in samples),
                   origin=prefix,samples=samples)


def monitoring(capture,socket,original):
    # These two log receipts are observations on the host clock. The device
    # tears down its context before emitting CLEANUP, which can arrive early
    # relative to the nominal end if the readiness message took longer.
    cutoff=capture["events"][-2][0]
    windows = [] if socket else [(g["start"]+g["trace"][0][0],g["start"]+g["trace"][-1][0])
                                 for g in capture["groups"]]
    require(0<cutoff<END and all(0<lo<hi<cutoff for lo,hi in windows),"unexpected LAN clock bounds")
    during=capture["health"]["during"]
    for i,nominal in enumerate(original):
        label=nominal["proxy"]
        samples=during["samples"][label]
        zones=[]
        for t,r in samples:
            if t<0 or t-r>END:
                zone="outside nominal window"
            elif t-r<0 or t>END:
                zone="crossing nominal boundary"
            elif t-r>cutoff:
                zone="after cleanup within nominal window"
            elif t>cutoff:
                zone="crossing cleanup"
            elif socket:
                zone="between receipts"
            elif any(a<=t-r and t<=b for a,b in windows):
                zone="burst"
            else:
                require(all(t<a or t-r>b for a,b in windows),"unassigned partial burst")
                zone="background"
            zones.append(zone)
        require(zones.count("outside nominal window")==nominal["outside_service"]
                and zones.count("crossing nominal boundary")==nominal["crossing"]
                and zones.count("burst")==nominal.get("inside",0)
                and zones.count("after cleanup within nominal window")==int(not socket)
                and "crossing cleanup" not in zones,"management attribution")
        def subset(*names):
            return [r for (_,r),z in zip(samples,zones,strict=True) if z in names]
        rtts=subset("between receipts","burst","background")
        require(len(rtts)+int(not socket)==nominal["in_service"],"incorrect receipt sample")
        m=dict(proxy=label,probes=len(samples),during_ms=nominal["during_ms"],spacing_ms=nominal["spacing_ms"],
               scans=nominal["scans"],receipt_scans=sum(0<=t<=cutoff for t,_ in during["scanner"]),
               between=len(rtts),between_ms=round(median(rtts)/1e6,3),after_cleanup_in_nominal=int(not socket),
               zones=zones,rtts_ns=[r for _,r in samples],reboots={})
        if not socket:
            for field in ("burst","background"):
                values=subset(field)
                m[field]=len(values)
                m[field+"_ms"]=round(median(values)/1e6,3)
            require(m["burst"]==6 and m["background"]==467 and m["burst_ms"]==nominal["inside_ms"],
                    "changed LAN burst coverage")
        m["other_phases"]={}
        for phase in ("before","idle","after"):
            health=capture["health"][phase]
            values=health["samples"][label]
            rtts=[r for _,r in values]
            gaps=[b[0]-a[0] for a,b in zip(values,values[1:])]
            m["other_phases"][phase]=dict(rtts_ns=rtts,median_ms=round(median(rtts)/1e6,3),
                                          spacing_ms=round(median(gaps)/1e6,3),scans=len(health["scanner"]))
        for phase in ("deploy","restore"):
            series=capture["transitions"][phase][i]
            gaps=[None]+[b[0]-a[0] for a,b in zip(series,series[1:])]
            values=[None if v=="TimeoutError" else v for _,v in series]
            require([values.count(None),len(values)]==nominal["transitions"][phase],"wrong transition")
            m["reboots"][phase]=dict(start_gaps_ns=gaps,rtts_ns=values)
        yield m


def collect(archive,scheduled):
    # lan_view pins both input sections and runs both protocol oracles first.
    for name,blob in SOURCES.items():
        raw=(Path(__file__).resolve().parents[2]/name).read_bytes().replace(b"\r\n",b"\n")
        require(sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==blob,
                "changed LAN replay source "+name)
    items=list(lan_view.results(archive))
    direct.same(items,scheduled,"different reviewed LAN result")
    first=archive["ethernet_trial"]
    image=first["capture"]["images"][0]
    require(image["role"]=="trial" and first["server_source"]==SERVER
            and archive["lan_client"]["server"]=="ethernet_trial.capture.images[0]","physical image reference")
    for index,(key,item) in enumerate(zip(lan_view.EXPECTED,items,strict=True)):
        src=archive[key]
        socket=index==0
        capture=src["capture"]
        run=dict(capture=capture,evidence=item["evidence"])
        item.update({k:src[k] for k in ("requirement","oracle","procedure","applicability","rfc","recovery")})
        item.update(archive_sha256=ARCHIVE,section_sha256=lan_view.EXPECTED[key],
                    package=first["package"],server_build=first["build"],image_pointer=IMAGE,
                    client_build=src["applicability"] if socket else src["build"],
                    suite=src["client_source"] if socket else src["stage"]["suite"]["commit"],
                    binary_sha256=None if socket else src["binary_sha256"],
                    bursts=list(bursts(run,socket)),closure_timeouts=capture["closure"].count("TimeoutError"))
        item["handler_calls"]=capture["events"][-1][2]["calls"]
        require(sum(b["gets"]+b["separate_responses"] for b in item["bursts"])==item["handler_calls"],
                "unreconciled handler calls")
        for row in item["reads"]:
            samples=list(selected(item,row))
            require(len(samples)==row["count"] and Counter(s["burst"] for s in samples)=={1:8,2:8,3:8}
                    and all(s["body"]==row["body"] for s in samples),"incomplete LAN series")
        item["nominal_monitoring"]=item.pop("monitoring")
        item["monitoring"]=list(monitoring(capture,socket,item["nominal_monitoring"]))
    return items


def selected(item,row):
    return (s for b in item["bursts"] for s in b["samples"] if (s["path"],s["mode"])==(row["path"],row["mode"]))


def sample_rows(items):
    for i,item in enumerate(items):
        for j,b in enumerate(item["bursts"]):
            for k,s in enumerate(b["samples"]):
                yield dict(trial=item["id"],**s,pointer=f"#/lan/{i}/bursts/{j}/samples/{k}")


def monitor_rows(items,transition):
    for i,item in enumerate(items):
        for j,m in enumerate(item["monitoring"]):
            path=f"#/lan/{i}/monitoring/{j}"
            for phase in (("deploy","restore") if transition else ("before","idle","during","after")):
                branch="reboots" if transition else "other_phases"
                values=m if phase=="during" else m[branch][phase]
                root=path if phase=="during" else path+"/"+branch+"/"+phase
                for k,v in enumerate(values["rtts_ns"]):
                    record=dict(trial=item["id"],proxy=m["proxy"],phase=phase,ordinal=k+1,
                                result="timeout" if v is None else "reply",rtt_ns=v,
                                pointer=root+"/rtts_ns/"+str(k))
                    if transition:
                        record["start_gap_ns"]=values["start_gaps_ns"][k]
                    else:
                        record["window"]=values["zones"][k] if phase=="during" else phase
                    yield record


def exports(items,csv_text):
    groups=[dict(trial=item["id"],**{k:v for k,v in b.items() if k!="samples"},
                 pointer=f"#/lan/{i}/bursts/{j}") for i,item in enumerate(items) for j,b in enumerate(item["bursts"])]
    return {"lan-groups.csv":csv_text(groups),"lan-reads.csv":csv_text(list(sample_rows(items))),
            "lan-monitor.csv":csv_text(list(monitor_rows(items,False))),
            "lan-reboots.csv":csv_text(list(monitor_rows(items,True)))}
