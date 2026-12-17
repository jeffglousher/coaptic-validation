"""Replay the historical Windows wait-mode control without relying on its client decoder."""
from hashlib import sha256
from statistics import median
import subprocess
from pathlib import Path

from network_sources import original
from replay import require
from scope_gate import seal
import wait_control

NAME="wait_control"
SOURCE="a479069fb560668ccf5ee74e1fb8512917b92cb048d418e6028346ade2dcbd2e"
RUNNER="23d2105aebdd1df17f9e5eb0169478ff0f74e49d"
CORE="41ea693f0537f17447a6643aa45134d352d60d64"
IMAGE="e0d26323d3caffca5ab828e471818fcd83f1bfddcfa6bcd32e275bb3195275b6"
ADAPTER="0ec67194dfa605a17288071223e7eb386838ba5dbc1a68c48aea38fe90e5d7f1"
WAIT="22936be40545276989cc2253b3825a513b37b6b1e9a98d0f02e69ce50f55da61"
WIRE="18ccc08d3069ea0d04fdbb3fc5bcb2b1252c81582e39296f3cf75b511a64bf64"
# Common reporting unit of the archived samples, with no independent resolution calibration.
TICK_NS=15_625_000
ORDER="ABBABAAB"
SCRIPTS={
    "wire.py":"7f7adabb85325d79cf6bd4f2d8ac0893b8cb62c9e856d4195d3cf1fe23ae222d",
    "stability.py":"b1e9a2fb4069d9de8a57af6721b1a115e7c4191780ae333f33ae1212b27e7e47",
    "stability_audit.py":"123debbce1c8eab1e9233c75656e517f5b2fe17909f6ee9182853dccf2b31937",
    "wait_control.py":"4e97bb9eb5b52803c97b73096094cc5ac76ce8a6ea5448ff5391cac7168131a7",
}


def raw_pair(read,block):
    """Reconstruct the exact captured fixture. Other encodings may also be valid."""
    require(type(read) is type(block) is int and 0<=read<14 and 0<=block<16,"bad wait position")
    ident=(1+16*read+block).to_bytes(2,"big")
    label=ident+ident
    # URI-Path large, Block2 SZX 2. ACK has ETag large-v1 and Content-Format 42.
    tx=b"\x42\x01"+label+b"\xb5large\xc1"+bytes([16*block+2])
    chunk=bytes((n+53*(n//256))%256 for n in range(64*block,64*(block+1)))
    rx=(b"\x62\x45"+label+b"\x48large-v1\x81\x2a\xb1"
        +bytes([16*block+2+(8 if block<15 else 0),255])+chunk)
    return tx.hex(),rx.hex()


def verify_frames(window):
    """Prove the expected bytes directly, including metadata and IDs at each offset."""
    reads=window["reads"]
    require(len(reads)==14,"wrong wait read count")
    pair=None
    times=[]
    for j,row in enumerate(reads):
        packets=row["datagrams"]
        ns=row["elapsed_ns"]
        require(len(packets)==32 and type(ns) is int and ns>0,"missing packet or time")
        times.append(ns)
        for k in range(16):
            for n,(direction,raw) in enumerate(zip(("reference-to-server","server-to-reference"),
                                                  raw_pair(j,k),strict=True)):
                event=packets[2*k+n]
                ports=event["local_port"],event["peer_port"]
                if pair is None:
                    pair=ports
                require(ports==pair and ports[0]!=ports[1] and all(type(p) is int and 0<p<65536 for p in ports)
                        and event["direction"]==direction and event["hex"]==raw,"changed socket or Block2 packet")
    return pair,times


def counters(window):
    first,last=window["before_idle"],window["after_idle"]
    ticks=[]
    result={}
    for label,s in (("before",first),("after",last)):
        t=s["cpu_seconds"]*10**9/TICK_NS
        require(t.is_integer() and t>=0,"unexpected CPU duration for this capture")
        ticks.append(int(t))
        for name in ("private","rss","peak_wset"):
            require(type(s[name]) is int and s[name]>0,"invalid adapter memory")
            result[label+"_"+name+"_bytes"]=s[name]
        require(s["peak_wset"]>=s["rss"],"impossible working set")
    require(last["peak_wset"]>=first["peak_wset"] and ticks[1]>=ticks[0],"decreasing cumulative counter")
    return dict(before_ticks=ticks[0],after_ticks=ticks[1],idle_ticks=ticks[1]-ticks[0],**result)


def collect(archive):
    run=archive[NAME]
    require(seal(run)==SOURCE,"changed wait capture")
    proof=run["preflight"]
    build=proof["bundled_build"]
    artifact=build["artifacts"]["coaptic-udp"]
    impl=proof["implementations"]["coaptic"]
    require(run["runner"]==RUNNER and run["core"]["candidate_commit"]==CORE and run["artifact"]==IMAGE
            and artifact["fresh"] is True and build["exit"]==0 and impl["built_in_run"] is True
            and impl["bundled_adapter_source_sha256"]==ADAPTER and proof["input_sha256"]["wire.py"]==WIRE
            and proof["environment"]["transport"]=="IPv4 UDP loopback","wrong adapter provenance")
    decision=wait_control.grade(run)
    require(seal(decision)==seal(run["decision"]) and decision["passed"] is True,"different wait decision")
    sockets=set()
    clocks=set()
    windows=[]
    templates=[]
    for j in range(14):
        templates.append([dict(block=k,tx=a,rx=b) for k in range(16) for a,b in [raw_pair(j,k)]])
    for i,(arm,w) in enumerate(zip(ORDER,run["windows"],strict=True)):
        pair,times=verify_frames(w)
        require(w["arm"]==arm and w["sha256"]==IMAGE and pair not in sockets and seal(times) not in clocks,
                "reused wait receipt")
        sockets.add(pair)
        clocks.add(seal(times))
        measured=times[2:]
        windows.append(dict(index=i,arm=arm,mode=w["mode"],receipt=seal(w),socket_pair=i,
                            idle_ns=w["idle_ns"],reads_ns=times,low_ns=min(measured),p50_ns=median(measured),
                            p95_ns=max(measured),spread_ns=max(measured)-min(measured),first_ns=times[2],
                            **counters(w)))
    for arm in "AB":
        cohort=[r for r in windows if r["arm"]==arm]
        require([r["idle_ticks"]*TICK_NS/r["idle_ns"] for r in cohort]==decision["idle_cpu_fraction"][arm],
                "wrong idle CPU fraction")
        require([r["p95_ns"] for r in cohort]==decision["window_p95_ns"][arm],"wrong window tails")
    return dict(capture=SOURCE,runner=RUNNER,core=CORE,image=IMAGE,policy=run["policy"],decision=decision,
                preflight=seal(proof),environment=proof["environment"],configuration=impl["configuration"],
                adapter=ADAPTER,wait_source=WAIT,scripts=SCRIPTS,inputs=proof["input_sha256"],cargo_fresh=True,
                templates=templates,windows=windows)


def adjacent(data):
    rows=data["windows"]
    for i in range(0,8,2):
        a,b=sorted(rows[i:i+2],key=lambda r:r["arm"])
        require((a["arm"],b["arm"])==("A","B"),"wrong adjacent comparison")
        for metric in ("p50_ns","p95_ns","first_ns"):
            yield dict(pair=i//2,order=ORDER[i:i+2],sleep=a["index"],readiness=b["index"],metric=metric,
                       sleep_ns=a[metric],readiness_ns=b[metric],difference_ns=b[metric]-a[metric],
                       change_percent=100*(b[metric]/a[metric]-1))


def sources(data,core):
    def checked(path,expected,crlf=False):
        buf=original(RUNNER,"cross-library/"+path).replace(b"\r\n",b"\n")
        if crlf:
            buf=buf.replace(b"\n",b"\r\n")
        require(sha256(buf).hexdigest()==expected,"wrong wait source "+path)
    for name,digest in SCRIPTS.items():
        checked("benchmark/"+name,digest)
    for name in ("benchmark.py","cases.json","capabilities.json","report.py"):
        checked("benchmark/"+name,data["inputs"][name],True)
    checked("Cargo.lock",data["inputs"]["Cargo.lock"])
    checked("peers/coaptic-udp/src/main.rs",ADAPTER,True)
    raw=subprocess.check_output(["git","show",CORE+":examples/support/udp_wait.rs"],cwd=core)
    require(sha256(raw).hexdigest()==WAIT,"different wait helper")


if __name__=="__main__":
    import argparse
    import audit_release
    import driver_sources
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("core",type=Path)
    args=p.parse_args()
    archive=audit_release.load_archive()
    driver_sources.verify(driver_sources.collect(archive))
    sources(collect(archive),args.core)
    print("Matched 66 driver inputs, archived checkout scripts, server adapter and wait helper.")
