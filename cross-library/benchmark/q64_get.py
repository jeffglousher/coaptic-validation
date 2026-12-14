"""Native Go Q-Block2 across set boundaries. Reuse every image from the 64 B POST."""
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path
import subprocess
import sys
import time

import q64 as source
import q64_view as previous
from q64 import p, require


POLICY = dict(case="P-QBLOCK-GO392-GET-64",obligation="Conditional",schema="q64-download/1",
    rfc=["9177#section-"+s for s in ("4.2","4.4","4.6","6","7.1","7.2")]+
        ["7252#section-4.2","7252#section-4.7","7252#section-5.3"],
    inputs=previous.SHA,client=previous.IMAGE,servers=source.SERVERS,order=source.ORDER,
    requirement="Deliver the entire representation with correct identity, tracking and receipts.",
    applicability="Independent Go 3.9.2 client, one process per unprotected GET /large, Windows "
        "IPv4 UDP loopback. Two Coaptic releases and stock libcoap. Same binaries as q64.",
    seed="2,000 bytes, byte i equals i modulo 251. Preserve native IDs and tokens.",
    procedure="One fresh client and server per arm. CON GET with Q-Block2 NUM 0, M 1, SZX 2. "
        "No driver retry or intervention. Native 12 s timeout with 4 s process guard. Keep "
        "the relay active for at least 100 ms after exit, and require a live clean server.",
    expected="32 ordered fragments, stable ETag, Size2 2000 and transfer token, exact M and NUM. "
        "Either Empty ACK then NON data, or piggyback then CON replies with matching Empty ACKs. "
        "Check every subsequent request and its token if the client solicits a new set. "
        "Require the exact 2.05 application receipt and the independent wire bytes.",
    oracle="Replay both relay directions and the process receipt. A missing required ACK or "
        "an incomplete native delivery with an intact observer fails this fixture. "
        "An observer interruption or an unrecognized exchange requires separate review.",
    limits="One transfer per arm. Retain the two response modes separately. No ranking, "
        "general conformance, link loss, protection, congestion or Go 3.6.0 claim.",
    drain_ns=100_000_000,guard_s=16,limit=512*1024)


def inputs(stage):
    images,rust = source.servers(stage)
    path = stage/"q64-1"
    exe = path/"q64.exe"
    require(p.b.digest(path/"capture.json")==previous.SHA and p.b.digest(exe)==previous.IMAGE
            and all((path/k).read_bytes()==v for k,v in source.client_sources().items()),
            "changed Go client")
    base = p.b.load(path/"capture.json")
    previous.build(base)
    previous.outcomes(base)
    require(base["rust"]==rust,"server evidence mismatch")
    return exe,images,dict(control=source.environment(),collector=source.source(sys.modules[__name__]))


def get(client,server,exe):
    now = time.perf_counter_ns
    with p.serve(exe,server,False) as (ready,proc,logs):
        st = dict(operation="large",server=ready)
        with p.relay(ready["port"],st) as relay:
            st.update(front=list(relay.front.getsockname()),back=list(relay.back.getsockname()),
                      trace=relay.trace,start=now())
            out = subprocess.run([str(client),"client",str(relay.number),"large"],
                                 capture_output=True,timeout=POLICY["guard_s"])
            st["returned"] = now()
            st["result"] = dict(exit_code=out.returncode,line=out.stdout.decode("ascii").rstrip("\r\n"),
                                diagnostic=sha256(out.stderr).hexdigest() if out.stderr else None)
            time.sleep(POLICY["drain_ns"]/1e9)
            st["drained"] = now()
        st.update(finish=now(),alive=proc.poll() is None)
    st["clean"] = (logs.stdout_after_ready_complete and not logs.stdout_after_ready_truncated
                   and not logs.stdout_after_ready_error and not logs.stdout_after_ready)
    return st


def capture(stage,dest):
    require(dest.parent==stage and not dest.exists() and not dest.is_relative_to(p.q.ROOT),
            "new private output required")
    client,servers,identity = inputs(stage)
    doc = dict(policy=POLICY,inputs=identity,started=datetime.now(timezone.utc).isoformat(),runs={})
    for name in source.ORDER:
        try:
            st = get(client,p.C if name==p.C else p.APP,servers[name])
        except (OSError,ValueError,RuntimeError,subprocess.SubprocessError) as exc:
            st = dict(incomplete=type(exc).__name__)
        doc["runs"][name] = st
        print(name[:7],len(st.get("trace",[])),st.get("result",{}).get("exit_code"),
              st.get("incomplete",""),flush=True)
    doc["finished"] = datetime.now(timezone.utc).isoformat()
    require(inputs(stage)==(client,servers,identity),"changed acquisition")
    raw = p.encoded(doc)
    require(len(raw)<=POLICY["limit"],"receipt limit")
    with dest.open("xb") as out:
        out.write(raw)
    print(sha256(raw).hexdigest(),len(raw))


if __name__=="__main__":
    capture(*(Path(k).resolve() for k in sys.argv[1:]))
