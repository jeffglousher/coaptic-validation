"""Measure the post-exit observation interval for one synthetic local stock C response."""
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import time

import plgd_receipt as native
from plgd_receipt import p, require

WIRE = "2e0541ce65a825e214c0cf1722c55405a0cd1ee4c80f3679f59836c021bc1e18"
CASE = p.GO+"->libcoap/oscore"
POLICY = dict(id="PLGD-C-INITIAL-ACK", original=WIRE, order=24, interval_ns=100_000_000,
    budget_ns=16_000_000_000, rfc=["7252#section-4.2","7252#section-5.2.2","8613#section-8"],
    scope="Go 3.9.2 OSCORE client, stock libcoap 4.3.5 server. Same images, loopback and "
          "C.1 fixtures as the wire comparison. No Coaptic peer in these controls.",
    procedure="One fresh server and client per initial GET. Observe the same exchange at client "
              "process return and after 100 ms with relay still active. No other operations, "
              "packet interventions or repetitions on any individual server.",
    expected="Echo followed by the retry, an Empty ACK, the separate CON and its matching "
             "client ACK. Require the independent protected payload and client result. "
             "Keep any missing ACK as a failed transcript. Keep each measured drain interval.",
    oracle="plgd_ack_view.check and provider_oscore.exchange",
    limits="The two boundaries share one observation. Timestamps refer to relay receipt. "
           "Only a matching ACK after client process return shows a later observation here. "
           "A missing packet does not locate a cause. The control cannot repair or attribute "
           "the original loss. No retransmission window, speed or deployment claim.")


def identity(stage):
    images, proof = native.inputs(stage)
    file = stage/"q-1e43e51/wire-1.json"
    require(p.b.digest(file) == WIRE, "changed original")
    return images, dict(suite=proof["suite"], original=WIRE, client=native.BINS["protected"],
                        server=native.BINS[p.C], sources=p.sources(),
                        collector=sha256(Path(__file__).read_bytes().replace(b"\r\n", b"\n")).hexdigest())


def trial(images):
    now = time.perf_counter_ns
    with p.serve(images[p.C],p.C,True) as (ready,server,logs):
        step = dict(operation="initial")
        with p.relay(ready["port"],step) as relay:
            step.update(front=list(relay.front.getsockname()), back=list(relay.back.getsockname()),
                        trace=relay.trace, start=now())
            res = subprocess.run([str(images["protected"]),"client",f"127.0.0.1:{relay.number}","0"],
                                 timeout=16,capture_output=True)
            step["returned"] = now()
            step["result"] = dict(exit_code=res.returncode, line=res.stdout.decode("ascii").rstrip("\r\n"),
                                  diagnostic=sha256(res.stderr).hexdigest() if res.stderr else None)
            time.sleep(POLICY["interval_ns"]/1e9)
            step["drained"] = now()
        step["finish"] = now()
        step["alive"] = server.poll() is None
        step["server"] = ready
    step["clean"] = (logs.stdout_after_ready_complete and not logs.stdout_after_ready_truncated
                     and not logs.stdout_after_ready_error and not logs.stdout_after_ready)
    return step


def capture(stage, dest):
    require(not dest.exists() and not dest.is_relative_to(p.q.ROOT), "new private location required")
    images, proof = identity(stage)
    data = dict(policy=POLICY,inputs=proof,started=datetime.now(timezone.utc).isoformat(),steps=[])
    for i in range(POLICY["order"]):
        try:
            step = trial(images)
        except Exception as exc:
            step = dict(incomplete=type(exc).__name__)
        data["steps"].append(step)
        print(i,len(step.get("trace",[])),step.get("incomplete",""),flush=True)
    data["finished"] = datetime.now(timezone.utc).isoformat()
    require(identity(stage) == (images,proof), "changed controls")
    raw = p.encoded(data)
    require(len(raw) <= 256*1024, "receipt limit")
    with dest.open("xb") as f:
        f.write(raw)
    print(sha256(raw).hexdigest(),len(raw))


if __name__ == "__main__":
    capture(*(Path(k).resolve() for k in sys.argv[1:]))
