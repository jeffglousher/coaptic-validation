"""Go /sink at its observed 64-byte preference. No global Q-Block grade."""
from contextlib import ExitStack
from copy import deepcopy
from datetime import datetime, timezone
from hashlib import shake_256
from pathlib import Path
import re
import secrets
from time import perf_counter_ns as now

import q1_server as q
import q_clock
import q_wall
from replay import require

b, x, times, same = q.b, q.x, q.times, q.same
NAME = "go-coap"
PARTS = tuple(f"block-{i}" for i in range(16))
STEPS = ("before", *PARTS[:-1], "between", PARTS[-1], "after", "ordinary", "recovery")
DEPENDENCIES = {
    "q1_server.py":"6b56f52ea09b813a1adee62866fd8b45e48aff8b711241a7da906a00b204394d",
    "q_clock.py":"24d8a69b544017b8c52fe5cbd23efa8e54230885329afbc5fa62869c4be4540d",
}
POLICY = dict(
    case="Q1-SERVER-64", parent="P-QBLOCK", scheduled=False, role="server", actor=NAME,
    rfc=[*q.POLICY["rfc"],"7959#section-2.9.1","7959#section-3.4","7252#section-5.3.1"], arms=list(q.ARMS),
    profile="plgd/go-coap 3.6.0 unprotected Windows IPv4 loopback. Two fresh native /sink "
            "servers. Independent sender and counter reader. Serial CON, NSTART 1, no retries.",
    procedure="Classic Block1 then Q-Block1. Try 16 x 64 bytes starting at NUM=0, SZX=2, "
              "Size1 1024 and a stable tag. Stop at refusal or unexpected response. Read effects "
              "before, immediately before the final block or after an early stop, and after. "
              "Verify a separate full PUT with a fresh tag and read back its effect.",
    expected="15 exact atomic Continue ACKs for classic or 15 Empty ACKs for Q1, then 2.04 stored "
             "and counts 0,0,1,2. For explicit Q1 refusal require exact first 4.02 naming 19, "
             "counts 0,0,0,1 and the complete classic control.",
    seed="Each process has a new 32-byte seed. First two bytes plus step modulo 65536 give MID. "
         "SHAKE256(seed || step) gives eight token bytes. Next three seed bytes and A or B give tag. "
         "Reuse the first upload token for classic blocks only, matching serial Go upload-1. "
         "Q1 uses a new token per request. The first attempt has identical token rules in both arms.",
    oracle="Replay exact inputs, server socket identities, shared worker clock and UTC launch intervals with 20 ms slack, correlated "
           "ACKs and counters. No transfer credit from an early reply, prefix or mere silence.",
    limits="Only this fixture and size. Q2, native client selection, 2000 B POST, performance and "
           "recovery from loss remain outside this observation. No alternative response forms "
           "or unsupported inference from 4.00, a negotiation or timeout.",
    ready_ns=q.POLICY["ready_ns"], deadline_ns=q.POLICY["deadline_ns"], quiet_ns=q.DRAIN,
    trial_ns=22*q.NS, body_sha256=q.POLICY["body_sha256"])


def header(suite, diagnostic):
    data = q.header(suite, diagnostic)
    require(Path(x.__file__).resolve() == b.HERE/"q_ext.py", "different base oracle")
    for module in (q, q_clock):
        path = Path(module.__file__).resolve()
        require(path == b.HERE/path.name and x.c.observe.digest(path) == DEPENDENCIES[path.name],
                "different base verifier")
    data["sources"]["q1_small.py"] = x.c.observe.digest(Path(__file__))
    data["sources"]["q_wall.py"] = x.c.observe.digest(Path(q_wall.__file__))
    return dict(data,schema="q1-server-small/1",policy=deepcopy(POLICY))


def pin(stage, suite, diagnostic):
    commands, base = q.pin(stage,suite,diagnostic)
    if not diagnostic:
        path = "cross-library/benchmark/q1_small.py"
        require(Path(__file__).resolve() == b.HERE/"q1_small.py" and
                b.git(b.SUITE.parent,"ls-files","--error-unmatch","--",path) == path,
                "uninstalled collector")
    doc = header(suite,diagnostic)
    same(doc["inputs"],base["inputs"],"changed server inputs")
    return commands[NAME],doc


def request(seed, arm, step):
    i = STEPS.index(step)
    # Match the retained native serial Block1 transaction. Only one CON is outstanding.
    index = STEPS.index(PARTS[0]) if arm=="classic" and step in PARTS else i
    token = shake_256(seed+bytes([index])).digest(8)
    mid = (int.from_bytes(seed[:2],"big")+i) & 65535
    opts = [(11,b"sink")]
    if step == "ordinary":
        body, tag = q.BODY, b"B"
        opts.append((12,b"*"))
    elif step in PARTS:
        n = PARTS.index(step)
        block = bytes([(n<<4) | (10 if n<15 else 2)])
        opts.extend(((12,b"*"), (19 if arm=="q1" else 27,block)))
        body, tag = q.BODY[n*64:n*64+64], b"A"
    else:
        return x.u.coap_message(1,mid,token,opts)
    opts.extend(((60,b"\x04\x00"),(292,seed[2:5]+tag)))
    return x.u.coap_message(3,mid,token,opts,body)


def advance(rep, arm, n):
    if arm == "q1":
        return rep["code"] == 0
    return (rep["code"] == 95 and rep["option"] == 27 and rep["fields"] == (n,True,2)
            and not rep["body"] and rep["size1"] is None)


def schedule(arm, replies):
    yield "before"
    for n,step in enumerate(PARTS[:-1]):
        yield step
        if not advance(replies[step],arm,n):
            yield "between"
            break
    else:
        yield "between"
        yield PARTS[-1]
    yield from ("after","ordinary","recovery")


def trial(arm, command, inputs):
    seed = secrets.token_bytes(32)
    row = dict(start=now(),end=None,seed=seed.hex(),binding=None,peer=None,origin=None,
               reader=None,events=[],ready=None,rechecked=None,issue=None)
    diagnostics, replies = {}, {}
    phase = "setup"
    try:
        with ExitStack() as stack:
            port,pid = stack.enter_context(b.server(command,diagnostics,include_pid=True,mode="serve"))
            worker,binding = x.owner(pid,"server",NAME,inputs)
            require(worker.pid == pid,"unexpected Go child")
            origin,reader = [stack.enter_context(b.datagram_socket()) for _ in range(2)]
            binding["birth_us"] = round(worker.create_time()*1e6)
            row.update(binding=binding,peer=port,origin=origin.getsockname()[1],
                       reader=reader.getsockname()[1],ready=now())
            phase = "wire"
            for step in schedule(arm,replies):
                sock = origin if step in PARTS or step=="ordinary" else reader
                tx = request(seed,arm,step)
                event = dict(step=step,request=tx.hex(),local=sock.getsockname()[1],start=now(),
                             owned=x.check_socket(worker,port))
                require(sock.sendto(tx,(b.LOOPBACK,port)) == len(tx),"short send")
                event["sent"] = now()
                raw,source = x.c.observe.receive_for(sock,POLICY["deadline_ns"])
                event["received"] = now()
                if source is None:
                    event.update(reply=None,port=None,end=now())
                    row["events"].append(event)
                    row["issue"] = "timeout"
                    break
                require(source == (b.LOOPBACK,port) and len(raw) <= 1472,"unexpected datagram")
                replies[step] = q.response(raw,tx,step)
                event.update(reply=raw.hex(),port=port)
                row["events"].append(event)
                phase = "quiet"
                try:
                    q.quiet(origin,reader)
                finally:
                    event["end"] = now()
                phase = "wire"
            phase = "liveness"
            require(worker.is_running(),"server exited")
            row["rechecked"] = x.check_socket(worker,port)
            require(not x.select.select([origin,reader],[],[],0)[0],"late datagram")
            phase = "shutdown"
        if diagnostics:
            row["issue"] = row["issue"] or phase
    except Exception:
        # No arbitrary peer output enters a public projection.
        row["issue"] = row["issue"] or phase
    row["end"] = now()
    return row


def outcome(arm, replies, events, issue, timed):
    blocks = [replies[k] for k in PARTS if k in replies]
    counts = [int(replies[k]["body"]) if k in replies else None
              for k in ("before","between","after","recovery")]
    sent = sum(e["step"] in PARTS for e in events)
    explicit = False
    if arm == "q1" and len(blocks)==1 and sent==1:
        tx = bytes.fromhex(events[1]["request"])
        explicit = events[1]["reply"] == (b"\x68\x82"+tx[2:12]+b"\xc0\xff"+q.UNKNOWN).hex()
    def result(status, reason):
        return dict(status=status, reason=reason, counts=counts, fragments_sent=sent,
                    first_code=blocks[0]["code"] if blocks else None,
                    last_code=blocks[-1]["code"] if blocks else None,
                    offered_bytes=blocks[-1]["offer"] if blocks else None,
                    explicit_refusal=explicit, issue=issue, within_budget=timed)
    if issue:
        return result("BLOCKED" if issue=="setup" else "PARTIAL",issue)
    if not timed:
        return result("PARTIAL","timing budget")
    if counts[0]!=0 or not q.stored(replies["ordinary"]) or counts[3]!=counts[2]+1:
        return result("PARTIAL","ordinary control or recovery failed")
    if counts[1]!=0 or (sent<16 and counts[2]!=0):
        return result("FAIL","effect before final body")
    if explicit:
        return result("NOT IMPLEMENTED","explicit 4.02 unknown option 19 on the first 64-byte request")
    if arm=="q1" and len(blocks)==1 and blocks[0]["code"]==130:
        return result("PARTIAL","4.02 refusal without the exact option diagnostic")
    if len(blocks)<16:
        last = blocks[-1]
        if last["code"] in (95,141) and last["offer"] and last["offer"]<64:
            return result("PARTIAL","smaller blocks offered")
        if arm=="q1" and last["code"]==95:
            return result("PARTIAL","Q1 Continue outside the Empty ACK profile")
        return result("FAIL","continuation not admitted or invalid")
    final = blocks[-1]
    option = 27 if arm=="classic" else 19
    valid_echo = final["option"] is None or (final["option"]==option and final["fields"]==(15,False,2))
    if (not valid_echo or final["code"]!=68 or final["body"]!=b"stored" or
            final["size1"] is not None or counts!=[0,0,1,2]):
        return result("FAIL","final receipt or effect count")
    return result("PASS","16 exact fragments, one effect and independent recovery PUT")


def replay_arm(row, arm, inputs, owners, tags):
    require(type(row) is dict and set(row) == {"start","end","seed","binding","peer","origin","reader",
            "events","ready","rechecked","issue"}, "trial schema")
    times(row["start"],row["end"])
    issue = row["issue"]
    require(issue in (None,"setup","wire","quiet","timeout","liveness","shutdown"), "unknown phase")
    require(type(row["events"]) is list and len(row["events"]) <= len(STEPS), "event count")
    require(re.fullmatch("[a-f0-9]{64}",row["seed"]), "seed")
    seed = bytes.fromhex(row["seed"])
    require(seed[2:5] not in tags and any(seed), "repeated tag")
    tags.add(seed[2:5])
    q.session(row,NAME,inputs,owners)
    timed = row["end"]-row["start"] <= POLICY["trial_ns"]
    if row["ready"] is not None:
        timed &= row["ready"]-row["start"] <= POLICY["ready_ns"]
    replies, mids, tokens = {}, set(), set()
    previous = row["ready"]
    steps = schedule(arm,replies)
    for i,event in enumerate(row["events"]):
        step = next(steps,None)
        require(step is not None and event.get("step")==step, "unexpected exchange")
        tx = request(seed,arm,step)
        require(tx[2:4] not in mids, "reused MID")
        if arm=="classic" and step in PARTS[1:]:
            require(tx[4:12] == bytes.fromhex(row["events"][1]["request"])[4:12], "changed classic token")
        else:
            require(tx[4:12] not in tokens, "reused request token")
        mids.add(tx[2:4])
        tokens.add(tx[4:12])
        # The shared two-block oracle calls the upload socket 'first' or 'last'.
        # Keep the validated NUM-specific request and original recorded step.
        kind = "first" if step in PARTS else step
        data = q.check_response(dict(event,step=kind),row,tx,kind,previous)
        previous = event["end"]
        last = i == len(row["events"])-1
        if data is None:
            require(last and issue=="timeout", "unexpected missing reply")
            break
        replies[step] = data
        timed &= event["received"]-event["sent"] <= POLICY["deadline_ns"]
        if not (issue=="quiet" and last):
            require(event["end"]-event["received"] >= q.DRAIN, "short quiet period")
    if issue == "timeout":
        require(row["events"] and row["events"][-1]["reply"] is None, "invented timeout")
    elif issue is None:
        require(next(steps,None) is None, "incomplete schedule")
    if row["rechecked"] is not None:
        check = row["rechecked"]
        times(previous,check["at"],row["end"])
        same(check,dict(port=row["peer"],worker=row["binding"]["worker"],at=check["at"]),
             "changed socket owner")
    else:
        require(issue is not None, "missing live owner")
    return outcome(arm,replies,row["events"],issue,timed)


def grade(pair, inputs):
    owners, tags = set(), set()
    classic, q1 = (replay_arm(pair[arm],arm,inputs,owners,tags) for arm in q.ARMS)
    q_clock.check_births((pair[arm],pair[arm]["binding"]) for arm in q.ARMS)
    status, reason = q1["status"], q1["reason"]
    comparable = classic["status"] == "PASS"
    if not comparable:
        if status in ("PASS","NOT IMPLEMENTED"):
            status = "PARTIAL"
        reason += ". The classic control reported "+classic["reason"]
    return dict(status=status, classic=classic, q1=q1, counts=q1["counts"], reason=reason,
                comparable=comparable, first_code=q1["first_code"], full_transfer="NOT TESTED")


def verify(doc, suite, diagnostic=False):
    same({k:v for k,v in doc.items() if k not in ("start","end","finished","rows")},
         header(suite,diagnostic), "changed source or policy")
    require(datetime.fromisoformat(doc["finished"]).tzinfo == timezone.utc and
            type(doc["rows"]) is dict and set(doc["rows"]) == {NAME}, "capture scope")
    previous = doc["start"]
    pair = doc["rows"][NAME]
    require(set(pair) == {"classic","q1","result"}, "missing matched arm")
    for arm in q.ARMS:
        row = pair[arm]
        times(previous,row["start"],row["end"],doc["end"])
        previous = row["end"]
    result = grade(pair,doc["inputs"])
    same(pair["result"],result, "stale Q1 verdict")
    q_wall.verify(doc)
    return {NAME:result}


def acquire(stage, suite, diagnostic=False):
    stage = Path(stage).resolve(strict=True)
    command, data = pin(stage,suite,diagnostic)
    doc = dict(data,start=now(),rows={NAME:{}})
    pair = doc["rows"][NAME]
    for arm in q.ARMS:
        pair[arm] = trial(arm,command,doc["inputs"])
    pair["result"] = grade(pair,doc["inputs"])
    doc.update(end=now(),finished=datetime.now(timezone.utc).isoformat())
    same(pin(stage,suite,diagnostic)[1],data, "changed inputs during acquisition")
    verify(doc,suite,diagnostic)
    return doc
