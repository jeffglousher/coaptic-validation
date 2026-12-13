"""Matched direct 512-byte PUT fragments for the retained /sink servers.

An independent driver sends the requests. Only the endpoint can assemble
the body. No claims about the two native 2000-byte transfers in P-QBLOCK.
"""
from contextlib import ExitStack
from datetime import datetime, timezone
from hashlib import sha256, shake_256
from pathlib import Path
import platform
import re
import secrets
import sys
from time import perf_counter_ns as now

from q_clock import check_births
import q_ext as x
from replay import require
import wire

b = x.b
same, times = x.equal, x.times
ARMS = ("classic", "q1")
STEPS = ("before", "first", "between", "last", "after", "ordinary", "recovery")
NS, DRAIN = x.NS, x.DRAIN
BODY = wire.LARGE_BODY
UNKNOWN = b"unknown critical option(s): 19"
POLICY = dict(
    case="Q1-SERVER-512", parent="P-QBLOCK", role="server", scheduled=False,
    rfc=["9177#section-4.1", "9177#section-4.2", "9177#section-4.3",
         "9177#section-4.6", "9177#section-6", "9177#section-7.1",
         "7959#section-2.3", "7959#section-2.5", "7252#section-5.4.1", "9175#section-3.3"],
    profile="Unprotected Windows IPv4 loopback. One fresh server per arm. One upload socket "
            "and one independent readback socket. Serial CON, NSTART 1. No loss or retries.",
    procedure="Try classic Block1 then Q-Block1 on /sink. Each admission uses 512 + 512 bytes, "
              "SZX 5, Size1 1024, CF 42, a stable Request-Tag, fresh tokens and MIDs. GET before, "
              "between and after. Stop the transfer on a terminal response or size negotiation. "
              "Check a new complete unsegmented PUT under a different tag and read back again.",
    expected="Classic 2.31 with Block1 NUM=0 M=1 SZX=5. Q1 Empty ACK. Then 2.04 stored, "
             "no fallback and effect counts 0,0,1,2. Record offered sizes and response codes.",
    oracle="Exact synthetic inputs and correlated responses, independently sampled effects, "
           "socket ownership, shared clock offset with 20 ms slack per birth and deadlines. The adapter only counts accepted complete bodies.",
    seed="Fresh 32-byte seed per arm. SHAKE256 over the seed and step determines the token. "
         "Seed-derived consecutive MIDs and distinct four-byte transaction tags.",
    limits="Only this server profile. No Q2, client, 2000-byte POST /upload, interoperability, "
           "performance or crash recovery credit. No unsupported inference from silence. "
           "Only Empty ACK and a piggybacked final response with the last request token are graded. "
           "2.31 on a CON Q1 is outside this strict profile. An ordinary 4.00 does not "
           "identify an unsupported option. A differing classic negotiation is not equivalent.",
    ready_ns=5*NS, deadline_ns=2*NS, quiet_ns=DRAIN, trial_ns=22*NS,
    body_sha256=sha256(BODY).hexdigest(), order=list(x.PEERS), arms=list(ARMS))


def header(suite, diagnostic):
    require(type(diagnostic) is bool and re.fullmatch("[0-9a-f]{40}", suite), "suite identity")
    files = [Path(__file__), b.HERE/"upload_trace.py", b.HERE/"q_ext.py", b.HERE/"q_clock.py"]
    return dict(schema="q1-server/1", suite=suite, diagnostic=diagnostic, inputs=x.source(),
                policy=POLICY, sources={file.name:x.c.observe.digest(file) for file in files})


def pin(stage, suite, diagnostic):
    require(b.git(b.SUITE.parent, "rev-parse", "HEAD") == suite, "changed suite")
    data = header(suite, diagnostic)
    require(Path(x.__file__).resolve() == b.HERE/"q_ext.py", "different base oracle")
    if diagnostic:
        commands = {"go-coap":[stage/"upload-native/upload-coap.exe"],
                    "coap-rs":[stage/"upload-rust/final/rs-upload.exe"],
                    "aiocoap":[Path(sys.executable), "-I", "-B", b.PEERS/"upload_aiocoap.py"]}
        for peer, cmd in commands.items():
            require(b.digest(cmd[0]) == data["inputs"]["server"][peer] and
                    b.capture([*cmd, "version"]) == data["inputs"]["versions"][peer],
                    "changed server")
        x.check_host(data["inputs"], platform.platform(), platform.machine(), sys.version,
                     x.c.psutil.__version__)
        require(x.c.observe.identity()["package_sha256"] == data["inputs"]["python_package"],
                "changed Python package")
    else:
        require(Path(__file__).resolve() == b.HERE/"q1_server.py" and
                b.git(b.SUITE.parent, "ls-files", "--error-unmatch", "--",
                      "cross-library/benchmark/q1_server.py") == "cross-library/benchmark/q1_server.py",
                "untracked collector")
        roles, info = x.identity(stage)
        commands = roles["server"]
        same(info["inputs"], data["inputs"], "changed native inputs")
        require(info["suite"] == suite, "changed collection revision")
    return commands, data


def request(seed, arm, step):
    i = STEPS.index(step)
    token = shake_256(seed+bytes([i])).digest(8)
    mid = (int.from_bytes(seed[:2], "big")+i) & 65535
    opts = [(11,b"sink")]
    if step not in ("first", "last", "ordinary"):
        return x.u.coap_message(1, mid, token, opts)
    opts.append((12,b"*"))
    body = BODY
    if step != "ordinary":
        first = step == "first"
        opts.append((19 if arm == "q1" else 27, b"\x0d" if first else b"\x15"))
        body = BODY[:512] if first else BODY[512:]
    tag = seed[2:5]+(b"B" if step == "ordinary" else b"A")
    opts.extend(((60,b"\x04\x00"), (292,tag)))
    return x.u.coap_message(3, mid, token, opts, body)


def response(raw, tx, step):
    # qblock_campaign rejects classic options by design, so choose the
    # independent classic decoder if #27 is present. Neither accepts a mix.
    try:
        msg = x.q.decode(raw)
        options = msg.options
    except (ValueError, wire.Mismatch):
        msg = wire.decode(raw, block1_response=True)
        options = {n:[v] for n,v in msg.options}
        require(len(options) == len(msg.options) and 27 in options, "duplicate or missing Block1")
    require(msg.type == wire.ACK and msg.mid == tx[2:4] and
            msg.token == (tx[4:12] if msg.code else b""), "uncorrelated response")
    if not msg.code:
        require(len(raw) == 4, "malformed Empty ACK")
    else:
        require(msg.code >> 5 in (2,4,5), "invalid response class")
    if step in ("before", "between", "after", "recovery"):
        require(msg.code == 69 and msg.body in (b"0",b"1",b"2",b"3")
                and options in ({},{12:[b""]}), "counter response")
    else:
        require(msg.body in (b"", b"stored", UNKNOWN, b"Bad Request", b"Bad Option"),
                "response outside the synthetic fixture")
    require(set(options) <= {12,19,27,60} and options.get(12,[b""]) == [b""],
            "unexpected response metadata")
    for k in (19,27,60):
        if k in options:
            require(len(options[k]) == 1 and len(options[k][0]) <= (4 if k == 60 else 3),
                    "invalid block or size")
    block = next((k for k in (19,27) if k in options), None)
    value = wire.decode_block2(options[block][0]) if block else None
    return dict(code=msg.code, body=msg.body, option=block, fields=value,
                offer=16 << value[2] if value else None,
                size1=int.from_bytes(options[60][0],"big") if 60 in options else None)


def continue_body(arm, rep):
    if arm == "q1" and rep["code"] == 0:
        return True
    # Keep an M=0 Continue visible and try the final PUT for the effect
    # check, without awarding an atomic-control pass for the incorrect M.
    return (rep["code"] == 95 and not rep["body"] and rep["option"] == (19 if arm == "q1" else 27)
            and rep["fields"][0] == 0 and rep["offer"] == 512 and rep["size1"] is None)


def schedule(arm, observed):
    for step in STEPS:
        if step == "last" and not continue_body(arm,observed["first"]):
            continue
        yield step


def exchange(sock, worker, port, seed, arm, step):
    tx = request(seed,arm,step)
    begin = now()
    owned = x.check_socket(worker,port)
    require(sock.sendto(tx,(b.LOOPBACK,port)) == len(tx), "short send")
    sent = now()
    data, source = x.c.observe.receive_for(sock, POLICY["deadline_ns"])
    received = now()
    if source is None:
        return dict(step=step, request=tx.hex(), start=begin, owned=owned, sent=sent,
                    reply=None, port=None, received=received, end=now()), None
    require(source == (b.LOOPBACK,port) and len(data) <= 1472,"foreign or oversized reply")
    rep = response(data,tx,step)
    event = dict(step=step,request=tx.hex(),start=begin,owned=owned,sent=sent,
                 received=received,port=source[1],reply=data.hex(),end=None)
    return event, rep


def trial(name, arm, cmd, inputs):
    seed = secrets.token_bytes(32)
    row = dict(start=now(),end=None,seed=seed.hex(),binding=None,peer=None,origin=None,
               reader=None,events=[],ready=None,rechecked=None,issue=None)
    diagnostics = {}
    phase = "setup"
    try:
        with ExitStack() as stack:
            port, pid = stack.enter_context(b.server(cmd, diagnostics, include_pid=True, mode="serve"))
            worker, binding = x.owner(pid, "server", name, inputs)
            if worker.pid != pid:
                stack.callback(x.stop_child, worker)
            origin, reader = [stack.enter_context(b.datagram_socket()) for _ in range(2)]
            binding["birth_us"] = round(worker.create_time()*1e6)
            row.update(binding=binding,peer=port,origin=origin.getsockname()[1],
                       reader=reader.getsockname()[1],ready=now())
            phase = "wire"
            replies = {}
            for step in schedule(arm,replies):
                sock = origin if step in ("first","last","ordinary") else reader
                event, rep = exchange(sock,worker,port,seed,arm,step)
                event["local"] = sock.getsockname()[1]
                row["events"].append(event)
                if rep is None:
                    row["issue"] = "timeout"
                    break
                phase = "quiet"
                try:
                    quiet(origin,reader)
                finally:
                    event["end"] = now()
                replies[step] = rep
                phase = "wire"
            phase = "liveness"
            require(worker.is_running(), "server exit")
            row["rechecked"] = x.check_socket(worker,port)
            require(not x.select.select([origin,reader],[],[],0)[0], "late traffic")
            phase = "shutdown"
        if diagnostics:
            row["issue"] = row["issue"] or "shutdown"
    except Exception:
        # Preserve only the previously validated, public synthetic exchanges.
        row["issue"] = row["issue"] or phase
    row["end"] = now()
    return row


def quiet(*sockets):
    stop = now()+DRAIN
    while (left := stop-now()) > 0:
        require(not x.select.select(sockets,[],[],left/NS)[0], "additional traffic")
    require(not x.select.select(sockets,[],[],0)[0], "queued traffic")


def session(row, name, inputs, owners):
    binding = row["binding"]
    if binding is None:
        require(row["issue"] == "setup" and not row["events"] and
                all(row[k] is None for k in ("peer","origin","reader","ready","rechecked")), "unbound trial")
        return
    require(row["issue"] != "setup","late setup issue")
    times(row["start"],row["ready"],row["end"])
    require(type(binding) is dict and set(binding) == {"launcher","worker","birth_us","image"},
            "binding schema")
    image = inputs["python_image"] if name == "aiocoap" else inputs["server"][name]
    require(binding["image"] == image and
            all(type(binding[k]) is int and 0 < binding[k] < 2**32 for k in ("launcher","worker")) and
            (binding["launcher"] == binding["worker"]) == (image == inputs["server"][name]) and
            type(binding["birth_us"]) is int and 10**15 < binding["birth_us"] < 10**16, "wrong owner")
    key = binding["worker"],binding["birth_us"]
    require(key not in owners,"repeated process")
    owners.add(key)
    ports = [row[k] for k in ("origin","reader","peer")]
    require(all(type(port) is int and 0 < port < 65536 for port in ports) and
            len(set(ports)) == 3, "aliased sockets")


def check_response(event, row, tx, step, previous):
    require(set(event) == {"step","request","reply","port","local","start","owned","sent","received","end"},
            "event schema")
    owner = event["owned"]
    times(previous,event["start"],owner["at"],event["sent"],event["received"],event["end"],row["end"])
    same(owner, dict(worker=row["binding"]["worker"],port=row["peer"],at=owner["at"]),"socket owner")
    local = row["origin"] if step in ("first","last","ordinary") else row["reader"]
    same([event["step"],event["request"],event["local"]],[step,tx.hex(),local],"wrong stimulus")
    if event["reply"] is None:
        require(event["port"] is None and event["received"]-event["sent"] >= POLICY["deadline_ns"],
                "early timeout")
        return None
    raw = bytes.fromhex(event["reply"])
    require(type(event["port"]) is int and event["port"] == row["peer"] and
            4 <= len(raw) <= 1472 and event["reply"] == raw.hex(), "reply binding")
    return response(raw,tx,step)


def replay_arm(row, name, arm, inputs, owners, seeds):
    require(type(row) is dict and set(row) == {"start","end","seed","binding","peer","origin","reader",
            "events","ready","rechecked","issue"}, "trial schema")
    times(row["start"],row["end"])
    issue = row["issue"]
    require(issue in (None,"setup","wire","quiet","timeout","liveness","shutdown"), "unknown phase")
    require(type(row["events"]) is list and len(row["events"]) <= len(STEPS), "event count")
    require(re.fullmatch("[a-f0-9]{64}",row["seed"]), "seed")
    seed = bytes.fromhex(row["seed"])
    require(seed[2:5] not in seeds and any(seed), "repeated tag")
    seeds.add(seed[2:5])
    session(row,name,inputs,owners)
    timed = row["end"]-row["start"] <= POLICY["trial_ns"]
    if row["ready"] is not None:
        timed &= row["ready"]-row["start"] <= POLICY["ready_ns"]
    replies = {}
    previous = row["ready"]
    steps = schedule(arm,replies)
    mids, tokens = set(), set()
    for i,event in enumerate(row["events"]):
        step = next(steps,None)
        require(step is not None, "unexpected exchange")
        tx = request(seed,arm,step)
        require(tx[2:4] not in mids and tx[4:12] not in tokens, "reused request identity")
        mids.add(tx[2:4])
        tokens.add(tx[4:12])
        data = check_response(event,row,tx,step,previous)
        previous = event["end"]
        last = i == len(row["events"])-1
        if data is None:
            require(last and issue == "timeout", "unexpected missing reply")
            break
        replies[step] = data
        timed &= event["received"]-event["sent"] <= POLICY["deadline_ns"]
        if not (issue == "quiet" and last):
            require(event["end"]-event["received"] >= DRAIN, "short quiet period")
    if issue == "timeout":
        require(row["events"] and row["events"][-1]["reply"] is None,"invented timeout")
    elif issue is None:
        require(next(steps,None) is None,"incomplete schedule")
    if row["rechecked"] is not None:
        check = row["rechecked"]
        times(previous,check["at"],row["end"])
        same(check,dict(port=row["peer"],worker=row["binding"]["worker"],at=check["at"]),
             "changed socket owner")
    else:
        require(issue is not None,"missing live owner")
    return dict(outcome(arm,replies,issue,timed),
                fragments_sent=sum(e['step'] in ('first','last') for e in row['events']))


def stored(rep, option=None):
    return (rep and rep["code"] == 68 and rep["body"] == b"stored" and rep["size1"] is None
            and (rep["option"] is None or
                 (rep["option"] == option and rep["fields"] == (1,False,5))))


def outcome(arm, replies, issue, timed):
    first = replies.get("first",{})
    final = replies.get("last",{})
    counts = [int(replies[k]["body"]) if k in replies else None
              for k in ("before","between","after","recovery")]
    observed = dict(counts=counts, first_code=first.get("code"), final_code=final.get("code"),
                    offered_bytes=first.get("offer"), option=first.get("option"),
                    first_fields=list(first["fields"]) if first.get("fields") else None,
                    explicit_refusal=first.get("code")==130 and first.get("body")==UNKNOWN,
                    issue=issue, within_budget=timed)
    def result(status, reason):
        return dict(observed, status=status, reason=reason)
    if issue:
        return result("BLOCKED" if issue == "setup" else "PARTIAL",issue)
    if not timed:
        return result("PARTIAL","timing budget")
    if counts[0] != 0 or not stored(replies["ordinary"]) or counts[-1] != counts[2]+1:
        return result("PARTIAL","ordinary effect control failed")
    if counts[1] or first["code"] in (65,68):
        return result("FAIL","premature effect or successful final response")
    if not final:
        if counts[2]:
            return result("FAIL","effect without final block")
        if arm == "q1" and observed["explicit_refusal"] and first["option"] is None and first["size1"] is None:
            return result("NOT IMPLEMENTED","explicit 4.02 unknown option 19")
        if first["offer"] and first["offer"] < 512 and first["code"] in (95,141):
            return result("PARTIAL","smaller block size offered")
        return result("FAIL","first block did not admit continuation")
    if not stored(final,27 if arm == "classic" else 19) or counts != [0,0,1,2]:
        return result("FAIL","final receipt or effect count")
    if arm == "classic" and first["fields"] != (0,True,5):
        return result("FAIL","non-atomic classic Continue signal")
    if arm == "q1" and first["code"] != 0:
        return result("FAIL","expected Empty ACK for this CON profile")
    return result("PASS","matched body accepted once and recovered")


def grade(pair, name, inputs, owners, seeds):
    classic, q1 = (replay_arm(pair[arm],name,arm,inputs,owners,seeds) for arm in ARMS)
    status = q1["status"]
    comparable = classic["status"] == "PASS"
    if not comparable and status in ("PASS","NOT IMPLEMENTED"):
        status = "PARTIAL"
    reason = q1["reason"]
    if not comparable:
        reason += ". The classic control reported "+classic["reason"]
    return dict(status=status, classic=classic, q1=q1, counts=q1["counts"],
                comparable=comparable, first_code=q1["first_code"], final_code=q1["final_code"],
                full_transfer="NOT TESTED",reason=reason)


def verify(doc, suite, diagnostic=False):
    same({k:v for k,v in doc.items() if k not in ("start","end","finished","rows")},
         header(suite,diagnostic),"changed source or policy")
    require(datetime.fromisoformat(doc["finished"]).tzinfo == timezone.utc and
            type(doc["rows"]) is dict and set(doc["rows"]) == set(x.PEERS),"capture scope")
    previous = doc["start"]
    owners, seeds, grades = set(), set(), {}
    for name in x.PEERS:
        pair = doc["rows"][name]
        require(set(pair) == {"classic","q1","result"},"missing matched arm")
        for arm in ARMS:
            row = pair[arm]
            times(previous,row["start"],row["end"],doc["end"])
            previous = row["end"]
        grades[name] = grade(pair,name,doc["inputs"],owners,seeds)
        same(pair["result"],grades[name],"stale Q1 verdict")
    check_births((pair[arm],pair[arm]["binding"]) for pair in doc["rows"].values() for arm in ARMS)
    return grades


def acquire(stage, suite, diagnostic=False):
    stage = Path(stage).resolve(strict=True)
    commands, data = pin(stage,suite,diagnostic)
    doc = dict(data,start=now(),rows={})
    owners, seeds = set(), set()
    for name in x.PEERS:
        pair = doc["rows"][name] = {}
        for arm in ARMS:
            pair[arm] = trial(name,arm,commands[name],doc["inputs"])
        pair["result"] = grade(pair,name,doc["inputs"],owners,seeds)
    doc.update(end=now(),finished=datetime.now(timezone.utc).isoformat())
    same(pin(stage,suite,diagnostic)[1],data,"changed inputs during acquisition")
    verify(doc,suite,diagnostic)
    return doc
