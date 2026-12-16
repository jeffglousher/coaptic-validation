"""Rebind reviewed Observe campaigns, including displaced controls and failed endpoints."""
import roles_observe_pairs as pairs
import roles_observe_repeat as matched
from roles_observe_pairs import run,servers,io,profile
import roles_watch_repeat as repeat
from roles_view import fingerprint
from replay import require

FIRST="Observe servers"
SECOND="Observe server repeat"
PREVIOUS="Observe clients"
CLIENT="Observe client repeat"
PILOT="Observe direction pilot"
PAIRS="Observe directions"
PAIR_REV="4454eb98673f671b295cadfb39ef11edc4bdfa58"
C="Observe client build"
SERVER_REV="6684e2cdfc788f175d04d5ecbcb2321fdda08b61"
FOLDERS={FIRST:"servers-1",SECOND:"servers-2",PREVIOUS:"clients-1",CLIENT:"clients-2",PILOT:"pairs-1",PAIRS:"pairs-2"}
LINKS={FIRST:servers.FIRST_PIN,SECOND:"f81e5f3585eda77a175c264162cd00e395e3a2fb841a1b598f385f5ce9a07d02",
       PREVIOUS:run.FIRST_PIN,CLIENT:repeat.SEALED,PILOT:pairs.FIRST_PIN,PAIRS:"b5532052f79316154d073f97bcea520ec3f9eb91003daffbe896a4094d931400",C:run.WATCH}
CLEAN="da26f1a895b9834a16dd0d25133a641f8957ccc3c7900e65f1ac5356fda9362e"


def receipts(folder):
    return {**{label:folder/name/"record.json" for label,name in FOLDERS.items()},C:folder/"watch-1/build.json"}


def redact(all_runs):
    for label,doc in all_runs.items():
        for row in doc["rows"]:
            # Preserve socket equality only inside a single trial.
            keys={}
            def alias(port):
                return keys.setdefault(port,len(keys)+1) if port is not None else None
            ports=row["window"]["ports"]
            for name in sorted(ports):
                ports[name]=[alias(p) for p in ports[name]]
            for e in row["events"]:
                for key in ("port","remote","server"):
                    if key in e:
                        e[key]=alias(e[key])
            if label==SECOND:
                row["diagnostic_class"]=servers.classify(row)
                del row["stream"]
    return all_runs


def assemble(stage,roles,folder):
    paths=stage,roles,folder
    # Verify each distinct image set once. The original sealed records
    # supply acquisition-specific metadata. All runs must agree on binaries.
    plans={k:run.read(folder/v/"plan.json") for k,v in FOLDERS.items()}
    require(plans[SECOND]==servers.inputs(stage,roles,SERVER_REV)[0] and
            plans[PAIRS]==matched.inputs(*paths,PAIR_REV)[0],"different active sources or images")
    data={}
    for name in (FIRST,SECOND):
        data[name]=servers.verify(folder/FOLDERS[name],plans[name],LINKS[name])
    data[PREVIOUS]=run.verify(folder/FOLDERS[PREVIOUS],plans[PREVIOUS],LINKS[PREVIOUS])
    data[CLIENT]=repeat.verify(data[PREVIOUS],folder/FOLDERS[CLIENT],plans[CLIENT],LINKS[CLIENT])
    data[PILOT]=run.verify(folder/FOLDERS[PILOT],plans[PILOT],LINKS[PILOT],pairs.SCHEDULE,pairs.exercise)
    data[PAIRS]=matched.verify(data[PILOT],folder/FOLDERS[PAIRS],plans[PAIRS],LINKS[PAIRS])
    return redact(data)


def check(data):
    require(fingerprint(data)==CLEAN and data.keys()==FOLDERS.keys(),"changed Observe evidence")
    previous=data[PREVIOUS]["plan"]
    source=data[FIRST]["plan"]
    nonces=set()
    traces=set()
    for group,run_data in data.items():
        plan=run_data["plan"]
        server=group in (FIRST,SECOND)
        paired=group in (PILOT,PAIRS)
        expected=servers.SLOTS if server else pairs.SCHEDULE if paired else profile.SCHEDULE
        policy=servers.POLICY if server else {PILOT:pairs.POLICY,PAIRS:matched.POLICY,
                                               CLIENT:repeat.POLICY,PREVIOUS:profile.POLICY}[group]
        require(plan["proof"]==source["proof"] and plan["policy"]==policy and
                plan["hashes"]==(source if server else previous)["hashes"],"mismatched source or policy")
        if not server:
            require(plan["watch"]==run.WATCH and plan["role_build"]==servers.BUILD,"different client input")
        if paired:
            require(plan["servers"]==source["hashes"],"wrong server binaries")
        for slot,r in zip(expected,run_data["rows"],strict=True):
            times=tuple((e["at"],e["end"]) for e in r["events"])
            require(r["nonce"] not in nonces and times not in traces,"reused Observe observations")
            nonces.add(r["nonce"])
            traces.add(times)
            if server:
                require(r["actor"]==slot and r["image"]==plan["hashes"][slot],"server identity")
                result=servers.replay(r)
            else:
                require((r["client"],r["mode"])==slot and r["image"]==plan["hashes"][r["client"]],
                        "wrong observation client")
                if paired:
                    require(r["target"]==plan["servers"][r["mode"]],"wrong destination")
                script={PILOT:pairs.exercise,PAIRS:pairs.corrected,
                        CLIENT:profile.repeat,PREVIOUS:profile.exercise}[group]
                result=io.replay(r,script,paired)
            require(result==r["result"],"different replay result")


def load(stage,roles,folder):
    data=assemble(stage,roles,folder)
    check(data)
    return data


def extra_callbacks(row):
    """Match reader observations to exact late stimuli or final replies including token, serial and body."""
    events=row["events"]
    sent={}
    observed=[]
    cancelled=False
    for e in events:
        if e["kind"]=="tx" and e["channel"]=="client":
            raw=bytes.fromhex(e["value"])
            if cancelled:
                m=servers.wire.decode(raw)
                obs=dict(m.options).get(6)
                label="UPDATE" if obs is not None else "FINAL"
                sent[profile.callback(label,raw)]=(e["at"],label,int.from_bytes(obs,"big") if obs is not None else None)
        if e["kind"]=="line":
            if e["value"]=="CANCEL 2":
                cancelled=True
            elif cancelled and e["value"]:
                observed.append((e["produced"],e["value"]))
    observed.extend(row["remaining"])
    late=[]
    final=False
    for when,line in observed:
        if line in sent:
            at,label,serial=sent[line]
            require(when>=at,"impossible late callback timestamp")
            if label=="UPDATE":
                late.append(serial)
            else:
                final=True
    return late,final


def adjudicate(name,row):
    result=row["result"]
    if name==PILOT and (row["client"],row["mode"])==("go-coap","coap-rs"):
        require(result["missing_ack"] and result["status"]=="FAIL","different pilot")
        return "FAIL",("Separate registration response without an observed Empty ACK. The pilot fixture also "
                       "rejected an allowed ETag on deregistration. That rejection is a fixture error.")
    if name==PREVIOUS and row["client"]=="libcoap":
        raw=bytes.fromhex(row["events"][0]["value"])
        request,tags=profile.tagged(raw)
        require(tags and profile.get(request,True) and len(row["events"])==1 and result["status"]=="FAIL",
                "unsupported fixture correction")
        return "NOT TESTED","The original fixture rejected a tagged GET before supplying any notification. Raw profile FAIL."
    if name in (CLIENT,PREVIOUS):
        late,readback=extra_callbacks(row)
        if late:
            reason="Observed post-cancel UPDATE callbacks with serials "+", ".join(map(str,late))+"."
            if 9 in result["delivered"]:
                reason+=" Also observed stale value 9."
            if readback:
                reason+=" A matching FINAL line remained in the output queue. No clean completion."
            return "FAIL",reason
    return result["status"],result["reason"]
