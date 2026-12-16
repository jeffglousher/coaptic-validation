"""Compare distinct server, client and native-pair Observe populations without merging their verdicts."""
from collections import Counter
from html import escape

from replay import require
import observe_evidence as ev
from observe_evidence import FIRST,SECOND,PREVIOUS,CLIENT,PILOT,PAIRS
from roles_token_view import NAMES,STACKS

CLIENT_MARKERS=["7641-634-1","7641-687-1","7641-687-2","7641-688-1","7641-690-1","7641-717-1","7641-720-1"]
SERVER_MARKERS=["7641-743-1","7641-762-1","7641-764-1","7641-770-1","7641-795-1","7641-802-1",
                "7641-860-1","7641-940-1","7641-981-1","7641-992-1"]
BASE=("Unprotected UDP on IPv4 loopback. Separate endpoint processes per trial. Ports are local aliases. "
      "No timing rank, routed, long-term liveness, use of stale data, device or certification claim.")
EARLY=("The first fixture accepted only a bare /counter GET with the required Observe option. It rejected "
       "libcoap's Request-Tag before challenging the client. The last late notification and the readback had "
       "the same body. Use the corrected repeat with distinct challenges for comparisons.")
MODE=("Immediate rejection is a separate objective for local cancellation. Acknowledging a late CON alone "
      "does not negate completed explicit deregistration. The injected probes are independent of any server.")
TEXT={FIRST:"Initial server",SECOND:"Server repeat",PREVIOUS:"First fixture",CLIENT:"Corrected fixture",
      PILOT:"Pair pilot",PAIRS:"Native pair"}


def join(values):
    return ", ".join(map(str,values)) or "none"


def pair_facts(r):
    """Inspect even traffic rejected before the next application comparison."""
    events=r["events"]
    wire=ev.servers.wire
    v=r["result"]
    mids={}
    duplicates=[]
    sizes=[]
    info=[]
    for i,e in enumerate(events):
        if e["kind"] not in ("rx","either","quiet") or e["channel"]!="origin" or not e["value"]:
            continue
        m=wire.decode(bytes.fromhex(e["value"]))
        if m.type in (wire.NON,wire.CON):
            if m.mid in mids:
                duplicates.append((int.from_bytes(m.mid,"big"),mids[m.mid],i))
            else:
                mids[m.mid]=i
        opts=dict(m.options)
        if 28 in opts and 23 not in opts:
            sizes.append(i)
    if duplicates:
        info.append("Repeated server MID and event indices · "+join(duplicates)+".")
    last=events[-1]
    if (last["kind"]=="rx" and last["channel"]=="client" and last["value"] is None and
            v["delivered"]==[0,1,2] and not v["cancellation"] and v["cancel_mode"]=="explicit"):
        info.append(f'No client deregistration seen in {last["end"]-last["at"]} ns.')
    if (last["kind"]=="quiet" and last["channel"]=="client" and last["value"] and
            last["value"]==events[0]["value"] and not v["writer_receipts"]):
        info.append("Repeat of the original registration queued before the first writer POST.")
    post=v["post_cancel"]
    reaction={"quiet":"Server silent for five seconds after change 3.",
              "silent":"Client silent for one second after a late NON.",
              "RST":"Client reset the late notification.",
              "ACK":"Client acknowledged the late notification."}
    if post:
        info.append(reaction[post])
    return sizes," ".join(info)


def describe(name,r):
    v=r["result"]
    if name in (FIRST,SECOND):
        log=r.get("diagnostic_class","only a digest retained" if r["diagnostics"]!=ev.io.EMPTY else "empty")
        return (f'Registrations · {join(v["registrations"])}. Notifications · {join(v["notifications"])}. '
                f'Missing ACK MIDs · {join(v["missing_ack_mids"])}. Serial runs · {v["serials"]}. '
                f'Quiet intervals · {join(v["quiet_ns"])} ns. Readback · {v["final"]}. '
                f'Size2 without Block2 at events · {join(v["size2_without_block2"])}. Diagnostic · {log}.')
    stop="Observer stopped the client." if r["killed"] else f'Client exit · {r["exit"]}.'
    if name in (PILOT,PAIRS):
        sizes,stages=pair_facts(r)
        return (f'Registration · {v["registration"] or "unreached"}. Notifications · {join(v["notifications"])}. '
                f'Serials · {join(v["serials"])}. Values at client · {join(v["delivered"])}. '
                f'Writer receipts · {join(v["writer_receipts"])}. Cancellation · {v["cancel_mode"]}. '
                f'Application cancellation marker · {"yes" if v["cancellation"] else "no"}. '
                f'Cancel ETags · {join(v.get("cancel_etags",[])) if name==PAIRS else "not recorded separately"}. '
                f'{stages} '
                f'Final receipt checked · {"yes" if v["readback"] else "no"}. '
                f'Size2 without Block2 at server event indices · {join(sizes)}. {stop}')
    late,final=ev.extra_callbacks(r)
    return (f'Values before cancellation · {join(v["delivered"])}. Cancellation mode · {v["mode"]}. '
            f'Cancellation marker observed · {"yes" if v["cancelled"] else "no"}. '
            f'Late CON replies · {join(v["late"])}. Late callback serials · {join(late)}. '
            f'Matching FINAL line · {"yes" if final else "no"}. '
            f'Final receipt in sequence · {"yes" if v["final"] else "no"}. {stop}')


def records(data):
    for name in ev.FOLDERS:
        doc=data[name]
        plan=doc["plan"]
        policy=plan["policy"]
        proof=plan["proof"]
        server=name in (FIRST,SECOND)
        paired=name in (PILOT,PAIRS)
        for i,r in enumerate(doc["rows"]):
            actor=r["actor" if server else "client"]
            other=r["mode"] if paired else ""
            images={actor:proof["versions"][actor]+" · "+r["image"]}
            if paired:
                images[other]=proof["versions"][other]+" · "+r["target"]
            status,reason=ev.adjudicate(name,r)
            description=describe(name,r)
            role="server" if server else "pair" if paired else "client"
            actual=f'{reason}\n{description} Closing datagrams · {len(r["window"]["extra"])}.'
            refs=policy["rfc"]+([] if server else CLIENT_MARKERS)+(SERVER_MARKERS if server or paired else [])
            caller=plan["libcoap"]["observer"] if not server and actor=="libcoap" else proof["suite"]
            source=(f'Raw SHA-256 {ev.LINKS[name]} · role build {ev.servers.BUILD} · builder {plan["builder"]}'
                    f' · original source {proof["suite"]} · collector {plan["observer"]}')
            if not server and actor=="libcoap":
                source+=" · libcoap watcher suite "+caller+" · watcher receipt "+ev.LINKS[ev.C]+" · archive "+plan["libcoap"]["archive"]
            if "aiocoap" in images:
                source+=" · Python adapter "+plan["script"]+" · package "+proof["package"]
            if "coaptic" in images:
                source+=" · core "+proof["core"]
            limits=BASE+" "+policy.get("scope",policy.get("limits",""))
            if not (server or paired):
                limits+=" "+MODE
                if name==PREVIOUS:
                    limits+=" "+EARLY
            if paired:
                if name==PILOT:
                    limits+=" The first relay restricted ETags on cancellation. Use the corrected repeat."
                limits+=" Explicit cancellation can follow a NON immediately. Only writer POSTs are paced. RFC 7641 §4.5.1 pacing is unassessed without RTT and NSTART evidence. An early stop can precede option checks."
            if server:
                label="Server counter"
                oracle=policy["oracle"]
            elif paired:
                label="Native · "+r["result"]["cancel_mode"]+" cancellation"
                oracle="roles_observe_pairs."+("exercise" if name==PILOT else "corrected")+" and roles_watch_io.replay"
            else:
                label=("Ordered" if r["mode"]=="ordered" else "With stale update")+" · "+r["result"]["mode"]+" cancellation"
                oracle="roles_watch_profile."+("repeat" if name==CLIENT else "exercise")+" and roles_watch_io.replay"
            expected=policy["expected"]+" "+policy.get("correction","")
            if not server:
                if actor=="aiocoap":
                    expected+=" Require immediate Reset for each late CON after local cancellation. A late NON may be ignored."
                else:
                    expected+=" Verify explicit deregistration. The immediate Reset objective does not apply."
            item=dict(group=name,case=policy["case"],role=role,actor=actor,other=other,profile=label,grade=status,
                      sample=f'{i:02}',actual=actual,pointer=f"#/watch/{name}/rows/{i}",images=images,
                      suite=caller,base_suite=proof["suite"] if caller!=proof["suite"] else "",collector=plan["observer"],core=proof["core"],refs=refs,oracle=oracle,
                      expected=expected.strip(),
                      obligation="Observable /counter and the named roles. Separate from literal Plugtest execution.",
                      evidence=source,stimulus=policy["procedure"]+" Trial nonce "+r["nonce"],limits=limits,
                      related=policy["related"])
            yield item,r


def trials(data,entry):
    for item,_ in records(data):
        # The common ledger reserves 'stimulus' for loss injection.
        item["evidence"]+=" · "+item.pop("stimulus")
        yield entry(**item)


def export(data):
    for a,r in records(data):
        name=a["group"]
        server=name in (FIRST,SECOND)
        pair=name in (PILOT,PAIRS)
        v=r["result"]
        late,final=("","") if server or pair else ev.extra_callbacks(r)
        yield dict(campaign=name,slot=a["sample"],role=a["role"],profile=a["profile"],
                   client="" if server else a["actor"],server=a["actor"] if server else a["other"],
                   verdict=a["grade"],raw_profile=v["status"],actual=a["actual"],expected=a["expected"],
                   registration=v["registrations"] if server else v.get("registration",""),
                   size2_without_block2_events=pair_facts(r)[0] if pair else v.get("size2_without_block2",""),
                   application_cancel_marker=v.get("cancellation",v.get("cancelled","")),
                   end_stage=pair_facts(r)[1] if pair else "",
                   missing_ack=v["missing_ack_mids"] if server else v.get("missing_ack",""),
                   serials=v.get("serials",""),delivered=v.get("delivered",""),writer_receipts=v.get("writer_receipts",""),
                   late_steps=join(v.get("late_steps",[])),cancel_etags=v.get("cancel_etags",""),
                   cancellation=v.get("cancel_mode",v.get("mode","")),after_cancel=v.get("post_cancel",""),
                   probe_replies="" if server else v.get("late",""),late_callback_serials=late,
                   final_line_seen=final,final_in_sequence=v.get("readback",v.get("final","")) if not server else "",
                   server_readback=v["final"] if server else "",quiet_ns=v.get("quiet_ns",""),
                   closing_datagrams=len(r["window"]["extra"]),killed=r.get("killed",""),
                   natural_exit="" if server or r["killed"] else r["exit"],source=a["suite"],base_suite=a["base_suite"],collector=a["collector"],
                   subject_image=r["image"],target_image=r.get("target",""),oracle=a["oracle"],
                   configuration=a["stimulus"],evidence=a["evidence"],limits=a["limits"],pointer=a["pointer"])


def counts(data):
    samples=data[PAIRS]["rows"]
    require(len(samples)==len({(r["client"],r["mode"]) for r in samples})==20,"incomplete pair roster")
    independent=[r for r in samples if "coaptic" not in (r["client"],r["mode"])]
    require(len(independent)==12,"missing independent directions")
    def summary(group):
        total=Counter(r["result"]["status"] for r in group)
        return ", ".join(f"{total[grade]} {grade}" for grade in ("PASS","FAIL","PARTIAL") if total[grade])
    return (f"Corrected repeat of 20 directed pairs · {summary(samples)}. The 12 without Coaptic · {summary(independent)}. "
            f'{sum(r["result"]["readback"] for r in samples)} directions produced a verified final readback. '
            "A readback can coexist with a missed ACK or a failed cancellation check.")


def findings(data):
    return [counts(data),
            "The earlier relay rejected an allowed ETag during Go cancellation against coap-rs. "
            "The separate registration ACK was already missing. All 20 settings were repeated under one rule.",
            "The corrected pair relay received nine Size2 indications without Block2 from coap-rs. "
            "The option check saw eight. One message reused the server MID and stopped the run earlier. "
            "Event indices include every such datagram received from the origin, starting at zero.",
            "Both server runs reached final value 5 on all five implementations. The coap-rs server sent "
            "separate NON responses without an observed Empty ACK in both registrations in each run. "
            "Size2 appeared without Block2 on five content messages per run. This option finding is separate.",
            "The libcoap server repeat logged the sole Reset MID. The first run retained only a diagnostic digest. "
            "Both remain partial under the original rule for server diagnostics.",
            "In the corrected stale trials, the libcoap and coap-rs callbacks exposed 9 after 1. These trials "
            "cancelled after that callback, before the fixture could offer 2. Application use is unmeasured.",
            "In both corrected libcoap controls the response handler exposed late values 3 and 4 after explicit "
            "cancellation. A matching final response and COUNT 4 were queued. The collector stopped the client.",
            "After local cancellation aiocoap acknowledged the first late CON and reset the second in both "
            "corrected controls. No late update callback appeared. This missed the immediate "
            "Reset objective. Explicit deregistration uses a different criterion."]


def render(data,table,verdict):
    index={(a["group"],a["actor"],r.get("mode")):(a,r) for a,r in records(data)}
    require(len(index)==70,"aliased Observe cells")
    def cell(name,actor,mode=None):
        a,r=index[name,actor,mode]
        direction=NAMES[actor]+(" client to "+NAMES[a["other"]]+" server" if name in (PILOT,PAIRS) else " "+a["role"])
        context=direction+" · "+name+" · "+a["profile"]
        detail="\n".join([a["actual"],"Expected · "+a["expected"],a["obligation"],a["stimulus"],a["oracle"],
                          "References · "+" · ".join(a["refs"]),"Related · "+join(a["related"]),a["limits"],
                          a["evidence"],*["Image · "+k+" "+v for k,v in a["images"].items()],a["pointer"]])
        status=verdict(a["grade"],detail,context=context)
        v=r["result"]
        if name in (PILOT,PAIRS):
            note="Readback confirmed" if v["readback"] else "Readback unconfirmed"
        elif name in (FIRST,SECOND):
            note="Final GET · "+v["final"]
        elif a["grade"]=="NOT TESTED":
            note="Rejected by fixture"
        else:
            note="Callbacks · "+join(v["delivered"])+"<br>Late CON · "+join(v["late"])
        return status+"<small>"+note+"</small>"
    labels=[NAMES[k] for k in STACKS]
    matrix=[[NAMES[c],*["Self · unscheduled" if c==s else cell(PAIRS,c,s) for s in STACKS]] for c in STACKS]
    earlier=[[NAMES[c],*["Self · unscheduled" if c==s else cell(PILOT,c,s) for s in STACKS]] for c in STACKS]
    controls=[[TEXT[name]+(" · "+mode if mode else ""),*[cell(name,k,mode) for k in STACKS]]
              for name,mode in ((FIRST,None),(SECOND,None),(CLIENT,"ordered"),(CLIENT,"stale"))]
    old=[[mode.capitalize(),*[cell(PREVIOUS,k,mode) for k in STACKS]] for mode in ("ordered","stale")]
    notes=findings(data)
    return ('<section id="observe"><h2>Observe on the host counter</h2>'
            '<p><a href="observe.csv">All 70 observations</a> · '
            '<a href="#rfc7641-638">Sequence comparison</a> · '
            '<a href="#rfc7641-943">NON cancellation</a></p>'
            '<p>'+escape(notes[0])+'</p>'
            '<p>Read across a client row to compare destinations. Each cell is one loopback exchange '
            'scheduled for two changes, cancellation and a final GET. A failed exchange does not assign blame. '
            'Coaptic, libcoap, plgd/go-coap and coap-rs deregister explicitly. aiocoap cancels locally.</p>'+
            table(["Client ↓ / server →",*labels],matrix,"Native Observe · client rows and server columns")+
            '<details><summary>Earlier pair relay · all 20 attempts</summary><p>The initial relay rejected '
            'an allowed ETag in a Go cancellation request to coap-rs. The separate ACK failure remains. '
            'Use the corrected repeat above for comparisons.</p>'+
            table(["Client ↓ / server →",*labels],earlier,"First relay · superseded for comparison")+'</details>'+
            '<h3>Independent wire controls</h3><p>Each server run uses two registrations. The client rows '
            'show callbacks up to cancellation and the wire replies to two later CON probes. Value 9 was sent '
            'with an older serial. The ordered trial omits it. '+escape(MODE)+'</p>'+
            table(["Counter test",*labels],controls,"Server lifecycles and corrected native client controls")+
            '<ul>'+"".join("<li>"+escape(note)+"</li>" for note in notes[1:])+'</ul>'
            '<details><summary>Earlier client fixture · 10 retained attempts</summary><p>'+escape(EARLY)+'</p>'+
            table(["Earlier control",*labels],old,"Original client checks · superseded for comparison")+
            '</details></section>')


def markdown(data):
    matrix={(a["actor"],a["other"]):a["grade"] for a,_ in records(data) if a["group"]==PAIRS}
    labels=" | ".join(NAMES[k] for k in STACKS)
    lines=["","## Observe on the host counter","",counts(data),"",
           "| Client ↓ / server → | "+labels+" |","|---|"+"---|"*5]
    for c in STACKS:
        lines.append("| "+NAMES[c]+" | "+" | ".join(matrix.get((c,s),"Self · unscheduled") for s in STACKS)+" |")
    lines+=["","The native pair test and the independent control trials have separate verdicts. "+MODE,"",
            *["- "+note for note in findings(data)[1:]],"",EARLY,"",
            "[Observe receipts](observe.csv) · [Per-trial details](index.html#observe)"]
    return lines
