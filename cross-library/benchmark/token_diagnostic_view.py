"""Present controlled adapter rechecks without transferring any diagnostic credit."""
from collections import Counter
from html import escape

from replay import require
import roles_token_view as ext
import token_diagnostics as diag
from token_diagnostics import CLIENT,REPEAT

MARKERS = ["7252-1155-1","7252-1156-1","7252-1302-1","7252-1324-1"]
CONTROLS = ("The adapter change affects only the error branch. Each version uses the original Coaptic library. "
            "Alternating order. A matching Reset does not complete a GET.")
LIMIT = ("A Reset write cannot prove delivery. Wire silence or a process exit cannot establish the library result. "
         "The samples cover unprotected host UDP only. No performance or qualification grade.")


def records(data):
    for group,part in ((CLIENT,"reset"),(REPEAT,"paired")):
        plan = data[part]["plan"]
        for i,r in enumerate(data[part]["rows"]):
            first = group==CLIENT
            isolated = first or r["server"]==diag.arms.RESET
            name = r["client"]
            native = not isolated and r["profile"]!="fixture"
            other = r["server"] if native else ""
            images = {name:r["binary"]}
            if native:
                images[other]=r["target"]
            n = ext.length(r["length"])
            prefix = "" if first else r["arm"].capitalize()+" · "
            setting = ("Empty Reset" if isolated else ext.PROFILES[r["profile"]] if native
                       else ext.CONTROLS[r["server"]])
            result = r["result"]
            case = "P-RESET" if isolated else "I-EXT-TOKEN" if native else "P-EXT-TOKEN"
            proof = f'Acquisition SHA-256 {diag.LINKS[group]} · image build '
            proof += (diag.ev.CLIENT_BUILD if name=="coap-rs" else diag.ev.BUILD) if first else diag.BUILD
            if not first:
                proof += f' · library {plan["inputs"]["library"]} · {r["arm"]} source {plan["inputs"]["sources"][r["arm"]]}'
            refs = ["7252/4.2","7252/4.4",*MARKERS]
            if isolated:
                status = "DIAGNOSTIC"
                info = result if first else result["diagnostic"]
                observed = r["explanation"]
                output = "ERROR Reset" if result.get("adapter")=="reported Reset" else info["output"]
                detail = (f'Sent {info["resets"]} matching Reset(s). Malformed requests · {info["malformed"]}. '
                          f'Probes · {info["probes"]}. Closing datagrams · {info["trailing"]}. '
                          f'Output · {output}. Diagnostics SHA-256 · {info["stderr"]}.')
                expected = diag.reset.POLICY["expected"]+" No GET service grade."
                oracle = "roles_reset.review and token_diagnostics.category"
                limits = LIMIT+" "+diag.reset.POLICY["limits"]
                proof += " · original single-ACK control slots "+str(r["controls"]) if first else " · Reset slot "+str(r["source"])
            else:
                status = result["service"]
                view = dict(r,result=result["diagnostic"])
                observed = ext.describe(view)+" Adapter · "+result["adapter"]+"."
                detail = ext.outcome(view)
                expected = ext.expectation(name,r["server"])+" "+diag.arms.POLICY["expected"]
                oracle = "roles_adapter_run.answer and roles_token_pairs.verified"
                limits = LIMIT+" "+CONTROLS
                refs.extend(ext.MARKERS)
                proof += f' · original slot {r["source"]} · trial ID {r["nonce"]}'
            actual = (f'{n} · {observed.rstrip(".")}. Exit {r["exit"]}.'
                      +(" Observer stopped process." if r["killed"] else "")+f'\n{detail} Interval · {r["ns"]} ns.')
            item = dict(group=group,case=case,role="pair" if native else "client",actor=name,other=other,
                        profile=prefix+setting,grade=status,actual=actual,pointer=f"#/diagnostics/{part}/rows/{i}",
                        suite=(plan["source"] if name!="coap-rs" else diag.CLIENT_SOURCE) if first
                              else plan["inputs"][r["arm"]],
                        collector=plan["observer"],core=plan["core"] if first else plan["inputs"]["core"],
                        refs=refs,expected=expected,oracle=oracle,limits=limits,images=images,evidence=proof,
                        obligation=("A valid CON GET must reach the fixture before Reset handling can be observed."
                                    if isolated else "The same GET criteria apply to both builds. Service is distinct from error reporting."),
                        sample=f"{i:02} · {n}")
            yield item,r


def trials(data,entry):
    for item,_ in records(data):
        yield entry(**item)


def export(data):
    for item,r in records(data):
        observed = r["result"] if item["group"]==CLIENT else r["result"]["diagnostic"]
        yield dict(campaign=item["group"],case=item["case"],sample=item["sample"],profile=item["profile"],
                   client=r["client"],server=item["other"],client_image=r["binary"],server_image=r.get("target",""),
                   service=r["result"].get("service","NOT TESTED"),details=item["actual"],
                   adapter_outcome=r["result"].get("adapter",""),diagnostic=r.get("explanation",""),reset_writes=observed.get("resets",""),exit=r["exit"],
                   killed=r["killed"],process_ns=r["ns"],observed_window_ns=r["window"]["ns"],
                   extra_packets=len(r["window"]["extra"]),collector=item["collector"],suite=item["suite"],
                   expected=item["expected"],oracle=item["oracle"],limits=item["limits"],source=item["evidence"],
                   pointer=item["pointer"])


def differences(data):
    rows = data["paired"]["rows"]
    for a,b in zip(rows[::2],rows[1::2],strict=True):
        require({a["arm"],b["arm"]}=={"original","revised"},"duplicate adapter arm")
        first,second = (a,b) if a["arm"]=="original" else (b,a)
        require((first["source"],first["server"],first["length"])==
                (second["source"],second["server"],second["length"]),"unpaired adapter checks")
        yield first,second


def summary(data):
    pairs = list(differences(data))
    require(all(a["result"]["service"]==b["result"]["service"] for a,b in pairs),"service difference needs review")
    native = Counter(a["result"]["service"] for a,b in pairs if a["profile"]!="fixture")
    controls = Counter(a["result"]["service"] for a,b in pairs if a["server"] in ext.CONTROLS)
    require(native=={"PASS":11,"PARTIAL":14} and controls=={"PASS":10},"changed diagnostic summary")
    return [
        "The 16 Reset controls reached 15 valid GET settings. The coap-rs request at 13 bytes was malformed. "
        "In all five Coaptic settings in that run the library returned a Reset error and the original "
        "suite adapter panicked. An earlier native exit with the same status cannot establish its cause.",
        "The revised adapter prints ERROR Reset and exits 4. It did so in five isolated controls and eight "
        "native trials with Reset replies. The original arm panicked in those five controls and exited 101 "
        "in the eight native trials. No change was made to the Coaptic library.",
        "Each adapter completed 11 of 25 native GET trials. The other 14 were partial. Both passed all 10 "
        "programmed ACK controls. All 35 per-slot verdicts agreed. Each adapter also ran five isolated "
        "Reset controls without a service grade.",
        "The exact coap-lite 0.13.3 decoder rejected the valid extended inputs with InvalidTokenLength. "
        "This isolates decoder behavior without establishing why the running endpoint timed out. "
        "Repeated packets and deliberately mismatched but well-formed ACKs are included."
    ]


def render(data,table,verdict):
    items = list(records(data))
    def cell(i):
        item,r = items[i]
        identities = (["Server image · "+r["target"]] if r.get("target") else [])
        if "coaptic" in item["images"]:
            identities.append("Core · "+item["core"])
        detail = "\n".join([item["actual"],"Expected · "+item["expected"],item["obligation"],item["oracle"],
                            item["limits"],"References · "+" · ".join(item["refs"]),item["evidence"],
                            "Image · "+r["binary"],"Suite · "+item["suite"],"Collector · "+item["collector"],
                            *identities,item["pointer"]])
        title = r.get("explanation") or r["result"]["adapter"]
        target = " to "+item["other"]+" server" if item["other"] else ""
        name = item["actor"]+" client"+target+" · "+item["group"]+" · "+item["profile"]+" · "+item["sample"]
        return verdict(item["grade"],detail,context=name)+"<small>"+escape(title)+"</small>"
    probes = {(r["client"],r["length"]):i for i,(item,r) in enumerate(items) if item["group"]==CLIENT}
    rows = [[ext.length(n),*[cell(probes[a,n]) if (a,n) in probes else "Unscheduled" for a in ext.STACKS]]
            for n in (*ext.pairs.prior.LENGTHS,None)]
    results = []
    for j,(first,second) in enumerate(differences(data)):
        i = 16+2*j
        x,y = (i,i+1) if items[i][1]["arm"]=="original" else (i+1,i)
        name = first["server"]
        mode = (ext.NAMES[name]+" · "+ext.PROFILES[first["profile"]] if name in ext.NAMES
                else ext.CONTROLS.get(name,"Empty Reset"))
        results.append([escape(mode+" · "+ext.length(first["length"])),cell(x),cell(y)])
    classes = diag.classes(data)
    return ('<section id="diagnostics"><h2>Reset handling and decoder checks</h2>'
            '<p><a href="token-rechecks.csv">Reset controls and adapter rechecks</a> · '
            '<a href="codec.csv">Decoder inputs and results</a> · '
            '<a href="#rfc7252-1183">Cancellation rule</a></p>'
            '<ul>'+"".join("<li>"+escape(s)+"</li>" for s in summary(data))+"</ul>"+
            table(["Requested length",*[ext.NAMES[a] for a in ext.STACKS]],rows,
                  "Client diagnostics · no GET service verdict")+
            '<details><summary>Compare both suite clients on all 40 settings</summary><p>'+CONTROLS+'</p>'+
            table(["Recipient or control","Original client","Revised client"],results,
                  "Same Coaptic library · each row is a separate matched setting")+'</details>'+
            '<h3>Offline decoder</h3><p>These are the same packets as the token direction tests. '
            'A relay copy counts once. Each retry adds an occurrence. Exact bytes determine distinct inputs. '
            'Comparison covers code, message ID, token and payload.</p>'+
            table(["Wire class","Occurrences","Distinct byte strings","Selected fields match","Rejected"],
                  [[k,r["count"],len(r["unique"]),r["results"]["fields match"],
                    r["results"]["valid rejected"]+r["results"]["malformed rejected"]] for k,r in classes.items()],
                  "coap-lite · codec only, no endpoint score")+'</section>')


def markdown(data):
    lines = ["","## Reset diagnostics and adapter rechecks","",*["- "+s for s in summary(data)],"",
             "[All rechecks](token-rechecks.csv) · [Standalone decoder](codec.csv)","",
             "| Wire class | Occurrences | Distinct byte strings | Fields match | Rejected |","|---|---:|---:|---:|---:|"]
    for k,r in diag.classes(data).items():
        counts = r["results"]
        lines.append(f'| {k} | {r["count"]} | {len(r["unique"])} | {counts["fields match"]} | '
                     f'{counts["valid rejected"]+counts["malformed rejected"]} |')
    return lines
