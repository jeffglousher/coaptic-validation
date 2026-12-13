"""Independent providers using fixture transports never grant a stock stack capability."""
import json

import provider_build as build
import provider_handshake as hand
import provider_oscore as secure
import cgo_handshake
import cgo_application
import reverse_handshake

LIMITS = ("Windows IPv4 loopback or subprocess pipes. Aquilliam v1.0.2 supplies security. "
          "The adapters supply the resource and transport. The established Go OSCORE adapter "
          "uses the plgd v3.6.0 codec. The sequential C-Go exchange uses libedhoc with aiocoap "
          "and the Aquilliam fixture. Local refusal and delivery of a wire error are separate. "
          "Supplemental only. No native plgd, performance, persistence or combined EDHOC grade.")


def verify(docs, pins):
    build.verify_receipt(json.loads((build.PEERS/"aq-edhoc/rebuild.json").read_bytes()),"aq-edhoc")
    build.verify_receipt(json.loads(docs["provider-oscore-1"]["build_log"]),"aq-oscore")
    hand.verify(docs["handshake-1"], pins["handshake-1"][1])
    secure.verify(docs["provider-oscore-1"], pins["provider-oscore-1"][1])
    cgo_handshake.verify(docs["cgo-stdio-1"], pins["cgo-stdio-1"][1])
    cgo_application.verify(docs["cgo-udp-1"], pins["cgo-udp-1"][1])
    reverse=docs["reverse-abort-1"]
    reverse_handshake.verify(reverse,pins["reverse-abort-1"][1])
    for row in reverse["rows"]:
        for event in row["events"]:
            hand.require(all(cgo_handshake.nonempty_digest(event[k])
                             for k in ("input_sha256","output_sha256")), "empty EDHOC frame")


def hand_rows(doc):
    for i, event in enumerate(doc["cases"]):
        fault = event["fault"]
        udp = event["transport"] == "udp"
        key = "S-EDHOC-COAP" if udp else "S-EDHOC"
        tag = {0:"intact", 2:"M2", 3:"M3", 4:"M4", 5:"PUT", 6:"response"}[fault]
        identity = event["initiator"]+" to "+event["responder"]
        expected = ("Both sessions complete and the protected PUT and response match" if udp else
                    "Both sessions complete and all five exports agree")
        if fault:
            expected = "Flip the final bit of "+tag+" and require Go to reject "+(
                "the protected "+tag if udp else tag+" authentication")
        work = event["work"]
        facts = [str(len(event["events"]))+" frames"]
        if event["issue"] in ("accepted-corruption", "application-mismatch"):
            facts.append(work["receiver"]+" at "+work["stage"])
            facts.extend(work.get("fields",[]))
        elif work is not None:
            facts.append(str(len(work["sessions"]))+" session receipts")
            if work["exporters"]:
                facts.append(str(sum(x["equal"] for x in work["exporters"]))+" equal exports")
            if udp:
                facts.append(str(len(work["applications"]))+" application receipts")
            if fault:
                facts.append(work["exits"][hand.GO]["error"])
        if event["issue"]:
            facts.append(str(event["issue"]))
        yield dict(id=f"AQ/{key}/{event['initiator']}/{tag}",case=key,direction=identity,
                   transport=event["transport"],profile="Method 3, suite 2, synthetic CCS, message 4",
                   procedure=expected, rfc=doc["references"], actual=", ".join(facts),
                   status=event["status"], suite=doc["suite"],core=doc["build"]["core"],
                   evidence=f"handshake-1.json#/cases/{i}", oracle="provider_handshake.verify",
                   limits=doc["replay_scope"]+" Only Go receives tampering. "
                          "No RFC 9528 section 6 wire error or recovery grade.")


def security_rows(doc):
    policy = doc["manifest"]["policy"]
    for name, grade in doc["grades"].items():
        control = name.endswith("_control")
        case = policy["controls"] if control else policy["case"]
        if control:
            direction = ("aiocoap wire driver to Go server" if name=="server_control"
                         else "Go client to aiocoap wire driver")
            procedure = policy[name]
            path = name
        else:
            direction = name.replace("->"," to ")
            procedure = ("Verify a protected GET, PUT and readback after each of two refusals. "
                         "Require the updated value to survive wrong-key and plaintext writes.")
            path = "rows/"+name
        facts = ", ".join(k.replace("_"," ")+" "+str(v) for k,v in grade.items() if k!="status")
        yield dict(id="AQ/"+case+"/"+name,case=case,direction=direction,
                   transport="udp",profile=policy["profile"],procedure=procedure,
                   rfc=["RFC "+s.replace("#"," ") for s in policy["rfc"]],
                   status=grade["status"],actual=facts,suite=doc["suite"],
                   core=doc["manifest"]["core"] if "coaptic" in name else None,
                   evidence="provider-oscore-1.json#/"+path,oracle=policy["oracle"],limits=policy["limits"])


def independent(docs):
    for key,transport,module in (("cgo-stdio-1","stdio","cgo_handshake"),
                                 ("cgo-udp-1","udp","cgo_application")):
        doc=docs[key]
        policy=doc["policy"]
        for i,row in enumerate(doc["rows"]):
            left,right=cgo_handshake.peer_order(row["initiator"])
            tag=row.get("identity","application")
            if transport=="udp":
                expected="Complete M1–M4, then authenticate PUT /provisioned and its 2.04 response"
                actual=(f"{len(row['events'])} datagrams, {len(row['apps'])} application receipts, "
                        f"{len(row['exits'])} clean exits")
            elif tag==cgo_handshake.CLEAN:
                expected="Verify both CCS credentials, M4 and all five exporter values"
                actual=f"4 messages, {sum(e['equal'] for e in row['work']['exporters'])}/5 equal exports"
            else:
                stage=len(row["events"])
                expected=("C sends "+("a different key" if tag=="wrong-identity" else "an unknown KID")+
                          f". Require Go refusal at M{stage} without session completion")
                work=row["work"]
                actual=(f"Continued to M{work['number']}" if "accepted_next" in work
                        else work["go_error"]+", no further Go output")
            yield dict(id=f"C-GO/{transport}/{left}/{tag}",case=policy["case"],
                       direction=left+" to "+right,transport=transport,
                       profile="Method 3, suite 2, synthetic CCS, message 4. "
                               "libedhoc "+doc["build"]["libedhoc"]+" and Aquilliam v1.0.2",
                       procedure=expected,rfc=policy["rfc"],actual=actual,
                       status=row["status"],suite=doc["suite"],core=None,
                       evidence=f"{key}.json#/rows/{i}",oracle=module+".verify. "+policy["oracle"],
                       limits=policy["limits"])


def reverse_rows(doc):
    policy=doc["policy"]
    for i,row in enumerate(doc["rows"]):
        source=row["initiator"]
        target=hand.sides(source)[1]
        n=row["fault"]
        stage=f"M{n}" if n else "clean"
        expected=(f"Alter {stage} from Go. Require Coaptic Authentication and no next message or session"
                  if n else "Complete both roles and match all five custom exports")
        work=row["work"]
        if row["issue"]:
            actual=row["issue"]
        elif n:
            result=work["exits"][hand.RUST]
            actual=f"{result['error']}, exit {result['code']}, {work['receiver_stdout_bytes']} further output bytes"
        else:
            actual=f"{len(work['sessions'])} sessions, {sum(x['equal'] for x in work['exporters'])}/5 equal exports"
        yield dict(id=f"Reverse/{source}/{stage}",case=policy["case"],direction=source+" to "+target,
                   transport="stdio",profile=policy["profile"],rfc=policy["references"],
                   procedure=expected,actual=actual,status=row["status"],suite=doc["suite"],
                   core=doc["build"]["core"],evidence=f"reverse-abort-1.json#/rows/{i}",
                   oracle=policy["oracle"],limits=policy["limits"]+" "+policy["obligation"]+
                   " Error delivery "+row["error_delivery"]+".",error_delivery=row["error_delivery"])


def summary(docs):
    return dict(limits=LIMITS,rows=[*hand_rows(docs["handshake-1"]),
                                   *security_rows(docs["provider-oscore-1"]),
                                   *independent(docs),*reverse_rows(docs["reverse-abort-1"])])


def markdown(doc):
    lines = ["## Protected exchanges with the supplemental Go provider","",doc["limits"],"",
             "[Build, requirements and limitations](../../../PROVIDERS.md). "
             "The revision is the measured Coaptic source where present. Expand the same rows in "
             "[the offline matrix](index.html) for references and oracle scope.","",
             "| Case | Direction | Required observation | Actual | Result | Coaptic |",
             "|---|---|---|---|---|---|"]
    for r in doc["rows"]:
        rev = r["core"][:12] if r["core"] else "—"
        lines.append(f"| [{r['id'].replace('->','→')}]({r['evidence'].replace('>','%3E')}) | "
                     f"{r['direction']} ({r['transport']}) | {r['procedure']} | {r['actual']} | "
                     f"{r['status']} | {rev} |")
    return lines+[""]
