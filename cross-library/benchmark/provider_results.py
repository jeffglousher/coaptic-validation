"""Independent providers using fixture transports never grant a stock stack capability."""
import json

import provider_build as build
import provider_handshake as hand
import provider_oscore as secure
import cgo_handshake
import cgo_application
import reverse_handshake
import rs_handshake as rs
import collect_ack
import ack_recheck
import py_agreement

LIMITS = ("Windows IPv4 loopback or subprocess pipes. Aquilliam v1.0.2 supplies Go security. "
          "The adapters supply the resource and transport. The established Go OSCORE adapter "
          "uses the plgd v3.6.0 codec. The sequential C-Go exchange uses libedhoc with aiocoap "
          "and the Aquilliam fixture. Optional coap-rs uses Lakers and a pinned C peer. ACK trials separate delivery from authentication. Local refusal and delivery of a wire error are separate. "
          "Supplemental only. No native plgd, performance, persistence or combined EDHOC grade.")


def verify(docs, pins):
    for key in ("py-agreement-1","py-agreement-c-1"):
        py_agreement.verify(docs[key],pins[key][1],independent=key=="py-agreement-c-1")
    rs.verify(docs["rs-edhoc-1"],pins["rs-edhoc-1"][1])
    ack_recheck.verify(docs["ack-recheck-1"],pins["ack-recheck-1"][1],candidate=collect_ack.CANDIDATE)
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


def rust_c_rows(doc):
    policy=doc["policy"]
    for i,row in enumerate(doc["rows"]):
        left=row["initiator"]
        right=rs.C if left==rs.R else rs.R
        work=row["work"]
        if row["fault"]=="clean":
            expected="Verify all four messages, both native sessions, reversed IDs, secret and salt"
        else:
            stage=2 if left==rs.R else 3
            expected=f"C {row['fault']}. Require explicit Rust {rs.REASONS[row['fault']]} refusal at M{stage}"
        if row["issue"]:
            actual=f"{row['issue']} after {len(row['events'])} datagrams"
        elif work["c"] is not None:
            actual=(f"4 messages, 2 sessions, {int(work['secret_equal'])+int(work['salt_equal'])}/2 "
                    "exports equal")
        else:
            observed=row["events"][-1]["error"] or work["exits"][rs.R]["error"]
            actual=f"{observed}, {len(row['events'])} datagrams, no session"
        if work and work["stopped"] is not None:
            actual+=f", hooks {work['stopped']['sessions']}, pending {work['stopped']['pending']}"
        yield dict(id=f"Rust-C/{left}/{row['fault']}",case=policy["case"],direction=f"{left} to {right}",
                   transport="udp",profile=policy["profile"],rfc=policy["rfc"],procedure=expected,
                   actual=actual,status=row["status"],suite=doc["suite"],core=None,
                   evidence=f"rs-edhoc-1.json#/rows/{i}",oracle=policy["oracle"],
                   limits=policy["obligation"]+" "+policy["limits"])


def ack_rows(doc):
    policy=doc["policy"]
    grades=doc["grade"]
    for i,row in enumerate(doc["rows"]):
        arm,mode=row["arm"],row["mode"]
        if mode=="clean":
            expected="Authenticate all four messages and a protected PUT and response"
            control=row["control"]
            target="Aquilliam 1.0.2"
            actual=control["issue"] or f"{len(control['events'])} datagrams, {control['status']}"
        else:
            target="aiocoap 0.4.16"
            expected=("Withhold ACK through the first retry, then release once" if mode=="held" else
                      "Deliver correlated 2.04 ACK without format, then observe 3.5 s with no retry or session")
            packets=row["packets"]
            extra=packets[2:]
            retries=[e for e in extra if e["sender"]=="coaptic" and e["sha256"]==packets[0]["sha256"]]
            actual=(f"{len(retries)} retries"+(f" at {(retries[0]['at']-packets[0]['at'])/1e6:.1f} ms" if retries else "")
                    +f", {len(row['stats'])} probes, {row['applications']} deliveries")
            if row["issue"]:
                actual=f"{row['issue']}, {len(packets)} datagrams"
            if row["session_at"] is not None:
                actual+=", session released"
        yield dict(id=f"ACK/{arm}/{mode}",case=policy["case"],direction=f"Coaptic to {target}",transport="udp",
                   profile=policy["applicability"] if mode!="clean" else "Protected Go control. Method 3, suite 2.",
                   rfc=policy["rfc"],procedure=expected,actual=actual,status=grades["results"][i],
                   suite=doc["suite"],core=doc["images"][arm]["core"],evidence=f"ack-recheck-1.json#/rows/{i}",
                   oracle=policy["oracle"]+" "+policy["procedure"],limits=policy["limits"]+
                   f" Both original retries reproduced = {grades['original_repeated']}."
                   f" Repair demonstrated = {grades['repair_demonstrated']}.")


def agreement_rows(doc, key):
    policy=doc["policy"]
    for n,row in enumerate(doc["rows"]):
        values=row["session"]
        if values is None:
            actual=f"{len(row['events'])} messages. No equality check."
        else:
            actual=(f"{len(row['events'])} messages, reciprocal IDs, {sum(values.values())}/3 key and IV "
                    f"comparisons matched. Exit {row['exit']}.")
        if row["issue"]:
            actual+=f" {row['issue']}."
        yield dict(id="Agreement/"+row["direction"],case=policy["case"],
                   direction=row["direction"].replace("->"," to "),transport="stdio",
                   profile=policy["profile"],rfc=policy["rfc"],procedure=policy["expected"],
                   actual=actual,status=row["status"],suite=doc["suite"],core=doc["native"].get("core"),
                   evidence=f"{key}.json#/rows/{n}",oracle=policy["oracle"],
                   limits=policy["limits"]+" Extension decoder blocked on the two-item stream. "
                          "Read the backend controls in the same file.")


def summary(docs):
    return dict(limits=LIMITS,rows=[*hand_rows(docs["handshake-1"]),
                                   *security_rows(docs["provider-oscore-1"]),
                                   *independent(docs),*reverse_rows(docs["reverse-abort-1"]),
                                   *rust_c_rows(docs["rs-edhoc-1"]),*ack_rows(docs["ack-recheck-1"]),
                                   *agreement_rows(docs["py-agreement-1"],"py-agreement-1"),
                                   *agreement_rows(docs["py-agreement-c-1"],"py-agreement-c-1")])


def markdown(doc):
    lines = ["## Supplemental protected exchanges and ACK controls","",doc["limits"],"",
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
