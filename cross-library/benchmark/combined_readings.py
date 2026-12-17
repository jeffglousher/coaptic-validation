"""RFC 9668 roles and profile boundaries for EDHOC with OSCORE."""


def populate(add):
    def rule(section,positions,role,expectation,scope,kind="Scoped interpretation"):
        add("9668/"+section,positions,role,expectation,scope,kind=kind)
    terms=" ".join(f"{n}.{i}" for n,k in ((141,5),(142,5),(143,1)) for i in range(1,k+1))
    rule("1.1",terms,"Terminology","Apply each term in its own clause.",
         "Keyword definitions impose no endpoint test.","Terminology")
    rule("3.1","388","EDHOC option sender","Send option 21 at most once.",
         "Check actual emitted occurrences. This option signals the combined request.")
    rule("3.1","389.1","EDHOC option sender","Use an empty value.",
         "Sender correctness is independent of how the recipient treats extra data.")
    rule("3.1","389.2","EDHOC option recipient","Ignore any supplied value.",
         "A recipient that processes this option still handles its presence and the combined payload.")
    rule("3.2.1","483","Combined client","Avoid concurrent combined interactions for the same server and C_R.",
         "Document any exception for tight time constraints on very unreliable networks.")
    rule("3.2.2","514","Inner Block1 client","Omit the EDHOC option when sending non-first inner blocks.",
         "Test NUM zero and nonzero separately. Outer fragmentation is different.")
    rule("3.2.2","523 524","Inner Block1 client",
         "Stop this request and abandon the transfer if the combined payload exceeds MAX_UNFRAGMENTED_SIZE.",
         "Test equality separately. The client can switch to the sequential workflow.")
    def server(positions,expectation,scope):
        rule("3.3.1",positions,"Combined server",expectation,scope)
    server("547","Apply the ordered processing steps for an incoming EDHOC option.",
           "Check reassembly, session selection, EDHOC and OSCORE processing and final application delivery separately.")
    server("552 553","Stop and respond 4.00 if OSCORE is absent or the combined payload format is wrong.",
           "Distinguish envelope checks from failures in later protocol processing.")
    server("569","Treat a profile requiring message 4 as a client error and stop EDHOC.",
           "Select the profile of the original EDHOC resource. Optional message 4 is different.")
    server("603","Treat a remaining EDHOC option after decryption as an unprocessed critical option.",
           "This applies unless a further mechanism processes it. The outer EDHOC option was already removed.")
    server("611","After both stages succeed send an OSCORE-protected response.",
           "No EDHOC message 4 in this workflow. Verify the response in the new context.")
    server("619","Do not install a new OSCORE context from the session if EDHOC processing fails.",
           "Check context state independently. The error response alone cannot prove this.")
    server("624","Use application/edhoc+cbor-seq for the EDHOC error message.",
           "The error response is unprotected. Failure after successful EDHOC but during OSCORE has separate handling.")
    rule("4.1","696","EDHOC initiator and responder","Apply the additional identifier steps when establishing OSCORE.",
         "Applies to both combined and sequential workflows.")
    for sec,role,key,must,should in (("4.1.1","Initiator","C_I","703","708"),
                                     ("4.1.2","Responder","C_R","720","731")):
        extra=" Also keep C_R distinct from the current C_I." if key=="C_R" else ""
        rule(sec,must,role,"Choose "+key+" distinct from current local EDHOC identifiers and current OSCORE recipient IDs lacking an ID Context."+extra,
             "Test in-use sessions, OSCORE with no ID Context and the case with an ID Context independently.")
        rule(sec,should,role,"Prefer a "+key+" different from any current OSCORE recipient ID.",
             "This broader recommendation also covers contexts with an ID Context.")
    rule("4.1.3","743","Initiator","On equal C_I and C_R in message 2 abort and return EDHOC error 1.",
         "Check the response and session termination separately from responder selection.")
    rule("5","755","Profile author","Prefer declaring support for combined requests when the resource supports them.",
         "Bind this declaration to a resource. A transport-wide feature listing is insufficient.")
    rule("5","766","Profile author","Do not declare combined support where message 4 is mandatory.",
         "Optional support for message 4 is compatible, but it is unused in the combined exchange.")

    rule("6","801","EDHOC link publisher","Include resource type core.edhoc with EDHOC link parameters.",
         "Applies to links. A request filter using the attribute is a separate input.")
    rule("6","803","EDHOC link publisher","Follow the application-profile consistency rules.",
         "Compare the advertised flags with the associated profile and its message 4 requirement.")
    for key,send,receive,meaning in (("ed-i","809.1","809.2","initiator role at the server"),
                                    ("ed-r","814.1","814.2","responder role at the server"),
                                    ("ed-comb-req","864","865","combined request support")):
        rule("6",send,"EDHOC link publisher","Emit "+key+" without a value.",
             "Presence signals "+meaning+". Check the serialized attribute before parsing.")
        rule("6",receive,"EDHOC link recipient","Ignore any value attached to "+key+".",
             "Preserve the presence meaning of "+key+" for "+meaning+".")
    for name,one,many,source in (("ed-method","818","820","EDHOC method value"),
                                 ("ed-csuite","825","827","EDHOC cipher suite value"),
                                 ("ed-cred-t","832","835","authentication credential type value"),
                                 ("ed-idcred-t","840","842","COSE header parameter label"),
                                 ("ed-ead","857","859","EDHOC external authorization data label")):
        rule("6",one,"EDHOC link publisher","Give each "+name+" exactly one registered "+source+".",
             "Validate the registry and the attribute type separately from support at the target.")
        rule("6",many,"EDHOC link publisher","May repeat "+name+" for multiple values.",
             "Retain each occurrence. A list in one attribute does not meet the single-value rule.")
    rule("6","852","EDHOC link publisher","Do not use integer-looking strings as ed-idcred-t values in CoRE Link Format.",
         "The format cannot distinguish those strings from numeric labels. Check the source type before rendering.")
    rule("7","894","Combined client","Avoid concurrent interactions for the same server and C_R as specified in §3.2.1.",
         "A repeated recommendation does not create another trial.","Repeated guidance")
    rule("7","927 931","Application server","Apply the same access-control checks to the rebuilt request as to a separate OSCORE request.",
         "Compare the two workflows with matched application policy and verified effects.")
    rule("8.3","1025","Registry administrator","Assign unique numeric values to authentication credential types.",
         "Registration policy is separate from endpoint behavior.","Registry rule")


def context():
    passages = [
        ("1",99,113,"Protocol profile",
         "Combining message 3 with the first OSCORE request is optional.",
         "Separate key establishment, subsequent protected use and combined delivery."),
        ("1",115,130,"Performance scope",
         "The two-round-trip minimum assumes forward roles. Block sizes and fragmentation affect the exchange count.",
         "Measure actual packets, elapsed time and setup independently. A smaller exchange count alone proves no time saving."),
        ("1",132,137,"Discovery",
         "An EDHOC resource link can describe the associated application profile.",
         "Check published link attributes against the endpoint configuration and negotiated flow."),
        ("1.1",147,149,"Terminology",
         "Interpret transport, object security and handshake terms according to their base specifications.",
         "No additional endpoint case follows from this list."),
        ("2",153,155,"Sequential flow scope",
         "Section 2 is a non-normative introduction to the baseline.",
         "Read RFC 9528 Appendix A.2 for CoAP transport. Check the selected application profile before judging formats."),
        ("2",157,169,"Handshake roles",
         "The party sending message 1 is initiator. After processing message 3 the peers can derive OSCORE material.",
         "Check any required key confirmation separately. Message 4 depends on the profile."),
        ("2",171,180,"CoAP roles",
         "The forward flow makes the client initiator. The reverse flow makes the client responder.",
         "Switching implementations in the same flow cannot establish the other role mapping."),
        ("2",182,188,"Sequential example",
         "The example adds an OSCORE transaction after handshake verification.",
         "An agreement-only result cannot satisfy the subsequent protected operation."),
        ("2",190,196,"First POST",
         "The illustration prefixes message 1 with CBOR true and uses the connection-ID media type.",
         "The suite checks format 65 for this profile. An example path and format do not constrain every application."),
        ("2",198,202,"First response",
         "The illustrated 2.04 carries message 2 with the EDHOC media type.",
         "The explicit format 64 check belongs to the selected profile. Check error responses separately."),
        ("2",204,208,"Second POST",
         "The client returns to the same resource with the encoded responder connection identifier before message 3.",
         "This illustrated format 65 is distinct from the combined payload, where the identifier travels in kid."),
        ("2",210,218,"First protected operation",
         "The responder connection identifier becomes the client's sender identifier and appears in the request kid.",
         "Check both derived roles and protected application data. A matching identifier alone proves neither."),
        ("2",220,223,"Application profile",
         "Both parties agree on the application profile associated with the EDHOC resource.",
         "Record method, suite, endpoint detection and confirmation policy before execution."),
        ("2",225,273,"Sequential diagram",
         "The diagram separates handshake traffic and the protected operation.",
         "Correlate each request and response, including any additional transport exchanges."),
        ("2",275,282,"Exchange count",
         "The illustrated sequential path uses three round trips. Combining the final exchanges can remove one.",
         "Keep this source model separate from observed latency and retries."),
        ("3",286,295,"Combined roles",
         "The two-round-trip optimization only applies to the forward flow.",
         "Do not count a reverse-flow exchange as a combined request."),
        ("3",297,340,"Combined semantics",
         "After message 2 the client has the inputs for context derivation. One request can carry both logical operations.",
         "Check separate processing outcomes. Under §3.2.1 compose message 3 before establishing the OSCORE context."),
        ("3",342,378,"Combined request layout",
         "Preserve the target request, send the responder identifier as kid and prepend encoded message 3 to the protected payload.",
         "Use option 21 for signaling. No separate copy of the connection identifier belongs in that payload."),
        ("3.1",382,384,"Combined request signal",
         "The option announces the combined payload.",
         "Presence alone cannot confirm the two components or their successful processing."),
        ("3.1",404,428,"Combined receiver",
         "Extract and process the EDHOC component first. The UDP diagram shows one example of option ordering.",
         "Check authentication and application delivery separately. Observe is not required by the illustration."),
        ("3.2.1",489,493,"Client concurrency exception",
         "Severe deadline and reliability constraints may motivate simultaneous combined requests.",
         "Record the reason and independent duplicate handling. A faster result by itself is insufficient."),
        ("3.2.2",497,507,"Inner Block1 client",
         "For inner fragmentation the client protects each application block individually.",
         "Check the first and later inner blocks. Do not confuse this with fragmenting the protected envelope."),
        ("3.2.2",532,538,"Client fallback",
         "An application can reconsider block parameters or return to the sequential flow if combination loses its advantage.",
         "Keep actual sequential fallbacks out of the combined success count."),
        ("3.3.1",572,575,"Responder",
         "When the processing branch requires message 3 verification, use the retrieved EDHOC session.",
         "Observe the actual state and branch. Distinguish handling of repeated combined requests."),
        ("3.3.1",607,608,"Application boundary",
         "Successful request processing ends with delivery to the application.",
         "Require a useful application result in addition to the handshake."),
        ("3.4",644,659,"Published framing assumptions",
         "Figure 4 uses Partial IV zero and client sender identifier 0x01.",
         "This is one example. A sequential POST would carry the encoded responder identifier in its payload."),
        ("3.4",661,680,"Published framing example",
         "The 46-byte UDP example has a 19-byte encoded message 3 followed by 13 bytes of OSCORE ciphertext.",
         "Only framing and byte positions can be checked from these bytes. No endpoint or authenticated request result."),
        ("4.1.2",722,729,"Responder identifier exclusions",
         "Check the proposed identifier against current EDHOC connections, the request identifier and context-free OSCORE recipient IDs.",
         "This list completes the requirement on line 720. Evaluate contexts with ID Context separately."),
        ("3.1",386,402,"Option metadata","Option 21 is critical, safe to forward, part of the cache key and OSCORE Class U.",
         "For requests only. Presence is meaningful even though the sender uses an empty value."),
        ("3.2.1",438,461,"Client composition","Compose message 3, establish the OSCORE context and protect the request. Prefix the ciphertext with the encoded CBOR byte string for message 3.",
         "The OSCORE ciphertext covers the original application request. EDHOC message 3 is separate."),
        ("3.2.1",463,481,"Client composition","Carry C_R in the OSCORE kid field and include the EDHOC option.",
         "Do not duplicate C_R in the combined payload. The separate cid-edhoc media type does not apply."),
        ("3.3.1",555,566,"Server session lookup","Extract the leading message 3 and select the EDHOC session by C_R from kid.",
         "Successful application traffic alone does not identify the selected session."),
        ("3.3.1",577,599,"Server reconstruction","Use the original resource profile and established EDHOC output. Remove the outer EDHOC option and verify the remaining OSCORE request.",
         "Record which workflow and resource were exercised."),
        ("3.3.1",616,630,"Error path","Separate an EDHOC failure with error 1 from a later OSCORE error.",
         "Apply RFC 8613 §8.2 only to the latter at this step. Keep both outcomes separate from malformed envelopes."),
        ("3.3.2",634,640,"Outer block server","Finish receiving the outer blocks before combined processing.",
         "Requires support for this outer block profile. Inner Block1 handling has different rules."),
        ("4",684,691,"Identifier mapping","The server's C_R is the client's OSCORE sender ID and server's recipient ID.",
         "Verify identifier bytes for each direction independently of handshake completion."),
        ("5",758,763,"Profile consistency","Optional message 4 support allows the combined workflow without sending message 4.",
         "A mandatory fourth message precludes declaring support for the combination."),
    ]
    return [dict(section="9668/"+s,first=a,last=b,role=role,expectation=rule,boundary=scope)
            for s,a,b,role,rule,scope in passages]
