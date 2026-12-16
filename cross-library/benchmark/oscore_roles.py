"""RFC 8613 endpoint roles, contexts, field placement and extension rules."""


def populate(add):
    def r(section,lines,role,rule,limit):
        add("8613/"+section,lines,role,rule,limit)

    r("1","359 360 360.2","Implementation","The implementation may support just the client, the server or one proxy role.",
      "Evaluate each declared role independently. Preserve missing roles in comparisons.")
    add("8613/1.1","365 365.2 365.3 365.4 365.5 366 366.2 366.3 366.4 366.5 367","Document convention",
        "Interpret uppercase terms under BCP 14.","The list itself is not a protocol test.",kind="Terminology")
    r("2","426","Option sender","Represent all-zero flags with a zero-length option.",
      "Distinguish an empty option from an absent option and from a one-byte value of zero.")
    r("2","428","Recipient","Reject an OSCORE message with no payload as malformed.",
      "An empty application body still has a protected representation.")
    r("2","430","Server","Include OSCORE on success in response to a request containing the option.",
      "Classify errors under §8. Empty ACKs carry no response code.")
    r("3.1","582 586","Endpoint changing roles","Sharing the context between roles is allowed. Keep local sender and recipient IDs unchanged.",
      "Exercise a role change in one endpoint. Two fresh processes do not demonstrate this.")
    r("3.2","593","Context establishment","Pre-establish the Master Secret and both endpoint identifiers.",
      "Fixture inputs establish no production enrollment behavior.")
    r("3.2","602","Context establishment","Optional inputs may be agreed in advance. Apply the specified defaults when absent.",
      "The peers can have different replay windows. Record which values were supplied and which were defaulted.")
    r("3.2.1","641","Key derivation provider","Use a COSE HMAC-based HKDF. Support HKDF SHA-256.",
      "Record provider and algorithm. Check all key and IV outputs independently.")
    r("3.2.1","644","Key derivation provider","Derive both directional keys and the common IV using the prescribed extract and expand inputs.",
      "Check serialized info for each output. Local derivation is separate from a successful transfer.")
    r("3.3","748 749 751","Context owner","Ensure uniqueness of the context ID and sender ID pair for a given Master Secret and Master Salt.",
      "Evaluate across every context sharing the material. Isolated public test vectors cannot establish lifecycle policy.")
    r("3.3","764","Recipient","Prefer a unique Recipient ID across an endpoint's recipient contexts.",
      "Account for ambiguous context lookup independently of traffic in a single context.")
    r("4","823 825 827","Message sender","Encrypt Class E, bind Class I via authenticated data and leave Class U unprotected.",
      "Check visibility and integrity independently. Apply special option mappings before assigning classes.")
    r("4.1","860","Option processor","Default options with no defined OSCORE handling, including unknown options, to ordinary Class E treatment.",
      "CoAP criticality and support for the underlying option are separate issues.")
    r("4.1","861 862 864","Option specification author","Specify OSCORE handling. Prefer Class E unless proxy processing is needed and document consequences of Class U.",
      "This is a specification review. No endpoint pass follows from an option assignment.")
    r("4.1.1","872","Inner option sender","Move each Inner field into the protected plaintext and remove the original Inner field from the outer message.",
      "A distinct Outer field of the same option number may still be required.")
    r("4.1.2","939 942","Outer option sender","Preserve the Outer fields and delta-encode the resulting outer list, including OSCORE.",
      "Recompute deltas with only the fields on that layer.")
    r("4.1.2","961 961.2","Extension author and proxy","Specifications of repeatable Class I options must require proxies to preserve instance order.",
      "This document defines no such fields. Check the applicable extension before scheduling a proxy test.")
    r("4.1.3.1","975","Endpoint","Process an end-to-end Max-Age as an ordinary Inner field.",
      "Check the client cache separately from intermediaries.")
    r("4.1.3.1","981","Server","An Outer Max-Age of zero is permitted on the indicated OSCORE processing errors.",
      "Neither absence nor presence of this unprotected field establishes why processing stopped.")
    r("4.1.3.2","1016 1018","Context owner","Keep different servers in different contexts so that a change to unprotected routing fields cannot redirect verification.",
      "Loopback success between one pair is insufficient evidence of context separation.")
    r("4.1.3.3","1022 1027 1030","Proxy client","Decompose Proxy-Uri, protect path and query as Inner and recompose the Outer Class U value from scheme, host and port.",
      "Retain the target URI and field boundaries on both sides. A direct origin exchange is insufficient.")

    r("4.1.3.5","1149","Implementation","Observe support is optional with OSCORE.",
      "A normal protected request says nothing about observation support.")
    r("4.1.3.5","1159 1160","Observe endpoints","Use Inner Observe for end-to-end semantics and Outer Observe to enable forwarding.",
      "Check the different field values separately for requests and notifications.")
    r("4.1.3.5","1163 1165","Observe server","Use a fresh Partial IV for each response to registration, including one without Observe. The first response can omit it.",
      "Inspect the first response and every subsequent response through termination.")
    r("4.1.3.5","1169","Observe server","Compare cancellation options after decryption, with the Observe and ETag exceptions from RFC 7641 §3.6.",
      "Matching outer headers alone does not identify a cancellation.")
    r("4.1.3.5","1185","Observe server","Prefer retaining an active observation on receipt of a request merely sharing its Token.",
      "Require evidence of cancellation independent of Token equality.")
    r("4.1.3.5","1189","Observe sender","Use Outer FETCH for requests and Content for responses carrying Observe.",
      "Apply ordinary Outer code rules when the option is absent.")
    r("4.1.3.5.1","1194","Observe client","Use the same registration or cancellation value in Inner and Outer Observe.",
      "Registration is zero and cancellation is one. Compare both layers.")
    r("4.1.3.5.1","1199","Observe client","Use a fresh Partial IV per new Observe request.",
      "A transport retry of one message is distinct from a new registration.")
    r("4.1.3.5.1","1222","OSCORE-aware intermediary","Do not initiate an observation registration.",
      "Distinguish forwarding the client's request from originating another.")
    r("4.1.3.5.1","1227 1229","Observe server","On a repeated registration the server can return a cached notification or produce a new one.",
      "Compare response identity and notification state. Neither response is obligatory.")
    r("4.1.3.5.1","1241","Application","Intermediary cancellation can be permitted by application policy.",
      "The mechanism for allowing this is outside the specification.")
    r("4.1.3.5.2","1250 1252","Observe server","Include a Partial IV in successful and error notifications after the first. The first may omit it.",
      "Same duty as §4.1.3.5. Count the notification once.")
    r("4.1.3.5.2","1253","Observe client","Track the greatest verified notification Partial IV per observation.",
      "Keep registrations separate. Apply §7.4.1 to updates.")
    r("4.1.3.5.2","1260 1263","Observe server","Send an empty Inner Observe value. The Outer field can retain the original notification value.",
      "An empty option still has to be present.")
    r("4.1.3.5.2","1266 1274","Observe client","Order by Partial IV with the largest freshest. Ignore the Outer Observe value for ordering and replay protection.",
      "Check arrival order independently of freshness. A lone notification gives no ordering evidence.")
    r("4.1.3.5.2","1277","Observe client","The low three bytes of the Partial IV may supply a local Observe value.",
      "Retain the full comparison and treat the notification without a Partial IV as oldest.")
    r("4.1.3.7","1319","OSCORE processor","Stop if the original message already contains OSCORE.",
      "A normal protected message has an Outer option. Check nesting on the original layer.")
    r("4.2","1359 1364","Message sender","Protect the real Code in the COSE plaintext.",
      "Compare the authenticated Code with the operation in the workload.")
    r("4.2","1368 1369","Endpoints","Use Outer POST and Changed by default. Restore the authenticated Code on receipt.",
      "Apply the exception for messages carrying Observe.")
    r("4.2","1374 1376","Endpoints","Copy other CoAP header fields in and out of the OSCORE message as Class U.",
      "Header equality alone gives no evidence of authentication.")
    r("4.2","1379","Message sender","Protect any original payload as an Inner field.",
      "Verify the recovered bytes. A protected message can represent a body of length zero.")
    r("4.3","1392","Signaling peers","OSCORE protection of signaling is optional when the endpoints coincide.",
      "Reliable transports need dedicated evidence. A UDP transfer gives none.")
    r("4.3","1397 1398","Protected signaling sender","Send an initial empty CSM and protect subsequent signaling.",
      "Separate the first settings message from later ones.")
    r("4.3","1407 1409 1413 1415","Protected signaling sender","Use request processing and Outer POST except for replies to prior signaling, which use response processing and Changed.",
      "Check both members of a Ping and Pong exchange.")
    r("4.3","1417","Protected signaling sender","Keep signaling options other than OSCORE Inner.",
      "Interpret signaling option numbers according to the authenticated Code.")
    r("4.3","1423","Unprotected signaling sender","Leave signaling unchanged when OSCORE signaling protection is off.",
      "Application message protection does not select signaling protection.")
    r("5","1444","COSE processor","Use COSE_Encrypt0 with the specified empty protected field and defined parameter and ciphertext fields.",
      "Inspect the reconstructed object as well as its compressed form.")
    r("5","1452","Partial IV sender","Use the shortest encoding, retaining one zero byte for zero.",
      "Absence, an empty string and encoded zero differ.")
    r("5","1463 1469","Request sender","Include the Partial IV and sender ID in requests.",
      "An empty sender ID is still present. Check response-specific exceptions separately.")
    r("5","1475 1475.2 1476","Context identifier sender","A request may include its ID Context in kid context. Prefer omitting the parameter in responses.",
      "Account for specific exchange profiles such as Appendix B.2.")
    r("5","1479","Server","If the request contains kid context, use a matching ID Context during verification.",
      "A single fixed context gives limited selection evidence.")
    r("5.4","1644 1661","Both endpoints","Encode external authenticated data as a byte string containing the specified array with version 1.",
      "Bind the algorithm array, request identifiers and encoded Class I options. Inspect exact bytes.")
    r("6.1","1758","Option sender","Serialize flags and indicated fields in their prescribed order.",
      "Check length and presence independently. Apply §2 when all flags are zero.")
    r("6.1","1800","Base OSCORE endpoint","Keep unused flag bits zero. Treat unsupported reserved bits as malformed during decompression.",
      "Record negotiated extension scope before judging a flag.")
    r("6.1","1820","Option sender","Place kid last when present, including in extensions.",
      "Its length follows from the bytes remaining in the option.")
    r("6.2","1831","Payload sender","Carry COSE ciphertext as the OSCORE payload.",
      "Check the option, authenticated inputs and original payload separately.")

    r("7.4.1","2063","Observe client","Accept at most one notification without a Partial IV and rank it oldest.",
      "Check the result against the registration-specific response binding.")
    r("7.4.1","2066 2068","Observe client","Compare the Partial IV against the registration's Notification Number and stop on a previously received value.",
      "A previously unseen but older notification is a separate case.")
    r("7.4.1","2079","Application","Restricting delivery to values above the Notification Number is optional.",
      "Preserve application policy and distinguish older input from a duplicate.")
    r("7.4.1","2085","Observe client","Advance the Notification Number only after successful verification of a greater value.",
      "Initialize from the first verified notification and track registrations separately.")
    r("7.5","2106 2107","Endpoint recovering partial context","Avoid reuse of earlier sender sequence numbers and acceptance of old messages after recovery.",
      "A new client process in a test using fixed inputs gives no reboot or durable state evidence.")
    r("9","2447","Link producer","The osc target attribute is an optional hint that the resource requires OSCORE.",
      "The hint neither configures OSCORE nor proves enforcement.")
    r("9","2457 2458.2","Link producer","Emit osc without a value and at most once per link-value.",
      "Check raw instances before any parser normalization.")
    r("9","2458 2459","Link parser","Ignore any supplied osc value and every occurrence after the first on a link.",
      "Separate parser behavior from producer validity.")
    r("10","2505","CoAP proxy","Detecting OSCORE and applying aware processing is optional.",
      "Identify the actual proxy mode. A transparent datagram relay cannot establish it.")
    r("10","2508 2511","OSCORE-aware proxy","Bypass the cache for requests carrying OSCORE and prefer leaving their responses uncached.",
      "Request handling is mandatory while response storage has a recommendation.")
    r("10","2516 2527","OSCORE-aware proxy","Do not originate registrations. Ordering by Partial IV instead of Outer Observe is permitted.",
      "This proxy choice does not relax the client requirement.")
    r("12.1","2848","HTTP hop owner","Prefer TLS on HTTP hops carrying OSCORE.",
      "Assess hop protection separately from end-to-end protection.")
    r("13.6","3216","OSCORE sender","Do not use registered Content-Format 10001 in the OSCORE message.",
      "A reserved media type in the registry is insufficient evidence for use.")
    r("B.1.1","3820 3825","Implementer choosing the example recovery procedure","Allow for delayed or failed persistence. Use the example only with a strictly fresh restart value.",
      "A bound allowing equality cannot meet the second condition or §7.5. The example itself is optional.")
    r("B.1.2","3841 3841.2","Server choosing the example restoration procedure","Use the server Partial IV for the challenge nonce and include it in the protected response.",
      "Check response structure and fresh follow-up. An Echo alone does not demonstrate loss of context on reboot.")
    r("B.2","3875","Context owner","Preserve §3.3 uniqueness through restart, recommissioning and errors.",
      "The appendix illustrates one approach. The requirement on inputs also applies outside this example.")
    r("B.2","3885","Implementer of the repeated derivation example","Use this procedure only with good randomness at both endpoints.",
      "A deterministic known-answer vector does not test operational randomness.")
    r("B.2","3969","Server using repeated derivation","Use each server random contribution R2 only once.",
      "Include concurrent incomplete runs in the assessment.")
    r("B.2","3997","Server using repeated derivation","Reject previously accepted second requests in this procedure.",
      "Test state transition and effect history separately from successful key derivation.")
    r("B.2.1","4082","Server using an alternative to cached state","Preserve rejection of repeated second requests even without caching the server contribution.",
      "State reduction alone demonstrates no equivalence.")
    r("D.5.2","5083","Cancellation recipient","Compare decrypted options for cancellation.",
      "This restates §4.1.3.5 in abbreviated form. Apply its Observe and ETag exceptions.")
    r("D.5.3","5132 5135","OSCORE server","Error diagnostics are optional. Depending on policy, omit details, use a common code or remain silent on OSCORE processing errors.",
      "Check §8 for the specific case and distinguish application errors.")
    r("D.5.3","5138","OSCORE client","Do not rely on an unprotected processing error code or diagnostic to trigger a specific action.",
      "Record the visible error separately from observable application behavior.")
    r("D.5.4","5166","HTTP hop owner","Prefer additional TLS for HTTP message fields.",
      "This reinforces §12.1. Count each transport test only once.")


def context():
    items=[
        ("3.2.1",656,665,"Derivation provider","Use the ordered five-field CBOR info array.","Compare serialization before considering equivalence of derived outputs."),
        ("3.2.1",681,694,"Derivation provider","Use the directional ID for each key and empty ID for the IV. Encode absent context as nil and labels without trailing NUL.",
         "An absent ID Context and a present empty string are distinct inputs."),
        ("3.2.2",737,743,"Context owner","Start a new sender sequence at zero. Account for the default 32-entry window and application-specific policy.",
         "Do not treat a restart with an existing context as a new one."),
        ("3.3",758,761,"Context owner","Allow an empty sender ID. Bound length by the algorithm nonce size less six.",
         "Seven bytes applies to the named default AEAD."),
        ("4.1.3.5.2",1268,1272,"Observe client","Without Inner Observe on an Observe reply, verify as an ordinary response. Stop if an ordinary request receives Inner Observe.",
         "Inspect the authenticated fields rather than relying on the forwarding value."),
        ("5.4",1681,1685,"Both endpoints","Encode Class I deltas relative to preceding Class I fields.",
         "Do not carry across deltas from the complete Outer list."),
        ("6.1",1777,1781,"Option processor","A zero length signals absent Partial IV. The six- and seven-byte length encodings are reserved.",
         "Do not equate a missing Partial IV with sender sequence zero."),
        ("8.3.1",2322,2345,"Observe server","Apply the initial notification exception and then use a fresh sender sequence for subsequent notifications.",
         "This supplies the construction behind §4.1.3.5.2."),
        ("B.1.2",3835,3846,"Server using the example Echo procedure","Check the protected Echo-only 4.01 and establishment of a lower bound from the subsequent fresh request.",
         "A step trace starting with a challenge does not prove prior nonvolatile storage or the new lower bound."),
    ]
    return [dict(section="8613/"+s,first=a,last=b,role=role,expectation=rule,boundary=scope)
            for s,a,b,role,rule,scope in items]
