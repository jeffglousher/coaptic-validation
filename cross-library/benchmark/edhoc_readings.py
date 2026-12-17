"""EDHOC implementation, transport and application duties. Keep the roles separate."""


def populate(add):
    def rule(section,positions,role,expectation,scope):
        add("9528/"+section,positions,role,expectation,scope)

    i,r="Initiator","Responder"
    both="EDHOC participant"
    app="Application"
    codec="EDHOC codec"
    binding="Transport binding"
    crypto="Cryptographic implementation"
    profile="Bind the role, method, suite, credential and application profile before comparing outcomes."
    stage="Keep application authentication, verification of a message and notification of a callback separate."
    material="Review the implementation or an instrumented provider. A successful exchange cannot show this property."
    delivery="Record the transport's guarantees and the state retained by each layer."
    refusal="Check both local termination and the peer-visible result. Apply §§6 and 9.7 to the reason and state."
    retry="A fresh protocol run and a retransmission of identical bytes have different obligations."
    errors="Errors are unauthenticated. Keep application policy, local status and wire fields separate."
    add("9528/1.4","266 266.2 266.3 266.4 266.5 267 267.2 267.3 267.4 267.5 268",
        "Document convention","Interpret uppercase BCP 14 language in context.",
        "This list defines conventions only.",kind="Terminology")
    rule("3.3.1","498",both,"Select identifiers that also satisfy the application protocol when it reuses them.",profile)
    rule("3.3.2","516",codec,"Use the integer encoding when an identifier is exactly a one-byte CBOR integer encoding.",
         "Other octet sequences use byte strings. Preserve the underlying bytes including an empty identifier.")
    rule("3.3.3","554",both,"Avoid equal OSCORE Recipient IDs at the two endpoints.",
         "Check the resulting byte strings and the separate uniqueness rules of RFC 8613 §3.3.")
    rule("3.4","581",binding,"Prefer reliable transport for the EDHOC messages.",delivery)
    rule("3.4","583",binding,"Handle loss, duplicates, flow and congestion, fragmentation and reassembly, demultiplexing, resource protection and correlation.",
         "Consider §7 when the transport leaves deduplication to EDHOC.")
    rule("3.4.1","635",binding,"Prefer a prepended available connection identifier when other means do not correlate consecutive messages.",delivery)
    rule("3.4.1","638",binding,"Prefer a true prefix on message 1 if the binding otherwise lacks a start indication.",
         "Apply the specific CoAP rules in Appendix A.2.")
    rule("3.5","683",both,"Expose received credential references to the application for both peer roles.",stage)
    rule("3.5","685",both,"Provide EDHOC access to the authentication key and credential.",material)
    rule("3.5.1","698",both,"Use a signature or static DH authentication key.",profile)
    rule("3.5.1","699",both,"The two parties may use different authentication key types.",profile)
    rule("3.5.2","742",both,"Prefer an ordered chain over a bag when choosing between those forms.",
         "Use the end entity credential for transcript processing.")
    rule("3.5.2","746",both,"The parties may use distinct credential types.",profile)
    rule("3.5.2","755",app,"Prefer binding kid to a specific encoding of the credential.",
         "The same semantic key can have distinct encodings.")
    rule("3.5.2","758 760",both,"Prefer the available credential bytes unchanged for both provisioned and transported credentials.",
         "Compare both transcript inputs when a referenced credential is re-encoded.")
    for line,encoding in (("767","X.509 as DER wrapped in a byte string"),("770","C509 in its certificate form"),
                          ("773","CWT without a tag"),("776","CCS without a tag for the standalone claims set")):
        rule("3.5.2",line,codec,"Represent the credential as "+encoding+".",profile)
    rule("3.5.3","837",both,"The two credential header maps can use different parameters.",profile)
    rule("3.5.3","855",codec,"Prefer the parameter without the -sender suffix for the sender credential.",profile)
    rule("3.5.3","857",app,"Do not rely on a unique kid value.",
         "Separate matching a reference from authenticating the selected credential.")
    rule("3.5.3.1","871",codec,"Require a COSE_Key in a confirmation claim for kcwt or kccs.",profile)
    rule("3.5.3.2","896",codec,"Compress a sole kid map exactly in the credential identifier in plaintext 2 or 3.",
         "Apply §3.3.2 after removing the map. Keep the full map in protected headers and derivation contexts.")
    rule("3.6","919",crypto,"Use at least eight bytes for the EDHOC MAC.",profile)
    rule("3.7","1007",codec,"Allow compact EC2 representation within the COSE_Key.",
         "G_X and G_Y carry the x parameter. Check the selected curve.")
    rule("3.8","1049",both,"Return an EDHOC error on an unknown or unprocessable critical EAD item.",refusal)
    rule("3.8","1050",both,"Abort on that critical EAD failure.",
         "An API refusal covers only local behavior. Non-critical items may be ignored.")
    rule("3.8","1065",both,"Use only registered EAD items.",
         "A fixture with synthetic labels cannot establish registry compliance.")
    rule("3.8.1","1076",app,"Ignore and discard padding.",
         "Label zero identifies padding. Distinguish absence of the value from an empty byte string.")
    rule("4.1.1.1","1248",crypto,"Use TH_2 for the extraction salt for PRK_2e.",material)
    rule("4.1.1.1","1250",crypto,"Use G_XY as the input keying material for PRK_2e.",material)
    rule("4.2.1","1407",app,"Never assign the same exporter label and context pair to two purposes.",
         "Secure repeat derivation of the same key for the same purpose can be legitimate.")
    rule("5.1","1441",both,"Select the receive procedure from the correlated protocol state.",delivery)
    rule("5.1","1458",both,"Respect the processing order except where the specification permits a change.",stage)
    rule("5.1","1463",both,"Send no error in the interval after completing a send and before the next reception.",refusal)
    rule("5.1","1468",both,"A late error after completion can leave the established output intact.",
         "Completion depends on the profile's final expected message. No errors are sent after completion.")
    rule("5.1","1472",both,"Never process distinct instances of the same numbered message in one session.",retry)
    rule("5.1","1476",binding,"Deduplicate in the transport or follow §7 when this service is absent.",delivery)
    for section,line,layout in (
        ("5.2.1","1484","method, SUITES_I, G_X, C_I and optional EAD_1"),
        ("5.3.1","1572","a single byte string containing G_Y followed by CIPHERTEXT_2"),
        ("5.4.1","1697","a byte string carrying CIPHERTEXT_3"),
        ("5.5.1","1858","a byte string carrying CIPHERTEXT_4")):
        rule(section,line,codec,"Encode the CBOR sequence as "+layout+".",
             "Check item boundaries separately from a transport prefix. See also reported EID 8258 on Appendix C.2.")
    rule("5.2.2","1517",i,"Order suites by preference ending at the selected suite, generate the ephemeral pair, retain C_I and encode message 1.",
         "Selecting the first preference uses an integer instead of a singleton array.")
    rule("5.2.2","1525",i,"Include every suite preferred over the selection.",profile)
    rule("5.2.2","1531",i,"After an error 2 hint prefer the highest ranked mutually supported suite.",errors)
    rule("5.2.2","1535",i,"Do not reorder local preference based on earlier errors.",errors)
    rule("5.2.2","1536",i,"Do not omit a higher preference because of an earlier error.",errors)
    rule("5.2.3","1552",r,"Decode and verify the selected suite is the first supported one before offering any EAD_1.",stage)
    rule("5.3.2","1586",r,"Construct message 2 with the selected ephemeral pair, C_R, transcript, method-specific authenticator and encrypted plaintext.",
         "Recompute TH_2, MAC_2, Signature_or_MAC_2, PLAINTEXT_2 and KEYSTREAM_2 with fixed vectors.")
    rule("5.3.3","1666",i,"Decode, correlate, decrypt, expose ID_CRED_R and optional EAD_2, obtain credentials, verify the authenticator and expose its result.",stage)
    rule("5.4.2","1706",i,"Construct message 3 with the updated transcript, method-specific authenticator and authenticated encryption.",
         "Verify TH_3, MAC_3, Signature_or_MAC_3, PLAINTEXT_3, K_3, IV_3 and associated data independently.")
    rule("5.4.2","1784",i,"Defer persistent storage of PRK_out and application keys until peer authentication and confirmation by message 4 or a protected peer message.",
         "Reported EID 8272 proposes extending this to C_I and C_R. Keep that proposal separate.")
    rule("5.4.2","1789",i,"Defer sending protected application data until the application authenticates the responder.",stage)
    rule("5.4.3","1795",r,"Decode, correlate, authenticate and decrypt, expose ID_CRED_I and optional EAD_3, obtain credentials, verify the authenticator and report the result and parameters.",stage)
    rule("5.4.3","1827",r,"Defer persistence of PRK_out and application keys until application authentication of the initiator.",stage)
    rule("5.4.3","1829",r,"Defer sending protected application data until application authentication of the initiator.",stage)
    rule("5.5","1839",both,"Message 4 is generally optional subject to the deployment condition.",
         "The archived method 3 fixture explicitly required it.")
    rule("5.5","1844 1844.2",both,"Support and use message 4 when the responder sends no protected application message to the initiator.",
         "Check both support and use. An ACK alone cannot supply this confirmation.")
    rule("5.5.2","1868",r,"Use the message 4 encryption procedure with optional EAD_4 and the transcript-bound parameters.",
         "Check the empty plaintext case as well as an EAD-bearing confirmation.")
    rule("5.5.3","1893",i,"Decode, correlate, decrypt and verify message 4 before exposing any EAD_4.",stage)
    for section,line,stop,role,n in (("5.2.3","1564","1566",r,1),("5.3.3","1689","1691",i,2),
                                     ("5.4.3","1833","1835",r,3),("5.5.3","1908","1910",i,4)):
        rule(section,line,role,f"Return the §6 error for a processing failure on message {n}.",refusal)
        rule(section,stop,role,f"Abort the session on a processing failure on message {n}.",refusal)
    rule("6","1926",both,"An error can be omitted in circumstances such as unavailable session context or resource protection.",
         "Consider the specific processing failure duty and §9.7. Do not treat silence alone as evidence of a justified omission.")
    rule("6","1930","Error sender","Abort the session after sending an error.",refusal)
    rule("6","1930.2","Error recipient","Normally infer that the sender probably aborted.",errors)
    rule("6","1933","Error recipient","Continuation can be attempted because an error may be forged.",
         "Code zero has a specific rule. See also the completed-session rule in §5.1.")
    rule("6","1940",codec,"Encode an integer error code followed by the corresponding information as a CBOR sequence.",errors)
    rule("6.1","1980",app,"Allow zero to indicate success internally.",errors)
    rule("6.1","1982",codec,"Never use zero as an EDHOC error code on the wire.",errors)
    rule("6.1","1984 1985","Error recipient","Abort silently when the received error code is zero.",refusal)
    rule("6.2","1990",codec,"For error 1 use a text string with a human-readable diagnostic.",errors)
    rule("6.2","1991","Error sender","Prefer an English diagnostic.",errors)
    rule("6.2","1995","Error recipient","Prefer providing the diagnostic to the calling application.",errors)
    rule("6.2","1996",app,"Prefer logging the diagnostic.","Review local handling separately from the sanitized evidence export.")
    rule("6.3","2000",r,"Use error 2 only in reply to message 1 for an unsupported selection or a supported higher preference.",errors)
    rule("6.3","2006",r,"For an unsupported selection include at least one supported suite in SUITES_R.",errors)
    rule("6.3","2009",r,"If a different offered suite is supported include the initiator's most preferred supported offer.",errors)
    rule("6.3","2011",codec,"A single suite in SUITES_R is allowed and uses an integer.",
         "Exercise the multi-entry form separately. A one-slot fixture cannot decode the two-entry error control.")
    rule("6.3","2013",r,"If none of the offered suites is supported prefer returning all supported suites.",errors)
    rule("6.3.1","2023",i,"Retain the next selection until the next message 1 is sent to avoid repeating negotiation.",retry)
    rule("6.3.1","2029",i,"The selection can be cached for this responder after completion.",
         "Check changes in either party's suite policy separately.")
    rule("6.3.1","2036 2045",r,"Accept only the first supported offer as selected. Abort the session for a different selection.",errors)
    rule("6.3.2","2103",i,"Generate a new ephemeral pair on the selected curve for each new message 1.",retry)
    rule("6.4","2139",codec,"Use CBOR true for error 3 information.",errors)
    rule("6.4","2140",both,"Do not send error 3 for an unsupported credential identifier type.",
         "Distinguish an unknown referenced credential from an unknown reference type.")
    rule("7","2165",both,"A duplicate must never produce a different instance of the next EDHOC message.",retry)
    rule("7","2166",both,"The identical next message can be resent if the state still calls for it.",retry)
    rule("7","2168",both,"Process each received message at most once per session.",delivery)
    rule("7","2172",both,"Allow retaining the previous outgoing message for retransmission.",delivery)
    rule("7","2186",both,"Do not save state to regenerate a message when different encodings could reuse the same key and IV.",material)
    rule("7","2190",both,"Expire the previous message or protocol state when no longer needed for retransmission.",
         "For CoAP, keep it no longer than EXCHANGE_LIFETIME. Check earlier release when it is no longer needed.")
    rule("8","2199",both,"An implementation can provide a single handshake role.",
         "An unimplemented direction still needs a documented applicability decision in the suite.")
    rule("8","2202",both,"An implementation can select a single method.",profile)
    rule("8","2205",both,"Support kid parameters.","Other credential identifiers are optional under this baseline.")
    rule("8","2208",both,"A single credential type can be supported.",profile)
    rule("8","2212",both,"Implement EDHOC_Exporter.","A finite set of exporter labels only covers the measured cases.")
    rule("8","2214",both,"Allow implementation choice on message 4 subject to §5.5.",profile)
    rule("8","2215",both,"Implement error codes 1 and 2.",
         "Test compose and process behavior independently. Error 3 is a separate control.")
    rule("8","2217",both,"Support external authorization data.",
         "Declare item count, labels, criticality, presence and callback limits.")
    rule("8","2219",both,"Support both cipher suites 2 and 3.",
         "Only algorithms needed by the supported methods are required. Identify custom provider descriptors explicitly.")
    rule("9.1","2297",app,"Prefer raw public keys or self-signed certificates over symmetric group keys for bootstrapping.",
         "This recommendation does not establish a PKI or an application trust policy.")
    rule("9.1","2341",i,"Defer persistent PRK_out storage until message 4 or a protected responder message has been verified.",
         "Apply the additional application authentication condition in §5.4.2.")
    rule("9.2","2394",crypto,"Do not substitute plain encryption for required authenticated encryption.",material)
    rule("9.2","2402 2403",both,"Generate fresh random ephemeral pairs and never reuse an ephemeral key in another EDHOC message.",
         "Several ECDH computations within the prescribed method can share an ephemeral key. See §7 for duplicates.")
    rule("9.2","2426",crypto,"Check for all-zero output on X25519 and X448.","Check the selected curve against RFC 7748 §6.")
    rule("9.2","2429",crypto,"Perform at least partial public-key validation for P-256, P-384 and P-521.",material)
    rule("9.2","2431",both,"The same credential can serve both roles.",
         "Using one private key across algorithms is separately discouraged.")
    rule("9.2","2456",app,"Prefer a fresh authentication key for identity in each initial trust-on-first-use session.",
         "This privacy recommendation targets initial TOFU use.")
    rule("9.3","2481",crypto,"Use an EDHOC hash with at least 256 output bits.",profile)
    rule("9.3","2483",crypto,"Exclude SHA-1 and SHA-256/64 except for x5t and c5t certificate identifiers.",profile)
    rule("9.3","2489 2490",crypto,"Prefer the suite hash with maximum suitable truncation in x5t and c5t, e.g. SHA-256/64 for SHA-256.",
         "This is a certificate identifier rule only.")
    rule("9.3","2491",crypto,"Require an EDHOC MAC of at least eight bytes.",profile)
    rule("9.3","2492",crypto,"Require an EDHOC AEAD tag of at least 64 bits.",profile)
    rule("9.5","2551",app,"Provide a way to update reused EDHOC connection identifiers.","Check application protocol support and privacy goals.")
    rule("9.5","2552",app,"Issuing multiple active identifiers is optional.","Declare simultaneous identifier capacity.")
    rule("9.7","2590",both,"Use available lower-layer resource protection mechanisms.","Echo is one CoAP example.")
    rule("9.7","2606",both,"A message assessed as likely forged can be ignored without an error or abort.",
         "Require evidence of the implementation decision before interpreting silence.")
    rule("9.8","2615",crypto,"Without a true random generator provide an external seed to a cryptographically secure generator.",
         "Check reboot behavior separately from steady-state operation.")
    rule("9.8","2630",crypto,"Prefer independent randomness sources and avoid sending unaugmented random output.",material)
    rule("9.8","2637",crypto,"Deterministic ECDSA is permitted for an ECDSA implementation.",profile)
    rule("9.8","2654",crypto,"Keep private keys, symmetric keys and IVs confidential.",material)
    rule("9.8","2655",r,"Restrict the responder private authentication key to the responder.",material)
    rule("9.8","2656",i,"Restrict the initiator private authentication key to the initiator.",material)
    rule("9.8","2660",crypto,"Delete intermediate values after key derivation.",material)
    rule("9.8","2706",both,"For two unintended simultaneous starts needing only one session, the smaller G_X in lexicographic order can lose.",
         "Separate this collision rule from intentionally parallel sessions.")
    rule("9.8","2712",both,"Prefer trusted execution for long-term private keys and operations when supported.",material)
    rule("9.8","2716",both,"Consider extending trusted execution to ephemeral generation, shared-secret operations and PRK storage.",material)
    rule("9.8","2737",codec,"Abort for a received message outside its CDDL.",
         "Review the main message definitions and reported EID 8258 before deciding disputed Appendix C.2 cases.")
    rule("9.8","2740",codec,"A non-deterministic encoding may be rejected.",
         "A non-deterministic representation can still conform to the grammar.")
    rule("9.8","2742",both,"Abort on failed public-key validation or an incorrect cryptographic field length.",refusal)
    rule("9.8","2744",codec,"Prefer aborting on a non-deterministic CBOR encoding.",
         "Preserve the distinction between this recommendation and a grammar violation.")
    rule("A.1","3559",both,"Derive the OSCORE Master Secret and Master Salt via EDHOC_Exporter with labels 0 and 1 and empty byte string context.",
         "Distinguish the exporter step from deriving OSCORE keys from supplied secret and salt.")
    rule("A.1","3571",both,"Out-of-band agreement can lengthen the default secret or choose a shorter or longer salt.",
         "Defaults are application AEAD key length and eight bytes of salt.")
    rule("A.1","3578",both,"Use the suite's application AEAD algorithm in OSCORE.","Check separately from the handshake AEAD.")
    rule("A.1","3581",both,"Use HKDF based on the suite's application hash.",profile)
    rule("A.1","3589",both,"Use C_R as initiator Sender ID and C_I as its Recipient ID. Reverse them for the responder.",
         "Use handshake roles independently of the CoAP client and server roles.")
    rule("A.1","3602",both,"Build the RFC 8613 §3.2.1 context using these parameters.",
         "Require a separate application oracle for the subsequent protected exchange.")
    rule("A.2","3624",app,"Choose the flow to protect the more sensitive identity.","Forward flow is the default.")
    rule("A.2","3639","CoAP client","Prefix client continuation messages with the server-selected identifier.",
         "Forward uses C_R. Reverse uses C_I. The opening POST has separate rules in each flow.")
    rule("A.2","3643","CoAP client","Prefix a new forward message 1 with CBOR true.",
         "The reverse flow starts with an empty POST.")
    rule("A.2","3646",binding,"Retain the prefixes over a reliable CoAP transport.",delivery)
    rule("A.2","3651",codec,"Use §3.3.2 to encode the prefix and exclude it from EDHOC processing.",
         "The inner EDHOC identifiers remain intact.")
    rule("A.2","3661","CoAP server","The initial POST may receive a 4.01 with Echo.",
         "Check the subsequent request separately under RFC 9175.")
    rule("A.2.3","3800 3801","CoAP server","Carry an EDHOC response error in the payload and use a CoAP error response code.",
         "Client error POSTs use the flow-specific request rules.")
    rule("A.2.3","3802","CoAP server","Prefer 4.00 for a client error or 5.00 for a server error.",
         "Separate the recommended concrete code from the requirement for an error class.")
    rule("A.2.3","3806","CoAP server","Set error response Content-Format to application/edhoc+cbor-seq.",
         "The registered number is 64. The prefixed request format differs.")
    rule("C.3","4092",codec,"Allow identifying a credential by value in ID_CRED_x.",
         "Use the appropriate COSE parameter for the credential and the selected profile.")


def context():
    items = [
        ("F",4325,4337,"Application profile example",
         "The example uses method 1 and a resource where Content-Format is unnecessary.",
         "It illustrates a profile choice. Retain format checks selected before testing for other profiles."),
        ("1.4",276,281,"Codec","Use the deterministic encoding conventions of RFC 8949 §§4.2.1–4.2.2.",
         "Review receiver discretion separately under §9.8."),
        ("3.2",430,456,"Profile owner","Agree on the authentication method for both roles. Method 3 uses static DH authentication for each.",
         "The ephemeral exchange is present even with static authentication."),
        ("3.3.1",489,494,"Peer","Select C_I at the initiator and C_R at the responder.",
         "These identify connections and are separate from credential identifiers."),
        ("3.4.1",629,633,"Transport","Identify the mechanism that correlates consecutive messages.",
         "The CoAP Token associates a response with its request."),
        ("3.5",679,686,"Application","Validate the credential in the context of the intended connection.",
         "An EDHOC message verification alone cannot establish an application trust decision."),
        ("3.9",1105,1127,"Profile owner","Record transport, peer roles, method, suite choices and whether message 4 is used.",
         "The method is indicated, while message 4 use requires advance agreement."),
        ("4.1.1.2",1269,1280,"Vector oracle","Apply the static responder extraction for that authentication branch, otherwise carry forward PRK_2e.",
         "Record which party authenticates with static DH."),
        ("4.1.1.3",1284,1295,"Vector oracle","Apply the static initiator extraction for that branch, otherwise carry forward PRK_3e2m.",
         "Do not infer intermediate values from the final exporter comparison."),
        ("4.1.2",1307,1321,"KDF codec","Encode info as integer label, byte string context and unsigned output length in bytes.",
         "Test the sequence boundaries independently from exported lengths."),
        ("4.1.3",1372,1382,"Application","Distinguish session output PRK_out from its derivative PRK_exporter.",
         "Availability for derivation has separate persistence rules."),
        ("4.2.1",1391,1404,"Application","Use the exporter with a registered unsigned label, application context and requested output length.",
         "Preserve the actual tested label and context ranges."),
        ("5",1416,1424,"Vector oracle","Keep RFC 9529 example traces separate from message definitions.",
         "Check CBOR sequences directly. Successful library decoding alone is insufficient."),
        ("5.3.2",1588,1599,"Responder","Generate the selected ephemeral key pair, choose C_R and form TH_2 over G_Y and the message 1 hash.",
         "Verify the CBOR sequence using the selected EDHOC hash."),
        ("5.3.3",1674,1688,"Initiator","Observe the stage at which EAD and credential information reach the application separately from signature or MAC verification.",
         "A count reported at handshake completion cannot prove callback order."),
        ("5.4.3",1806,1823,"Responder","Record EAD and credential availability, verification and application parameter release separately.",
         "An authenticated-encryption check and the initiator authenticator serve distinct steps."),
        ("6.4",2122,2129,"Error codec","Represent a reference to an unavailable credential separately from other identifier errors.",
         "Record the other supported credential references for a later session."),
        ("9.8",2617,2619,"Device","Account for randomness state or fresh input after reboot.",
         "A host process restart does not establish device behavior."),
        ("9.8",2662,2680,"Trust policy","Verify credential integrity and validity under the selected trust model and handle revocation.",
         "Provisioned test pins alone give no certificate lifecycle coverage."),
        ("A.2",3627,3635,"Discovery","Record the default /.well-known/edhoc or the application path and core.edhoc discovery.",
         "An application-defined path needs an explicit binding."),
        ("A.2",3657,3659,"Codec","Distinguish application/edhoc+cbor-seq from application/cid-edhoc+cbor-seq.",
         "Check the prefix together with the media type."),
        ("A.2",3666,3673,"Transport","Treat CoAP blockwise fragmentation as a separate EDHOC transport case.",
         "A small unfragmented handshake supplies no blockwise evidence."),
        ("A.2.1",3682,3710,"Forward flow","The initiator is the CoAP client. Observe message 1 and 3 POSTs and the corresponding responses.",
         "Check optional message 4 and the separate error paths."),
        ("A.2.2",3741,3771,"Reverse flow","The responder is the CoAP client and starts with an empty POST. The server replies with message 1.",
         "Observe client message 2 and optional message 4 with C_I. Swapping libraries in forward flow is insufficient."),
        ("C.2",3960,4015,"CDDL reviewer","Compare collected definitions with the message sections for EAD grouping, C_R and credential identifiers.",
         "Reported EID 8258 proposes changes. It is not a verified correction."),
        ("D",4100,4119,"Application","Identify the trust model and credential checks beyond EDHOC itself.",
         "Keep examples separate from the requirements of a specific deployment.")
    ]
    return [dict(section="9528/"+s,first=a,last=b,role=role,expectation=rule,boundary=scope)
            for s,a,b,role,rule,scope in items]
