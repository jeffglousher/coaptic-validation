"""Group OSCORE profiles and state boundaries, kept separate from ordinary OSCORE."""


def populate(add):
    endpoint,client,server,manager="Group member","Group client","Group server","Group Manager"
    profile="Record enabled modes and algorithms for the group separately from endpoint capabilities."
    wire="Need independently decoded bytes and a known context. Ordinary OSCORE and group messaging alone give no Group OSCORE credit."
    renewal="Retain context generation, role and installation order. Never infer fresh state from missing history."
    loss="Distinguish detected loss, deliberate deletion, failed verification and sender exhaustion."
    window="Scope by client, exchange, server and context generation. Check delivery separately from receipt."
    key="Verify with public test material and independent derivation. No live key material belongs in the report."
    policy="Pin group and application policies before execution. Keep optional paths distinct."
    def g(s,pos,role,rule,scope=profile):
        add("10021/"+s,pos,role,rule,scope)
    add("10021/1.1","285 285.2 285.3 285.4 285.5 286 286.2 286.3 286.4 286.5 287",
        "Document convention","Apply the stated BCP 14 convention.","No exchange is specified by this list.",kind="Terminology")
    g("2","377",endpoint,"Identify the latest established applicable context when several apply.",renewal)
    g("2.1.1","500",endpoint,"Require integrity protection for the pairwise AEAD algorithm.")
    g("2.1.2","508",endpoint,"Use a registered COSE HKDF with HMAC as PRF.")
    g("2.1.6","547",endpoint,"Obtain proof that the manager possesses the private key corresponding to its public key.",key)
    g("2.1.7","559",endpoint,"Group encryption may provide integrity. Group mode still uses the countersignature.")
    g("2.1.7","566 570",endpoint,"Exclude unauthenticated encryption that cannot prevent key reuse with an IV or intermediate value.",key)
    g("2.1.7","577","AES-CTR user","For the three specified variants use a 12-byte nonce from Section 3.3 followed by four zero octets for the IV.",wire)
    g("2.1.7","583","AES-CTR user","Exclude encryption and decryption inputs longer than 2^36 bytes.","Check the bound without allocating maximum-size bodies.")
    g("2.1.7","587",endpoint,"Exclude A128CBC, A192CBC and A256CBC as group encryption algorithms.")
    g("2.1.7","592","Algorithm specification","Define secure IV and intermediate construction from the Section 3.3 nonce.")
    g("2.1.7","595",endpoint,"Exclude alternative unauthenticated algorithms without such a specification.")
    g("2.1.10","665",endpoint,"When set use COSE direct static-static ECDH with the group's HKDF.")
    g("2.2","672",endpoint,"Assign distinct Sender IDs per Master Secret, Master Salt and Gid combination.",renewal)
    g("2.3","730 735",endpoint,"In derivation info use the registered group encryption value when set, otherwise the AEAD algorithm.",key)
    g("2.3","740",endpoint,"For Common IV derivation set L to the Section 2.1.4 length in bytes.",key)
    g("2.4","745",endpoint,"Encode credentials using the group's credential format.")
    g("2.4","749",manager,"Prefer that same format unless impractical or infeasible.")
    g("2.4","755","Credential format","Supply public key and complete algorithm information including curve where applicable.",key)
    g("2.4","787",endpoint,"Use the original opaque credential bytes for pairwise key derivation and external AAD.",wire)
    g("2.5","846",endpoint,"Restrict dual signature and agreement keys to Group OSCORE purposes.",key)
    g("2.5.1","947 949",endpoint,"After a partial or full context change delete old pairwise keys. Derive replacements from new sender and recipient keys.",renewal)
    for s,pos,curve in [("1","962","Ed25519"),("2","982","Ed448")]:
        g("2.5.2."+s,pos,endpoint,f"Abort coordinate conversion for {curve} peer y equal to 1 or -1 modulo p.",key)
    g("2.5.3","996",endpoint,"For outgoing pairwise messages including Partial IV use the fresh sequence value from the common sender space.",renewal)
    g("2.6","1040",endpoint,"Persist or reliably recover the long-term context throughout group operation.",renewal)
    g("2.6.1","1062",endpoint,"Detect varying state loss when current persistence cannot be maintained.",loss)
    g("2.6.1.1","1071 1074 1083",endpoint,"On accidental sender or recipient loss stop protecting, retrieve new manager parameters and derive fresh contexts. Use latest sender after recovery.",loss)
    g("2.6.1.1","1089 1090","Non-silent member","If unable to establish a new sender after loss, stop current protection and acceptance of group messages.",loss)
    g("2.6.1.1","1096","Silent server","Without context recovery after loss, stop accepting incoming group messages.",loss)
    g("2.6.1.2","1124",endpoint,"After deleting any peer recipient state initialize all new recipient windows in that context as invalid.",
      "Exception for discarded state created on receipt solely for an unsuccessfully verified message.")
    g("2.6.1.2","1129 1133",endpoint,"Block application delivery on invalid windows. Discard, recover with Echo or await or retrieve fresh manager parameters.",loss)
    g("2.6.1.2","1139 1140 1142",endpoint,"Prefer Echo when supported. Use own Partial IV for the response nonce and include it in the response.",wire)
    g("2.6.2","1158 1163",endpoint,"Detect last usable sender value and cease further protection with Partial IV in that context.",
      "Operational limits can precede the 40-bit maximum.")
    g("2.6.2","1168 1171 1176",endpoint,"Seek new manager parameters and derive a sender well before exhaustion. Use latest installed sender thereafter.",renewal)
    g("2.6.3","1196",endpoint,"Avoid treating kid as a persistent group identity.",key)
    g("2.6.3","1204","Application","Permit policies for idle context removal and manager credential checks after repeated verification failures.",policy)
    g("2.6.3.1","1225",endpoint,"After new Sender ID use the latest installed Sender Context.",renewal)
    g("2.6.3.2","1251",endpoint,"After new group parameters stop starting new operations on the previous context.",renewal)
    g("2.6.3.2","1278 1281",endpoint,"Protect using latest sender. Prefer only latest recipient contexts unless an explicit temporary overlap policy applies.",renewal)
    g("3.1","1305","Group-mode sender","Include Countersignature0 version 2 in the unprotected COSE header.",wire)
    g("3.2","1342",server,"Include responder Sender ID as kid for a group-mode request.",wire)
    g("3.2","1348",client,"Include Gid as kid context on requests.",wire)
    g("3.4","1387",endpoint,"Wrap the ordered nine-element CBOR external AAD array in a byte string.",wire)
    for pos,name in [("1414 1418","AEAD"),("1426 1430","group encryption"),("1436 1440","signature"),
                     ("1446 1450","pairwise key agreement")]:
        g("3.4",pos,endpoint,f"Encode the common {name} algorithm in its assigned slot even without local mode support. Use CBOR null when unset.",wire)
    g("3.4","1481 1487",endpoint,"Encode sender and manager credentials as separate original binary strings in external AAD.",wire)
    g("4.1","1506","Group-mode sender","Append encrypted countersignature to ciphertext. Mask signature by XOR with the derived stream.",wire)
    g("4.1","1523","Pairwise sender","Carry only the COSE ciphertext as the payload.",wire)
    g("4.1","1530 1533 1535",endpoint,"Set Group Flag for group mode and clear it for pairwise and ordinary OSCORE.",wire)
    g("4.2","1544",endpoint,"Derive the mask by HKDF extract and expand with protecting Partial IV as salt, Signature Encryption Key as input and Section 4.2 info.",key)
    g("5.1","1740",client,"On leaving or before rejoining terminate every long exchange initiated as client in the group.",window)
    g("5.2","1762",client,"Regularly re-register Observe within long exchanges for freshness.",window)
    g("5.3","1787",endpoint,"Perform Partial IV validation and replay protection atomically.","Requires overlapping processing or equivalent implementation evidence.")
    g("5.3.1","1811 1814",server,"Include sender sequence as Partial IV for success and error responses. Only the first response may omit it.",window)
    g("5.3.1","1816",client,"Keep an independent maximum Response Number per replying server for each ongoing long exchange.",window)
    g("5.3.1","1837",client,"Accept at most one response without Partial IV per server in a long exchange and treat it as oldest.",window)
    g("5.3.1","1842 1844",client,"Compare each Partial IV with that server's Response Number and stop on an already received value.",window)
    g("5.3.1","1848","Application","May require strictly increasing response values. Permitting reordering requires bounded duplicate history.",policy)
    g("5.3.1","1866 1870",client,"Advance only after successful verification of a larger value. Treat highest Partial IV as freshest regardless of arrival order.",window)
    g("6","1885",endpoint,"Distinguish ordinary OSCORE contexts from group contexts.","Internal representation is implementation-specific.")
    g("6","1900",endpoint,"Discard a set Group Flag without a group context. For a group context discard if the selected mode lacks support or either required algorithm.",
      "Clear selects pairwise AEAD and agreement. Set selects group encryption and signature.")
    g("7","1945 1947",endpoint,"Finish processing each message under one context before installing a new context for that group.",renewal)
    g("7","1950",client,"Prefer group mode for multiple recipients including unicast to a multicast proxy.",
      "Check stated exceptions such as pairwise address discovery and cacheable variants.")
    add("10021/7","1976 1977",endpoint,"For NON requests prefer NON responses and allow receipt of CON responses.",
        "Quotation of RFC 7252 Section 5.2.3. Distinguish multicast and non-multicast legs.",kind="Quoted base rule")
    g("7","1985",endpoint,"Reject malformed or cryptographically unverified messages and stop processing.",wire)
    g("7","1991",server,"Avoid replying with errors for group requests or when group targeting is indeterminate.",
      "Apply this qualification to the optional errors in Section 7.2.")
    g("7.1","2016 2017",client,"Set Group Flag and use the common Group Encryption Algorithm.",wire)
    g("7.1","2029 2033",client,"If retaining the exchange across Sender ID changes store original request kid through termination without replacement.",window)
    g("7.1","2041 2044 2048",client,"For continuity across Gid changes keep original request kid context unchanged through termination and store an invariant group identifier.",window)
    g("7.2","2075 2076 2077",server,"For missing group context allow 4.01 with optional outer Max-Age zero and diagnostic.","Check Section 7 reply suppression.")
    g("7.2","2099 2099.2 2100",server,"Without the client public key stop processing. May reply 5.03 with optional Max-Age.","When absent the retry default is 60 seconds. Check Section 7.")
    g("7.2","2132 2133",server,"On signature failure stop and leave the Replay Window unchanged.",window)
    g("7.2","2134 2135 2136 2137",server,"Allow 4.00 with optional outer Max-Age zero. Any diagnostic string must be exactly 'Decryption failed'.","Check Section 7 reply suppression.")
    g("7.2","2141",server,"Decrypt with recipient key and common Group Encryption Algorithm.",wire)
    g("7.2","2156",server,"Normally avoid processing requests whose kid equals own Sender ID.","Explicit self-addressed use can be legitimate.")
    g("7.2","2165 2167 2172 2177",server,"When planning multiple replies keep original request kid and kid context unchanged until the last reply despite rekeying.",window)
    for s,pos,role in [("7.2","2082 2089",server),("7.4","2292 2298",client)]:
        g(s,pos,role,"For known Gid with unknown peer ID, dynamic recipient creation and credential retrieval are optional. Stop unless the application specifies dynamic derivation.",policy)
    for s,pos,role in [("7.2","2106 2109 2111",server),("7.4","2326 2329 2331",client)]:
        g(s,pos,role,"Prefer signature verification first. When order is infeasible prevent plaintext access before success and timing leakage.",
          "Needs implementation evidence. Packet outcomes alone cannot establish order or timing behavior.")
    for s,pos,role in [("7.2","2146",server),("7.4","2437",client)]:
        g(s,pos,role,"May delete newly created recipient state after unsuccessful verification without invalidating future windows for that reason.",loss)
    for s,pos,role in [("7.3","2198 2202",server),("7.4","2306 2310",client)]:
        g(s,pos,role,"For long exchanges use stored request kid and kid context as the request parameters in response AAD.",window)
    g("7.3","2208",server,"Include and use server Partial IV for every later response or when the context changed since request verification.","A changed context also removes the first-response omission permission.")
    g("7.3","2223 2224",server,"Set Group Flag and use the common Group Encryption Algorithm.",wire)
    g("7.3","2232 2237",server,"Use the new sender after rekeying. Include the new Gid for a first response under a different Gid.",renewal)
    g("7.3","2247 2248",server,"Signal kid context during the known rekeying bound or until expiry of the last pre-installation response Max-Age.",window)
    g("7.3","2260",server,"Include kid in a group-mode reply to a pairwise request when first replying to this client after Sender ID reassignment.",renewal)
    g("7.4","2348 2349",client,"Stop on signature failure and preserve Response Number.",window)
    g("7.4","2372 2372.2 2373",client,"After a pairwise request discard a reply from an unexpected server, withhold delivery and preserve Response Number.",
      "Check expected kid if present or verify the intended server using its bound public key.")
    g("7.4","2380",client,"Decrypt with recipient key and common Group Encryption Algorithm.",wire)
    g("7.4","2391",client,"Do not update Response Number after unsuccessful decryption and verification.",window)
    g("7.4","2395 2409",client,"Store first valid responder kid and check later values for the same server against it.",
      "After a pairwise request infer missing kid from the intended Recipient ID.")
    g("7.4","2412 2414",client,"Normally avoid accepting or advancing on changed server kid.",
      "Allow documented ordering continuity or an application without ordering requirements.")
    g("7.4","2418",server,"Never depend on tolerance for changed kid without explicit agreement.",policy)
    g("8","2550",endpoint,"For both modes in a group ensure signing key pairs can also support key agreement.",key)
    g("8","2564",endpoint,"Support pairwise mode when using Echo in a group with AEAD and pairwise agreement configured.")
    g("8.1","2599",server,"May offer an addressing resource targeting servers via payload IDs or implicitly in pairwise mode.",policy)
    pair="Apply RFC 8613 Section {} with Group OSCORE identifiers, extended AAD and pairwise keys. "
    g("8.3","2623",client,pair.format("8.1")+"Retain long-exchange request bindings and invariant group ID per Section 7.1.",window)
    g("8.4","2635",server,pair.format("8.2")+"Align dynamic contexts, key lifecycle, self-address and retained request data with Section 7.2.",window)
    g("8.4","2642 2644 2645",server,"Allow 4.01 for missing context or 4.02 for unsupported pairwise mode, optionally with outer Max-Age zero and diagnostics.",wire)
    g("8.5","2674",server,pair.format("8.3")+"Use latest sender and Section 7.3 request bindings, Partial IV and synchronization rules.",renewal)
    g("8.6","2711",client,pair.format("8.4")+"Check intended responder, window reset, pairwise context lifecycle and Section 7.4 long-exchange rules.",window)
    g("9","2775 2777",server,"Use server Partial IV in both nonce and protected Echo challenge response.",wire)
    g("9","2780 2780.2",server,"Avoid Echo value reuse. Any reuse requires high improbability of recent use with that client.",policy)
    g("9","2793",server,"Clear stored group Echo challenges after completed rekeying.",renewal)
    g("9","2799 2802",client,"Echo back by unicast to the verified challenger. Use pairwise mode if both AEAD and agreement parameters are set.",wire)
    g("9","2841 2842",server,"Stop processing after unsuccessful Echo checks. A new 4.01 challenge is permitted.",window)
    g("10","2901","Group-mode implementation","With non-authenticated encryption omit AAD from the encryption call unless the library always requires it.",
      "Check the COSE interface separately from countersignature AAD.")
    for role,sig,ecdh,condition in [
        ("Less constrained","2916 2917","2950 2951",""),
        ("Constrained","2921 2922","2954 2955"," if affordable")]:
        g("10",sig,role+" group-mode endpoint","Implement EdDSA with Ed25519 or ECDSA with P-256 or both. Prefer both"+condition+".")
        g("10",ecdh,role+" pairwise endpoint","Implement X25519 or P-256 or both for ECDH. Prefer both"+condition+".")
    g("10","2927","ECDSA implementation","Deterministic ECDSA per RFC 6979 is optional.",key)
    g("11","2966","Link publisher","May signal Group OSCORE or OSCORE with gosc.","A resource hint supplies no security context or operation proof.")
    g("11","2977 2978.2 2982","Link publisher","Publish gosc at most once without value and include osc whenever gosc is present.",wire)
    g("11","2978 2980","Link parser","Ignore gosc values and occurrences after the first.",wire)
    g("11","2985","Group-capable parser","When gosc is understood and present ignore the accompanying osc.",wire)
    g("12.1","3064 3084",manager,"Verify join authorization and proof of possession for each joining credential.",key)
    g("12.1","3069",manager,"Return corresponding Sender IDs and current generation with requested peer credentials.",renewal)
    g("12.1","3081",manager,"Secure exchanges with joining endpoints and members.","Specific protection mechanism is outside this specification.")
    def gm(pos,rule):
        g("12.2",pos,manager,rule,renewal)
    gm("3100 3102 3104","Assign new Gid and Master Secret. New salt is optional. Prefer preserving Sender IDs.")
    gm("3123","Enforce congestion control during distribution over reliable and unreliable transports.")
    gm("3138","Rekey without undue delay on any member departure.")
    gm("3148","For suspected or known node compromise evict every group endpoint hosted there and rekey.")
    gm("3152 3156","Rekey on joins when application requires it. Allow additional policy triggers.")
    gm("3166","Increment the per-group generation by one on each rekey. Wrap policy is manager-specific.")
    gm("3170","Build the stale set from relinquished IDs since current Gid assignment and IDs being excluded.")
    g("12.2","3197 3201",endpoint,"Remove stale-ID credentials and matching recipient contexts before installing new material.",renewal)
    g("12.2","3214 3221",endpoint,"On known missed rekey delete old material. Delay installation of fetched current material until stale-state reconciliation.",renewal)
    g("12.2","3228 3230",endpoint,"Without a complete exact stale list purge every peer credential and recipient context for the group.",renewal)
    g("12.2","3233 3236",endpoint,"With complete stale information purge corresponding credentials and recipient contexts before installation.",renewal)
    g("12.2","3243",endpoint,"For rejoin reconcile stale state first or rejoin with same roles, obtain all current credentials and remove absent credentials and unmatched recipient contexts.",renewal)
    g("12.2.1.1","3311",manager,"Allow recycling Gid only under the specified reassignment procedure.",policy)
    g("12.2.1.1.1","3317 3324",manager,"For recycling track each member's latest Birth Gid until departure, replacing it on rejoin.",renewal)
    g("12.2.1.1.1","3333 3337 3338 3339",manager,"Check proposed Gid against current members' Birth Gids. Terminate matching memberships and exclude them from new material.",renewal)
    g("12.2.1.2","3362 3365",manager,"Within each assignment period exclude IDs already held at its start and never assign a given ID twice.",renewal)
    g("12.2.1.2","3378",manager,"Even for a recognized rejoining member change Sender ID unless first rekeying with a new Gid.",renewal)
    g("12.3","3446","Signature checker","Require authorization before retrieval of group verification material.",
      "External checking is a separate role from endpoint verification.")
    g("13.2","3628",endpoint,"Require integrity from pairwise AEAD.","Same condition as Section 2.1.1.")
    g("13.4","3706","Group deployment","Adopt a key management scheme for secure revocation and renewal of contexts and group material.",policy)
    g("13.5","3754 3756",server,"When installation intervenes between request and reply use the new sender context and include its sequence value for the nonce.",
      "Same rule as Section 7.3, even on the first reply.")
    g("13.9","3959",client,"Avoid group mode for unicast requests to one member.","A unicast leg to a proxy for multiple recipients is different.")
    g("13.9","4019",client,"Prefer pairwise mode for one unicast recipient when supported and both required algorithms are set.",profile)
    g("13.16","4173 4178",endpoint,"At sender exhaustion withhold messages containing Partial IV until sender renewal. Inform manager.",
      "Same exhaustion condition as Section 2.6.2.")
    g("13.16","4200","Security claim","Require a tag of at least 256 bits for the stated 128-bit collision resistance claim.",
      "Conditional claim about countersignatures. No blanket exclusion of the Section 10 profiles.")
    g("13.16","4242 4243",endpoint,"Validate received public keys for the cited analysis. A trusted manager may perform validation.",key)
    g("13.16","4251",endpoint,"Exclude HashEdDSA variants with public keys used to derive pairwise keys.",key)


def context():
    items=[
        ("2.1.4",523,536,"Common IV","Use the greatest nonce length among configured algorithms, with 12 bytes for the specified AES-CTR variants.",
         "This differs from the Sender ID bound."),
        ("2.2",676,685,"Sender ID","Bound Sender ID length by the smallest configured nonce length minus six octets.",
         "Do not substitute the Common IV length when algorithms differ."),
        ("2.2",701,714,"Recipient storage","Distinguish delayed credential retrieval from capacity-driven replacement of existing recipient state.",
         "Record configured limit, eviction and recovery policy."),
        ("2.5.1",877,906,"Pairwise derivation","Use corresponding sender or recipient key as HKDF salt and a cofactor shared secret with the validated peer key.",
         "Verify send and receive independently."),
        ("2.5.1",910,931,"Pairwise derivation","Order original credential bytes sender first for outbound, peer first for inbound, followed by shared secret. Use AEAD algorithm and key size.",
         "Direction determines the ordered credential pair."),
        ("2.6.3.2",1254,1274,"Context replacement","Finish in-flight work, derive using fresh salt or empty bytes, reset sender to zero, windows valid at zero and continuing Response Numbers uninitialized.",
         "Preserve original request bindings across group rekeying."),
        ("3.3",1353,1368,"Nonce","Use the nonce-length prefix of Common IV in the final XOR.",
         "Check unequal lengths. Nonce-free algorithms are unsupported."),
        ("3.4",1392,1406,"AAD structure","Order version, four-algorithm array, request ID, request Partial IV, options, request Gid, OSCORE option, sender credential and manager credential.",
         "Distinguish algorithm absence from null omission."),
        ("3.4",1466,1479,"AAD construction","Finalize the actual OSCORE option before encryption and countersignature processing.",
         "Size for the largest supported option."),
        ("4.2",1551,1587,"Keystream","Use the protecting Partial IV, its originator ID, protection Gid, Boolean request indicator and signature length in bytes.",
         "Separate nonce origin from response sender and original request context."),
        ("4.3",1595,1603,"Compression examples","Only compare the compressed option and payload against the supplied COSE object.",
         "Incomplete context and plaintext preclude a complete cryptographic known-answer claim."),
        ("5.3.1",1826,1835,"Long exchanges","Initialize each server after its first verified numbered response. Reinitialize after group context replacement.",
         "Keep ordering within one context."),
        ("7",1963,1971,"Group transport","Multicast group requests are NON without CoAP-layer retransmission.",
         "Identify application repeats by the original protected bytes without fresh protection."),
        ("8",2556,2562,"Pairwise capability","Pairwise mode excludes external signature checking and silent-only servers.",
         "Do not infer pairwise capability from a group-mode response."),
        ("8.2",2611,2619,"Pairwise processing","Use updated identifier and external AAD formats and pairwise keys.",
         "These differences apply in both directions."),
        ("9",2770,2778,"Challenge","Withhold application delivery and challenge with protected 4.01, only Echo and no diagnostics.",
         "Separate challenge from generic authorization errors."),
        ("9",2824,2840,"Echo check","For a stored group and client challenge compare its value. Otherwise require context age strictly below the permitted freshness interval.",
         "Freeze the application freshness limit before testing."),
        ("9",2846,2864,"Replay recovery","On successful challenge seed an invalid window with latest sequence marked at its lower edge. For valid windows keep normal replay checks.",
         "A valid Echo alone never overrides prior receipt."),
        ("10",2875,2890,"Implementation profile","Implement HKDF SHA-256. For group mode implement AES-CCM-16-64-128 when using authenticated encryption or A128CTR when using unauthenticated encryption.",
         "These mandatory algorithms are described without uppercase terms."),
        ("10",2937,2946,"Pairwise profile","Implement AES-CCM-16-64-128 and ECDH-SS + HKDF-256 for pairwise mode.",
         "These prerequisites are independent of which curve is used in a trial."),
        ("12.2",3178,3190,"Rekey distribution","Distribute new Gid and Master Secret, possible salt, new generation and stale IDs.",
         "Distinguish successful distribution from installation by each member."),
    ]
    return [dict(section="10021/"+s,first=a,last=b,role=role,expectation=rule,boundary=scope)
            for s,a,b,role,rule,scope in items]
