"""Read RFC 8505 in the context of the selected registration path and peer versions."""


def populate(add):
    def nd(s,pos,role,rule,boundary):
        add("8505/"+s,pos,role,rule,boundary)

    def goal(s,pos,rule):
        add("8505/B."+s,pos,"Design goal",rule,
            "Appendix B is expressly non-normative. No conformance verdict or performance cutoff follows.",
            kind="Non-normative appendix")

    node,router,border="Registering node","6LoWPAN router","6LoWPAN border router"
    proxy,reg="Registration proxy","ND registrar"
    tx,rx="EARO sender","EARO receiver"
    version="Record 6LN, 6LR and 6LBR capability evidence separately. Apply Section 6 for mixed versions."
    state="Observe the relevant cache entry, timer and forwarding state independently of a successful reply."
    identity="Scope ownership to the registered IPv6 address. A ROVR match alone gives no node identity."
    limits="Record the device class, address population, protective policy and capacity before the trial."
    flags="Check the EARO flags octet separately from the 6CIO. See corrected Section 9.1."
    local="Link-local uniqueness is relative to this 6LR. Do not assume a border-router exchange."
    order="Require the same address, compatible ROVR and an available TID for chronology."
    add("8505/2.1","188 188.2 188.3 188.4 188.5 189 189.2 189.3 189.4 189.5 190",
        "Document convention","Apply BCP 14 to the exact uppercase forms.",
        "The list itself imposes no protocol action.",kind="Terminology")
    nd("3","374","Host","Follow RFC 7934 when forming and registering multiple addresses.",
       "A single refusal does not establish the host's address policy.")
    nd("3","384","Router vendor","Document the supported number of registrations per 6LR or 6LBR.",limits)
    nd("3","385","Router operator interface","Expose dynamic resource use to the operator.",limits)
    nd("4.1","418 422",tx,"Permit larger ROVRs only where backward compatibility is unnecessary.",
       "A repeated permission in the same section. Count the same decision once.")
    nd("4.1","479",tx,"Use status zero in NS. In NA, status describes the result.",version)
    nd("4.1","482","6LN","The Opaque octet can pass unchanged to another process.",flags)
    nd("4.1","483",tx,"Clear Opaque when unused.",flags)
    nd("4.1","486",tx,"Initialize reserved bits to zero.",flags)
    nd("4.1","487",rx,"Ignore reserved bits.",flags)
    nd("4.1","496",tx,"Use only I=0 for the abstract topology index. Opaque zero denotes the default.",flags)
    nd("4.1","514",rx,"Ignore TID with T clear.",version)
    nd("4.1","520",reg,"Zero lifetime ends registration and requires removal of associated state.",
       "Apply Section 5.7 recency and delayed retirement rules before judging the cache.")
    nd("4.1","524 526",tx,"Use 64 bits for compatibility. Otherwise also permit 128, 192 or 256 bits.",
       "ROVR occupies Length minus one units of eight octets.")
    nd("4.1","573",reg,"Use status 6 for a source conflict. Status 1 concerns the registered address.",version)
    nd("4.1","583",reg,"Allow Removed (4) in a proxy rejection NA or an asynchronous NA.",state)
    nd("4.1","591",reg,"Allow Validation Requested (5) in asynchronous DAC or NA for owner or proxy validation.",identity)
    nd("4.2","656","EDAR/EDAC sender","Set the high four Code bits to zero.",version)
    nd("4.2","657","EDAR/EDAC receiver","Ignore the Code prefix.",version)
    nd("4.2","659 661","EDAR/EDAC sender","Use suffix 1 in compatible mode. Suffixes 2 through 4 allow 128 through 256 bits in 64-bit steps.",version)
    nd("4.2","666","EDAR/EDAC receiver","Ignore TID when the ICMP Code is zero.",version)
    nd("4.3","706",router,"Set E to signal EARO support.","Capture 6CIO. D advertises a distinct 6LBR capability.")
    nd("5","829",node,"Prefer an updated 6LR when one is found.",version)
    nd("5.1","868",tx,"Allow Length 3 through 5 instead of 2 for larger ROVRs.",version)
    nd("5.1","903",tx,"Supply TID and set T for an updated node.",version)
    nd("5.1","910","Host-only 6LN","Set R to request reachability service.",flags)
    nd("5.1","912",router,"Avoid R when handling own reachability.",flags)
    nd("5.2","923",node,"Use the same TID for parallel registrations of one registered node in a transaction.",order)
    nd("5.2.1","961",node,"Start the counter at 128 or above. The recommended example is 240.",order)
    nd("5.2.1","967",node,"Wrap 255 to 0 in the initial region and 127 to 0 in the circular region.",order)
    nd("5.2.1","972",reg,"For A >= 128 and B < 128, B wins if 256+B-A <= 16, else A wins. In one region compare per RFC 1982 within absolute distance 16, otherwise report desynchronization.",
       "240 wins over 5 but 5 wins over 250. Keep fallback policy distinct from comparison.")
    nd("5.3","1033",reg,"Do not correlate different IPv6 addresses by ROVR.",identity)
    nd("5.3","1051",reg,"Distinguish values from different namespaces when namespace is understood.",identity)
    nd("5.3","1059",reg,"Do not identify nodes or index registrations by ROVR.",identity)
    nd("5.3","1072",node,"Never use a non-EUI-64 ROVR as the address interface identifier.",identity)
    nd("5.3","1077",node,"Persist the ROVR or sufficient information to regenerate it.","Inspect restart behavior and ownership continuity.")
    nd("5.5","1139",proxy,"When advertising reachability for the 6LN put the registering node's own link-layer address in SLLA.",
       "Identify the advertising role, topology and owner separately. See EID 8433 on the preceding route-over example.")
    nd("5.6","1157",node,"Register a link-local address to obtain further reachability through that 6LR.",local)
    nd("5.6","1166","6LN","Choose at most one 6LR when different link-layer identities claim the same link-local address.",local)
    nd("5.6","1183 1186","6LN","Source NS(EARO) from a link-local address already registered there or itself being registered.",version)
    nd("5.6","1195",node,"Without a registered address register a link-local address as both source and target.",local)
    nd("5.6","1197",node,"Prefer an address needing no DAD for this bootstrap.",local)
    nd("5.6","1201","6LN","Allow using this address to register further addresses.",local)
    nd("5.6","1216",router,"Follow RFC 6775 for non-link-local duplicate checks, relaying EARO information in extended formats.",version)
    nd("5.7","1258",router,"Report the renewed registration to the 6LBR.","Only where that address is registered with the 6LBR.")
    nd("5.7","1261",node,"Attempt withdrawal from every applicable 6LR when abandoning an address.",state)
    nd("5.7","1272",node,"On movement try to withdraw all addresses from the former 6LR and register at the new 6LR with an incremented TID.",state)
    nd("5.7","1276",reg,"Use asynchronous Moved in NA(EARO) or EDAC to clear the old path.",order)
    nd("5.7","1281","Moved recipient","With matching state propagate the indication toward the registered node.",state)
    nd("5.7","1284","Moved recipient","Clear matching state even if propagation failed.",state)
    nd("5.7","1298",router,"On a current withdrawal clear the NCE and report zero lifetime with latest known TID for a border-registered address.",order)
    nd("5.7","1309",border,"For scheduled removal hold in DELAY for a configurable interval before silent deletion.",state)
    nd("6","1322 1324","Updated 6LN","Maintain RFC 6775 compatibility until 6LR support is known. Then apply RFC 8505.",version)
    nd("6","1327","Updated 6LN","Always use an EARO in place of ARO for registration.",version)
    nd("6","1332",router,"Answer NS(ARO) and NS(EARO) with NA(EARO).",version)
    nd("6.1","1354","RS/RA sender","Include 6CIO unless recently exchanged or preconfigured throughout the network.",version)
    nd("6.1","1357","RA sender","Always include 6CIO when answering an RS carrying 6CIO.",version)
    nd("6.1","1370","RA sender","Include ABRO per RFC 6775, in particular for RS with 6CIO signaling 6LR capability.",version)
    nd("6.2","1378 1379",router,"Accept a valid legacy 6LN registration and maintain the binding using RFC 6775 source semantics.",state)
    nd("6.2","1379.2",router,"Use legacy DAR/DAC to convey lack of TID for a legacy 6LN.","Avoid that exchange for link-local DAD.")
    nd("6.2","1385",router,"Reply with EARO even to the legacy 6LN. Extended statuses are possible.",version)
    nd("6.3","1394 1396","Updated 6LN","Use EARO with T set even with a legacy 6LR. Use a 64-bit ROVR for that peer.",
       "Infer legacy support when RA lacks 6CIO.")
    nd("6.4","1421",border,"An updated 6LBR always uses extended duplicate address messages.",version)
    nd("6.4","1429",router,"For a legacy 6LBR place only the leftmost 64 ROVR bits in EDAR.",
       "Treat the 6LBR as legacy if no RA conveyed 6CIO.")
    nd("7","1437","Operator","Provide adequate link protection against rogue access.","Inspect deployment configuration independently of CoAP.")
    nd("7","1477",node,"Attempt deregistration everywhere when an address is abandoned.","Same action as Section 5.7.")
    nd("7","1480",node,"Allow individual lifetime configuration per address or group.",limits)
    nd("7","1481",node,"Match lifetime to expected use with that 6LR for each address or category.",limits)
    nd("7","1486",node,"For mobility or rapid changes use a longer lifetime of the same order as expected presence.",limits)
    nd("7","1490","6LR or 6LBR","Allow a per-node registration limit solely for protection.",limits)
    nd("7","1492","6LR or 6LBR","Support a device-dependent minimum per node ranging from 3 for very constrained networks to 10 for larger devices.",limits)
    nd("7","1498","6LR or 6LBR","Prefer stronger identity than a MAC address for enforcing limits.",identity)
    nd("7","1499","6LR or 6LBR","At capacity use LRU cleanup retaining at least one link-local address.",limits)
    nd("7","1501","6LR or 6LBR","Attempt to preserve stable addresses where stability is observable.",limits)
    nd("7","1526","Operator","Establish trust so only authorized devices serve as 6LBR or Routing Registrar.","Requires deployment evidence.")

    goal("1","2192 2195 2200 2202","Restore connectivity after a move without prior withdrawal, distinguish competing claims, clean stale state and allow parallel registration.")
    goal("2","2249 2255 2260","Signal route advertisement, support RPL DAO generation and optimize multicast.")
    goal("3","2283 2290 2303","Cover other link types and carry identifiers supporting local uniqueness.")
    goal("4","2316 2322 2326 2327 2331","Support proxy registration and defense across link types during long sleep intervals.")
    goal("5","2365 2370 2372 2415","Authenticate participants, validate authorization and distinguish continuity of ownership.")
    goal("5","2375 2377","Keep re-registration compact. The 80-octet aim concerns NS, NA, DAR and DAC.")
    goal("5","2381 2384 2386 2389 2397","Limit recurring computation, hash cost, key count and key and signature sizes. Consider CCM* and code reuse.")
    goal("6","2432","Allow thousands of devices per border router.")
    goal("7","2473 2478 2480 2483 2491","Report capacity and registration outcomes and avoid disruptive polling.")


def context():
    items=[
        ("4.1",575,581,"Registrar","Moved (3) signals rejection based on a newer registration with the same ROVR.",
         "The result alone cannot identify its cause."),
        ("4.3",691,703,"6CIO observer","Read D as 6LBR extended support, L as 6LR, B as 6LBR and P as Routing Registrar capability.",
         "Collocated roles are possible."),
        ("5.2.1",1015,1020,"Registrar","For incomparable values prefer the most recently incremented, else minimize changes.",
         "Keep this fallback distinct from numeric ordering."),
        ("5.5",1099,1104,"Registrar","An EARO in NS identifies registration only with SLLA.",
         "Registrar state queries can also carry EARO."),
        ("5.5",1113,1136,"Registration proxy","In mesh-under use owner MAC. In route-over use registering MAC. The registered address is in Target for updated messages.",
         "Verified EID 8433 corrects the route-over NS to NS(EARO). The later SLLA obligation is unchanged."),
        ("5.6",1168,1170,"6LR","Link-local addresses need no domain-wide EDAR/EDAC check.",
         "Distinguish absence of a required exchange from an allowed local decision."),
        ("5.7",1241,1255,"6LBR","Distinguish 6LBR saturation (9) from a full local cache (2).",
         "A change of 6LR cannot clear a domain-wide refusal."),
        ("5.7",1302,1307,"6LBR","For a current removal return Success and schedule deletion. For a stale one return Moved and retain state.",
         "Collect the prior registry entry and TID."),
        ("6.3",1407,1415,"6LBR","Legacy DAR cannot by default update state from the newer protocol.",
         "Record any explicit transition policy separately."),
        ("9.1",1580,1604,"Registry reader","Interpret the flags by bit position. Bits 0 through 3 are unassigned here, 4 and 5 carry I, 6 carries R and 7 carries T.",
         "Verified EIDs 5574 and 8484 correct the heading and assignment. Held EID 5557 concerns the abstract."),
    ]
    return [dict(section="8505/"+s,first=a,last=b,role=role,expectation=rule,boundary=scope)
            for s,a,b,role,rule,scope in items]
