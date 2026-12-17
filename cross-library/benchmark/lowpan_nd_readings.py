"""Base 6LoWPAN Neighbor Discovery. Keep the informative checklists and deployment choices visible."""


def populate(add):
    def nd(s,pos,role,rule,boundary):
        add("6775/"+s,pos,role,rule,boundary)

    host,lr,br,router="6LoWPAN host","6LR","6LBR","6LoWPAN router"
    seen="Verify registration, neighbor cache and expiry separately. Preserve interface and EUI-64."
    path="Record topology, role and substitutions. Use the RFC 8505 compatibility rules with updated peers."
    multi="Applies on the multihop distribution path when no other specification substitutes for it."
    dad="Require evidence of multihop duplicate detection, the 6LBR table and 6LR cache separately."
    hdr="Inspect the original field on the wire. Separate sender behavior from receiver processing."
    life="Check lifetime units, prior state and observation window. A transient packet cannot prove expiry."
    context="Track CID, prefix, version, C flag and current lifetime at the compressor and decompressor."
    conflict="Unresolved for nonzero Code. Section 4.4 says ignore the field on receipt but Section 8.2.1 checks for zero. Keep this case open."
    nd("1.2","318","Implementation","Support the specified interactions between hosts and routers.",path)
    nd("1.2","321","Implementation","Support multihop dissemination and DAD unless the corresponding function has a specified substitute.",path)
    nd("1.4","465","Implementation","Replace ABRO prefix and 6CO context dissemination together if either is substituted.",path)
    add("6775/2","472 472.2 472.3 472.4 472.5 473 473.2 473.3 473.4 473.5",
        "Document convention","Read the listed terms under RFC 2119.","No separate transaction.",kind="Terminology")
    nd("3.2","659",lr,"Allow address configuration using the same mechanisms as hosts.",path)
    nd("3.2","664",br,"Generate a ULA prefix for an isolated LoWPAN.",path)
    nd("3.4","746",lr,"In route-over startup and prefix configuration send RS and configure addresses like a host.",path)
    nd("3.4","764",router,"Avoid neighbor cache changes from multihop DAD messages.",
       "Section 8.2.5 specifically allows matching tentative entries to be resolved by DAC.")
    nd("4.1","866 867","Registration sender","Include SLLAO and use the registered address as NS source.",path)
    nd("4.1","889","ARO sender","Set status zero in NS. NA carries the result.",hdr)
    nd("4.1","892","ARO sender","Initialize reserved bits to zero.",hdr)
    nd("4.1","893","ARO receiver","Ignore reserved bits.",hdr)
    nd("4.2","969","6CO sender","For context length over 64 bits use option Length 3.",hdr)
    nd("4.2","973","Compressor","Exclude a C=0 context from compression.",context)
    nd("4.2","974","Decompressor","Retain a C=0 context for decompression of outstanding packets while valid.",context)
    nd("4.2","987","6CO sender","Initialize reserved bits to zero.",hdr)
    nd("4.2","988","6CO receiver","Ignore reserved bits.",hdr)
    nd("4.2","996","6CO receiver","Immediately remove an entry with zero valid lifetime.",context)
    nd("4.3","1030",router,"Include ABRO in every RA used to propagate information between routers.",multi)
    add("6775/4.3","1087 1089","ABRO format","Remove the spurious Reserved field description for both sender and receiver.",
        "Verified EID 8338. No such field exists in the diagram. Other options retain their own reserved fields.",
        correction="8338",kind="Removed by verified erratum")
    nd("4.4","1156","DAR/DAC receiver","Ignore received hop limit. Send with MULTIHOP_HOPLIMIT.",dad)
    nd("4.4","1163","DAR/DAC receiver","The field definition says to ignore Code on receipt. Transmit zero.",conflict)
    nd("4.4","1169","DAR sender","Set Status to zero.",hdr)
    nd("4.4","1172","DAR/DAC sender","Initialize reserved bits to zero.",hdr)
    nd("4.4","1173","DAR/DAC receiver","Ignore reserved bits.",hdr)
    nd("5.1","1212",host,"Never multicast NS.","Routers have separate rules in Section 6.5.5.")
    nd("5.2","1224",host,"Join all-nodes multicast.","Solicited-node membership is unnecessary for this host.")
    nd("5.3","1243 1244",host,"Include SLLAO and use a specified source for RS.",path)
    nd("5.3","1248",host,"Allow link-layer all-routers anycast where available.",path)
    nd("5.3","1255",host,"Initially send up to three RS messages at least ten seconds apart.",life)
    nd("5.3","1259",host,"Then use truncated binary exponential backoff capped at 60 seconds. Stop when RA arrives.",life)
    nd("5.4","1270",router,"Include SLLAO in RA.",hdr)
    nd("5.4","1272",host,"Allow RA router lifetime up to 65535 seconds.",life)
    nd("5.4","1275",host,"Ignore a PIO carrying the L flag.","The rule targets that option.")
    nd("5.4.1","1281",host,"For a non-EUI-64 address with M set use DHCPv6.",path)
    nd("5.4.3","1338",host,"Unicast RS before the shortest router, prefix or context lifetime expires. Switch to multicast RS if unanswered.",life)
    # Section 5.4.2 already links to the header compression audit in lowpan_readings.
    nd("5.5","1364",host,"Try registering with multiple default routers when multiple advertise.",seen)
    nd("5.5","1372",host,"On intentional departure withdraw with NS and zero-lifetime ARO.",seen)
    nd("5.5","1374",host,"Use a suitably short lifetime for involuntary loss of connectivity.",life)
    nd("5.5.1","1381 1383",host,"Include SLLAO in registration NS and avoid unspecified NS source.",path)
    nd("5.5.3","1427 1428",host,"On duplicate status 1 stop using that address and withdraw valid registrations elsewhere with lifetime zero.",seen)
    nd("5.5.3","1432",host,"On status 2 remove the full router and try another. Restart RS when none remain.",seen)
    nd("5.8.2","1525",host,"At wake refresh registrations due before next wakeup.",life)
    nd("6","1543 1547",router,"Retain registered entries until expiry across garbage collection and NUD unreachability.",seen)
    nd("6","1553",router,"Default router preference support is optional.",path)
    nd("6","1556 1557",lr,"With preferences enabled use 11 if no route to a border router and 00 otherwise.",path)
    nd("6","1557.2",br,"With preferences enabled use 01.",path)
    nd("6.1","1566 1577",router,"Avoid Redirect by default for route-over, with possible configuration for known reachability.",
       "Apply RFC 4861 for mesh-under.")
    add("6775/6.1","1575",router,"A known way to reach the target may justify an exception to the Redirect guidance.",
        "Quoted repetition of the earlier recommendation.",kind="Quoted recommendation")
    nd("6.1","1582",router,"Keep the PIO L flag clear.",hdr)
    nd("6.3","1611",router,"At ABRO expiry remove all information tied to that 6LBR.",life)
    nd("6.3","1617",router,"Never change an existing NCE from an RS SLLAO.",seen)
    nd("6.3","1618 1620",router,"May create a tentative entry from RS SLLAO. Time it out unless registration intervenes.",life)
    nd("6.3","1631",router,"Include SLLAO in transmitted RA.","Same inclusion as Section 5.4.")
    nd("6.3","1634",router,"Allow router lifetime through 65535 seconds.",life)
    nd("6.5.3","1713",router,"Copy the ARO with status zero in a successful unicast NA.",seen)
    nd("6.5.3","1720",router,"For valid withdrawal remove the source NCE and send NA.",seen)
    nd("6.5.3","1724",router,"Delete the cache entry at registration expiry.",life)
    nd("6.5.4","1751",router,"Exclude tentative NCEs from on-link determination.",seen)
    nd("6.5.5","1760",router,"Use ARO between routers when routing does not provide link-layer discovery.",path)
    nd("6.5.5","1767 1768",router,"Allow multicast NS to resolve other routers.",path)
    nd("6.5.5","1770 1771",router,"Respond to valid multicast NS and join solicited-node multicast.",path)
    nd("7","1777",br,"Generally advertise self in ABRO on every RA.","Section 8.1.1 requires this in multihop dissemination.")
    nd("7.2","1829",br,"Use identical context information and CIDs across all border routers.",context)
    nd("7.2","1839 1841 1845",br,"Disseminate a new context with C=0. Enable C=1 only after reasonable assurance of distribution.",context)
    nd("7.2","1858 1861 1865",br,"Before replacement advertise C=0 for at least MIN_CONTEXT_CHANGE_DELAY. After distribution retire or reuse CID, restarting at C=0.",context)
    nd("8","1885","Implementation","Support Sections 8.1 and 8.2 unless replaced under another specification.","Same substitution limits as Sections 1.2 and 1.4.")
    nd("8.1.1","1922",br,"Include ABRO in every RA when supporting multihop prefix and context distribution.",multi)
    nd("8.1.2","1936",lr,"On interface initialization send RS following host rules.",multi)
    nd("8.1.3","1951",lr,"Silently ignore an RA lacking ABRO.",multi)
    nd("8.1.3","1958",lr,"Compare version per known 6LBR. Ignore older information and update for equal or newer versions.",multi)
    nd("8.1.5","1992 1995 1996",router,"Keep each origin's prefixes and contexts with its ABRO. Separate RA messages by 6LBR even for overlapping prefixes.",multi)
    nd("8.2","2058",lr,"In synchronous DAD report duplicate for a registered entry with a different EUI-64.",dad)
    nd("8.2","2059",lr,"For a conflicting tentative entry silently ignore the ARO instead.",dad)
    nd("8.2","2062",lr,"If no entry exists create a tentative one with EUI-64 and SLLAO.",dad)
    nd("8.2","2096",lr,"Expire the tentative entry after TENTATIVE_NCE_LIFETIME from creation.",life)
    nd("8.2.1","2102","DAR/DAC receiver","Silently discard on failed AH when present, bad checksum, nonzero Code per this checklist, length below 32, multicast registered address, zero-length option or unspecified or multicast source.",conflict)
    nd("8.2.1","2122","DAR/DAC receiver","Ignore reserved content and unknown options.","A zero-length option still fails validation.")
    nd("8.2.3","2159",lr,"Set DAR status to zero.","Same field rule as Section 4.4.")
    nd("8.2.3","2171",router,"Do not change the neighbor cache on DAR receipt.",dad)
    nd("8.2.5","2221",router,"On DAC receipt change only a tentative entry matching both IPv6 address and EUI-64.",dad)
    nd("8.2.6","2229",lr,"After exhausting DAR retries respond with ARO status zero.",
       "This fallback cannot demonstrate a positive DAC or confirmed address uniqueness.")

    add("6775/14","2742 2751","Checklist reader","Distinguish deployment advice and implementation support.",
        "The section is informative and subordinate to the detailed rules.",kind="Informative checklist")
    for role,features in [
        (host,{2760:"host-initiated RA",2761:"EUI-64 address",2762:"16-bit MAC address",
               2763:"other non-unique addresses",2764:"host-initiated RS",2765:"ABRO processing",
               2766:"ARO registration",2767:"6CO",2769:"all-nodes multicast",2770:"link-layer NUD indication",
               2772:"6LoWPAN-ND NUD",2773:"wakeup"}),
        (lr,{2810:"periodic RA",2811:"startup address assignment",2813:"EUI-64 hosts",2815:"16-bit MAC hosts",
             2817:"ABRO processing and sending",2819:"multihop prefix storage and redistribution",
             2821:"tentative NCE",2822:"multihop DAD",2823:"ARO",2825:"6CO",2826:"RS and ABRO processing"}),
        (br,{2834:"periodic RA",2835:"router interface address autoconfiguration",2837:"LoWPAN EUI-64 MAC",
             2839:"multihop prefix distribution",2841:"multihop DAD"})]:
        for line,feature in features.items():
            for suffix,column in [("","deployment"),(".2","implementation")]:
                add("6775/14",str(line)+suffix,role+" "+column,"Checklist guidance for "+feature+".",
                    "Consult the detailed rule and applicable substitution. No additional obligation.",
                    kind="Informative checklist")


def context():
    items=[
        ("5.5.2",1387,1400,"Host","Ignore NA ARO for wrong Length or EUI-64. For a valid success retain lifetime for renewal.",
         "Validate the NA and option separately."),
        ("5.6",1441,1468,"Host","Direct link-local traffic using the derived link address, resolve multicast on-link and send other prefixes and anycast through a default router.",
         "No requirement for an address-resolution buffer per neighbor on this path."),
        ("5.7",1473,1478,"Host","Use registration and RA link-layer information to resolve addresses.",
         "No need for multicast address resolution between these neighbors."),
        ("6.5",1657,1662,"Router","Ignore NS for wrong ARO Length or nonzero status. For unspecified source or absent SLLAO ignore ARO.",
         "Distinguish dropping the entire message from ignoring an option."),
        ("6.5.1",1666,1679,"Router","Different EUI-64 for an existing source entry signals duplicate. Return status 1 without modifying cache.",
         "Use separate tentative-entry rules for multihop DAD."),
        ("6.5.2",1689,1695,"Router","Send error NA to link-local address derived from ARO EUI-64 with universal/local bit inverted.",
         "Do not assume delivery to the original source address."),
        ("6.5.3",1704,1711,"Router","For a new registration with full cache send unicast NA with status 2.",
         "Track new and renewed entries separately."),
        ("8.1.1",1925,1930,"6LBR","Increment ABRO version on changed PIO or 6CO information and retain the set and version in stable storage.",
         "Require restart evidence for persistence."),
        ("8.2.3",2148,2169,"6LR","Use global source and 6LBR destination, carry EUI-64, lifetime and host address, and forward withdrawal.",
         "Trace the matching NS and DAR."),
        ("8.2.4",2176,2205,"6LBR","Return status 1 for different owner, otherwise update lifetime, add new nonzero or delete matching zero and reply Success.",
         "The DAD table is separate from the neighbor cache."),
        ("8.2.5",2210,2219,"6LR","Ignore unmatched DAC. For a match relay status and remove failed or promote successful tentative state.",
         "Validate DAC before applying the match."),
        ("10.2",2385,2416,"Host example","Distinguish EUI-64 link-local bootstrap, multicast or directed RS and unicast RA with a possible tentative entry.",
         "Example assumes link-layer access and M clear for a short address. This is no additional obligation."),
        ("10.2.1",2532,2547,"Host example","Success NA goes to the global short address in this example. Failure goes to the EUI-64-derived link-local destination.",
         "Compare Section 6.5.2 for the error rule. Verify version and address mode."),
        ("9",2255,2283,"Timer oracle","Use 300 seconds minimum for context change, 20 seconds for a tentative entry and a multihop hop limit of 64.",
         "Keep RS and RA timers distinct.")
    ]
    return [dict(section="6775/"+s,first=a,last=b,role=role,expectation=rule,boundary=scope)
            for s,a,b,role,rule,scope in items]
