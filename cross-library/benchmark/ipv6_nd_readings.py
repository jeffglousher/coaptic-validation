"""IPv6 Neighbor Discovery. Base requirements need the actual link profile and node role."""


def populate(add):
    host,router,node="IPv6 host","IPv6 router","IPv6 node"
    link="Base IPv6 behavior. Identify the link specification and overrides, including RFC 6775, before grading."
    state="Need the prior and resulting neighbor, destination and default router state on this interface."
    clock="Inspect per-interface timers and time units against Section 10 and applicable link overrides."
    sla="Separate unspecified source, address-bearing link and multicast cases."
    options="Check option boundaries first. A zero Length invalidates the packet even for unknown types."
    def nd(s,pos,role,rule,boundary=link):
        add("4861/"+s,pos,role,rule,boundary)

    nd("2.3","498",router,"Have a link-local address on every router interface.")
    add("4861/2.4","528 528.2 528.3 528.4 528.5 528.6 529 529.2 529.3 529.4","Document convention",
        "Apply the RFC 2119 terms as specified.","The list defines no separate exchange.",kind="Terminology")
    for s,name,tx,rx,skip in [
        ("4.1","RS","1023","1024","1034"),("4.2","RA","1107","1108","1184"),
        ("4.3","NS","1241","1242","1259"),("4.4","NA","1351","1352","1389"),
        ("4.5","Redirect","1471","1472",None),("4.6.2","PIO","1661 1691","1662 1692",None),
        ("4.6.3","Redirected Header","1731","1732",None),("4.6.4","MTU","1773","1774",None)]:
        nd(s,tx,name+" sender","Initialize the reserved field to zero.")
        nd(s,rx,name+" receiver","Ignore the reserved field.")
        if skip:
            nd(s,skip,name+" receiver","Silently ignore unknown options.",options)
    nd("4.1","1029 1030","RS sender","Omit SLLA with unspecified source. Otherwise include it on addressed links.",sla)
    nd("4.2","1059","RA sender","Use the sending interface's link-local source.")
    nd("4.2","1118",host,"Exclude a zero-lifetime router from the default list.","Other RA information has independent lifetimes.")
    nd("4.2","1153",router,"Allow SLLA omission for inbound load sharing across link-layer addresses.")
    nd("4.2","1157 1159",router,"Send MTU on variable-MTU links. It is optional on other links.")
    nd("4.2","1165",router,"Advertise all on-link prefixes except link-local.")
    nd("4.3","1246","NS sender","Do not use a multicast target.","Distinguish target from destination.")
    nd("4.3","1251","NS sender","Omit SLLA for unspecified source.",sla)
    nd("4.3","1254 1255","NS sender","With specified source and addressed link include SLLA for multicast, preferably also for unicast.",sla)
    nd("4.4","1328","NA sender","Clear Solicited for multicast or unsolicited unicast.",state)
    nd("4.4","1338 1341","NA sender","Normally clear Override for solicited anycast or proxy, otherwise set it.",
       "Check more specific rules for omitted TLLA, proxies and unsolicited NA in Section 7.2.")
    nd("4.4","1360","NA sender","Do not use multicast target.")
    nd("4.4","1367 1373","NA sender","Include TLLA on an addressed link when answering multicast NS.",sla)
    nd("4.4","1371","NA sender","Prefer including TLLA when answering unicast NS.",sla)
    nd("4.5","1445",router,"Source a Redirect from the sending interface's link-local address.")
    nd("4.5","1480 1482",router,"Use the destination itself as target for a direct neighbor, otherwise the better router's link-local address.")
    nd("4.5","1493",router,"Supply target link-layer address if known.")
    nd("4.5","1498",router,"Include TLLA if NBMA hosts depend on it for resolution.")
    nd("4.6","1549",node,"Silently discard an ND packet containing an option of length zero.",options)
    nd("4.6.1","1599",node,"Ignore SLLA outside NS, RS and RA. Ignore TLLA outside NA and Redirect.",options)
    nd("4.6.2","1651 1653",host,"L clear gives no off-link inference. Leave existing on-link state alone.",state)
    nd("4.6.2","1687","PIO sender","Keep preferred lifetime at or below valid lifetime.",clock)
    nd("4.6.2","1698","PIO sender and receiver","Zero bits beyond prefix length on send and ignore them on receipt.",options)
    nd("4.6.2","1700",router,"Avoid link-local PIO.")
    nd("4.6.2","1701",host,"Ignore link-local PIO.")
    for s,pos,name,container in [("4.6.2","1708","PIO","RA"),("4.6.3","1754","Redirected Header","Redirect"),
                                  ("4.6.4","1786","MTU","RA")]:
        nd(s,pos,node,f"Silently ignore {name} outside {container}.",options)
    nd("5.1","1885",host,"Keep the infinite link-local prefix timer independent of RAs.",clock)

    for s,name,pos,ignore,size,conditions,eid in [
        ("6.1.1","RS","2142","2160 2165",8,"Omit SLLA with unspecified source.",7941),
        ("6.1.2","RA","2174","2203 2208",16,"Use link-local source.",7942),
        ("7.1.1","NS","3274","3297 3312",24,"Use nonmulticast target. Unspecified source requires solicited-node multicast destination without SLLA.",7939),
        ("7.1.2","NA","3321","3341 3346",24,"Use nonmulticast target. Clear Solicited for multicast destination.",7940),
        ("8.1","Redirect","4097","4127 4132",40,"Source is the current first-hop router's link-local address. ICMP destination is nonmulticast and target is link-local or equals that destination.",7943)]:
        role={"RS":router,"Redirect":host}.get(name,node)
        nd(s,pos,role,f"Silently discard {name} failing any check. Require hop limit 255, valid checksum, code 0, at least {size} ICMP octets and positive option lengths. "+conditions,
           f"Held EID {eid} does not replace the ICMP length check. "+link)
        nd(s,ignore,role,f"Ignore reserved content and unknown or out-of-place options while processing an otherwise valid {name}.",options)
    nd("6.1.1","2139",host,"Silently discard RS.")
    def config(pos,rule):
        nd("6.2.1",pos,"Router configuration",rule,link)
    config("2219","Permit management of the conceptual advertising variables. Internal names may differ.")
    config("2263","Default AdvSendAdvertisements to false.")
    config("2272","Bound MaxRtrAdvInterval to 4 through 1800 seconds. Default to 600.")
    config("2280","Bound MinRtrAdvInterval to 3 seconds through 0.75 times the maximum. See EID 3154 for the default.")
    config("2320","Cap AdvReachableTime at 3600000 milliseconds.")
    config("2362","Use zero or MaxRtrAdvInterval through 9000 seconds for AdvDefaultLifetime unless overridden by the link.")
    config("2383","Avoid including the link-local prefix.")
    config("2393 2432","Permit fixed or decreasing valid and preferred prefix lifetimes.")
    config("2446","Keep AdvPreferredLifetime at or below AdvValidLifetime.")
    config("2471","Match host behavior for shared interface parameters, including ReachableTime randomization.")
    nd("6.2.2","2483",router,"Send RA only from a functioning enabled interface with unicast address and advertising enabled.")
    nd("6.2.2","2500",router,"Join all-routers multicast on each advertising interface.")
    nd("6.2.3","2539",router,"Allow omitting SLLA for load sharing.")
    nd("6.2.3","2569 2583",router,"May omit options on unsolicited RA. Prefer full options on initial and solicited RA.",options)
    nd("6.2.4","2593",host,"Never originate RA.")
    nd("6.2.4","2608",router,"Cap the random interval for initial advertisements at MAX_INITIAL_RTR_ADVERT_INTERVAL.",clock)
    nd("6.2.4","2618",router,"Allow up to MAX_INITIAL_RTR_ADVERTISEMENTS after management changes using startup rules.",clock)
    nd("6.2.5","2641",router,"On ceasing advertisement send one through MAX_FINAL_RTR_ADVERTISEMENTS final multicast RAs with lifetime zero.",clock)
    nd("6.2.5","2644 2647","Router becoming host","Leave all-routers groups on all multicast interfaces. Clear Router in subsequent NA.",state)
    nd("6.2.5","2655","Forwarding disabled","Set lifetime zero on any subsequent RA from still-advertising interfaces.",state)
    nd("6.2.6","2660",host,"Silently discard RS.","Same host rule as Section 6.1.1.")
    nd("6.2.6","2665",router,"Allow unicast reply to RS with a specified source. Normally multicast to all nodes.")
    nd("6.2.6","2674",router,"Randomly delay solicited RA from zero to MAX_RA_DELAY_TIME relative to first RS.",clock)
    nd("6.2.6","2678",router,"Separate consecutive all-nodes RAs by at least MIN_DELAY_BETWEEN_RAS.",clock)
    nd("6.2.6","2717",router,"Do not send unsolicited multicast RA faster than MinRtrAdvInterval in normal operation.",clock)
    nd("6.2.6","2721",router,"Leave neighbor cache unchanged for RS with unspecified source.",state)
    nd("6.2.6","2726 2728",router,"For changed SLLA on specified-source RS update the cached address and set STALE.",link)
    nd("6.2.6","2737",router,"Clear IsRouter on the specified-source RS sender entry if present or created.",state)
    nd("6.2.7","2753 2756 2761",router,"Inspect other routers' valid RAs for conflicts in specified hop limit, M/O, reachable and retransmit timers, MTU and same-prefix lifetimes. Log inconsistencies.",state)
    nd("6.2.7","2779",router,"Compare actual expiry for decreasing lifetimes with allowance for propagation and clock skew.",clock)
    nd("6.2.7","2785",router,"Limit error logs to conflicting settings causing host oscillation.","Different prefix sets alone are permitted.")
    nd("6.2.8","2818 2818.2",router,"On a link-local address change notify hosts with multicast RAs from old address at zero lifetime and from new address.",state)

    def ra(pos,rule,scope=state):
        nd("6.3.4",pos,host,rule,scope)
    ra("2926","Merge information across advertisements. Do not invalidate earlier information wholesale.")
    ra("2937","Ignore unspecified values without reverting to defaults.")
    ra("2962 2964 2965","May bound default router storage. Retain at least two when available and preferably more.")
    ra("2979","Use nonzero advertised Cur Hop Limit.")
    ra("2982 2984","Use nonzero Reachable Time as the base. On change recompute uniform randomized ReachableTime.",clock)
    ra("2993","Randomize again at least every few hours even for stable bases.",clock)
    ra("2996","Adopt nonzero Retrans Timer.",clock)
    ra("3002","Record advertised SLLA.")
    ra("3004 3006","Set IsRouter true for the source entry, including existing entries without received SLLA.")
    ra("3010 3013","Set STALE for new entries and changed link-layer addresses.")
    ra("3015","Use MTU in the inclusive IPv6 minimum to link-type maximum range.",link)
    ra("3032","L clear does not cancel on-link status. Withdrawal requires L set and zero lifetime.")
    nd("6.3.5","3107",node,"After default router removal redo next-hop selection for all destinations using it.",state)
    nd("6.3.6","3129",host,"Prefer routers with neighbor entries outside INCOMPLETE over absent or incomplete entries.",state)
    nd("6.3.6","3144",host,"If none appear reachable use round-robin across the list.",state)
    nd("6.3.7","3161",host,"For discovery send up to MAX_RTR_SOLICITATIONS at least RTR_SOLICITATION_INTERVAL apart.",clock)
    nd("6.3.7","3184",host,"Include own link-layer address with specified RS source.",sla)
    nd("6.3.7","3187",host,"Randomize initial RS delay from zero to MAX_RTR_SOLICITATION_DELAY.",clock)
    nd("6.3.7","3204 3211",host,"Allow skipping delay when necessary, including link-layer mobility indications.",clock)
    nd("6.3.7","3223",host,"After RS and a valid RA with positive router lifetime stop soliciting until the next trigger.",clock)
    nd("6.3.7","3226",host,"If RA arrives first still send at least one RS.",clock)

    def cache(s,pos,rule,scope=state):
        nd("7."+s,pos,node,rule,scope)
    nd("7.2","3372",node,"Do not create or update cache from a solicitation, RA or Redirect without link-layer option except specified IsRouter handling.",state)
    cache("2.1","3383","On multicast-capable enable join all-nodes and corresponding solicited-node multicast groups.",link)
    cache("2.1","3390 3395","Update solicited-node membership on address changes. Leave only when the last address mapping to the group is gone.",link)
    cache("2.2","3411","Prefer the triggering packet's source when assigned to this outgoing interface.",sla)
    cache("2.2","3428 3430 3434","Include available SLLA in multicast resolution NS. Prefer it for unicast but omission is allowed.",sla)
    cache("2.2","3440 3442 3443","Queue at least one packet per unresolved neighbor. Additional slots are permitted.",link)
    cache("2.2","3444 3445","Keep each queue small. Prefer replacing the oldest packet on overflow.")
    cache("2.2","3448 3451","Retry even without more traffic approximately every RetransTimer milliseconds, at most once per neighbor per interval.",clock)
    cache("2.2","3455","After MAX_MULTICAST_SOLICIT without NA return ICMP Address Unreachable code 3 for each queued packet.")
    cache("2.3","3462","Silently discard NS unless target is assigned unicast or anycast, proxied, or tentative in DAD.","Use address configuration rules for tentative targets.")
    cache("2.3","3487 3489","For a specified source with required link address information create or update the source entry. Start new entries STALE.")
    cache("2.3","3493","Changed SLLA requires STALE.")
    cache("2.3","3496 3503","Initialize IsRouter false on creation. Do not change it on existing entries from NS.")
    cache("2.3","3505","For unspecified NS source leave the cache untouched.")
    cache("2.4","3517 3521","In NA include TLLA after multicast NS on an addressed link. Optional after unicast NS.",sla)
    cache("2.4","3522 3523","Set Router on router NA and clear on host NA.")
    cache("2.4","3537 3538","Clear Override for anycast, proxy or missing TLLA. Otherwise set it.","Section 7.2.8 tightens solicited proxy behavior.")
    cache("2.4","3545 3546","For unspecified NS source multicast to all nodes with Solicited clear. Otherwise unicast to source with Solicited set.")
    cache("2.4","3550","Delay anycast response randomly from zero to MAX_ANYCAST_DELAY_TIME.",clock)
    cache("2.5","3566","Normally silently discard NA for an absent target entry.","Separate tentative address processing and any applicable extensions.")
    cache("2.5","3579","For INCOMPLETE on addressed links silently discard NA missing TLLA.")
    cache("2.5","3615","Outside INCOMPLETE, with Override clear and different address, only demote REACHABLE to STALE. Otherwise leave cache untouched.")
    cache("2.5","3619 3623","Outside INCOMPLETE, with Override set or same or absent TLLA, process the update and insert any changed address.")
    cache("2.5","3626 3629","In that update Solicited yields REACHABLE. Otherwise changed address yields STALE and unchanged address preserves state.")
    cache("2.5","3654 3657","Apply Router to IsRouter on update. On demotion remove the default router and redo affected destination decisions.")
    cache("2.6","3677","After link-layer address change allow up to MAX_NEIGHBOR_ADVERTISEMENT unsolicited all-nodes NAs.",clock)
    cache("2.6","3679","Separate unsolicited advertisements by at least RetransTimer.",
          "This paragraph says seconds. Section 6.3.2 uses milliseconds. Retain raw times and resolve units before grading.")
    cache("2.6","3685 3686 3687 3688","Clear Solicited, reflect router role and permit either Override value on unsolicited NA.")
    cache("2.6","3703 3705","Allow one multicast NA per assigned address with a small delay between sends.",clock)
    cache("2.6","3709","Permit proxy multicast NA on address change or proxy configuration.")
    cache("2.6","3720","Allow anycast member multicast NA after link-layer address change.")
    cache("2.7","3744 3747","For anycast delay response randomly through MAX_ANYCAST_DELAY_TIME and prefer Override clear.",clock)
    nd("7.2.8","3765",router,"May proxy selected addresses under limited circumstances.","Confirm the proxy role independently.")
    nd("7.2.8","3772 3774","Proxy","Join solicited-node groups for proxied addresses, preferably using multicast listener discovery.")
    nd("7.2.8","3777 3781","Proxy","Clear Override on solicited proxy NA. May set Override on unsolicited proxy NA.",state)
    cache("3.1","3850","Use available upper-layer forward progress evidence for reachability.","One UDP send or a local application log cannot establish delivery.")
    cache("3.1","3873","Never infer reachability from other ND traffic such as RA or unsolicited NA.")
    cache("3.3","3962","Delete an entry after failed resolution to allow new next-hop determination.",link)
    cache("3.3","4007","Delete after the last unanswered unicast probe and one full RetransTimer interval.",link)
    cache("3.3","4011","Limit NS for each neighbor to one per RetransTimer milliseconds.",clock)
    cache("3.3","4026","Move to STALE on changes of cached link-layer address learned without forward confirmation.")
    cache("3.3","4041 4045","Compare Router with IsRouter on NA. On router loss remove default status and recompute affected next hops.")
    cache("3.3","4057","Never take link-specific indications alone as positive IP reachability evidence.","They can support early removal. Record link-specific overrides.")

    nd("8","4072",router,"Determine each neighboring router's link-local address for Redirect.")
    nd("8.1","4136",host,"Do not reject Redirect solely because target falls outside known prefixes.",state)
    nd("8.2","4153",router,"Subject to rate limiting redirect a neighbor's nonmulticast traffic forwarded to a better same-link first hop when not explicitly addressed to this router.")
    nd("8.2","4174 4175",router,"Target the better router's link-local address or the host destination itself.")
    nd("8.2","4190",router,"Rate limit Redirect transmissions.",clock)
    nd("8.2","4197",router,"Do not change routing tables from received Redirect.",state)
    nd("8.3","4209 4212",host,"Update or create the destination entry for a valid Redirect.",state)
    nd("8.3","4218 4221",host,"Mark new or changed target link-layer entries STALE.",state)
    nd("8.3","4225 4227",host,"Treat target equal to destination as on-link. Otherwise set IsRouter true.",state)
    nd("8.3","4242",host,"Never send Redirect.")
    nd("9","4252 4254 4263 4333",node,"Recognize all base options. Silently skip unknown options and continue processing valid ones.",options)
    nd("9","4268 4271","Option specification","Design options independently of presence or absence of others.","Review extension documents for interactions.")
    nd("9","4288","ND sender","May distribute option subsets across packets.",options)
    nd("9","4293 4299","ND receiver","Act on received information and expiry, without inferring withdrawal from omission. Handle arbitrary option order.",options)
    nd("9","4308","Redirect sender","Limit the Redirected Header so the whole Redirect fits the IPv6 minimum MTU.")
    nd("9","4329","ND sender","Keep packet including headers and options within link MTU.")
    nd("11.2","4513 4515",node,"When using IPv6 AH or ESP verify ND authentication and silently discard failed packets.",
       "Require IP-layer configuration evidence. Application security results are separate.")
    add("4861/D","5118",node,"Preserve IsRouter when ND conveys no host or router role information.",
        "Appendix D summarizes the earlier message rules. Initial values and updates differ.",kind="Summary of earlier rules")


def context():
    items=[
        ("2.2",460,468,"Link model","Separate one-way reachability from non-transitive reachability.",
         "Verified EID 1595 corrects the former term to uni-directional."),
        ("3.1",854,858,"Router preference","The base comparison to IPv4 describes no preference field.",
         "Held EID 3440 and rejected EID 3367 do not add a preference field to the base checklist."),
        ("6.2.1",2280,2286,"Router configuration","Default minimum is 0.75 times maximum below nine seconds and 0.33 times maximum otherwise.",
         "Verified EID 3154 updates the default. Keep the explicit three-second minimum visible at the rounding boundary."),
        ("6.2.3",2526,2531,"RA sender","Advertise configured AdvCurHopLimit in Cur Hop Limit.",
         "Verified EID 4461 corrects the configuration variable."),
        ("6.2.4",2599,2609,"Router","Rearm multicast scheduling with a uniform interval between minimum and maximum on each interface.",
         "Include initial caps and response rate limits."),
        ("7.2.5",3590,3603,"NA receiver","On accepted INCOMPLETE resolution record address and router role, select REACHABLE for solicited or STALE otherwise and release queued packets.",
         "Ignore Override for this entry state."),
        ("7.3",3796,3822,"Reachability","Apply neighbor detection to unicast traffic, separating host paths from routers with an equivalent mechanism.",
         "Use the detailed confirmation and state rules in Sections 7.3.1 and 7.3.3."),
        ("7.3.3",3968,3997,"State oracle","Upper-layer advice cannot resolve INCOMPLETE. After ReachableTime, STALE may be deferred to first use. Sending then starts DELAY before PROBE unless confirmed.",
         "Require timing and actual traffic. A missing transition in an idle capture proves little."),
        ("7.3.3",3999,4009,"Probe oracle","In PROBE unicast NS and retry even without traffic until confirmation or retry exhaustion.",
         "Registered RFC 6775 neighbors have a different retention rule."),
        ("10",4337,4366,"Timer oracle","Base initial and final RA counts are three, initial cap 16 seconds, multicast gap three seconds and solicited maximum delay half a second. Base RS and probe counts are three.",
         "Record link overrides before comparison."),
        ("10",4366,4393,"Timer oracle","Base reachability is 30000 ms with factors 0.5 through 1.5, retransmission 1000 ms and first probe delay five seconds.",
         "Link specifications may override constants."),
        ("11.1",4450,4453,"Cache terminology","The NA example concerns the neighbor cache.",
         "Verified EID 6983 corrects the named data structure."),
        ("C",4975,4984,"State table","Outside INCOMPLETE, absent TLLA still updates IsRouter. Solicited yields REACHABLE and unsolicited leaves state unchanged.",
         "Verified EID 2709 aligns the table with Section 7.2.5. Held EID 2797 adds no condition here."),
    ]
    return [dict(section="4861/"+s,first=a,last=b,role=role,expectation=rule,boundary=scope)
            for s,a,b,role,rule,scope in items]
