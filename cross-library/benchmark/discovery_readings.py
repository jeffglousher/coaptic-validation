"""RFC 6690 discovery, its typed attribute grammar and the CoAP#4 LINK boundary."""


def populate(add):
    def rule(sec,line,actor,want,limit,**kw):
        add("6690/"+sec,line,actor,want,limit,**kw)
    rule("1.3","289 289.2 289.3 289.4 289.5 290 290.2 290.3 290.4 290.5","Reader",
         "Interpret the listed keywords per RFC 2119.","Conventions have no independent pass.",kind="Conventions")
    rule("2","366","Link producer","Reserve href for filtering. Never define it as a link parameter.",
         "Check emitted attributes separately from LINK_07 and LINK_08 query handling.")
    rule("2.2","456","Link producer","For hosts, make the target a relative URI of the context.",
         "hosts is implicit when the relation parameter is absent. Check context resolution separately.")
    rule("2.3","467","Link producer","May set anchor to supply an explicit context URI.",
         "A consumer may ignore such links. An unanchored directory cannot test that choice.")
    rule("3","479","Link consumer","May dereference an attribute URI outside link evaluation.",
         "The optional operation is separate from protocol processing.")
    rule("3","481","Link consumer","Never automatically dereference an attribute URI during evaluation.",
         "Selecting the target of a child link in LINK_09 is a different action.")
    rule("3","483","Link consumer","Compare attribute values as strings.",
         "Keep case. For filtering, apply §4.1 decoding and handle relation values individually.")
    for sec,attr,multi,single,scope in [("3.1","rt","494","501","LINK_02–04"),
                                       ("3.2","if","523","533","LINK_05")]:
        rule(sec,multi,"Link producer",f"May put multiple space-separated values in one {attr} attribute.",
             scope+" uses a finite directory. No general parser or registry coverage.")
        rule(sec,single,"Link producer",f"Include {attr} at most once per link.",
             "Producer constraint. Receiver handling of repeats is separate.")
    rule("3.3","542","Link producer","Prefer a maximum size estimate for representations exceeding a single MTU.",
         "LINK_06 checks presence filtering. The /test estimate is synthetic. Compare /large to its actual representation.")
    rule("3.3","543","Link producer","Include sz at most once per link.",
         "Cardinal syntax and the accuracy of the estimate are separate checks.")
    rule("3.3","546","Link consumer","Accept arbitrarily large size estimates.",
         "A bounded implementation can classify oversized values without allocating the requested size.")
    rule("4","571","Discovery server","Serve /.well-known/core on the protocol's default port.",
         "RFC 7252 §7.1 requires UDP 5683 for discovery. DTLS 5684 is optional and unicast only. "
         "Ephemeral ports leave this open. The application determines the set of published links.")
    add("10020/3.4","1615","Group endpoint","Never use port 5684 for CoAP group communication.",
        "Reserved for DTLS unicast. Check group discovery independently of unicast support on UDP 5683.")
    rule("4","580","Discovery server","Use the §2 CoRE Link Format representation.",
         "Content-Format 40 alone is insufficient. Apply RFC 7252 §7.2.1 and verified EID 5078 to ct.")
    rule("4.1","625","Discovery server","May implement filtering on a discovery query.",
         "Unicast and multicast have different fallback rules. LINK_02–08 require a filtering profile.")
    rule("4.1","652","Filtering server","Match each relation-type value as a separate attribute.",
         "LINK_04 exercises multiple values within one rt. An empty fourth group conflicts with typed §2 syntax.")
    rule("4.1","656","Server without filtering","Ignore a unicast query and return the whole directory.",
         "A valid ignored query is evidence of fallback only. Do not count it as filter capability.")
    multicast="Check actual multicast delivery and destination visibility. Unicast evidence cannot establish this."
    rule("4.1","661","Discovery server","Prefer silence on multicast queries with unsupported filtering or no match.",
         "Exception when the IP stack cannot identify a multicast destination. "+multicast)
    rule("6","817","Discovery server","May protect discovery, including via DTLS.",
         "Keep secured and unprotected discovery separate.")
    rule("6","826","Server with authentication and authorization","Prefer transport authentication and support identity- "
         "and authorization-dependent directories.","An unlisted resource still needs its own access control.")
    rule("6","849","Discovery server","Prefer accepting only sufficiently authenticated and secured multicast requests.",multicast)
    rule("7.3","922","Media type registration","Repeats the multicast acceptance guidance from §6.",
         "Count 6690-849-1 once.",kind="Repeated guidance")
    policy="Registration policy only. Application-specific values need no inferred registry status."
    rule("7.4","980","Registry reviewer","Require relevance to the attribute purpose in §3.",policy)
    rule("7.4","983","Registry reviewer","Use the §2 reg-rel-type grammar for registered values.",policy)
    rule("7.4","995","Registry reviewer","Keep extension URIs out of the registry.",policy)


def context():
    def extra(sec,first,last,actor,want,scope):
        return dict(section="6690/"+sec,first=first,last=last,role=actor,expectation=want,boundary=scope)
    return [
        extra("2",366,372,"Link parser","Do not split at commas inside URIs or quoted strings.",
              "Direct byte checks on a finite catalog cannot demonstrate a general Link Format parser."),
        extra("2",374,417,"Typed profile","For rt and if, use a nonempty relation type or quoted list. Each value "
              "is a lowercase reg-rel-type or a URI. sz is zero or decimal digits beginning with a nonzero digit.",
              "Check the named productions. The generic extension alternative overlaps. Do not infer generic parser "
              "rejection. The historical uppercase names and empty rt cannot establish the typed profile."),
        extra("2.1",430,439,"Link consumer","Determine context from anchor, then the target origin when specified, "
              "then the origin of the link resource's base URI.","Resource Directory processing needs a separate profile."),
        extra("4",573,581,"Discovery server","With no links return a zero-length payload. Other Link Format resources "
              "can organize an index.","LINK_09 follows a child link. Empty query results do not prove an empty baseline."),
        extra("4.1",630,653,"Filtering server","Use one name and value. Percent-decode the search value, interpret "
              "quoted strings, then match only existing attributes. Use bitwise equality or a trailing * for a "
              "bitwise prefix, including the empty prefix. href names the URI-reference.",
              "Exact sz=12 must not select 123. sz=12* must select it. Multiple query components need a separate rule."),
        extra("6",853,858,"Link consumer","Account for direct and indirect cycles when following links.",
              "The fixed three-read LINK_09 workflow cannot establish cycle handling.")]
