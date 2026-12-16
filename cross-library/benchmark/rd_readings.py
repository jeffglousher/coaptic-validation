"""Resource Directory roles. Origin-server link discovery alone covers no RD lifecycle."""


def populate(add):
    def rd(section,lines,role,rule,scope):
        add("9176/"+section,lines,role,rule,scope)

    add("9176/2","174 174.2 174.3 174.4 174.5 175 175.2 175.3 175.4 175.5 176",
        "Document convention","Use BCP 14 for these uppercase terms.",
        "The glossary is outside the interface schedule.",kind="Terminology")
    server="Resource Directory"
    client="Registrant"
    lookup="Lookup client"
    directory="Require an actual directory implementation and separate registrant and lookup fixtures."
    rd("3.1","282",server,"Prefer information available from the described device's discovery resource.",
       "Check published data against the device and permitted registrar role.")
    rd("3.2","337",client,"Explicit configuration can allow independent registrations at several directories.",
       "Check the lifecycle of each registration separately.")
    rd("4","616",server,"Implement discovery, registration, update, lookup and removal.",directory)
    rd("4","620",server,"Apply operations to directory contents atomically and idempotently.",
       "Check repeated operations and interleaved reads of the registered set. An identical response alone is insufficient.")
    rd("4","640","Interface client","Prefer retrying a 5.03 according to Max-Age.",
       "Also applies when the directory is a client. HTTP uses Retry-After.")
    rd("4","642","Interface client","Prefer reverting to link format after 4.15.",
       "Record the unsupported representation and the format actually retried.")
    rd("4","645",server,"May share with another directory if confidentiality policy permits and loops are prevented.",
       "No inter-directory protocol is prescribed here.")
    rd("4.1","716",client,"Use reported errors to strictly rate-limit further traffic to failed directory candidates.",
       "Record error attribution, timing and repeated candidate selection. No numeric threshold is stated here.")
    rd("4.1","739","Discovering endpoint","Avoid multicast discovery on meshes.",
       "Check the actual network and discovery mode.")
    rd("4.1.1","784","Router advertising an RD","Set the reserved field to zero.",
       "Capture the Router Advertisement option, distinct from CoAP discovery.")
    rd("4.1.1","785","RD address option receiver","Ignore the reserved field.",
       "Check behavior with a nonzero value independently of the sender rule.")
    rd("4.2","814",server,"Support application/link-format, code 40.",directory)
    rd("4.2","817",server,"Additional representations are optional.",
       "Check each claimed format and retain a link-format control.")
    rd("4.2","821 822 823","Representation designer","Prefer support for every link-format fact. Extra expressions are permitted but best avoided.",
       "Check for information loss separately from media type recognition.")
    rd("4.3","847",server,"May publish supported formats with ct.",
       "An absent hint does not disprove support.")
    rd("4.3","849","Directory client","May select alternate formats using the hints.",
       "Verify the selected format through negotiation.")
    rd("4.3","855 878",server,"Implement rt query filtering at discovery.",
       "The template repeats the same duty. This is distinct from multiple search criteria in §6.2.")
    rd("4.3","860","Directory client","Prefer accepting absolute and relative references for every supported scheme.",
       "Allow an authority different from the discovery host within the selected policy.")
    rd("4.3","888","Directory client","Prefer the specified core.rd or lookup resource types and wildcard forms.",
       "Preserve the query value including a trailing wildcard.")
    rd("4.3","919",server,"May list several format codes separated by spaces in ct.",
       "Test parsing and negotiation independently.")
    rd("5","969",client,"An endpoint or commissioning tool may POST links to the discovered registration interface.",
       "Record the actor. A third party needs an explicit base.")
    rd("5","979",client,"Use the assigned registration location for maintenance.",
       "Record every Location-Path segment. The example URI is not a fixed destination.")
    rd("5","984",server,"A repeated endpoint and sector pair creates no additional registration.",
       "Verify replacement of the previous links and stability of the original location.")
    rd("5","1013",client,"Use Limited Link Format for a link-format registration.",
       "Apply Appendix C to targets and anchors. Other formats can have distinct constraints.")
    rd("5","1030",client,"Use an endpoint name unique within the sector.",
       "A repeated name in the same sector addresses the existing registration subject to policy.")
    rd("5","1034",client,"Exclude characters U+0000–001F and U+007F–009F from the endpoint name.",
       "Check 63 UTF-8 bytes separately from scalar count and percent encoding.")
    rd("5","1048",server,"May associate an omitted sector with a configured default or leave it empty.",
       "Resolve the selected sector before checking identity and replacement.")
    rd("5","1058",server,"Prefer a lifetime of 90,000 seconds on initial omission.",
       "Explicit lifetimes range from 1 through 4,294,967,295 seconds. Updates have a separate rule.")
    rd("5","1063",client,"Provide a base usable for all submitted relative references.",
       "Check resolution of both targets and anchors.")
    rd("5","1066",client,"Prefer a base without query or fragment.",
       "An assigned registration location has a stronger prohibition.")
    rd("5","1084",client,"Include a base when registering from an ephemeral port.",
       "Trace registration and serving ports separately.")
    rd("5","1089",client,"Supply a reachable base when the request origin is unreachable to prospective lookup clients.",
       "A same-host trace cannot establish reachability on a different link.")
    rd("5","1092 1093",client,"Use link-local literals only on the receiving link and omit zone identifiers.",
       "Verify link identity independently of any address string.")
    rd("5","1106",server,"Retain an unknown additional registration parameter and all its values for lookup.",
       "Check endpoint attribute lookup after registration, replacement and update.")
    rd("5","1115 1116",server,"Return a stable, directory-generated location with successful creation.",
       "Expect CoAP 2.01 and Location-Path or the HTTP equivalents. Check stability on re-registration.")
    rd("5","1128 1130",server,"Forbid query and fragment on the registration location and omit Location-Query on success.",
       "General CoAP Location controls cannot establish this directory-specific restriction.")
    rd("5","1135",client,"After failure or excessive cumulative delays prefer another registration URI, then another directory.",
       "Retain discovery freshness and rate limits throughout the search.")
    simple="Simple registration has no returned maintenance location."
    rd("5.1","1186",server,"Implement simple registration.",
       "An implementation can disable it for security reasons. Verify configuration before assessing availability.")
    rd("5.1","1221","RD as client","Prefer caching the discovery response and avoiding another fetch while fresh.",
       "Exercise both fresh and stale representations.")
    rd("5.1","1246","Simple registrant","Serve GET /.well-known/core after requesting registration.",
       "Confirm the role reversal. The initial POST alone cannot prove success.")
    rd("5.1","1248","Constrained registrant","May treat the first POST as temporarily failed when it needs that memory to serve discovery.",
       "Trace the subsequent retry and cached response, including any application timeout.")
    rd("5.1","1290",server,"When credentials or privileged reachability expose private discovery information, prefer confirming registration intent before disclosure.",
       "Echo is an example. Check the actual policy and authorization context.")
    rd("5.1","1297",server,"Delete simple registrations after their lifetime expires.",simple)
    rd("5.3","1336",server,"Prefer withholding an expired endpoint from discovery.",
       "Check lookup results separately from direct access to the maintenance location.")
    rd("5.3","1337 1340",server,"Prefer retaining the full registration resource for refresh after timeout. Later garbage collection is permitted.",
       "A removed resource requires fresh registration. Do not transfer this rule to simple registration.")
    rd("5.3.1","1361",client,"A POST update can change registration parameters such as lifetime and base.",
       "Test unchanged, omitted and modified parameters independently.")
    rd("5.3.1","1398",server,"If the update omits lifetime, prefer the last set lifetime with the initial default as fallback.",
       "Verify timeout reset even when the lifetime stays the same.")
    rd("5.3.1","1444",client,"Prefer re-registration after failed update or a retry delay longer than the remaining lifetime.",
       "Cover missing registration, timeout and service-unavailable schedules.")
    rd("5.3.2","1509",client,"Prefer explicit deletion when future unavailability is known.",
       "Check successful removal, disappearance from lookup and repeated DELETE separately.")
    rd("5.3.4","1571",server,"Prefer assessing freshness against the latest conflicting state change.",
       "Test reordered operations on one registration with observable state.")
    rd("5.3.4","1571.2",server,"Use Echo if freshness is required and no other method can establish it.",
       "Document the requirement and alternate mechanisms before treating absence of Echo as a failure.")
    rd("5.3.4","1573",client,"Support Echo on directory operations.",
       "The independent Echo GET campaign does not exercise registration or updates.")
    rd("6","1666 1667",server,"Support both endpoint and resource lookups. Return only the requested type.",
       "Register multiple links per endpoint and compare both result populations.")
    rd("6.1","1699",server,"May substitute a configured intermediate proxy for registration bases.",
       "Record the proxy configuration and verify the link semantics after substitution.")
    rd("6.1","1704 1705",server,"Do not show link-local registrations' links off the reachable link or put zone identifiers in resolved URIs.",
       "Compare lookups from the same link and a different link. A loopback-only fixture is insufficient.")
    rd("6.2","1715",lookup,"Multiple search criteria may appear in one lookup.",
       "Preserve each criterion and actual query encoding.")
    rd("6.2","1716 1716.2",server,"Support multiple search criteria and require all supplied criteria to match.",
       "Include cross-matches through related endpoints and resources. Do not substitute origin discovery filtering.")
    rd("6.2","1734",lookup,"Query resource targets with full URIs, matched against resolved references.",
       "An endpoint registration location can also match href.")
    rd("6.2","1736 1737",lookup,"Prefer path-absolute endpoint searches where possible. Otherwise use a URI.",
       "Distinguish endpoint paths from resource targets.")
    rd("6.2","1737.2",server,"Prefer recognizing both endpoint reference forms.",
       "Test path-absolute and full URI lookups of the same registration.")
    rd("6.2","1739",lookup,"Use a URI for an anchor search on resources.",
       "Check against the resolved anchor and include an absent-anchor control.")
    rd("6.2","1794",server,"For a page with count, limit results to that slice starting at zero-based page times count.",
       "Use a stable set with full, partial and out-of-range pages. A page requires count.")
    rd("6.2","1796",server,"Return all matching links when count is absent.",
       "Account for every response block before comparing the result set.")
    rd("6.4","1924",server,"Prefer path-absolute endpoint links, using full URIs when needed.",
       "Check Limited Link Format separately from origin discovery.")
    rd("6.4","1928 1929",server,"Exclude zone identifiers from link-local bases and withhold registrations from other links.",
       "Check the registration link and the lookup link. Resource lookup has a related rule in §6.1.")
    rd("6.4","1934 1939",lookup,"Treat arbitrary registration URIs as opaque. Avoid dereferencing or changing the resources.",
       "A visible endpoint link grants no maintenance rights.")
    policy="Only for the First Come First Remembered policy. Check policy selection and active lifetime."
    rd("7.5","2102",server,"Determine the subject name or public key for each registration and operation.",policy)
    rd("7.5","2129",server,"Accept registrations without an active resource when the security layer is supported.",policy)
    rd("7.5","2134",server,"Reject operations on an existing resource unless the credentials contain all stored identity information.",policy)
    rd("7.5","2145",client,"Be prepared to choose another endpoint name after initial rejection or a credential change.",policy)
    rd("8","2166","All roles","Prefer protecting restricted access and sensitive data.",
       "Select the exact policy and protection mechanism before evaluating a direction.")
    rd("8.2","2188",server,"Do not identify an endpoint by transport protocol, port or IP address.",
       "A registration base is a reachability attribute. Check identity across authorized address changes.")
    rd("8.2","2192","Both peers","Prefer mutual authentication for each endpoint operation on a directory.",
       "Check both identities and record whether PSK, raw keys or certificates were used.")
    rd("8.3","2230 2233",server,"Prefer separate, fine-grained controls for registration and lookup.",
       "Evaluate role and data scope separately according to the application policy.")
    registry="A registry constraint does not grade a deployment."
    rd("9.3","2343","Parameter registrant","Use a query parameter valid both as a URI query key and a Web Linking token.",registry)
    rd("9.4","2456","Endpoint type registrant","Relate registered values to the purpose of the endpoint type parameter.",registry)
    rd("9.4","2459 2460","Endpoint type registrant","Use the reg-rel-type grammar. Do not register a URI.",registry)
    rd("A","2951","Group commissioning tool","Prefer core.rd-group for an endpoint registration with a multicast group base.",
       "Check this application pattern independently of group transport delivery.")
    rd("A","2959 2961","Group commissioning tool","Prefer links present on every joining member. Applications may allow missing resources if requests fail gracefully.",
       "Record the membership and specific application policy. No multicast proof follows from a directory entry.")

def context():
    items=[
        ("4",623,633,"Test author","Check the interaction, method, template, variables and success condition as normative content.",
         "Typical failure codes do not exhaust possible errors. Keep atypical responses for review."),
        ("5",989,1001,"Directory","For an existing endpoint and sector replace links and parameters as a unit after the policy check.",
         "Test a second endpoint, another sector and an authorized replacement with fewer links."),
        ("5",1040,1044,"Directory","When an endpoint is restricted to one authorized name, assign it on omission and reject a conflicting name.",
         "Name omission is conditional on the configured binding."),
        ("5",1080,1081,"Commissioning tool","Supply an explicit base for third-party registration.",
         "Ensure that it identifies the registered device, independently of the tool address."),
        ("5",1123,1126,"Directory","Return the original success and location on re-registration, replacing the links.",
         "Compare the stored contents and the returned identifier before and after a lost response."),
        ("5.1",1199,1210,"Simple registrant","POST an empty body periodically to /.well-known/rd. The directory obtains links from the endpoint.",
         "Require the paired endpoint discovery exchange or an applicable fresh cache entry."),
        ("5.1",1254,1271,"Simple registration server","Do not accept a base parameter. Successful POST returns 2.04.",
         "The earlier draft used a different well-known path."),
        ("5.1",1273,1286,"Directory as client","Retrieve the endpoint's /.well-known/core with GET and expect 2.05.",
         "The registrar becomes a server on the second leg."),
        ("5.2",1308,1319,"Commissioning tool","Use the device base for all submitted links, including anchor resolution.",
         "Check lookup against the registered device. A relative link requires the right base."),
        ("5.3.1",1368,1379,"Directory","Reset the expiry on update and resolve relative references again on a base change.",
         "Use an empty update body. Re-register separately for full replacement."),
        ("5.3.1",1431,1436,"Directory","Confirm an applied empty POST update with CoAP 2.04.",
         "Check the time and effect as well as the code."),
        ("5.3.2",1525,1534,"Directory","Use the returned location for removal. Successful CoAP DELETE gives 2.02.",
         "A later missing-resource error can be consistent with idempotent removal."),
        ("5.3.3",1545,1557,"Test author","PATCH, iPATCH and a GET of the registration itself are examples of possible extensions.",
         "No baseline obligation to support these operations follows."),
        ("6.1",1685,1695,"Resource lookup","Fully resolve relative targets and anchors. Preserve full URIs and the absence of an anchor.",
         "Consider the configured proxy allowance separately."),
        ("6.2",1719,1729,"Lookup filter","Check trailing wildcard, multi-value relation types and matches inherited through resources or their endpoint.",
         "Verify both lookup directions and specific negative controls."),
        ("6.2",1787,1790,"Lookup client","Supply count with page and number pages from zero.",
         "Do not prescribe a specific error response to an invalid query without another basis."),
        ("6.2",1805,1812,"Lookup server","A successful lookup with no matching links can return CoAP 2.05 and an empty link-format body.",
         "A missing response is a distinct outcome."),
        ("6.4",1916,1922,"Endpoint lookup","Include endpoint name, applicable sector, base and core.rd-ep. Omit lifetime.",
         "Retain additional endpoint attributes according to their specifications."),
        ("7.5",2084,2100,"Policy owner","Select the example First Come First Remembered policy explicitly for these checks.",
         "Claims under this policy are limited to the active registration."),
        ("7.5",2105,2127,"Directory","Retain recognized names and authorities, otherwise the proven public key, otherwise a reference to the security session.",
         "Determine which policy branch applies before interpreting a later operation."),
        ("C",3262,3267,"Link codec","Use URI or path-absolute syntax for each target and anchor in Limited Link Format.",
         "A relative reference without a leading slash and a network-path reference are distinct from path-absolute.")
    ]
    return [dict(section="9176/"+s,first=a,last=b,role=role,expectation=rule,boundary=scope)
            for s,a,b,role,rule,scope in items]
