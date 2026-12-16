"""Caching, intermediary roles, methods and responses from the original RFC 7252."""


def populate(add):
    def mark(section,at,role,rule,scope):
        add("7252/5."+section,at,role,rule,scope)
    cache="Inspect a stored entry and its reuse decision. An origin response gives no cache credit."
    mark("6","2305","Endpoint","Caching responses is optional.",cache)
    mark("6","2322","Cache","Do not store a success response whose code the endpoint does not recognize.",cache)
    add("7252/5.6","2324","Cache","Before reuse match the method, applicable request options including URI, "
        "and the request payload. Require a fresh or successfully validated stored response.",
        "EID 4948 adds the payload. NoCacheKey and recognized options with fully interpreted cache behavior "
        "have matching exceptions. Compare otherwise equal requests with different bodies, including cached errors.",
        correction="4948")
    mark("6.1","2374","Origin","Set Max-Age explicitly to zero to prevent caching.",
         "Omission gives the default of 60 seconds for cacheable responses. Separate freshness from storage.")
    mark("6.2","2390","Revalidating client","Prefer one ETag for each applicable stored GET response.",
         "CORE_21 covers a tagged resource. Vary the set of available stored responses separately.")
    mark("6.2","2398","Revalidating client","Prefer the returned response if its code is not 2.03.",
         "None of the nominated entries was validated. "+cache)
    mark("6.2","2399","Cache","The new response may replace the old entry when validation does not select it.",
         "Apply response cacheability first. "+cache)
    hop="Verify each leg separately. An origin exchange does not exercise a proxy."
    mark("7","2450","Client using a proxy","Prefer DTLS to the proxy for a secure destination URI unless the "
         "client-to-proxy leg has equivalent lower-layer protection.",hop)
    unsafe=("EID 9245 is reported. Do not promote the proposed example to verified wording. Separate the "
            "critical bit used by endpoints from the unsafe bit governing forwarding. "+hop)
    mark("7.1","2495","Proxy","Return 5.02 when the destination response cannot be processed.",unsafe)
    mark("7.1","2499","Caching proxy","Limit explicit or implicit Max-Age to the remaining original freshness.",
         "Account for time already spent in cache. The sample subtraction is one implementation.")
    mark("7.1","2512","Proxy","Process every option in a proxy request.",hop)
    mark("7.1","2514","Proxy","Return 4.02 for an unrecognized Unsafe request option.",unsafe)
    mark("7.1","2515","CoAP-to-CoAP proxy","Relay unrecognized Safe-to-Forward request options to the origin.",unsafe)
    mark("7.1","2528","CoAP-to-CoAP proxy","Return 5.02 for an unrecognized Unsafe response option.",unsafe)
    mark("7.1","2529","CoAP-to-CoAP proxy","Relay unrecognized Safe-to-Forward response options.",unsafe)
    mark("7.2","2548","Forward proxy recipient","When unable or unwilling to proxy the requested URI, return 5.05.",
         "Distinguish local authority handling and the two request URI forms.")
    mark("7.2","2551","Forward proxy","Handle a recognized self authority as a local request.",
         "Include host and port aliases as well as the primary name.")
    mark("7.2","2555","Forward proxy","Unless forwarding to another proxy, translate using the destination URI scheme.",
         "For CoAP, resolve authority and port, split the URI into the relevant options and consume Proxy-Uri or Proxy-Scheme.")
    mark("8","2598","Server","Return piggybacked 4.05 for an unknown or unsupported method.",
         "Use a CON to assess piggybacking. A NON cannot be acknowledged. Distinguish unsupported method from unknown resource.")
    post="Check the application effect first. CORE_04 and CORE_08 cover ordinary POST transactions."
    mark("8.2","2623","POST server","Prefer 2.01 after creating a resource.",post)
    mark("8.2","2623.2","POST server","Prefer to specify the new URI with Location-Path or Location-Query options.",
         "CORE_18 and CORE_19 cover multiple components. Check URI resolution and actual creation separately.")
    mark("8.2","2627","POST server","Prefer 2.04 for successful noncreating POSTs, subject to the deletion case.",post)
    mark("8.2","2629","POST server","Prefer 2.02 for a successful POST deleting the target.",
         "CORE_04 and CORE_08 allow creation or change only. Test deletion by POST separately.")
    put="CORE_03 and CORE_07 exercise PUT. Inspect the initial state and the resulting representation."
    mark("8.3","2647","PUT server","Prefer to treat the supplied representation as a modification of an existing target.",put)
    mark("8.3","2648","PUT server","Prefer 2.04 on successful modification.",put)
    mark("8.3","2649","PUT server","Creation at an absent target is optional and yields 2.01.",put)
    mark("8.3","2651","PUT server","Prefer an appropriate error when creation or modification fails.",put)
    mark("8.4","2662","DELETE server","Prefer 2.02 for successful deletion or a previously absent target.",
         "CORE_02 and CORE_06 exercise DELETE. Distinguish a repeat after deletion from a retransmission.")
    for tail,line,code,action in [("1","2698","2.01","created"),("2","2711","2.02","deleted"),("4","2737","2.04","changed")]:
        mark("9.1."+tail,line,"Cache",f"On {code} mark stored responses for the {action} resource stale.",
             "Resolve the created URI from Location or the request for 2.01. "+cache)
    valid="CORE_21 exercises validation. Match the tag to a stored representation before reuse."
    mark("9.1.3","2719","2.03 sender","Include an ETag in a Valid response.",valid)
    mark("9.1.3","2719.2","2.03 sender","Omit the payload from a Valid response.",valid)
    mark("9.1.3","2722","ETag-aware cache","Refresh stored Max-Age from the explicit or default value on 2.03.",valid)
    mark("9.1.3","2727","ETag-aware cache","For each Safe-to-Forward type in the 2.03 response replace the "
         "entire stored set of that type with the returned set.","Unsafe options may have their own rules. "+cache)
    for tail,line,code in [("2","2769","4.xx"),("3","2844","5.xx")]:
        mark("9."+tail,line,"Server",f"Prefer a diagnostic payload on {code} under the conditions of section 5.5.2.",
             "Check whether diagnostics are appropriate and whether a representation is already supplied.")
    mark("9.2.2","2783","Client","After 4.01 avoid retry until the authentication state improves.",
         "Requires a retry decision and authentication context.")
    mark("9.2.3","2790","Client","After 4.02 avoid repeating the request unchanged.",
         "Distinguish a new request from retransmission before the error arrived.")
    mark("9.2.9","2829","Server","Prefer a Size1 limit on 4.13 if the server can provide its acceptable maximum.",
         "Distinguish entity limits and per-block limits. Test the advertised boundary independently.")
    mark("10.1","2991","Uri-Path sender","Omit dot and double-dot segments after resolving the URI.",
         "Test decoded path components separately from Location options and from literal encoded URI text.")
    mark("10.2","3009","Forward proxy","May forward to another proxy or directly to the destination.",hop)
    mark("10.2","3011","Proxy","Recognize every local name, including aliases, local forms and numeric IPs.",
         "Test local authority handling and prevention of forwarding loops without using an external proxy.")
    mark("10.2","3016","Proxy-Uri recipient","When unable or unwilling to act as a forward proxy for this request, return 5.05.",
         "Distinguish a refusal to proxy from a cache hit, a local authority under §5.7.2 or a gateway timeout.")
    mark("10.2","3019","Proxy-Uri recipient","Give Proxy-Uri priority over the four split URI options.",hop)
    mark("10.2","3020","Proxy-Uri sender","Do not include Uri-Host, Uri-Port, Uri-Path or Uri-Query with Proxy-Uri.",
         "Proxy-Scheme is an alternative request form. Inspect the actual sender options.")
    mark("10.4","3062","Server","When the accepted format is unavailable, return 4.06 unless another error takes precedence.",
         "CORE_20 requests supported text and XML only. Check unavailability and competing errors separately.")
    mark("10.5","3077","Server with strict Max-Age tolerances","Prefer updating Max-Age before every retransmission.",
         "Inspect repeated responses over time. A single fresh response is insufficient.")
    mark("10.6","3094","ETag recipient","Treat entity-tags as opaque byte strings.",
         "Vary tags independently of numeric order, length and representation content. CORE_21 is one validation case.")
    mark("10.6.1","3113","Response sender","Send at most one ETag per response.",
         "Omission makes no claim about the tag. A 2.03 must include one.")
    mark("10.6.2","3143","Request sender","May send zero, one or several ETags.",
         "CORE_21 covers validation. Observe cancellation may change the ETag set under RFC 7641 §3.6.")
    cond=("Check resulting resource state and response independently. Without conditionals an outcome other "
          "than success or 4.12 can allow the conditional options to be ignored.")
    mark("10.8","3200","Conditional request recipient","Do not apply the method when its precondition fails.",cond)
    mark("10.8","3201","Conditional request recipient","Return 4.12 for a failed precondition.",cond)
    mark("10.8","3209","Conditional request recipient","May ignore conditions when the unconditional result would "
         "be neither a success nor 4.12.",cond)
    mark("10.8.1","3213","Conditional client","May condition on an existing representation or one of its ETags.",
         "CORE_22 exercises If-Match. The YAML uses CMID4 twice for different PUTs. Require a fresh MID "
         "on the same endpoints within EXCHANGE_LIFETIME (§4.4). Check empty and multiple alternatives separately.")
    mark("10.8.2","3234","Conditional client","May condition on an absent target using an empty If-None-Match.",
         "CORE_23 exercises create-if-absent with PUT. Check repeated creation attempts against the resulting state.")


def context():
    def rule(section, first, last, role, expectation, boundary):
        return dict(section="7252/5."+section, first=first, last=last, role=role,
                    expectation=expectation,boundary=boundary)
    cache = "Check actual storage and reuse. Marking older entries stale is a separate requirement."
    errors = "Under the base rule an error can be cached using Max-Age but cannot be validated."
    scope = "Check the specific response code and any applicable extension before reusing the error."
    return [rule("6.1",2377,2379,"Client cache",
                 "A new response to a matching request invalidates the previous fresh entry.",
                 "Test within freshness lifetime. Keep a nonmatching entry as a control."),
            rule("9.1.1",2701,2701,"Cache","Do not cache 2.01 Created.",cache),
            rule("9.1.2",2711,2712,"Cache","Do not cache 2.02 Deleted.",cache),
            rule("9.1.4",2737,2738,"Cache","Do not cache 2.04 Changed.",cache),
            rule("9.1.5",2759,2761,"Cache","2.05 Content permits caching with freshness by Max-Age "
                 "and validation by ETag when available.","Compare reuse before and after expiry with and without a tag."),
            rule("9.2",2772,2774,"Cache of a client error",errors,scope),
            rule("9.3",2847,2849,"Cache of a server error",errors,scope),
            rule("10.6.2",3127,3130,"Validating server","If an offered ETag identifies the current "
                 "representation, the server can substitute 2.03 for 2.05 and must echo that matching tag.",
                 "Offer several candidates. A correct single-tag CORE_21 result covers only one choice."),
            rule("10.8",3204,3205,"Conditional server",
                 "On a true precondition, process the method normally.",
                 "Compare with the same unconditional method and initial state."),
            rule("10.8.2",3244,3245,"Conditional server",
                 "If-Match combined with If-None-Match can never be satisfied.",
                 "Test existing and absent resources where the method would otherwise succeed. Check for no effect."),
            dict(section="7252/5.6",first=2341,last=2345,role="Cache",
                 expectation="Include the request payload where applicable in the cache key alongside matching options.",
                 boundary="EID 4948 corrects the original definition. Different payloads can produce different errors."),
            dict(section="7252/5.10.8.1",first=3220,last=3230,role="Conditional server",
                 expectation="An empty If-Match matches any current representation. Otherwise use exact ETag equality. "
                 "With alternatives a single match suffices.",
                 boundary="Use a real stored representation. Absence and an empty representation have different semantics."),
            dict(section="7252/5.10.8.2",first=3238,last=3242,role="Conditional server",
                 expectation="The option has no content. An existing target fails the If-None-Match precondition.",
                 boundary="A 4.12 alone cannot establish that no changes occurred.")]
