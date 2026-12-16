"""RFC 7252 URI, discovery and group rules alongside their RFC 10020 updates."""


def token_reuse_allowed(elapsed_ms,server_delay_ms,*,timers=None):
    """Only the timing gate for two different group requests from one client.

    The pinned default profile is subject to both of RFC 10020 §3.1.5's
    strict bounds. A configured pair gives NON_LIFETIME and MAX_LATENCY
    in milliseconds. Caller must establish delay including Leisure and
    account separately for active requests and secure binding.
    """
    if timers is None:
        timers = (145_000,100_000)
    non,latency = timers
    if any(type(v) is not int or v<0 for v in (elapsed_ms,server_delay_ms,non,latency)) or not non or not latency:
        raise ValueError("expected measured intervals and positive timers in milliseconds")
    minimum = non+latency
    if (non,latency)==(145_000,100_000):
        minimum = max(minimum,250_000)
    return elapsed_ms>minimum+server_delay_ms


def populate(add):
    def base(section,at,role,rule,scope):
        add("7252/"+section,at,role,rule,scope)
    base("6.1","3302","URI producer","Supply a nonempty host for coap and coaps.",
         "EID 4946 was rejected. Test the URI before any default destination is applied.")
    base("6.1","3311","URI recipient","Reject a missing authority or an empty host.",
         "An omitted Uri-Host option on the wire can be valid even though an empty URI host is invalid.")
    base("6.2","3345","Secure UDP endpoint","Use DTLS for coaps over UDP. Its default port is 5684.",
         "EID 4947 was rejected. A port or an OSCORE context alone cannot establish DTLS service.")
    base("6.5","3468","URI composer","Use uppercase hexadecimal digits when percent-encoding UTF-8 bytes.",
         "Exercise option-to-URI reconstruction. Lowercase escapes in input are a different question.")
    base("7.1","3551","Discovery server","Offer default UDP port 5683 when offering resources for resource discovery.",
         "An ephemeral-port LINK_01 or P-DISCOVERY trial checks content only. Check deployment separately.")
    base("7.1","3553","Resource server","Prefer supporting port 5683 for access to other resources.",
         "Record any deployment reason to restrict access. Separate resource discovery from ordinary access.")
    base("7.1","3554","DTLS server","May use the default secure port 5684 for discovery or other resources.",
         "Coaps defaults do not require every server to offer that service.")
    base("7.2","3572","CoRE endpoint","Prefer CoRE Link Format for discovery unless configuration is fully manual.",
         "Servers select discoverable resources. LINK_01 covers access, LINK_02–08 filters and LINK_09 hierarchy.")
    group="Requires actual group delivery and an identified membership, interface and scope. Unicast gives no credit."
    base("8","3619","Endpoint","Be prepared for discovery via other multicast addresses or IPv4 broadcast.",group)
    base("8","3620","Endpoint","May ignore those messages when multicast discovery is unwanted.",group)
    base("8.1","3627","Multicast client","Send multicast requests as NON.",
         "Replies can be CON. Do not infer a request type from a response.")
    base("8.1","3629","Multicast server","Prefer determining whether the request arrived via multicast.",group)
    base("8.1","3634","Aware server","Do not answer a multicast NON with a Reset.",
         "Confirm that the server learned the destination before judging its response.")
    base("8.1","3635","Unaware server","The usual optional Reset for a rejected NON remains possible.",
         "Check the actual destination information made available by the transport.")
    base("8.1","3647","Multicast client","Avoid MIDs still active in unicast exchanges with any possible recipient.",
         "Include a member with an active unicast exchange and a control outside the group.")
    base("8.2","3658","Aware server","May ignore a multicast request.",
         "RFC 10020 §3.1.2 adds suppression guidance. Silence alone cannot prove reception or processing.")
    base("8.2","3670","Responding server","May derive Leisure from response size, group size and target rate.",
         "Measure a distribution with the configured link and group. The 6LoWPAN example is illustrative.")
    base("8.2","3670.2","Responding server","Prefer a random time in the selected Leisure for each unicast reply.",
         "For later responses under the same membership, start the next interval after the previous one finishes.")
    base("8.2","3691","Responding server","May fall back to DEFAULT_LEISURE if calculation inputs are unavailable.",
         "Apply the default for the protection mode. RFC 10020 §3.6.1 updates the Group OSCORE calculation.")
    base("8.2","3703","Group client","Match a group response by token without requiring the original destination as its source.",
         "Check the receiving client port and applicable authentication separately under RFC 10020 §3.1.4.")
    cache="RFC 10020 §3.2 covers GET and FETCH. Keep responses from different origins distinct."
    base("8.2.1","3718","Group client","May update the cache from group replies and combine fresh stored and new results.",
         "The usual new group request has a narrow cache-only exception in RFC 10020 §3.2.1.")
    base("8.2.1","3723","Group cache","May reuse a group GET result for a matching unicast request to that server.",cache)
    base("8.2.1","3728","Group cache","May use a GET to the related unicast URI to revalidate a response.",cache)
    add("7252/8.2.1","3731","Original multicast GET rule","The original text prohibited ETag in a multicast GET.",
        "Superseded by RFC 10020 §3.2.2.1. A group ETag alone is no longer a failure.",kind="Updated rule")

    def update(section,at,role,rule,scope):
        add("10020/3."+section,at,role,rule,scope)
    update("1.1","1226","Group server","May send one or more replies by unicast.",
           "Record each origin and response code. A client can receive mixed outcomes including CON replies.")
    suppression="An application policy may require a response. Compare the same resource and response class."
    update("1.2","1243","Group server","May suppress responses under RFC 7252 §8.2.",suppression)
    update("1.2","1245","Group server","Prefer suppressing errors and responses with nothing useful to report.",suppression)
    update("1.2","1253","No-Response server","Prefer applying No-Response only on resources preselected for it.",
           "Exercise enabled and disabled resource policies with the same request.")
    update("1.2","1258","Group server","Keep default suppression consistent within each resource and response class.",suppression)
    repeat="Distinguish loss of the request from loss of one response. Observe duplicate effects separately."
    update("1.3","1275","Group client","May repeat a group request using either defined approach.",repeat)
    update("1.3","1279","Group client","By default, repeat with a new MID and the same or a new token.",repeat)
    update("1.3","1297","Group client","May explicitly repeat the original group message with the same MID and token.",
           "Specific stack support is needed. A deduplicating server might not send a replacement reply.")
    update("1.4","1333","Group server","May respond from a UDP port different from the request destination port.",group)
    update("1.4","1341","Group exchange","Direct replies to the original client UDP source port.",
           "Match by token there. Keep responses from different servers separate.")
    reuse="Check this per client for different group requests. A first reply does not release the token."
    update("1.5","1362","Group client","Wait strictly longer than NON_LIFETIME plus MAX_LATENCY plus "
           "MAX_SERVER_RESPONSE_DELAY before token reuse.",reuse)
    update("1.5","1374","Group client","With default parameters wait over 250 seconds plus MAX_SERVER_RESPONSE_DELAY.",
           "RFC 7252 Table 3 gives 145 + 100 = 245 seconds. Both bounds apply, so 247 seconds plus the "
           "delay fails. Include the longest Leisure in the server delay.")
    update("1.5","1391","Group client","Follow RFC 9175 token handling when an alternative protection protocol "
           "does not bind responses to requests securely.",reuse)
    update("2","1439","Group member","May cache group replies using RFC 7252 §5.6 and its cache key.",
           "Include EID 4948 and distinguish the origin from an intervening proxy.")
    update("2","1447","GET or FETCH client","May update a cache with group replies. Combine new and fresh stored results.",cache)
    update("2","1452","GET or FETCH client","May reuse a group reply for a matching unicast request by replacing "
           "the group URI host with the server's source address.","Distinguish the origin from a proxy. Check the actual URI.")
    update("2","1459","Group cache","May revalidate by GET or FETCH on the related unicast URI.",cache)
    update("2.1","1490","Group client cache","May omit a new group request only with known complete current membership "
           "and a fresh response for every member.","Test new or unknown members, expiry and missing entries. Proxy freshness is separate.")
    add("10020/3.2.2","1513","Quotation","This quotes the original multicast GET ETag prohibition being replaced.",
        "Use §3.2.2.1 for current behavior.",kind="Quoted earlier rule")
    validation="CORE_21 uses unicast. Check group origin identity, including identical tags from different members."
    update("2.2.1","1522","Group client","May include one or more ETags in group GET or FETCH for validation.",validation)
    update("2.2.1","1537","Group client","Prefer repeating without the duplicate tag on a 2.03 missing that origin's "
           "cache entry. Flag a tag shared across servers against reuse for validation.",
           "The repeat may be a group request or a unicast to that server. Test asymmetric eviction.")
    update("2.2.1","1550","Group server","Process ETags in GET or FETCH as for a unicast request.",validation)
    update("2.2.1","1553","Group server","Prefer response tags highly likely to be unique to this server.",
           "Review construction and test across origins. One unique sample cannot establish probability.")
    update("6","1807","Group endpoints","Control group requests and unicast replies conservatively.",group)
    update("6","1841","Group server","May use DEFAULT_LEISURE when a calculation is unavailable.",
           "Check §3.6.1 and the actual group mode.")
    update("6","1882","Constrained group server","Prefer small representations on group resources.",
           "Use real frame and MTU limits. The five percent example is illustrative.")
    update("6","1892","Discovery server","Prefer hierarchical link descriptions to reduce group discovery payloads.",
           "LINK_09 exercises hierarchy. Verify payload size and group behavior separately.")
    update("6","1897","Group server","May return only the first block of a long GET or FETCH response.",
           "Verify the follow-up URI and origin under §3.8. Unicast Block2 evidence alone is insufficient.")
    update("6","1902","Group discovery client","Prefer supporting blockwise transfers for /.well-known/core.",
           "Combine discovery and Block2 with multiple origins. A single small link set is insufficient.")
    update("6","1905","Group client","Prefer the smallest multicast scope meeting the application need.",group)
    update("6.1","1927","Group server","May use the default if no better predefined or computed Leisure is known.",
           "Use estimated average reply size across the group, including the applicable protection overhead.")

    observer="Requires group Observe evidence across servers. Unicast observations and link filters are separate."
    def obs(at,role,rule,scope=observer):
        update("7",at,role,rule,scope)
    obs("1987","Observe client","May repeat a group GET or FETCH with the original token and Observe value.")
    obs("1992","Observe client","May use the original MID on this group repeat.",
        "Keep the same request. A deduplicating server can suppress a response lost on the return path.")
    obs("2005","Observe client","May follow up by unicast CON to an individual server using the same token and Observe value.")
    obs("2010","Observe client","Use a different MID from the group request for the unicast CON follow-up.")
    obs("2014","Observe client","Prefer accepting notifications that begin long after the initial NON request.",
        "Withhold the first notification in a controlled fixture. Distinguish client cancellation from delay.")
    obs("2030","Observe client","May refresh the group interest by GET or FETCH with the same token and Observe value.",
        "Respect RFC 7641 §3.3.1 and verify no duplicate registration.")
    obs("2040","Observe client","Before repeating, prefer waiting at least the expected round trip plus Leisure.")
    exception="Apply any applicable No-Response override. Record suppression policy per resource."
    obs("2046","Observe server","Prefer responding to a successful Observe GET or FETCH.",exception)
    obs("2049","Observe server","Prefer responding on adding a new observer.",exception)
    obs("2050","Observe server","Avoid suppressing the response on adding that observer.",exception)
    obs("2055","Observe server","Prefer Leisure for initial replies and later notifications.",
        "Use separate non-overlapping periods for the same membership. Retransmitting a CON needs no new period.")
    obs("2072","Observe server","Check client liveness and continued interest throughout the observation.",
        "Occasional CON notifications take precedence over the usual NON preference. Check each observer.")
    obs("2089","Observe client","May cancel all with a group GET or FETCH carrying the observation token and Observe 1.")
    obs("2096","Observe client","May repeat group deregistration on a further notification after a missed cancellation.",
        "Unicast cancellation remains possible. Confirm termination independently for every member.")


def context():
    def row(ref,first,last,role,expectation,boundary):
        return dict(section=ref,first=first,last=last,role=role,expectation=expectation,boundary=boundary)
    uri="Compare URI strings and decoded options in both directions. A successful endpoint response can mask a wrong target."
    return [
        row("7252/5.10.4",3054,3061,"Server","Return the preferred format when available. An absent Accept "
            "expresses no preference.","CORE_20 requests text and XML. The 4.06 branch remains separate."),
        row("7252/6.1",3312,3314,"URI consumer","Use 5683 when the coap port is missing or empty.",
            "Treat omitted and empty ports separately from an explicitly supplied port."),
        row("7252/6.2",3351,3355,"Origin or cache","Separate coap and coaps namespaces even with equal host and port.",uri),
        row("7252/6.3",3374,3382,"URI comparator","Elide default ports, normalize an empty path to slash and "
            "fold case only for scheme and host. Compare equivalent unreserved escapes and normalize IP literals.",uri),
        row("7252/6.4",3398,3413,"URI parser","Resolve an absolute coap or coaps URI. Fail on another scheme or a fragment.",
            "EID 4895 is held for document update. Retain the published rule and test normalization separately."),
        row("7252/6.4",3423,3440,"URI parser","Send Uri-Host for nonmatching host literals and names, lowercasing "
            "before decoding escapes. Send Uri-Port if the resolved port differs from the UDP destination.",uri),
        row("7252/6.4",3442,3456,"URI parser","Omit the root, split other paths into segments and the query into "
            "arguments before decoding escapes.","CORE_13 and CORE_14 cover repeated options. Check encoded delimiters and empty segments separately."),
        row("7252/6.5",3479,3498,"URI composer","For direct UDP use the DTLS state to choose the scheme. Validate "
            "the host, apply destination defaults and include a nondefault port.",uri),
        row("7252/6.5",3500,3517,"URI composer","Escape segments and arguments separately, using slash for an "
            "empty path. Escape ampersands inside query arguments.",uri),
        row("7252/8.2",3707,3711,"Group client","Resolve Location options and embedded links against a base with "
            "the responding address in place of the multicast host.","Exercise relative links from multiple sources."),
        row("10020/3.1.1",1219,1224,"Group client","Be prepared for CON responses to NON multicast requests.",
            "Check NON and CON responses from separate servers."),
        row("10020/3.1.6",1418,1429,"Group client","Deduplication and handling multiple replies depend on "
            "implementation and application context.","Record application delivery separately from packet receipt."),
        row("7252/4.8.2",1664,1675,"Timer profile",
            "Table 3 defaults are 145 seconds for NON_LIFETIME, 100 for MAX_LATENCY and 247 for EXCHANGE_LIFETIME.",
            "Keep the unicast MID lifetime separate from group token reuse under RFC 10020 §3.1.5."),
        row("10020/3.6",1853,1861,"Group client","Apply NSTART per group address and port with default one.",
            "Record active exchanges and the actual configuration."),
        row("10020/3.6",1863,1876,"Group client","When no server in the group responds, keep the average sending "
            "rate within PROBING_RATE, one byte per second by default.","Identify any configured replacement rate."),
        row("10020/3.6.1",1948,1958,"Group OSCORE server","Use a default Leisure of 10 seconds if group mode "
            "is configured and 6.5 seconds for pairwise-only groups. Apply Leisure to each new response "
            "including later notifications. Only retransmissions of that CON skip a new period.",
            "Separate CON response retransmissions from new responses. Ordinary pairwise OSCORE is a different case.")]
