"""RFC 7967 No-Response and its protected option. Absence of a packet never proves execution."""


def populate(add):
    add("7967/", "35", "Abstract", "The server can suppress a response.",
        "Summary only. Use §§1–2 for the option and its scope.", kind="Summary")
    add("7967/1", "160", "Server", "The server may omit transmission for a class selected by the client.",
        "A returned response to a masked class can be valid. A promised suppression policy is a separate contract.")
    add("7967/1.2", "211 211.2 211.3 211.4 211.5 212 212.2 212.3 212.4 212.5", "Document convention",
        "Interpret the listed terms using RFC 2119.", "No endpoint behavior is specified here.", kind="Terminology")
    add("7967/2", "246", "Intermediary", "Understand option 258 before forwarding it.",
        "An ordinary unicast origin may ignore an unknown elective option. Check an unaware proxy separately.")
    add("7967/2.1", "300", "Server", "Return a response when its class is outside the client's suppression mask.",
        "Verify matched code and content after confirmed delivery. An Empty ACK carries no response code.")
    add("7967/2.1", "307", "Server applying No-Response",
        "Override default suppression to deliver a response in a class the client still wants.",
        "Check the same resource without the option and with explicit zero. For groups also apply RFC 10020 §§3.1.2 and 6.5.")
    add("7967/2.1", "361", "Client", "With mask 26, prefer ending the wait for this request's response.",
        "Message-layer duties, including CON acknowledgement handling, are independent.")
    add("7967/2.2", "405 421", "Application designer",
        "The method table offers suggestions, including an example of deregistration using GET with Observe 1.",
        "The paragraph explicitly disclaims normative force for the table even though one cell uses MAY.",
        kind="Method guidance")
    add("7967/3.1", "477", "Client with no need for replies",
        "Token reuse is permitted here only under the premise that no reply will matter or need matching.",
        "Do not transfer this permission to later requests needing replies. Apply stronger group and protected matching rules.")
    add("7967/3.1", "490", "Client reusing tokens",
        "Ordinarily apply a reuse delay suited to the application.",
        "Include a delayed response from a server that ignores the option, followed by a request needing a response.")
    add("7967/3.1", "493", "Client reusing tokens",
        "Prefer a minimum of NON_LIFETIME plus MAX_SERVER_RESPONSE_DELAY plus MAX_LATENCY.",
        "For group requests apply RFC 10020 §3.1.5, including the strict time boundary.")
    add("7967/3.1", "530", "Client estimating server delay",
        "The estimate must exceed DEFAULT_LEISURE.",
        "Account for the specific server or all eligible group responders, including their Leisure. A lower bound alone is insufficient.")
    add("7967/3.1", "535", "Client without a reliable delay estimate",
        "Prefer a unique token for each stream.", "A short run without observed collisions cannot establish this policy.")
    add("7967/3.2", "550", "Application sending faster NON updates",
        "Know the channel conditions before increasing the update rate.",
        "The suggested three seconds between open-loop updates is guidance. Check the actual congestion profile.")
    add("7967/3.2", "551", "Application sending faster NON updates",
        "Include periodic exchanges with feedback to estimate RTT.",
        "Require actual timing evidence. A local send alone gives no round-trip information.")
    add("7967/3.2", "556", "High-rate application needing server flow control",
        "Interleave requests that omit No-Response.",
        "A CON with the option can still hide a response. Check flow feedback separately from RTT.")
    add("7967/3.2", "567", "Broker example", "A broker can signal overload with 4.29.",
        "Check RFC 8516 for the selected overload profile. This example imposes no universal response code.", kind="Example")
    add("7967/3.3", "577", "Cache", "Cache a cacheable response even when transmission will be suppressed.",
        "Verify a subsequent matching lookup, freshness and expiry at the cache. Origin behavior alone gives no cache credit.")
    add("7967/3.3", "577.2", "Cache", "Transmission may be omitted as allowed by the mask.",
        "Keep storage and delivery distinct. Default cacheability and explicit freshness depend on the response code.")
    proxy = "HTTP-to-CoAP reverse proxy"
    add("7967/3.4", "589", proxy, "Application policy may use an all-classes mask when translating HTTP.",
        "Record the incoming method and translated request. Native CoAP probes do not exercise this role.")
    add("7967/3.4", "593", proxy, "With all classes masked, prefer HTTP 204 when allowed after successful CoAP transmission.",
        "Check the outbound send before the HTTP response. A 204 here cannot prove origin execution.")
    add("7967/3.4", "604", proxy, "When the wait expires without a response, prefer HTTP 204 if allowed for the method.",
        "Test the timeout path separately from translation of a desired response arriving within the wait.")

    def oscore(pos, actor, expected, boundary):
        add("8613/4.1.3.6", pos, actor, expected, boundary)
    oscore("1299", "OSCORE endpoint", "Support for No-Response remains optional.",
           "An OSCORE success does not demonstrate this option.")
    oscore("1302", "OSCORE client", "When using No-Response, include it as an Inner option.",
           "Inspect authenticated plaintext. Observing an Outer field is insufficient.")
    oscore("1302.2", "OSCORE endpoint", "Apply §4.1.1 processing to the Inner value.",
           "Check protected encoding, decoding and the intended response class together.")
    oscore("1304", "OSCORE client", "Normally omit Outer No-Response.",
           "Check the specific allowance for value 26 separately.")
    oscore("1304.2", "OSCORE server", "Ignore Outer No-Response.",
           "Verify that a conflicting Outer value cannot change the effect of the Inner mask.")
    oscore("1305", "OSCORE client", "Outer 26 is permitted when Inner is 26.",
           "This allowance does not require duplication or authorize arbitrary Outer masks.")
    oscore("1307", "OSCORE client", "Be ready to receive and discard intermediary 5.04 responses caused by the timeout.",
           "Separate an intermediary timeout from an authenticated application outcome.")


def context():
    rows = [
        ("7967/2",237,245,"Request sender","Send option 258 at most once, as a zero- or one-byte unsigned integer. The default is zero.",
         "Elective and unsafe to forward. Distinguish absence from explicit zero on a resource with default suppression."),
        ("7967/2",251,267,"UDP endpoints","No-Response acts on responses independently of message type.",
         "Check an Empty ACK for an accepted CON with suppressed response. Never require an ACK to a NON."),
        ("7967/2.1",318,330,"Mask decoder","An empty value requests all classes. Bits with weights 2, 8 and 16 select success, client error and server error for possible suppression.",
         "Test every defined combination, including explicit zero, against each response class."),
        ("7967/2.1",343,358,"Request sender","Combine bits by OR. Mask 26 covers all three classes in RFC 7252.",
         "Use the generated response class even when it differs from what the client expected."),
        ("7967/2.1",362,383,"Client","If a reply still matters, allow the application timeout to elapse. Silence cannot distinguish suppression from loss.",
         "Check application state and recovery separately. An unmasked control proves only its own exchange."),
        ("7967/3.1",480,486,"Client","A late reply to a masked request can match a later request that needs a reply.",
         "Verify token retirement across the change in policy. Include a delayed earlier reply."),
        ("7967/3.4",598,602,"Reverse proxy","Translate an interested response that arrives within the configured wait.",
         "Record the deadline, request mask and actual response class. Distinguish all-class suppression from selective waiting."),
        ("7967/4.1.2.1",738,764,"Example application","A NON POST can update a fixed resource even without a reply.",
         "Require an independent readback. Neither using the example payload nor its exact interval is mandatory."),
        ("10020/6.5",3134,3140,"Group server policy","A resource may require client authentication to relax default suppression.",
         "Record authentication and resource policy before evaluating an override. An unprotected unicast result gives no group credit."),
        ("9177/3",289,291,"Q-Block transfer","No-Response does not apply to Q-Block2 responses.",
         "Evaluate the Q-Block mechanism itself. A Q-Block1 upload combination cannot establish Q-Block2 behavior.")
    ]
    return [dict(section=s,first=a,last=b,role=role,expectation=rule,boundary=limit)
            for s,a,b,role,rule,limit in rows]
