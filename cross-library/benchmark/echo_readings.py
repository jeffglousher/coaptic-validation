"""RFC 9175 Echo. Select the purpose and security boundary before assigning a grade."""


def populate(add):
    add("9175/1.1", "141 141.2 141.3 141.4 141.5 142 142.2 142.3 142.4 142.5 143",
        "Document convention", "BCP 14 applies to the capitalized terms.",
        "No endpoint behavior is specified here.", kind="Terminology")

    def rule(section, positions, actor, expected, boundary):
        add("9175/"+section, positions, actor, expected, boundary)

    rule("2.2.1", "251", "Client or intermediary",
         "Handle the complete Echo value as opaque bytes.",
         "Test binary zeros, non-text and the longest permitted value. Token reflection is a separate behavior.")
    rule("2.2.1", "254", "Server",
         "Support verification of a trusted issuer and the application's freshness condition.",
         "Test both provenance and stale values under a stated policy. Merely receiving the expected bytes is insufficient.")
    rule("2.2.1", "265", "OSCORE endpoint",
         "Echo may be Inner or Outer with independent values.",
         "Inspect both scopes after authenticating the Inner message. Outer data alone cannot prove Inner behavior.")
    rule("2.2.1", "267", "OSCORE server",
         "Generate Echo only as Inner unless testing client reachability alone.",
         "Name the purpose. An Outer challenge cannot establish protected sequence synchronization.")

    def process(lines, actor, expected, boundary):
        rule("2.3", lines, actor, expected, boundary)

    process("278", "Endpoint", "Echo is permitted in requests and responses.",
            "Do not restrict the option to a particular method or to 4.01.")
    process("289", "Server", "Stop a request requiring freshness when Echo and other evidence cannot establish it.",
            "Require an independent effect check before the retry, including on rejected writes.")
    process("290", "Server", "Prefer a 4.01 challenge containing Echo when the freshness check fails.",
            "Separate challenge delivery from evidence that the original operation did not execute.")
    process("291", "Server", "A value can be shared across responses and clients if the policy permits.",
            "Repetition alone is insufficient to show a fault. Check the applicable time or event boundary.")
    process("306", "Client", "Prefer retrying the challenged request with the exact Echo value after 4.01.",
            "Check the selected endpoint, option value and final result. Apply normal MID and token rules to the new request.")
    process("307", "Client", "A different request is permitted in response to a challenge.",
            "Keep the retry preference distinct from a requirement to resend identical application content.")
    process("309", "Client", "After a different response code, prefer carrying its Echo in the next request to that server.",
            "Exercise preemptive success separately. Verify which subsequent request was sent.")
    process("310", "Client", "The client may reuse or discard a received value.",
            "A discard can protect privacy. Do not treat absence alone as an endpoint failure.")
    process("315", "Client", "Return Echo only to the issuing endpoint as seen by the client, possibly a proxy. Include the security association.",
            "In OSCORE return Outer and non-OSCORE response values as Outer. Keep Inner values Inner in the same context.")
    process("323", "Server", "The server may ignore Echo if freshness is unnecessary.",
            "Record which requests require freshness. A routine GET need not exercise the verifier.")
    process("326", "Server", "Use Echo when freshness is required and no other proof suffices.",
            "Check expired and unknown values with an application effect oracle. Preserve other accepted freshness mechanisms.")
    process("328", "Server", "An error is optional if freshness remains unverified. Stop processing the request.",
            "Verify no effect even without an error response. Separate this permission from the 4.01 recommendation.")
    process("329", "Server", "Prefer including a new Echo in that error.",
            "Check the policy and previously issued values. A failed verifier and a missing challenge are distinct findings.")
    process("371", "Event-based server", "Choose distinct event cache values or ensure collisions are negligible.",
            "Require generation-method evidence and event transitions. A small all-distinct sample proves neither bound.")
    process("410", "Freshness peers", "Protect Echo integrity between the intended endpoints for freshness, aliveness or synchronization.",
            "Verify the security boundary and any intermediaries. Unprotected traffic cannot qualify these uses.")
    process("413", "Reachability server", "Prefer authenticating the claimed address in the Echo value.",
            "This recommendation concerns reachability. Keep address verification separate from application freshness.")
    process("414", "Reachability peers", "Unprotected Echo can be used for address reachability.",
            "This permission does not cover other uses of the same value.")
    process("418", "Server", "A successful response can supply a preemptive Echo for a later operation.",
            "Reported erratum 9031 concerns §2.4 wording. This permission follows §2.3 independently.")
    process("425", "CoAP proxy", "A proxy may supply its own Echo on a response it generates or forwards without Echo.",
            "Test a local cache response, a proxy error and forwarding separately.")
    process("427", "CoAP proxy", "Strip a recognized locally issued Echo from a follow-up request.",
            "Prove removal on the onward hop. An origin-issued value has different ownership.")
    process("429", "CoAP proxy", "The proxy may relay the origin's challenge or process it locally.",
            "Follow the value on both hops and record which party actually answered.")
    process("432", "CoAP proxy", "When processing the challenge locally, ensure client request generation follows first observation of that Echo.",
            "A proxy retry alone cannot prove the ordering. Correlate client generation and both proxy legs.")
    process("438", "CoAP-to-HTTP proxy", "Its CoAP server side can request freshness.",
            "Record how the gateway chose to challenge. A direct CoAP client does not qualify a proxy.")
    process("442", "HTTP-to-CoAP proxy", "Answer Echo locally when recent connection establishment establishes HTTP freshness.",
            "Preserve the evidence of freshness for this HTTP request. Mere connection reuse is insufficient.")
    process("444", "HTTP-to-CoAP proxy", "Without established freshness, never repeat an unsafe request.",
            "Trace the upstream operation count and keep safe requests separate.")
    process("444.2", "HTTP-to-CoAP proxy", "Normally return 503 with Retry-After zero and close the persistent connection.",
            "Applies when unable to establish freshness. Check status, header and connection independently.")
    process("447", "HTTP-to-CoAP proxy", "For HTTP early data in this situation prefer 425 instead.",
            "Require proof of early data. A generic 503 test does not exercise this branch.")
    process("448", "HTTP-to-CoAP proxy", "Other means may establish HTTP freshness.",
            "Declare the mechanism and its assurance separately.")

    rule("2.4", "476 479", "Synchronizing server",
         "Only synchronize a property from its authority, including time used for access control.",
         "A responding client need not have authority for that property. Verify authorization independently.")
    rule("2.4", "510 527", "Server or proxy",
         "Prefer mitigating disproportionate response traffic to an unauthenticated peer.",
         "Account for the whole response train. No universal byte threshold follows from the example.")
    rule("2.4", "528", "Proxy", "Prefer Echo to establish reachability of the originating client.",
         "Check the downstream hop. The origin sees the proxy's address.")
    rule("2.4", "530", "Proxy", "A proxy may forward a safe request before the check completes to prepare a cached response.",
         "Record method safety, whether a response is cached and the point of delivery.")
    rule("2.4", "551", "Server or proxy",
         "For amplification mitigation send the Echo challenge piggybacked or as NON, never as a separate response.",
         "Hold Empty ACK followed by NON open. RFC 7252 §5.2.2 treats this as separate despite the NON permission here.")

    def security(lines, expected, boundary):
        rule("5", lines, "Echo issuer", expected, boundary)

    security("1068", "Control the risk of accidental value reuse.",
             "Check generation and restart behavior for the chosen purpose. Predictable values have restricted use.")
    security("1085", "For an intended random unique value prefer 64 bits unpredictable to others.",
             "Length alone does not establish unpredictability. Account for simultaneous outstanding values.")
    security("1087", "Different applications can use different assurance levels.",
             "Identify all uses of each value and enforce the stricter condition when shared.")
    security("1105", "Values without their own randomness or MAC require request integrity protection.",
             "Restrict them to trusted client authority. The format's one-byte minimum does not authorize short random values.")
    security("1109", "Prefer a monotonic clock for timestamps and round-trip durations.",
             "Record the clock source and behavior across discontinuities.")
    security("1113", "A different clock is permitted if its deviations fit the freshness requirement.",
             "Verify the deviation budget and threshold together. No transfer from host time measurements.")
    security("1123", "Uptime with suitable granularity can supply time since reboot.",
             "Record resolution and the distinction between the prior and current epochs.")
    security("1125", "Intermittent timer resets are allowed.", "Test the reset transition separately from normal expiration.")
    security("1125.2", "A random offset can apply to timestamps.", "Offsets alone do not establish authenticity or confidentiality.")
    security("1127", "Reject every value issued before a timer reset.",
             "Verify both a pre-reset rejection and a post-reset positive control.")
    rule("6", "1190", "Echo and Request-Tag generators",
         "Avoid privacy-sensitive content in both options.",
         "Assess what the peer and each intermediary can learn. Inspect the data-generation policy separately.")
    rule("6", "1194", "Echo issuer", "Timestamps may be used with endpoint-to-endpoint encryption.",
         "Check whether the timestamp is visible across any hop, including an OSCORE Outer option.")
    rule("6", "1200", "Server", "Do not use Echo to link requests for purposes beyond freshness and reachability.",
         "Purpose needs an implementation and retention review. Packet reuse alone cannot establish tracking.")
    rule("6", "1208", "Client", "A client may discard every preemptive value.",
         "Record the privacy choice alongside §2.3 next-request behavior.")

    def method(lines, expected, boundary):
        rule("A", lines, "Echo construction", expected, boundary)

    method("1342", "The general recommendation is a list of random values with timestamps.",
           "Record storage limits and the policy for concurrent entries. Other mechanisms remain possible.")
    method("1343", "When Echo is encrypted, the protected timestamp construction is recommended.",
           "Check encryption between the intended peers before applying this recommendation.")
    method("1348", "An issuer may select different mechanisms for different uses.",
           "Classify the implemented method before applying its conditional rules.")
    method("1364", "For the cached list method, delete prior entries when time continuity is lost.",
           "Exercise a clock discontinuity. Rejecting an expired entry alone cannot establish deletion.")
    method("1381", "The protected timestamp method recommends truncated HMAC-SHA-256.",
           "Use a source or configuration check. Size on the wire cannot identify the construction.")
    method("1385", "After loss of time continuity, discard and replace the timestamp authentication key.",
           "Require a fresh random key and evidence of old-state disposal. Never export private material.")
    method("1402", "When this method also verifies reachability, bind the client address.",
           "Distinguish address checks from authentication of the timestamp alone.")


def context():
    rows = [
        ("2.2.1",234,244,"Echo endpoint","Option 252 carries 1–40 opaque bytes, is elective, safe to forward and non-repeatable, and stays outside the cache key.",
         "Check lengths 0, 1, 40 and 41, duplicates and forwarding. Apply the base rules for elective option errors."),
        ("2.2.1",269,274,"OSCORE observer","Inner Echo has endpoint protection. Outer visibility depends on other link protection.",
         "An observed Outer value cannot reveal whether a different Inner value was present."),
        ("2.3",281,285,"Application","State the per-request conditions for demanding freshness.",
         "A service without such a requirement may have nothing to challenge."),
        ("2.3",297,303,"Echo peers","Echo indicates access to the value when the client generated the request.",
         "Do not infer a unique prior response or bind application responses by Echo."),
        ("2.3",331,337,"Time-based server","Evaluate the time since issue against the application threshold.",
         "Use a controlled clock and both sides of the boundary."),
        ("2.4",462,465,"Actuation client","Multiple requests may use the same value within its allowed lifetime.",
         "Check age from original issue. A retry does not restart the lifetime."),
        ("2.4",467,473,"Preemptive Echo","The example discusses reducing round trips for successive operations.",
         "EID 9031 is Reported. Keep the published text and use the explicit success-response permission in §2.3."),
        ("2.4",483,487,"Synchronization peers","The synchronized property travels separately from Echo.",
         "Bind the property to the authenticated message and its authority."),
        ("2.4",498,502,"Multicast client","The example follows an individual responder's challenge with a unicast request.",
         "Never infer group-wide authority or transfer a value to other responders."),
        ("2.4",534,548,"Byte accounting","An example derives an initial response budget from particular header and request sizes.",
         "Use actual link and transport conditions. The example is not a universal cap."),
        ("2.4",555,558,"Proxy deployment","Hop-by-hop protection only establishes aliveness at the nearest proxy in this case.",
         "End-to-end claims require an independent trust boundary."),
        ("2.5.1",570,578,"Freshness policy","Time and server events provide different reference points for freshness.",
         "Test elapsed time, event changes and combined conditions separately."),
        ("2.5.2",597,604,"Client authority","An authoritative client can supply the synchronized information without a self-protected Echo value.",
         "The message itself still needs protection."),
        ("2.5.2",609,629,"Issuer authority","When enforcing a server or network condition, protect the value itself against client forgery.",
         "Message protection alone does not prevent client forgery. Document any delegated authority and trust in client input handling."),
        ("2.5.2",638,641,"Combined uses","Apply the strongest applicable protection when sharing Echo across purposes.",
         "Reachability alone cannot justify weaker protection for state recovery."),
        ("2.5.3",648,657,"Reachability","Address reachability can be checked outside a security protocol.",
         "Separate client address, authorization and liveness."),
        ("2.6",661,665,"Server","The update adds server guidance to RFC 7252 §11.3.",
         "It does not add an unconditional client retry requirement."),
        ("5",1072,1080,"Random-value issuer","Account for fresh seeds or retained generator state across restart.",
         "Inspect evidence of generation and continuity without retaining private state."),
        ("5",1091,1097,"Proxy deployment","Security claims with hop-by-hop termination rely on trustworthy intermediaries.",
         "A direct two-endpoint control cannot qualify the chain."),
        ("5",1099,1107,"Short values","Values shorter than four bytes are limited to the client-authority construction.",
         "Distinguish format acceptance from a suitable issuer policy."),
        ("A",1359,1365,"Cached values","The security estimate for a list depends on the number of active entries.",
         "Include the configured limit in a resource and construction review."),
        ("A",1406,1425,"Persistent counter","Advance the persistent counter on relevant state changes for an authoritative client.",
         "This construction cannot by itself establish client aliveness.")
    ]
    return [dict(section="9175/"+s, first=a, last=b, role=role, expectation=rule, boundary=limit)
            for s,a,b,role,rule,limit in rows]
