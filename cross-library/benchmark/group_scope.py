"""Additional group rules and historical context. Membership and endpoint tests are separate."""


def terminology(add,doc,section,first):
    words=" ".join(f"{first+j}.{i}" for j,count in enumerate((5,5,1)) for i in range(1,count+1))
    add(doc+"/"+section,words,"Terminology","Read the normative terms in their surrounding statements.",
        "A vocabulary listing adds no endpoint requirement.",kind="Terminology")


def historical(add):
    terminology(add,"7390","1.3",198)
    def old(section,positions,role,meaning):
        add("7390/"+section,positions,role,meaning,
            "RFC 10020 obsoletes this experimental specification. Retain only for explicitly historical profiles.",
            kind="Superseded specification")

    old("2.2","325 330","Discovery server",
        "Prefer default discovery group membership, including link and site scope for IPv6. Other IPv6 scopes are optional.")
    old("2.3","404 418","UDP group",
        "Use one port throughout the group, selected by configuration, service discovery or the default 5683.")
    old("2.3","421 461","Application group",
        "Use a common path. Prefer configuration, group-wide discovery or a URI previously obtained from a trusted server.")
    old("2.3","434 436","Resource discovery",
        "When learning paths from one member, establish their availability and provision them across the group.")
    old("2.5","524 534","Token owner",
        "Wait strictly longer than NON_LIFETIME plus MAX_LATENCY plus maximum server delay. The default text also requires over 250 seconds plus that delay.")
    old("2.6.2","595","Configuration interface",
        "The group membership API is optional and uses unicast CoAP.")
    old("2.6.2.1","626","Configuration endpoint",
        "If implementing the interface, support application/coap-group+json.")
    old("2.6.2.1","658 660 681","Group membership",
        "The n and a fields carry host name and multicast address respectively, each with optional port. Supply a resolvable name when no address is available.")
    old("2.6.2.1","693","Membership changes","Synchronize network subscriptions after configuration changes.")
    old("2.6.2.2","705 706","Membership identifier",
        "Assign a locally unique, case-insensitive index with at most two alphanumeric ASCII characters.")
    old("2.6.2.2","735","Registration","Apply the corresponding subscription changes when adding a membership.")
    old("2.6.2.6","826","Collection writer","Replace the collection only within the client's responsibility for memberships changed or removed.")
    old("2.6.2.6","863 867","Collection server",
        "Reconcile joins and departures after replacement. Preserve uniqueness when allocating later indices.")
    old("2.6.2.7","904","Membership server","Reconcile subscriptions after replacing one membership.")
    old("2.9","1144","Proxy","Prefer a 5.01 refusal for multicast requests unless the proxy exception applies.")
    old("2.9","1149 1156","Proxy configuration",
        "The exception requires explicit permission for a client known to accept multiple responses.")
    old("2.9","1152","Forwarding mode",
        "Prefer individual unicast replies. The stated exception anticipates a standardized aggregation format.")


def populate(add):
    historical(add)
    terminology(add,"10020","1.2",272)
    def rule(section,positions,role,meaning,scope,kind="Scoped interpretation"):
        add("10020/"+section,positions,role,meaning,scope,kind=kind)

    rule("2.1.4","528","Application authorization",
         "Avoid deciding access from security-group membership alone.",
         "Check application authorization separately when groups use different algorithms.")
    rule("2.2.1.2","750","Naming",
         "Prefer a URI path for an explicitly encoded application group name.",
         "Other components are possible. Short names help on constrained networks.")
    rule("2.2.1.3","876","Group discovery",
         "Do not advertise a fictitious security group named NoSec, in any case, to signal unprotected operation.",
         "Distinguish the prohibition on this signaling method from the naming advice alone.")
    rule("2.2.4","1189","Protected membership",
         "Apply Group OSCORE maintenance alongside CoAP group changes.",
         "Include client-only members and distinguish addition from removal under §5.2.")
    rule("3.4","1601","Port selection",
         "Avoid sharing one multicast address among groups distinguished only by UDP port.",
         "Distinguish the stated limited-subscription exception from ordinary configuration.")
    rule("3.5","1632","Multicast proxy",
         "Apply §3.6 congestion rules when a proxy originates multicast UDP traffic.",
         "A unicast client-to-proxy trace cannot check the outbound group leg.")
    rule("3.5.1","1671","Forward proxy",
         "Prefer explicit enablement for group targets. The default response when disabled is 5.01.",
         "Check the configured group forwarding policy independently of unicast forwarding.")
    rule("3.5.1","1675","Forward proxy",
         "Restrict group forwarding to expressly authorized clients.",
         "Client selection and service enablement require separate evidence.")
    collision="A valid new non-Observe request reuses the same client's token while group collection is still open."
    rule("3.5.2","1738","Reverse proxy","Stop the prior exchange and its ongoing forwarding.",collision)
    rule("3.5.2","1739","Reverse proxy","Do not propagate the new request to group members.",collision)
    rule("3.5.2","1740","Reverse proxy","Return 4.00 to the client.",collision)
    rule("3.5.2","1742","Reverse proxy","Prefer a diagnostic explaining the proxy resource and token reuse constraint.",collision)
    rule("3.8","2146","Block2 server",
         "Prefer a server-initiated Block2 response for large results of group GET or FETCH without Block2.",
         "Except where client support is known to be absent. Check each responder independently.")
    rule("3.8","2172","Q-Block2 server",
         "A multicast request carrying Q-Block2 is ignored under RFC 9177.",
         "Apply the source rule once. A unicast Q-Block trial gives no multicast evidence.","Quoted earlier rule")
    rule("3.9.1","2193","IPv6 server",
         "Prefer All CoAP Nodes membership for scopes 2, 4 and 5.",
         "Establish multicast support and the configured scopes. IPv6 loopback alone tests none.")
    rule("3.9.1","2196","IPv6 server on 6LoWPAN",
         "Also support realm-local scope 3 where applicable.",
         "This recommendation is specific to the low-power network profile.")
    rule("3.9.2","2231","Multicast client on 6LoWPAN",
         "Aim to fit the complete request into one IEEE 802.15.4 frame.",
         "Measure actual available space including link protection and compressed headers.")
    rule("3.10.1","2324","IPv4 member",
         "Prefer IGMPv3 for multicast subscription.",
         "Record any alternative required by the interface technology.")
    exceptional="Limit any exception to specifically justified steps, with the narrow scope and few responders described in §6.3."
    rule("4","2421 2432","Group configuration",
         "Avoid unprotected group traffic whenever possible, including discovery.",exceptional)
    rule("4","2439","Deployment",
         "Do not make unprotected group service accessible through the public Internet.",
         "Use configuration evidence. No external exposure or inference from local traffic.")
    rule("5.1","2531","Group endpoints",
         "Where security is required, use Group OSCORE for every member and client-only participant.",
         "Ordinary OSCORE and transport protection do not demonstrate this profile.")
    rule("5.3","2600","Forward-proxy client",
         "Prefer end-to-end group protection through proxy adaptation.",
         "Separate optional first-leg protection from protection across the entire path.")
    rule("6.1","2652","Group configuration","Reiterates the preference against unprotected operation.",exceptional,"Repeated guidance")
    rule("6.1","2697","Group application","Unprotected mode is prohibited outside the stated exception.",exceptional)
    rule("6.2","2710","Group endpoints","Require Group OSCORE outside the stated exception.",exceptional)
    rule("6.2.1","2724","Group Manager",
         "Follow RFC 10021 §12.2 for revocation and renewal. Preserve forward security.",
         "The application determines its backward-security requirement. An initial join alone is insufficient.")
    rule("6.2.1","2728","Group policy",
         "Consider renewal duration, membership turnover and which members join or leave.",
         "Record the chosen policy. There is no universal time threshold here.")
    rule("6.3","2939","Group server","Prefer limiting group traffic to the associated application resources.",
         "Resource discovery alone does not establish the configured scope.")
    rule("6.3","2942","Group server","Prefer requiring verifiable origin for group requests.",
         "Check the policy in its declared protection context.")
    rule("6.3","2947","Group server","Keep response expansion small for unauthenticated requests.",
         "Check declared response bounds. Block-wise transfer is one choice. No universal ratio is specified.")
    rule("6.3","2953","Group Observe server","Enforce a strict limit on notifications between confirmations of interest.",
         "Require evidence of the configured bound and successive acknowledgements under RFC 7641 §7.")
    rule("6.3","2957","Group Observe server","Interleave CON messages with NON notifications.",
         "A short NON sequence gives no evidence of the long-term limit.")
    rule("6.3","2970","Group deployment","Again discourages unprotected operation.",exceptional,"Repeated guidance")
    rule("6.3","2997","Group deployment","Use Group OSCORE outside narrow exceptions.",exceptional)
    rule("6.3.1","3015","Group server","Prefer a 4.01 response carrying Echo for an unauthenticated client.",
         "Review the address validation profile under RFC 9175. The unicast client fixture tests another role.")
    rule("6.3.1","3031","Group OSCORE server",
         "Prefer Echo when a verified group message has no matching validated source address for its context.",
         "Successful message verification alone cannot confirm the network address.")
    rule("6.3.1","3041","Group OSCORE server","Protect the 4.01 challenge with Echo as an inner option.",
         "The outer message alone cannot establish that the challenge was protected.")
    rule("6.6","3175","IPv6 application","Limit multicast request size to avoid fragmentation on 6LoWPAN.",
         "Use the actual network overhead, including security and headers.")
    rule("6.6","3178","Router or MPL forwarder","Prefer lower priority for fragmented multicast traffic under priority scheduling.",
         "A CoAP endpoint cannot establish this forwarding behavior.")
    rule("6.6","3183","6LoWPAN ingress","Prefer filtering unwanted incoming multicast traffic.",
         "Listener-aware filtering is an example. Require ingress policy evidence.")
    rule("6.6","3189","6LoWPAN ingress","Include size in the multicast admission criteria.",
         "Record the selected limit and behavior. Neither is prescribed numerically here.")
    rule("6.7","3196","Home network","Prefer Wi-Fi security in the described home automation deployment.",
         "Link security and local multicast scope need independent deployment evidence.")


def context():
    rows=[
        ("3.4",1588,1599,"UDP membership","The group has one destination port for all clients and members.",
         "Distinguish the configured service port from the default 5683."),
        ("3.8",2121,2137,"Block2 client","After a multicast request with block zero, use per-server unicast or repeat the common response block size for a group follow-up.",
         "Group follow-up on this path depends on all responding servers selecting the same size."),
        ("3.8",2148,2156,"Block2 client","When the initial request omitted Block2, an additional group strategy permits choosing a size no larger than the smallest received.",
         "Preserve each responder's size. Do not extend this alternative to the explicit block-zero case."),
        ("3.8",2158,2169,"Block1 scope","This document and RFC 7959 leave multicast request-body fragmentation unspecified.",
         "Unicast Block1 does not establish a group transfer standard."),
        ("3.9.1",2189,2196,"Discovery server","Support port 5683 on the IPv6 All CoAP Nodes addresses when offering discovery.",
         "Keep service port support distinct from scope recommendations."),
        ("5.2",2552,2566,"Group Manager","Admit new members and client-only participants to the security group. For backward security, renew existing members first.",
         "Establish the application's backward-security requirement."),
        ("5.2",2568,2590,"Group Manager","Remove departing members and client-only participants. Supply updated group material and removal information to remaining members only.",
         "Require membership and installation evidence. A successful initial exchange cannot establish revocation."),
    ]
    return [dict(section="10020/"+s,first=a,last=b,role=role,expectation=rule,boundary=scope)
            for s,a,b,role,rule,scope in rows]
