"""RFC 8974 markers beyond the existing trial-and-error readings."""


def populate(add):
    def item(section,at,role,rule,limit,kind="Scoped interpretation"):
        add("8974/"+section,at,role,rule,limit,kind=kind)

    item("1.1","175 175.2 175.3 175.4 175.5 176 176.2 176.3 176.4 176.5 177",
         "Document convention","BCP 14 terms have the stated meaning in uppercase.",
         "No separate endpoint grade.","Terminology")
    item("2.1","204","Sender","Never transmit token-length nibble 15.",
         "Check request and response separately. An intentionally invalid test stimulus is a control.")
    item("2.1","204.2","Recipient","Treat length nibble 15 as a message-format error.",
         "Over UDP a malformed CON calls for Reset. Do not equate silence to demonstrated rejection.")

    csm="Capability and settings messages on reliable transports only. Never apply this test to ordinary UDP."
    item("2.2.1","258","CSM sender","Advertise an extended-token limit between 8 and 65804 inclusive.",csm)
    item("2.2.1","259","CSM receiver","Ignore a received limit below 8.",csm)
    item("2.2.1","261","CSM receiver","Clamp a received limit above 65804 to 65804.",csm)
    item("2.2.1","269","Server using CSM","Treat requests exceeding the advertised length as format errors.",csm)
    item("2.2.1","274","Server using CSM","Do not signal format error for a token within the advertised limit under pressure.",csm)
    item("2.2.1","275","Server using CSM","Prefer 5.03 for temporary inability to handle an in-range token.",csm)

    state="Requires client state serialized in the token. Stateful UDP GET probes do not establish it."
    for line,rule in [
        ("417","Prefer integrity protection for serialized request state."),
        ("422","Prefer replay protection even with integrity protection."),
        ("425","Integrity protection is required when providing replay protection."),
        ("429","For time-sensitive state, prefer including freshness information and discarding stale responses."),
        ("434","Prefer encrypting serialized state carrying private information otherwise unavailable to an attacker."),
        ("438","Prefer preventing accidental acceptance across changes of serialized-state format.")
    ]:
        item("3.1",line,"Stateless client",rule,state)
    item("3.2","449","Client depending on extension support to avoid request state",
         "Retain request state while discovering support.",
         "Examine fallback with no token in the Reset and consider the reliable alternative below.")
    item("3.2","503","Client with reliable alternative discovery",
         "Explicit support discovery can be omitted where support is reliably established another way.",
         "Require the source of that assurance. Preconfigured stateful tests do not demonstrate a discovery cache.")
    item("3.3","524","Stateless UDP client",
         "Process valid responses normally. For a failed integrity or freshness check retain ACK processing "
         "for a piggybacked response and discard its response part. Reject invalid separate CON and NON by type.",
         state+" Check all three response forms independently.")

    item("4.1","573","Observe intermediary",
         "Combine requests for the same target resource.",
         "Cross-check RFC 7641 §3.1 and the complete cache key. No proxy appears in direct endpoint probes.")
    item("4.1","582","Observe intermediary",
         "Forward Observe only while retaining outbound request state and inbound client information.",
         "Test cancellation and multiple clients. A transparent test relay is not a CoAP proxy.")
    item("4.3","598","Intermediary",
         "A destination timeout requires 5.04. Without client information a stateless intermediary cannot implement that timeout.",
         "Compare RFC 7252 §5.7.1. Distinguish a client-side deadline from the proxy timing out.")
    item("4.4","614","Intermediary",
         "Prefer a size limit on the client information carried in the outgoing token.",
         "Require each hop's limits and retained state. Do not infer forwarded token lengths from the first hop.")
    item("5.2","673","Stateless client or intermediary",
         "When encrypting, prefer a sender-accelerated alternative of comparable or greater strength when available.",
         "The recommendation is conditional on the available implementation. Raw token length establishes no protection.")

    add("7641/3.1","526","Observe client","Aggregate observation and ordinary GET requests satisfiable from the same target's update stream.",
        "Include cache-key options such as Accept. OBS_10 checks the server after a distinct-token GET. That does not establish client aggregation.")
    add("7641/3.1","526.2","Observe client","Do not register more than once for that target resource.",
        "Check the target identity and scope of the registration. Distinct clients can have independent registrations.")
    add("7252/5.7.1","2492","Proxy","Return 5.04 when a request to the destination times out.",
        "Observe the proxy timeout. A test driver stopping before the proxy deadline is insufficient.")


def context():
    entries=[
        ("2.1",191,202,"Encoder and decoder",
         "Lengths 0 to 12 are direct. Nibble 13 adds one byte to a base of 13. Nibble 14 adds two big-endian bytes to 269.",
         "Test the transitions at 8/9, 12/13 and 268/269. Wire encoding and endpoint storage are distinct."),
        ("2.1",211,220,"UDP endpoint",
         "The representation permits 65804 bytes. Implementations may support less.",
         "Do not infer datagram fit or path MTU from the representable length."),
        ("2.2.2",325,329,"UDP discovery client",
         "A matching full token in any response to the discovery GET shows support through the selected length.",
         "Use a CON GET with only If-None-Match. Discovery success is distinct from a useful application reply."),
        ("2.3",374,385,"Intermediary",
         "Return the token on the incoming hop. Discover support independently on each extended-token hop.",
         "An intermediary can use another token upstream. A datagram relay is not a proxy test."),
        ("3.3",510,520,"Stateless UDP client",
         "Maintain congestion state per peer. Confirmable messages also require message-exchange state.",
         "Distinguish state for retransmission and NSTART from per-request application state."),
        ("4.2",589,594,"Forwarding intermediary",
         "Keep distinct blockwise operations for the same target separate when forwarding.",
         "Use different downstream clients and verify assembly at the origin. Related to RFC 9175 §3.5.3.")
    ]
    return [dict(section="8974/"+s,first=a,last=b,role=r,expectation=e,boundary=l) for s,a,b,r,e,l in entries]
