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
    item("2.2.1","258","CSM sender","If advertised, set the extended-token limit between 8 and 65804 inclusive.",csm)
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
         state+" Check separate CON and NON responses for each request type. An ACK cannot acknowledge a NON.")

    item("4.1","573","Observe intermediary",
         "Aggregate GETs with the same cache key that the observation stream can satisfy.",
         "Cross-check RFC 7641 §3.1 and the complete cache key. No proxy appears in direct endpoint probes.", "Repeated guidance")
    item("4.1","582","Observe intermediary",
         "Forward Observe only while retaining outbound request state and inbound client information.",
         "Test cancellation and multiple clients. A transparent test relay is not a CoAP proxy.")
    item("4.3","598","Intermediary",
         "A destination timeout requires 5.04. Without client information a stateless intermediary cannot implement that timeout.",
         "Compare RFC 7252 §5.7.1. Distinguish a client-side deadline from the proxy timing out.", "Repeated guidance")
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
        ("1",91,118,"Client and server",
         "A client can keep request data locally and use the returned token to find it.",
         "The server copies the opaque value. An echoed token alone cannot reveal how the client stores state."),
        ("1",120,152,"Client or intermediary",
         "Serializing state in tokens trades retained request data against greater message size.",
         "Measure retained state and datagram size independently. Peer state may remain."),
        ("1",154,164,"Profile selection",
         "Using long tokens and avoiding per-request storage are independent choices.",
         "An implementation can serialize state in an ordinary token or use a long token for another purpose."),
        ("1.1",168,173,"Stateless client",
         "The term refers to request storage. Per-peer token generation, retransmission and congestion state can remain.",
         "Assess the actual state boundary. A memory sample alone cannot establish this implementation strategy."),
        ("2",183,185,"Transport profile",
         "The token length field changes for datagrams and reliable transports.",
         "Check the updated transport layout separately. A UDP capture gives no stream result."),
        ("2.1",189,189,"Field scope",
         "The update defines the token length field.",
         "Apply the subsequent encoding table and reserved value rule together."),
        ("2.1",207,209,"Message framing",
         "Use the original definitions for all other fields.",
         "Read the transport-specific illustrations in Appendix A alongside the base specification."),
        ("2.2",224,233,"Client",
         "Use capability signaling where available. UDP discovery uses a trial request.",
         "Distinguish discovery from independently assured support under §3.2 and from a preconfigured test."),
        ("2.2.1",237,249,"CSM peers",
         "The elective, non-repeatable signaling option 6 carries a zero-to-three-byte unsigned request token limit.",
         "Decode only in CSM context. The same number has other meanings in ordinary messages."),
        ("2.2.1",251,256,"CSM state",
         "Start with 8, including when the option is unsupported. Each valid update replaces the previous limit.",
         "Test an increase and a decrease in the same connection. An omitted update is not a reset."),
        ("2.2.1",263,266,"CSM client",
         "A value above eight signals extended encoding. A client can still use ordinary lengths.",
         "Do not mark a short token as a failed length negotiation."),
        ("2.2.1",278,280,"Request sender",
         "The advertised limit applies to requests. Send only token sizes acceptable in the returning response.",
         "Check asymmetric limits in each direction. The responder cannot shorten the token."),
        ("2.2.2",284,296,"UDP recipient without extended encoding",
         "An unsupported length is a format error. A malformed CON calls for Reset. A NON may draw Reset or silence.",
         "Silence cannot establish lack of support. Keep this separate from temporary processing pressure."),
        ("2.2.2",301,303,"UDP discovery client",
         "An Empty Reset echoes the message ID without a token or cause.",
         "Retain the request and peer for correlation. A matching Reset alone cannot identify the offending field."),
        ("2.2.2",308,323,"UDP discovery illustration",
         "The trial request retains state until an answer arrives, including the case of a Reset.",
         "The figure illustrates a negative response. A timeout remains unresolved."),
        ("2.2.2",333,343,"UDP support cache",
         "In the absence of other evidence the text suggests an address lifetime of 1,800 through 86,400 s. "
         "Local lease or router information and remote DNS TTL can inform the lifetime.",
         "Record the actual information source and expiration. These are defaults in prose, not a universal timer requirement."),
        ("2.2.2",354,362,"Extended UDP server",
         "Returning an error requires echoing the full token even if later application processing cannot handle it.",
         "Require the original token and distinguish a correlated error response from a Reset."),
        ("2.2.2",364,370,"UDP discovery client",
         "Trial discovery conveys no explicit maximum token size.",
         "A full echo at one length cannot establish the next length or useful application capacity."),
        ("3",389,406,"Client and server",
         "Recover request state from the response token. The server handles that token opaquely.",
         "An independent serialization and restoration check is needed beyond wire echo."),
        ("3.1",410,415,"Client retaining state in tokens",
         "The state format is local. Assess protection even when the next hop is configured and expected.",
         "Document the trust boundary and state exposed beyond the client."),
        ("3.2",444,447,"Client depending on the extension",
         "Establish support before omitting request state.",
         "Applicable when the state would not fit otherwise. See the reliable alternative at line 503."),
        ("3.2",455,500,"Discovery examples",
         "The two figures contrast retained discovery state with loss of context when only a Reset comes back.",
         "Exercise both recognition and fallback before claiming a stateless client."),
        ("3.3",527,531,"Stateless client receiving piggybacked ACK",
         "On failed integrity or freshness still process the acknowledgement, then discard the response silently.",
         "Check retransmission suppression and application delivery separately."),
        ("3.3",533,536,"Stateless client receiving separate CON",
         "If integrity or freshness fails, reject the separate CON under RFC 7252 §4.2.",
         "Distinguish the response MID from the original request MID and verify the Reset."),
        ("3.3",538,541,"Stateless client receiving NON",
         "If integrity or freshness fails, apply RFC 7252 §4.3 rejection rules for a NON.",
         "Check for absence of application delivery. Do not require a Reset where silence is permitted."),
        ("4",545,551,"Stateful intermediary",
         "Retain the downstream address and token to route a response.",
         "Correlate both sides independently. The upstream token need not match the downstream token."),
        ("4",553,565,"Stateless intermediary",
         "A proxy may instead encode downstream information in the outgoing token and recover it on the return path.",
         "Demonstrate correct client routing and account separately for any information that remains local."),
        ("4.1",576,580,"Observe intermediary",
         "Track subscriber interest and cancellation separately for clients observing the same resource.",
         "Check the remaining subscribers after one client cancels."),
        ("4.4",607,612,"Intermediary chain",
         "Successive hops can add state and increase token lengths.",
         "Measure each leg with its own limit. An unchanged forwarding relay provides no evidence."),
        ("5.1",625,631,"Server with constrained memory",
         "Account for large tokens in the server memory budget.",
         "Verify bounded allocation, documented refusal and recovery in a controlled capacity profile."),
        ("5.2",635,646,"Client or intermediary serializing state",
         "Consider privacy, integrity and replay prevention together.",
         "Check the selected protections for delayed and invalid state separately from transport security."),
        ("5.2",648,660,"State protection policy",
         "Integrity protection is the recommended minimum. Departures need a local justification.",
         "Keep local exceptions distinct from proofs of protocol behavior and from approved suite exclusions."),
        ("5.2",662,666,"Local key ownership",
         "The endpoint that protected the serialized state recovers it locally.",
         "A peer copying the opaque token needs no access to the local state key."),
        ("5.2",668,675,"State protection profile",
         "The text describes AES-CCM with an eight-byte tag and a sequence window, or HMAC-SHA-256 where privacy is unnecessary.",
         "These are local choices. Apply the acceleration recommendation conditionally. No cipher grade from framing."),
        ("5.2",677,694,"Replay window sizing",
         "Size retained history against outstanding requests, accounting for rate and response lifetime.",
         "The 93 s wait and 32-bit window illustrate one workload. Relay budgets may instead follow link or neighbor capacity."),
        ("5.2",696,711,"Client with nonce-based encryption",
         "Maintain per-key nonce uniqueness, including across restarts on constrained hardware.",
         "Review durable sequence management against RFC 8613 Appendix B.1.1. No persistence credit from RAM-only exchanges."),
        ("6.1",717,726,"Signaling registry",
         "The registration is option 6 for code 7.01.",
         "Cross-check Table 1. A registration is not an endpoint result."),
        ("A",801,805,"Transport diagrams",
         "Apply the same updated length field to each illustrated transport.",
         "The diagrams restate §2. Do not count them as additional exchange requirements."),
        ("A.1",809,854,"UDP framing",
         "Place the token length extension after the message ID and before the token.",
         "Check offsets on both sides of each encoding transition and retain any following options."),
        ("A.2",858,899,"TCP and TLS framing",
         "The transport length extension precedes Code. The token length extension follows Code.",
         "Distinguish the two length fields and test the framing independent of UDP."),
        ("A.3",903,940,"WebSocket framing",
         "The first high nibble is zero in the illustration. Code precedes the token length extension.",
         "Check RFC 8323 WebSocket rules. Do not import the TCP extended length field."),
        ("2.1",191,202,"Encoder and decoder",
         "Lengths 0 to 12 are direct. Nibble 13 adds one byte to a base of 13. Nibble 14 adds two big-endian bytes to 269.",
         "Test the transitions at 8/9, 12/13 and 268/269. Wire encoding and endpoint storage are distinct."),
        ("2.1",211,220,"UDP endpoint",
         "The representation permits 65804 bytes. Implementations may support less.",
         "Do not infer datagram fit or path MTU from the representable length."),
        ("2.2.2",325,329,"UDP discovery client",
         "A matching full token in any response to the discovery GET shows support through the selected length.",
         "The CON GET with only If-None-Match is an example. Discovery success is distinct from a useful application reply."),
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
