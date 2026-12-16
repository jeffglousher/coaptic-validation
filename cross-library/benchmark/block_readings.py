"""RFC 7959 review positions in the pinned original. No endpoint credit."""
def populate(add):
    def block(section, locations, role, rule, limits, kind="Scoped interpretation"):
        add("7959/"+section, locations, role, rule, limits, kind=kind)

    block("1", "261", "Dynamic resource server", "A short-lived client-specific cache is optional.",
          "Check a changing representation. The static /large body gives no cache evidence.")
    block("1", "307 307.2 307.3 307.4 307.5 308 308.2 308.3 308.4 308.5 309",
          "Document convention", "This passage defines the force of requirement terms.",
          "It imposes no separate exchange duty.", "Terminology")
    block("2.1", "414", "Block option recipient",
          "Support is optional. Process each understood Block option or reject as required for a critical option.",
          "P-BLOCK1 and P-BLOCK2 are distinct capabilities. Include unsupported-option controls. EID 6083 is held.")
    block("2.1", "416", "Block option producer", "Each Block option can occur at most once in a message.",
          "Check Block1 and Block2 individually. A message can contain one of each.")
    block("2.2", "516", "Block2 requester and responder",
          "The requester clears M. The server ignores the received M bit.",
          "P-BLOCK2, I-BLOCK2 and loss variants inspect the sender. Dedicated paired receiver controls test the other obligation.")
    block("2.2", "525", "UDP producer", "Never encode SZX 7 for a UDP block.",
          "Inspect both Block options in requests and replies. BERT uses a different transport profile.")
    block("2.2", "526", "UDP server", "Return 4.00 for SZX 7 in a request with a supported Block option.",
          "The origin control pairs reserved Block2 with a capability check in the same run. Block1 remains separate.")
    block("2.3", "555", "Block body sender", "When M is set on a descriptive block, send exactly the SZX payload size.",
          "Check Block1 request bytes and Block2 response bytes. Do not extend this rule to a final block.")
    block("2.3", "558", "Block2 client", "Use the smaller negotiated SZX on the next request after a reduction.",
          "A fixed-size transfer without negotiation cannot exercise this change.")
    block("2.3", "578", "Block2 client", "Clear the control M bit in a request.",
          "Same sender rule as §2.2 and §2.4. Count the wire observation once.")
    block("2.3", "601", "Atomic Block1 server",
          "Omit Block2 if Block1 M in the response signals continued atomic collection.",
          "Check intermediate replies separately from the reply to the final block.")
    block("2.3", "630", "Block1 client", "Prefer the indicated block size or smaller for subsequent uploads.",
          "Check server-directed reduction and rescaling under §2.5 and §3.2.")
    block("2.3", "640", "Blockwise body sender", "Content-Format must describe the whole body.",
          "Match each block against the selected representation. A response mismatch leaves client handling open.")
    block("2.3", "645", "Block1 server", "Never combine request blocks with conflicting Content-Format values.",
          "Require a changed-format upload and a separate observation of effects. A specific error code is not mandated here.")
    block("2.4", "656", "Block2 client", "Clear M when requesting a block.",
          "Same sender rule as §2.2 and §2.3. P-BLOCK2 and I-BLOCK2 include multi-block requests.")
    block("2.4", "657", "Block2 server", "Ignore M in the Block2 request.",
          "P-BLOCK2-RECEIVER-M pairs a valid sequence with one changed request. Keep the sender grade separate.")
    block("2.4", "660", "Block2 client", "An initial NUM 0, M clear request can propose a block size.",
          "Compare with a first request omitting Block2. Late negotiation needs a separate sequence.")
    block("2.4", "662", "Block2 server", "Use the proposed size or a smaller one.",
          "The origin block-control offers 64 bytes. A legal reduction is not a protocol failure.")
    block("2.4", "664 684", "Block2 client", "Request subsequent blocks at the first negotiated response size.",
          "Inspect NUM, SZX and offsets after a reduction and after a first request without Block2.")
    block("2.4", "687", "Block2 server", "Support a stable response block size for the negotiated sequence.",
          "Allow a final block with M clear and the specified exception for a first request without Block2.")
    block("2.4", "695 698", "Dynamic Block2 server", "Prefer an ETag in each response to distinguish versions.",
          "Static vectors cannot demonstrate consistency. RFC 9175 §3.8 sets stronger conditions for its protected profile.")
    block("2.4", "700", "Reassembling Block2 client", "Compare available ETags during reassembly.",
          "Do not combine mismatched versions. Require an observed ETag change during retrieval.")
    block("2.4", "704", "Dynamic Block2 server", "A temporary per-client version cache is permitted.",
          "No required cache allocation or retention period follows from this permission.")
    block("2.4", "712", "Block2 client", "Prefer prompt retrieval when all blocks are needed.",
          "A timing threshold requires a separately justified workload and link profile.")
    block("2.5", "745", "Block1 client", "Prefer subsequent block sizes at or below the server preference.",
          "See §2.3 on negotiation and §3.2 on NUM rescaling.")
    block("2.5", "770", "Atomic Block1 server", "Return 4.08 if earlier blocks are unavailable at final assembly.",
          "Check no commit. Distinguish a resource refusal with 4.13 under §2.9.3.")
    block("2.5", "770.2", "Block1 server", "An out-of-order Block1 request may receive 4.08 even before the final block.",
          "Do not require out-of-order buffering. Preserve the separate mandatory final-block rule.")
    block("2.5", "773", "Block1 client", "Without special handling, prefer starting at zero and sending blocks in order.",
          "Distinguish deliberate out-of-order tests and an honest sender sequence.")
    block("2.5", "778", "Block1 client", "Prefer prompt transfer to reduce the chance of server timeouts.",
          "Exercise idle expiry and recovery separately. The text gives no numeric deadline.")
    block("2.6", "837", "Observe server supporting Block2",
          "Prefer the requested maximum block size across subsequent notifications and replies.",
          "Applies until entry update or removal. Check block zero in the notification and later blocks in follow-up GETs.")
    block("2.6", "861", "Observe server supporting Block2", "Prefer ETags on every response for changing representations.",
          "Use a changing representation. See RFC 9175 §3.8 for stronger protection requirements.")
    block("2.6", "862", "Reassembling Observe client", "Compare the ETags when assembling notification blocks.",
          "Change the version mid-retrieval. Verify that the client does not deliver a mixed representation.")
    block("2.6", "865", "Observe client", "Prefer prompt retrieval of remaining notification blocks if all are wanted.",
          "Distinguish cancellation, superseding updates and waiting for a lost response.")
    block("2.7", "883", "Block1 and Block2 client",
          "Fetch the response to a Block1 transfer in sequential Block2 order.",
          "Require an upload that yields a multi-block response. Independent GET and upload trials do not combine.")
    block("2.8", "904", "Multicast requester", "Prefer the indicated block size for subsequent unicast requests.",
          "Require actual multicast and per-responder follow-up. IPv4 unicast loopback alone gives no credit.")
    block("2.9.3", "947", "Server returning 4.13",
          "Prefer a Size1 indication of the largest acceptable entity when this information is available.",
          "Test a known configured limit and the separate unavailability condition.")
    block("2.10", "993", "Block1 requester", "Omit If-None-Match after block zero.",
          "Inspect all later requests for a conditional upload. A normal PUT cannot test this transition.")
    block("3.2", "1313", "Block1 client", "Prefer continuing at the reduced size indicated by the server.",
          "Example reiterates §2.5. EID 7523 clarifies example labels. SZX encodes an exponent.")
    block("3.2", "1314", "Block1 client", "When reducing block size, rescale NUM to the same byte offset.",
          "Verify the next offset and the complete observed entity after a negotiated change.")
    block("4", "1635", "Size2 requester", "Send zero when requesting a size estimate with Size2.",
          "Do not apply this to a Size1 indication in a Block1 request.")
    block("4", "1656", "Size2 requester", "Be prepared for the server to ignore the request for an estimate.",
          "Complete retrieval without Size2 and independently verify the exact body.")
    block("4", "1658", "Size option producer", "Each Size option occurs at most once per message.",
          "Inspect Size1 and Size2 separately. A missing elective value is distinct from repetition.")
    block("7", "1806", "Representation inspection system", "The recommendation concerns systems inspecting reassembled bodies.",
          "This role is distinct from an origin or client. Record applicability separately.", "Contextual recommendation")
    block("7", "1818 1819", "Protected resource server",
          "Apply the same access checks to every block. Prevent unprotected exchanges from influencing protected state.",
          "Require authenticated context and independent evidence of isolation. Unprotected transfers give no credit.")
    block("7.1", "1858", "Stateful server", "Limit resource exhaustion from state created by untrusted senders.",
          "Exercise bounded admission, explicit refusal and recovery. A normal upload cannot demonstrate exhaustion behavior.")
    block("7.1", "1873", "Stateful server", "A server may expire accumulated state.",
          "No fixed timeout is mandated. Verify any declared expiration policy.")
    block("7.1", "1874", "Blockwise client", "Prefer expedient transfers that can finish before server state expires.",
          "Measure completion and the recovery path at the declared state lifetime.")
    block("Acknowledgements", "1993 1994", "Editorial", "These terms describe editing of the document.",
          "No endpoint duty is expressed here.", "Editorial")


# Requirements expressed without an upper-case search term. A range can
# include surrounding prose to identify an exception or the relevant actor.
def context():
    entries = [
        ("2.2", 529, 539, "Block option reader",
         "An absent block option implies a single block with no specified size. Explicit zero selects 16 bytes.",
         "Separate a complete short body without Block2 from positive evidence of negotiated SZX."),
        ("2.5", 762, 767, "Atomic Block1 server",
         "Apply the update at the final block. A successful intermediate block returns 2.31.",
         "Check the effect counter before the final block and after completion."),
        ("2.5", 795, 801, "Atomic Block1 server",
         "A temporary storage shortage allows 4.13 at any stage.",
         "Keep this refusal distinct from 4.08 for missing prior blocks at final assembly."),
        ("2.6", 847, 849, "Observe server",
         "The registered size preference lasts until observer removal or entry update.",
         "Test removal, renewal and changed preferences."),
        ("2.6", 851, 855, "Observe sender and recipient",
         "A 2.05 notification sends block zero. The client fetches later blocks by GET with positive Block2 NUM.",
         "Check notification and follow-up traffic separately."),
        ("2.7", 875, 880, "Combined Block1 and Block2 transfer",
         "Return response block zero on the final upload exchange. Fetch later blocks using Block2 without Block1.",
         "Check request options, sequence, exact response and declared effects. Require a single commit only for an atomic upload."),
        ("2.9.1", 918, 922, "Block1 server",
         "A 2.31 response indicates continued collection and carries no payload.",
         "Check all intermediate replies independently of the final status."),
        ("2.9.3", 959, 967, "Server returning 4.13",
         "Distinguish unavailable storage, a hint to start Block1 and a hint to use a smaller block.",
         "Require the triggering request and inspect response options before assigning a cause."),
        ("3.4", 1527, 1533, "Observe client requesting later blocks",
         "Use a different token from the active Observe relationship when fetching additional blocks.",
         "A changed selector with the live token is a stress probe. Neither rejection nor a reply proves compliant continuation."),
        ("4", 1637, 1639, "Block2 sender",
         "A response with Block2 can include Size2 as a current estimate of the representation length.",
         "Check signed error after assembly. A changed estimate alone does not establish a transfer failure."),
        ("4", 1687, 1688, "Reassembling endpoint",
         "Use the descriptive M bit for termination even when a size estimate has been exhausted.",
         "Exercise estimates below and above the actual final size.")
    ]
    return [dict(section="7959/"+s, first=a, last=b, role=role, expectation=rule, boundary=limit)
            for s,a,b,role,rule,limit in entries]
