"""RFC 9177 positions, actors, conditions and limits. Never infer bidirectional support from one operation."""


def populate(add):
    def q(section,lines,role,rule,limit,kind="Scoped interpretation"):
        add("9177/"+section,lines,role,rule,limit,kind=kind)

    q("2","165 165.2 165.3 165.4 165.5 166 166.2 166.3 166.4 166.5 167",
      "Document convention","BCP 14 governs the capitalized terms.",
      "The terminology paragraph creates no exchange duty.","Terminology")
    q("3.2","325","Q-Block sender","Apply the additional transmission limits alongside base congestion control.",
      "Record NSTART, pacing, recovery and the service's evidence of receiver capacity. A two-block trace is insufficient.")
    q("4.1","385","Endpoint or proxy","Support both Q-Block options together or neither.",
      "Verify Q-Block1 and Q-Block2 separately in the same build and configuration. An isolated 4.00 cannot decide support.")
    q("4.1","395","Q-Block client","Signal Q-Block2 acceptance with Q-Block2 on GET-like requests. "
      "For PUT-like requests either Q-Block option can signal support.",
      "Compare the first request with the response framing. A successful ordinary Block2 download is a separate profile.")
    q("4.1","412","Option recipient","Process a present Q-Block option or reject the message.",
      "Separate recognition from successful body handling. Check the applicable critical-option rejection by message type.")
    q("4.1","423","UDP capability probe client","Use CON to determine support reliably.",
      "A NON can disappear without a response. Even for CON, distinguish silent loss from a verified refusal.")
    q("4.1","436","Request recipient","Apply excess-option handling to repeated Q-Block1 and to Q-Block2 outside missing-block requests.",
      "Include a valid multiple-number recovery control. RFC 7252 §5.4.5 makes excess occurrences unrecognized.")
    q("4.1","441","OSCORE endpoint","Q-Block may occur independently in the Inner and Outer options.",
      "Verify end-to-end identification and hop-by-hop processing separately. An outer-only transcript cannot establish inner behavior.")
    q("4.1","464 465","OSCORE sender","Keep classic and Q-Block options separate within each of the Inner and Outer layers.",
      "Allow the two families across different layers. Exercise each combination, including opposite directions.")
    q("4.1","467","Mixed-family recipient","Reject a prohibited combination of classic and Q-Block options with 4.02.",
      "Use a known Q-enabled path and verify both individual families before testing the combination.")
    q("4.1","470","Sender without OSCORE","Do not combine either classic option with either Q-Block option in the same message.",
      "Include classic Block1 plus Q-Block2 and Q-Block1 plus classic Block2.")
    q("4.3","498 499 501","Q-Block1 client","Include a Request-Tag, keep it constant for one body and distinguish different bodies.",
      "Check all fragments and retries plus overlapping bodies. A particular integer width is implementation advice.")
    q("4.3","527","Q-Block1 client","Send the initial sequence from zero in ascending NUM order within congestion limits.",
      "Check sender order separately from arrival order. Recover requested gaps separately in increasing order.")
    q("4.3","537 548 556 566","Q-Block1 server","For 2.01, 2.02, 2.04 and FETCH 2.05, select a token from requests for that body.",
      "The most recently received token is preferred. Require the corresponding create, delete, update or fetch outcome separately.")
    q("4.3","571","Observing FETCH server","Keep the chosen 2.05 token for the resulting notifications.",
      "An Observe GET or ordinary FETCH cannot demonstrate this combined behavior.")
    q("4.3","581","Q-Block1 server","Choose a 2.31 token from the latest MAX_PAYLOADS_SET.",
      "Do not require the token for the numerically highest block. Compare against actually received requests.")
    q("4.3","589","Q-Block1 server","Do not generate 2.31 for every Q-Block1 request.",
      "Inspect a sequence. A single 2.31 cannot establish the per-request pattern.")
    q("4.3","590 596","Q-Block1 server","Prefer 2.31 only after a complete set of NON payloads. Avoid it for CON.",
      "The strict Empty ACK fixture is narrower. Check §7.2 for set boundaries and the final response.")
    q("4.3","600","Supporting Q-Block1 server","Return 4.00 if a Q-Block1 request lacks Request-Tag or Size1.",
      "Omit each separately and both together. A 4.00 for a complete input does not prove the option unsupported.")
    q("4.3","605","UDP server without Q-Block","For an unsupported Q-Block CON request, return 4.02.",
      "An explicit unknown-option diagnostic strengthens attribution. For NON a Reset or silence is possible.")
    q("4.3","626","Q-Block1 server","Use a token from this body exchange in the 4.08 response.",
      "Identify the missing-block sequence by its content format. Conventional 4.08 handling remains distinct.")
    q("4.3","632","Q-Block1 server","After receiving some NON blocks, prefer waiting NON_RECEIVE_TIMEOUT before reporting gaps.",
      "Start with an incomplete body. Capture receipt times, the chosen timer parameters and the gap report.")
    q("4.3","655","Abandoning Q-Block1 client","Without overriding local policy, retire all tokens tied to the abandoned body's tag.",
      "Follow up with 4.08 on old tokens and verify Reset behavior, including the applicable message type.")
    q("4.3","659","Q-Block1 server","Prefer discarding the partial body on the corresponding Reset.",
      "Verify subsequent retrieval or resource release separately from reception of a Reset.")
    q("4.3","662 662.2","Q-Block1 server","Ignore duplicate block content for the same tag but respond as on first receipt.",
      "Use a fresh message ID and changed bytes. Check the wire behavior and exactly one intended application effect.")
    q("4.3","665","Q-Block1 server","Prefer retaining an incomplete body for NON_PARTIAL_TIMEOUT.",
      "Check recovery on both sides of the computed boundary. Preserve capacity refusals.")
    q("4.4","691","Q-Block2 server","Return each requested block at most once when requested ranges overlap.",
      "Use ordered distinct NUMs with overlapping M ranges. Repeated NUM is a separate invalid input.")
    q("4.4","695 697 700","Q-Block2 server","Use the same ETag on the response blocks of one body and distinguish different representations.",
      "q2_server and q64_get check a stable tag. Change the resource between reads to check tag separation.")
    q("4.4","715","Q-Block2 client","When recovering missing NON blocks, prefer waiting NON_RECEIVE_TIMEOUT from the last arriving payload.",
      "Compare the original receive clock with the next request. A client may abandon the body.")
    q("4.4","720 721","Q-Block2 client","Normally clear M in a gap request. Setting M can request a range in the set.",
      "Check single gaps, the remaining suffix and the boundary semantics for NUM zero or a set multiple.")
    q("4.4","726","Q-Block2 client","List missing NUMs once each in increasing order.",
      "Capture all occurrences in order. Overlap in represented ranges is distinct from a duplicate NUM.")
    q("4.4","728","Q-Block2 server","Prefer 4.00 for unsorted or repeated missing-block numbers.",
      "Exercise both conditions separately. The valid repeated-option case needs increasing NUMs.")
    q("4.4","733","Q-Block2 client","Silently disregard duplicate payload for the same block and ETag.",
      "Check body bytes and deliveries. A transport ACK for a CON is independent of the content decision.")
    q("4.4","736","Q-Block2 client","Prefer partial retention for the lesser of NON_PARTIAL_TIMEOUT and Max-Age, normally 60 seconds absent Max-Age.",
      "Vary both bounds. Check token retirement and continued Observe correlation separately.")
    q("4.4","748","Q-Block2 server","Prefer caching a representation to retransmit missing blocks.",
      "To distinguish caching from fresh computation, change the source during transfer.")
    q("4.4","754","Q-Block2 server without prior copy","After detecting a changed body mid-transfer, stop the old transfer. "
      "Use current data, ETag and Size2 for subsequent gap requests.",
      "Instrument the change boundary. Never assemble different versions into one successful read.")
    q("4.4","779","Q-Block2 server","Prefer stopping a CON transfer when delivery fails.",
      "Test exhausted retries. Additional client recovery after MAX_TRANSMIT_SPAN is a separate decision.")
    q("4.5","785","Observing Q-Block1 client","Use the same Observe value across requests for one body including resubmissions.",
      "Check all FETCH payloads. A register-only GET does not exercise a Q-Block1 upload.")
    q("4.5","789","Observing Q-Block2 server","Preserve Observe across a response body including blocks following Continue.",
      "Check every original block and continued set. Classic Observe with Block2 uses a different rule.")
    q("4.5","795","Q-Block2 recovery peers","Omit Observe in a missing-block request and its response.",
      "Separate a request for missing data from an invitation to continue a complete set.")
    q("4.6","804","Q-Block body sender","State the exact full representation length in the corresponding Size option.",
      "Compare against independent source and reassembly bytes. Classic RFC 7959 estimates follow a different rule.")
    q("4.6","807 808","Q-Block1 client","Supply an unchanged Size1 on every Q-Block1 request payload.",
      "Check omissions and mutations on later payloads and on gap recovery. q1_small has a 1024-byte body.")
    q("4.6","809 810","Q-Block2 server","Supply an unchanged Size2 on every Q-Block2 response payload.",
      "Check each fragment, including retransmissions. Treat a refusal echo without representation data separately.")
    q("4.8","821","Multicast server","Ignore multicast requests containing Q-Block2.",
      "Confirm multicast arrival at the receiver with an ordinary control. RFC 10020 also cites this rule.")
    q("5","841 880","Missing-block report server","Report each missing number exactly once and in increasing order.",
      "One 4.08 contains a nonempty ordered subset when the whole list would not fit. Verify gaps from actual receipt.")
    q("5","843","Missing-block report client","Never act on duplicate occurrences within a single 4.08 report.",
      "Check retransmissions across the entire reporting interval. The later recommendation also addresses dropping malformed reports.")
    q("5","846 847","Missing-block report server","Include Content-Format identifying application/missing-blocks+cbor-seq in the gap response.",
      "Distinguish the loss report from a conventional incomplete-entity reply with the same 4.08 code.")
    q("5","862","Missing-block report encoder","Encode a CBOR Sequence containing one or more unsigned integers.",
      "The array in the CDDL describes sequence elements. No wire array wrapper. Test zero, integer widths and malformed values.")
    q("5","874","Missing-block report server","Bound each report to one packet within the applicable message size.",
      "Declare the path and envelope budget. More reports may follow a new missing-block delivery for this tag.")
    q("5","881","Missing-block report client","Prefer silently dropping 4.08 lists with ordering or uniqueness defects.",
      "Verify no duplicate effect even when the implementation processes the unique entries.")
    q("5","889","Missing-block report server","Avoid the missing-block sequence for CON requests and reliable transports.",
      "Keep NON recovery and conventional 4.08 distinct. A strict fixture needs an explicit transport.")
    q("7","914","Q-Block sender on unreliable transport","Use a single transmission mode for a body's blocks, all CON or all NON.",
      "Check the complete sequence. Account separately for a piggybacked first payload under §4.4 and capability discovery.")
    q("7.2","952 953","NON endpoints","Use the same MAX_PAYLOADS at both ends. A higher layer may negotiate it.",
      "Read both configurations. Set boundaries inferred from arrival batches alone are insufficient.")
    q("7.2","981","NON timer configuration","Set NON_RECEIVE_TIMEOUT at least one second above NON_TIMEOUT_RANDOM.",
      "Check the whole permitted random range. A nominal timeout comparison can miss an invalid endpoint.")
    q("7.2","988","NON endpoint","On exhausted unanswered retries, prefer retiring the stale body and associated state.",
      "Verify client tokens and tag or server ETag release and subsequent service. A timeout alone is insufficient.")
    q("7.2","1060 1063","NON sender","Wait NON_TIMEOUT_RANDOM between sets of one body unless Continue for the current set permits immediate progress.",
      "Compare both paths. Verify the set boundary, direction, peer, response and configured pacing together.")
    q("7.2","1081","NON Q-Block1 client","On 4.08, prefer resending the gaps before the next inter-set delay.",
      "Compare the request tag and block fields against the actual missing set.")
    q("7.2","1085","NON Q-Block1 server","Prefer 2.31 after a complete set with more body outstanding.",
      "Check all set members before accepting Continue. Keep the final application response separate.")
    q("7.2","1089","NON Q-Block1 server","Prefer the exponentially scaled receive timeout before reporting gaps in an incomplete set.",
      "Account for early evidence of loss from later sets. Keep retry counts per missing payload.")
    q("7.2","1095","NON Q-Block1 server","After Continue and a scaled timeout without more data, prefer reporting missing higher blocks with 4.08.",
      "Exercise loss of the entire following set. Distinguish the final complete body.")
    q("7.2","1099","NON Q-Block1 server","After the repeat report count exceeds NON_MAX_RETRANSMIT, prefer dropping partial state and ending gap requests.",
      "Record initial report and repeats separately. Test the limit and subsequent admission.")
    q("7.2","1105","NON Q-Block1 server","When a later set starts, prefer reporting earlier gaps with 4.08.",
      "Drop the end of a set, deliver the first block of the next, then check the report before the timer.")
    q("7.2","1108","NON Q-Block1 client","Prefer repairing earlier gaps before completing the current set and delaying before the following set.",
      "Observe actual send order at the boundary. Recovery-only runs do not test resumption.")
    q("7.2","1113","NON Q-Block2 client","Prefer Continue for the next set after complete receipt of a set with more data outstanding.",
      "Verify NUM and M at the boundary. A gap request within a set is different.")
    q("7.2","1117","NON Q-Block2 client","For incomplete sets, prefer the scaled receive timeout before requesting gaps.",
      "Distinguish arrival of a later set. Measure each repeat relative to the correct receive clock.")
    q("7.2","1121","NON Q-Block2 client","After the missing-payload repeat count exceeds NON_MAX_RETRANSMIT, prefer discarding the body and ceasing retries.",
      "Include release and re-admission checks. Keep Observe tokens when appropriate.")
    q("7.2","1124","NON Q-Block2 server","Treat a valid Continue as an invitation to resume, retaining Observe when applicable.",
      "Compare continuations and requests for missing blocks using the same representation.")
    q("7.2","1133","NON Q-Block2 client","On the next set's arrival, prefer requesting gaps from earlier sets.",
      "Deliver a later set before expiry and inspect the selected missing numbers.")
    q("7.2","1135","NON Q-Block2 server","Prefer repairing earlier gaps first, finishing the current set and delaying before another set.",
      "Check the send trace against the requested ranges. Verify no duplicate response to overlaps.")
    q("8","1177","Forwarding proxy","Prefer a fresh Request-Tag for onward CoAP transmission after assembly.",
      "Correlate both proxy legs and check concurrent body isolation. A reference UDP relay cannot establish proxy semantics.")
    q("8","1191","Q-Block2 proxy","Handle requests for one or several missing blocks and serve cached data when available.",
      "Verify cache hit processing with one and multiple requested gaps.")
    q("8","1196","Q-Block2 proxy","On a cache miss request the complete body upstream using the cache key.",
      "Check the upstream request and downstream fragment selection independently.")
    q("11","1722 1725","Deployment profile","Avoid NoSec mode for either Q-Block option, with or without OSCORE.",
      "Unprotected loopback observations are isolated diagnostics. State which layers protect each hop and the endpoints.")


def context():
    items = [
        ("2",191,199,"Q-Block endpoints","Group consecutive block numbers by integer division by MAX_PAYLOADS.",
         "The last set can be short. Use the declared common parameter."),
        ("4.1",349,367,"Option codec","Q-Block1 and Q-Block2 are critical unsafe uint options 19 and 31 of length zero through three.",
         "Apply §4.1's recovery restriction to Q-Block2 repetition."),
        ("4.1",372,375,"Q-Block body sender","Keep Content-Format consistent for the whole body when supplied.",
         "Check the late and recovered payloads as well as the first one."),
        ("4.1",429,432,"Proxy","Reject Q-Block traffic if the proxy does not understand these unsafe options.",
         "Check forwarding in each direction independently. Do not treat an opaque UDP forwarder as a CoAP proxy."),
        ("4.2",475,489,"Q-Block option reader","Distinguish absent options from explicit zero, which encodes a 16-byte block.",
         "Use RFC 7959 §2.2 for structure, then apply Q-specific flag semantics."),
        ("4.3",514,522,"Q-Block1 server","Acknowledge each CON. An application response may wait for body completion.",
         "Distinguish ACK from final effect and NON gap reporting from ordinary timeout."),
        ("4.3",535,587,"Q-Block1 client","Retire the completed body's tokens, keeping an observation token. For Continue retire the completed set's tokens.",
         "Check token lifetimes in addition to correct response selection. Apply RFC 9175 to the applicable protected context."),
        ("4.3",614,623,"Q-Block1 client","Map the gap report's token to the tag. Restore each missing block with its original Size1, tag, NUM, SZX and M.",
         "Verify resends against the offers and the actual receiver-side losses."),
        ("4.3",636,643,"Q-Block1 server","When the response options and a minimum block cannot fit, 4.13 without Size1 is possible.",
         "Separate this response-space case from ordinary request-body limits."),
        ("4.3",649,652,"Q-Block1 server","Treat different tags on the same resource as separate in-progress bodies.",
         "Overlap and interleave. Do not infer one supersedes another from arrival order."),
        ("4.4",670,686,"Q-Block2 requester","With M clear, ask for one block. With M set, zero requests the body, "
         "a positive set boundary continues and other NUMs request the suffix within a set.",
         "Four distinct stimuli are needed. q2_server uses single-block requests."),
        ("4.4",736,746,"Q-Block2 client","On partial release retain an observation token but retire other body tokens. Normally omit ETag on gap requests.",
         "A freshness check can deliberately include ETag, possibly yielding 2.03 without the missing data."),
        ("4.4",757,767,"Q-Block2 client","Keep versions separate when the ETag changes during recovery or notification.",
         "Require independently identified bodies and a readback to exclude cross-version assembly."),
        ("4.4",769,772,"Q-Block2 server","Return 4.13 without Size1 if a response with the options and a 16-byte block will not fit.",
         "Establish the effective response budget first. Exercise a just-fitting control."),
        ("4.5",789,795,"Observe comparison","Q-Block2 carries Observe across a body except in missing-block exchanges.",
         "Classic Block2 notification behavior cannot substitute for Q-Block2."),
        ("4.7",815,817,"Combined Q-Block transfer","Apply RFC 7959 §3.3 with Q-Block1 and Q-Block2.",
         "A separate upload and download are insufficient. Check the response to the final request fragment."),
        ("5",837,844,"Missing-block report reader","Decode a nonempty CBOR Sequence of unsigned block numbers.",
         "Reject an empty sequence, negative or nested items and unfinished input."),
        ("6",897,899,"Q-Block peers","Apply token-reuse constraints to new requests. Correlate additional responses to the initiating request.",
         "An eight-byte token layout is advice. Check the applicable RFC 9175 §4 constraints."),
        ("7.1",923,936,"CON peers","Use base congestion control for CON. Increasing NSTART requires associated tuning.",
         "State all overrides. Further recovery after failed delivery is implementation specific."),
        ("7.2",966,978,"NON peers","Draw an inter-set delay from the declared interval and reuse it. Double the wait for successive gap requests.",
         "Check consecutive sets and repeated losses, including the first timer interval."),
        ("7.2",994,1011,"NON peers","Compute probing and partial-state limits separately using configured parameters.",
         "The defaults differ in the final delay term. Keep explicit overrides separate."),
        ("7.2",1013,1031,"NON peers","Defaults include ten payloads per set, four retries, 2 s base delay, 2–3 s randomized delay, "
         "4 s initial receive timeout, 247–248 s probing limit and 247 s partial lifetime.",
         "Use the actual configuration if different. The examples use default set size and retry limit."),
        ("7.2",1033,1039,"NON sender","Apply the unresponsive peer rate to the whole body, limiting the wait by NON_PROBING_WAIT.",
         "Check sustained nonresponse across bodies. A packet-rate ceiling alone is insufficient."),
        ("7.2",1052,1056,"NON peers","Apply PROBING_RATE to each NON 4.08 and each NON Q-Block2 GET or FETCH.",
         "Cover both roles and compare the configured probing budget with the actual response history."),
        ("7.2",1072,1075,"NON sender","Limit missing-block transmissions to one set at a time and retain the inter-set delay.",
         "Loss in separated sets is necessary to observe this behavior."),
        ("8",1166,1178,"Caching proxy","For a reassembled body exclude Q-Block options, ETag and Request-Tag from the cache key.",
         "Preserve ETag with response data and use Request-Tag to distinguish incoming bodies."),
        ("8",1180,1189,"Proxy with concurrent uploads","Forward the first complete body. Replace a partial upstream transmission with a newly completed body and a fresh tag.",
         "Capture both client completions and the upstream boundary. Also leave one client incomplete."),
        ("9",1204,1208,"HTTP mapping gateway","Apply RFC 7959 §5 mapping rules together with the base HTTP mapping requirements.",
         "Require an actual translating gateway and matched requests on both legs."),
        ("12.3",1803,1813,"Gap report peers","Use Content-Format 272 for the missing-block CBOR sequence.",
         "Verify format and payload together. A 4.08 code by itself is insufficient."),
    ]
    return [dict(section="9177/"+s,first=a,last=b,role=role,expectation=rule,boundary=limit)
            for s,a,b,role,rule,limit in items]
