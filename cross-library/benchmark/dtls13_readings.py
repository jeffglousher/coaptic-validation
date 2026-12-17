"""DTLS 1.3 requirements. Earlier versions and shared provider fixtures cannot fill these cells."""


def populate(add):
    def dt(section,positions,role,rule,scope,correction=None):
        add("9147/"+section,positions,role,rule,scope,correction=correction)

    sender,receiver="DTLS sender","DTLS receiver"
    both,client,server="DTLS implementation","DTLS client","DTLS server"
    spec="Cipher suite specification"
    record="Check record boundaries and the negotiated DTLS version before assigning an outcome."
    epoch="Track epoch, traffic direction and record number separately. Require state evidence beyond a packet count."
    link="Record transport, path MTU and framing overhead separately from application body size."
    invalid="Separate silent discard, diagnostic logging, fatal alerts and association survival."
    quota="Apply the negotiated algorithm's limits per key. Require a review of provider counters and policy."
    add("9147/2","172 172.2 172.3 172.4 172.5 173 173.2 173.3 173.4 173.5 174",
        "Document convention","Interpret uppercase terms with the stated BCP 14 convention.",
        "The list of terms defines no protocol exchange.",kind="Terminology")
    dt("4","366",sender,"Keep the plaintext record sequence number below 2^48.",epoch)
    dt("4","401",sender,"Set the legacy version to FEFD. Allow FEFF only on the initial ClientHello.",
       "A ClientHello following HelloRetryRequest is outside the exception.")
    dt("4","404",receiver,"Ignore the legacy record version for all purposes.",record)
    dt("4","446",sender,"Eight- and sixteen-bit sequence fields can coexist on one connection.",record)
    dt("4","500 504",sender,"Only the final record can omit length. It then consumes the datagram remainder.",record)
    dt("4","505",sender,"Explicit and implicit lengths can coexist across records on one connection.",record)
    dt("4","508",sender,"Include the negotiated connection ID in every datagram.","Check the negotiated direction and CID length.")
    dt("4","509",sender,"Keep each datagram within one DTLS association.",record)
    dt("4","513",receiver,"Discard the remaining datagram when a later record carries a CID for another association.",record)
    dt("4.1","549",receiver,"Treat initial byte 21, 22 or 26 as plaintext alert, handshake or ACK.",
       "Verified EID 8100 fixes the designation of ACK content type 26.","8100")
    dt("4.1","551 553",receiver,"For other initial bytes check the high three bits. A 001 prefix selects ciphertext.",record)
    dt("4.1","556",receiver,"Reject other prefixes following the record deprotection failure rule.",invalid)
    dt("4.2.1","615",receiver,"Prefer dropping records from an earlier epoch.",epoch)
    dt("4.2.1","615.2",receiver,"Earlier keys may be retained for reordering up to the default TCP maximum segment lifetime.",
       "Use the specified IETF lifetime independently of the local TCP implementation.")
    dt("4.2.1","626",receiver,"Before handshake completion, buffer or discard early arrivals protected under a new epoch.",epoch)
    dt("4.2.1","628",receiver,"For reliable transports prefer buffering those arrivals until handshake completion.",
       "TLS restrictions on when to send still apply.")
    dt("4.2.1","633",sender,"Retransmit a lost message under the same epoch and keys as its original.",epoch)
    dt("4.2.1","636",sender,"Rekey or abandon the association before sequence numbers wrap.",epoch)
    dt("4.2.1","639 639.2",both,"Prevent epoch wrap by replacing the association and terminating the old one.",epoch)
    dt("4.2.2","649 652",receiver,"Full number reconstruction can vary. Prefer the algorithm described in this section.",epoch)
    dt("4.2.2","655",receiver,"For the current epoch prefer the candidate nearest the highest successfully deprotected number plus one.",epoch)
    dt("4.2.2","663",receiver,"After handshake, for different epoch bits prefer the newest matching past epoch and reconstruct within it.",epoch)
    dt("4.2.3","700",receiver,"Handle ciphertext shorter than 16 bytes as a deprotection failure.",invalid)
    dt("4.2.3","701",sender,"Pad as needed so ciphertext reaches at least 16 bytes.","Include the selected algorithm's tag in the ciphertext length.")
    dt("4.2.3","709",spec,"Future suites outside AES and ChaCha20 must define sequence number encryption.",
       "A suite specification duty requires a separate applicability assessment.")
    dt("4.3","719",sender,"One message may use multiple records.",record)
    dt("4.3","720 731",sender,"Keep each record wholly in one datagram.",record)
    dt("4.3","721",sender,"Prefer sizing records within the known path MTU.",link)
    dt("4.3","726",sender,"A datagram can carry several consecutive records.",record)
    dt("4.3","730",sender,"Start a record at the first payload byte of the datagram.",record)
    dt("4.4","771",both,"Expose path MTU guidance to higher layers using the applicable transport rules.",link)
    dt("4.4","777",both,"For UDP allow the caller to obtain the IP layer's path MTU estimate.",link)
    dt("4.4","780",both,"For DCCP expose the current path MTU estimate.",link)
    dt("4.4","785","Upper layer","For TCP and SCTP never write a record beyond the stated 2^14 byte maximum.",link)
    dt("4.4","788 790",both,"Offer expected record expansion or supply a path MTU estimate adjusted for transport and DTLS framing.",link)
    dt("4.4","794",both,"Prefer ignoring ICMP estimates below 576 bytes for IPv4 or 1280 for IPv6.",link)
    dt("4.4","799",both,"Notify the upper layer when the transport reports a path MTU error.",link)
    dt("4.4","802",both,"Avoid interfering with upper-layer path MTU discovery.",link)
    dt("4.4","807",both,"Where supported allow control of IPv4 DF or prohibition of IPv6 local fragmentation.",link)
    dt("4.4","812",both,"Honor supported upper-layer requests for path MTU probing.",link)
    dt("4.4","821",both,"Prefer the handshake-specific adaptation rules for rapid completion.",link)
    dt("4.4","824",sender,"Promptly attempt handshake fragmentation after a size error, using available path information.",link)
    dt("4.4","829",sender,"If the path MTU is unknown and repeated retries get no reply, prefer smaller records with fragmentation as needed.",
       "Two or three attempts are an example. There is no fixed retry count in this recommendation.")
    replay="Record whether replay detection is enabled (§3.4). Check each epoch separately under the selected guarantee."
    dt("4.5.1","843",receiver,"Prefer a separate sliding sequence window for each epoch.",replay)
    dt("4.5.1","848",receiver,"Initialize each epoch's receive counter to zero at first use.",replay)
    dt("4.5.1","850",receiver,"Reject duplicate record sequence numbers within the epoch for the association lifetime.",replay)
    dt("4.5.1","853",receiver,"Prefer checking duplicates after successful record deprotection.",replay)
    dt("4.5.1","862",receiver,"Size the window to accommodate plausible reordering at the expected rate.",link)
    dt("4.5.1","876",receiver,"Never advance the window before successful deprotection.",replay)
    dt("4.5.2","883 884",receiver,"Normally discard invalid records silently and preserve the association. Logging is optional.",invalid)
    dt("4.5.2","885",receiver,"If sending an alert for an invalid record, make it fatal.",invalid)
    dt("4.5.2","891",receiver,"Avoid fatal alerts for invalid records on transports such as UDP.",invalid)
    dt("4.5.3","908 910",sender,"Respect the record protection limit for the chosen AEAD and prefer updating keys ahead of it.",quota)
    dt("4.5.3","927",receiver,"Count failed authentication packets separately per key.",quota)
    dt("4.5.3","930",receiver,"Prefer immediate close above the failure limit.",
       "If key update is underway the old keys can instead be dropped at the limit.")
    dt("4.5.3","931",receiver,"Prefer a requested key update before the failure limit.",quota)
    dt("4.5.3","950 951",both,"Require additional forgery safeguards for TLS_AES_128_CCM_8_SHA256 and set usage limits accounting for them.",
       "Do not transfer the full-length CCM bound to CCM_8 or infer policy from a successful handshake.")
    dt("4.5.3","955 957",spec,"Define limits on authenticated packets and failed authentications to preserve confidentiality and integrity.",
       "Review the applicable suite specification separately from the implementation.")
    negotiation="Record the offered versions and final negotiated version. Separate DTLS 1.2 fallback from DTLS 1.3."
    cookie="Record new versus resumed association, address validation, profile and transport."
    fragment="Check the complete reassembled handshake bytes as well as each record and datagram."
    flight="Correlate record numbers with fragments, handshake message numbers, flights and acknowledgements."
    timer="Compare the configured profile and external RTT input with observable retransmission times."
    dt("5","984",server,"Do not echo the client's legacy session ID in DTLS 1.3.",
       "Reported EID 8066 proposes clarifying server fields and version scope.")
    dt("5","985",both,"Do not send ChangeCipherSpec in DTLS 1.3.",negotiation)
    dt("5.1","1011",server,"A HelloRetryRequest can carry the stateless cookie.",cookie)
    dt("5.1","1014",client,"Return the supplied cookie in the extension of a new ClientHello.",cookie)
    dt("5.1","1054",client,"Encode an empty legacy cookie for the initial ClientHello and omit the cookie extension.",cookie)
    dt("5.1","1057",client,"Follow RFC 8446 §4.1.2 when composing the new ClientHello.",cookie)
    dt("5.1","1092",server,"Prefer cookie key rotation that permits overlapping lifetimes.",cookie)
    dt("5.1","1100 1105",server,"Prefer the cookie exchange on new handshakes and enable it by default.",cookie)
    dt("5.1","1104",server,"It can be disabled where amplification is not a concern.",
       "Document the deployment basis, e.g. established bidirectional connectivity.")
    dt("5.1","1106",server,"The exchange can be skipped on resumption or with a PSK and matching associated address.",cookie)
    dt("5.1","1112",server,"Prefer limiting bytes sent to three times client bytes before address validation.",
       "Use the cookie exchange or completed handshake to identify the validation boundary.")
    dt("5.1","1116",client,"Be ready for a cookie exchange on every handshake.",
       "The cookie is scoped to the current handshake.")
    dt("5.1","1121",server,"Terminate with illegal_parameter on an invalid cookie.",cookie)
    dt("5.1","1126",client,"Abort with unexpected_message on a second HelloRetryRequest in one connection.",cookie)
    dt("5.1","1131",client,"Normally offer the connection_id extension even when requesting no inbound ID.",
       "Check for a contrary application profile.")
    dt("5.2","1209",receiver,"Discard handshake messages below the next expected sequence.",flight)
    dt("5.2","1210 1211",receiver,"Prefer queuing a future message, with discard allowed.",
       "Record the storage budget and later retransmission separately.")
    dt("5.2","1217",both,"Do not use HelloVerifyRequest for DTLS 1.3 return routability.",negotiation)
    dt("5.2","1219",client,"A dual-version client must still handle a DTLS 1.2 server.",negotiation)
    dt("5.3","1249",client,"Set ClientHello legacy_version to FEFD. Identify DTLS 1.3 with FEFC in supported_versions.",
       "The ClientHello field is distinct from the record-layer version.")
    dt("5.3","1261",client,"Prefer the cached session ID from an older server when available.",
       "Reported EID 8067 proposes different wording for cached sessions.")
    dt("5.3","1262",client,"Otherwise encode an empty legacy session ID.",negotiation)
    dt("5.3","1265",client,"A DTLS 1.3-only client must send a zero-length legacy_cookie.",negotiation)
    dt("5.3","1267",server,"Abort with illegal_parameter if a DTLS 1.3 ClientHello has a nonempty legacy_cookie.",negotiation)
    dt("5.5","1293",sender,"Fragment one transmission into contiguous nonoverlapping ranges.",fragment)
    dt("5.5","1302",sender,"Keep each fragment within one UDP datagram.",fragment)
    dt("5.5","1306",receiver,"Process a fragment for the next expected handshake message by buffering or handling in-order portions.",
       "Only complete TLS Handshake messages enter the transcript. Remove the DTLS sequence, offset and fragment length.")
    dt("5.5","1313",receiver,"Support overlapping ranges across transmissions, including changes in fragment size.",fragment)
    dt("5.5","1315",sender,"Keep the handshake message bytes identical on retransmission.",fragment)
    dt("5.5","1317 1317.2",receiver,"Comparing repeated bytes is optional. If a byte changes prefer aborting with illegal_parameter.",fragment)
    dt("5.6","1335",server,"Avoid indefinite epoch 1 acceptance after becoming able to process epoch 3.",
       "Allow for reordering. The section gives no fixed timeout.")
    dt("5.8.1","1560",sender,"Prefer omitting acknowledged messages and fragments on retransmission.",flight)
    dt("5.8.1","1603",server,"In FINISHED, repeat the ACK on retransmitted final client flights for at least twice the default TCP MSL.",flight)
    dt("5.8.1","1609",receiver,"Buffer or discard application records at epoch 3 or above until the peer's Finished arrives.",epoch)
    dt("5.8.1","1612",receiver,"Earlier arrival of new-epoch application data can trigger an immediate repeat of the final flight.",flight)
    dt("5.8.2","1626",sender,"Absent deployment or external RTT information prefer starting at 1 s and doubling up to a ceiling of at least 60 s.",timer)
    dt("5.8.2","1629 1634 1637","Profile owner","Profiles can recommend different values, including longer mesh or shorter real-time timeouts.",timer)
    dt("5.8.2","1638","DTLS-SRTP profile","Prefer a 400 ms default for DTLS-SRTP.","Keep this profile separate from CoAP.")
    dt("5.8.2","1645",sender,"With an external RTT estimate prefer 1.5 times that value.",timer)
    dt("5.8.2","1648 1650",sender,"Retain the timer until an acknowledgement without retransmission, then prefer 1.5 times the measured RTT.",timer)
    dt("5.8.2","1652",sender,"A reset to initial timing is allowed after idle time of at least ten current timer periods.",timer)
    dt("5.8.3","1676",sender,"Prefer at most ten records in a single transmission.",
       "Do not equate an entire flight with one transmission.")
    dt("5.8.4","1702",server,"Several NewSessionTicket messages can be sent without waiting for earlier ACKs.",flight)
    dt("5.8.4","1704",server,"Several CertificateRequest messages are allowed before earlier authentication requests complete.",flight)
    dt("5.8.4","1707",sender,"For KeyUpdate, NewConnectionId and RequestConnectionId await the previous ACK for that same type.",flight)
    dt("5.9","1735",both,"Use the DTLS 1.3 label prefix dtls13 with no trailing space.","Check known answers independently of exchange success.")
    dt("5.10","1745",both,"Normally generate a fresh alert if the same condition recurs.",
       "Alerts themselves have no retransmission procedure.")
    dt("5.10","1747",both,"Detect persistent bad messages and prefer ending local state on detection.",invalid)
    dt("5.10","1750",both,"Avoid relying on alert delivery for error or closure signaling.",invalid)
    dt("5.10","1755",receiver,"Ignore data ordered after a valid received closure alert by epoch and sequence.",
       "Compare record order independently of arrival order.")
    dt("5.11","1768",server,"Prefer starting a new handshake for an epoch-zero ClientHello on the same address and port quartet.",cookie)
    dt("5.11","1768.2",server,"Do not destroy the existing association before cookie validation or completion with verifiable Finished.",cookie)
    dt("5.11","1772",server,"Abandon the older overlapping association on correct Finished.",cookie)
    dt("6.1","1896",receiver,"When the epoch cannot identify a cipher state, prefer deprotection failure handling.",invalid)
    dt("6.1","1900",both,"Terminate the connection before epoch wrap.",epoch)
    ack="These are DTLS handshake acknowledgements. Do not infer them from a CoAP ACK."
    dt("7","1984 1986",receiver,"Never ACK unprocessed and unbuffered messages or fragments, including discarded future messages.",ack)
    dt("7","2000 2002",receiver,"After handshake prefer one ACK per processed handshake record, allowing delay and coverage across flights.",
       "Include previously received copies discarded as duplicates.")
    dt("7","2006",receiver,"During handshake acknowledge at an epoch at least as high as every covered record.",
       "Reported EID 8107 proposes an early-data exception. Keep disputed cases open.")
    dt("7","2013",receiver,"During handshake prefer the highest current sending epoch for ACKs.",epoch)
    dt("7","2015",receiver,"After handshake use the highest available sending epoch for ACKs.",epoch)
    dt("7.1","2020 2023",receiver,"Prefer acknowledging processed parts of the current flight on disruption, particularly out-of-order delivery or a pause mid-flight.",
       "One quarter of the retransmit timeout is an illustrative delay.")
    dt("7.1","2045 2056",receiver,"Acknowledge every flight unless it is implicitly acknowledged.",ack)
    dt("7.1","2055 2057",receiver,"Normally omit an explicit ACK on implicit acknowledgement, allowing an ACK when the response flight will take time.",flight)
    dt("7.1","2062",receiver,"An ACK can cover each transmission or only the latest one.",flight)
    dt("7.1","2064 2067",receiver,"Cover as many received records as fit, preferring unacknowledged ones when space is limited.",flight)
    dt("7.1","2077",receiver,"Never ACK records outside handshake content or records that cannot be deprotected.",ack)
    dt("7.2","2092","ACK recipient","Prefer recording covered messages and fragments and skipping them during retransmission.",flight)
    dt("7.2","2096","ACK recipient","Prefer retransmitting the remaining messages and fragments after partial acknowledgement.",flight)
    dt("7.2","2100","ACK recipient","Cancel all retransmissions of a fully acknowledged flight.",flight)
    dt("7.2","2101","ACK recipient","Maintain the union of records acknowledged across ACKs.",
       "Reported EID 8108 proposes handling future-epoch references. It supplies no verified correction.")
    dt("7.2","2105",receiver,"Treat any record responding to a flight as implicit acknowledgement of that entire flight.",flight)
    dt("8","2136",receiver,"Acknowledge each KeyUpdate.",ack)
    dt("8","2138",sender,"Wait for acknowledgement of KeyUpdate before sending records under the new keys or another KeyUpdate.",
       "Reported EID 8047 proposes additional ordering rules for preceding and later messages.")
    dt("8","2144 2146",receiver,"For reordered records after an update prefer using the older matching epoch. Discard is allowed.",
       "Distinguish the KeyUpdate guidance here from general earlier-epoch handling in §4.2.1.")
    dt("8","2151",receiver,"Retain pre-update keys until successfully decrypting a message under the new keys.",
       "Allow for a lost update ACK. Do not infer key release from the ACK alone.")
    dt("8","2217",sender,"Keep the sending epoch at or below 2^48-1.","See separately the 64-bit counter wrap rule.")
    dt("8","2219",receiver,"Do not enforce the sender's 48-bit epoch ceiling on receipt.",
       "Reported EID 8050 proposes removing this receiver rule. Preserve the published reading.")
    dt("8","2221 2222",sender,"Do not respond with a KeyUpdate that would exceed the ceiling. Prefer ignoring the update request in that case.",
       "This condition overrides the usual TLS response duty.")
    cid="Track which direction negotiated a nonempty CID, which values are spare and which are in use."
    dt("9","2249",receiver,"For cid_immediate switch immediately to a new ID for all future records.",cid)
    dt("9","2250",receiver,"For cid_spare the existing or a new ID may be used.",cid)
    dt("9","2253",both,"Prefer using the peer's identifiers in the order supplied.",cid)
    dt("9","2255",receiver,"Excess spare identifiers may be discarded.","Record the provisioned storage limit.")
    dt("9","2255.2",sender,"Keep at most one NewConnectionId outstanding.",cid)
    dt("9","2259",sender,"Do not send NewConnectionId without negotiation or when receiving an empty ID was negotiated.",cid)
    dt("9","2260",sender,"Do not request replacement IDs when sending an empty ID.",cid)
    dt("9","2262",receiver,"Terminate with unexpected_message on detection of those CID violations.",cid)
    dt("9","2265 2266",sender,"Prefer a new CID on a new path and request replacements ahead of anticipated path changes.",cid)
    dt("9","2275",receiver,"Prefer promptly answering a request with the requested count of spare IDs.",cid)
    dt("9","2277",sender,"Do not send another request while the previous one is unfulfilled.",cid)
    dt("9","2280",receiver,"An excessive requested count can be answered with fewer IDs, including none.",cid)
    dt("9","2282",receiver,"Excessive requests may end the connection with too_many_cids_requested.","Alert number 52.")
    dt("9","2286 2288",both,"Without CID negotiation send neither management message and abort with unexpected_message on receipt.",cid)
    dt("9.1","2341",receiver,"Reject records containing a CID if none was negotiated.",cid)
    dt("11","2362",server,"Prefer cookies unless the environment justifies omitting them.",cookie)
    dt("11","2364",client,"Support a cookie exchange on each handshake.","Same duty as §5.1. Avoid double-counting the test.")
    dt("11","2370",server,"Bind the cookie to the client address.",cookie)
    dt("11","2372",server,"Restrict generation of acceptable cookies to the issuer.","Review issuer and provider policy.")
    dt("11","2382",server,"Prefer a cookie that does not by itself reveal enough to reproduce ClientHello.",cookie)
    dt("11","2400",both,"Require reachability verification before adopting a new destination address.",
       "A negotiated CID and the original cookie alone cannot show reachability on a changed path.")
    dt("11","2416",receiver,"Normally preserve a connection on invalid records.","See §4.5.2 and the separate per-key limits.")
    dt("11","2452",sender,"Prefer a fresh CID when changing local address or port.","Record whether a path change is detectable.")
    dt("14","2540",spec,"Specify AEAD usage limits for a DTLS cipher suite.",
       "The registry note repeats §4.5.3. It is not another implementation test.")


def context():
    items = [
        ("3.4",338,345,"Profile owner","Declare whether record replay detection is enabled.",
         "The overview calls this optional. For the selected guarantee audit the counter and window duties of §4.5.1."),
        ("4",373,397,"Record codec","Separate plaintext framing and protected inner type and padding.",
         "Do not infer protected message contents from the outer header."),
        ("4",412,442,"Record codec","Identify the unified header, CID flag and variable-length fields.",
         "Use the negotiated association, not a DTLS 1.2-only parser."),
        ("4",518,534,"Record oracle","Distinguish the 128-bit RecordNumber used by ACK from the 64-bit AEAD sequence described at the end of §4.",
         "Reported EID 8141 flags inconsistent wording. Do not grade the disputed text by itself."),
        ("4.2",602,609,"DTLS peer","Counter numbering begins at zero in each epoch. Key changes affect epoch selection.",
         "Record sequence and handshake sequence have different scopes."),
        ("4.2.3",668,697,"Record codec","Check record number protection with the negotiated algorithm and epoch.",
         "Require a version-specific known answer before attributing an interoperability failure."),
        ("4.5.3",913,916,"AEAD accounting","Record the full-length AES-128-CCM confidentiality analysis at 2^23 packets.",
         "Keep failures and successful protections separate."),
        ("4.5.3",938,943,"AEAD accounting","Distinguish the 2^36 failed record limit for the named GCM and ChaCha20 suites from 2^23.5 for full-length AES-128-CCM.",
         "Keep truncated-tag policy separate."),
        ("5.2",1187,1203,"Handshake sender","Start at zero, increment on new messages and retain the handshake number on retransmission under a new record number.",
         "No post-handshake reset. Reported EID 8048 proposes a rule on message number wrap."),
        ("5.4",1277,1282,"ServerHello","Check legacy_version FEFD separately from the negotiated version.",
         "Compare with RFC 8446 and the reported EID 8066 for the legacy session ID."),
        ("5.5",1321,1325,"Flight sender","Permit packing messages of one flight in one record when they fit.",
         "Separate that case from packing multiple records into one datagram."),
        ("5.6",1329,1342,"Transcript oracle","Omit EndOfEarlyData from the wire and transcript.","Check the early data profile separately."),
        ("5.8.1",1564,1580,"Timer oracle","Distinguish a timeout, partial ACK and complete ACK when judging rearming or cancellation.",
         "Track the acknowledged portion, flight identity and final-flight state."),
        ("6.1",1868,1891,"Epoch oracle","Discriminate unencrypted, early, handshake and application epochs, including subsequent updates.",
         "Reported EID 8051 proposes clarifying terminology for the handshake."),
        ("7",1969,1983,"ACK codec","Use content type 26 outside the transcript and increasing record numbers for processed or buffered handshake data.",
         "A datagram can include ACK and handshake records together."),
        ("7",1989,1998,"Flight oracle","Restrict handshake ACK coverage to the current outstanding flight.",
         "Post-handshake ACKs have a separate scope."),
        ("7.1",2025,2043,"Timer oracle","Observe disruption and time to acknowledge an incomplete flight.",
         "Do not turn the quarter-timer example into a universal deadline."),
        ("7.1",2049,2053,"Flight oracle","Recognize implicit acknowledgement of main handshake flights other than the client's last, and the post-handshake server CertificateRequest.",
         "Associate the reply with the correct flight.")
    ]
    return [
        dict(section="9147/"+s,first=first,last=last,role=role,expectation=rule,boundary=scope)
        for s,first,last,role,rule,scope in items]
