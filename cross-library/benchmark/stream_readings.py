"""Reliable transport scope for the source register. UDP captures give no stream credit."""


def populate(add):
    positions=" ".join(f"{line}.{i}" for line,count in ((296,5),(297,5),(298,1)) for i in range(1,count+1))
    add("8323/2",positions,"Document convention","Apply each requirement word in its stated scope.",
        "Terminology gives no endpoint grade.",kind="Terminology")

    def rule(section,positions,role,text,limit,kind="Scoped interpretation"):
        add("8323/"+section,positions,role,text,limit,kind=kind)

    rule("3.3","587","TCP endpoint","Send a Capabilities and Settings Message (CSM) first.",
         "Record the first message in each direction. An empty option list starts with base values.")
    rule("3.3","594","Connection initiator","Send the first CSM without waiting for the acceptor's CSM.",
         "Exercise a waiting acceptor. A trace where the acceptor spoke first can be inconclusive.")
    rule("3.3","596","Connection acceptor","May wait for the initiator's first CSM before sending its own.",
         "Distinguish transport role from application client and server roles.")
    rule("3.3","600","Connection initiator","May send further messages after its own CSM before seeing the peer's CSM.",
         "Account for changed receive capacity when the peer advertises its settings.")
    rule("3.3","623","TCP endpoint","Abort the connection on a missing or invalid initial CSM.",
         "Distinguish a bad first message from waiting for an acceptor. Declare the observation deadline.")
    rule("3.3","629","TCP responder","Send the response on the connection that carried the request.",
         "Tokens are connection-local. Test concurrent requests with reversed responses and separate connections.")
    rule("3.3","637","TCP endpoint without a CoAP server","Return an error for each incoming request.",
         "5.01 is one choice. An appropriate 4.xx can also be valid.")
    rule("3.4","647","Reliable endpoint","Ignore incoming Empty messages with code 0.00.",
         "A Pong is required for a signaling Ping. The UDP Empty CON check is distinct.")
    rule("4.1","797","WebSocket initiator","Offer the coap subprotocol in the opening handshake.",
         "Check the actual offer. Record selected protocol and Host independently.")
    rule("4.2","849","WebSocket message sender","Set the CoAP length nibble to zero.",
         "The outer frame conveys length. Check a nonempty binary message.")
    rule("4.3","880","WebSocket endpoint","Send a CSM first on each WebSocket connection.",
         "Check both directions after the opening handshake.")
    rule("4.3","886","WebSocket responder","Return the response on its request's WebSocket connection.",
         "Correlate tokens per connection and allow asynchronous response order.")
    rule("4.4","915","WebSocket endpoint","Prefer avoiding WebSocket Ping and unsolicited Pong frames.",
         "Check the source of any maintenance traffic. CoAP Ping is distinct.")
    rule("5.2","971","Signaling recipient","Abort on an unknown critical signaling option.",
         "For a recognized option that cannot be processed, apply its own specification.")
    rule("5.3","985","Reliable endpoint","Exchange an initial CSM in both directions.",
         "The transport-specific first-message tests in §§3.3 and 4.3 cover this same obligation.",
         "Repeated guidance")
    rule("5.3","986","Reliable endpoint","May send additional CSMs during the connection.",
         "Exercise cumulative settings. Avoid requiring another CSM from an otherwise conforming peer.")
    rule("5.4","1102","Reliable endpoint","Ignore Empty messages.",
         "Same rule as §3.4. Empty keepalives are distinct from Ping and Pong.","Repeated guidance")
    rule("5.4","1106","Ping recipient","Return Pong with an identical token.",
         "Check association on the connection independently from response timing.")
    rule("5.4","1109","Ping recipient","Prefer prompt Pong unless an option requests delayed processing.",
         "Declare a local observation bound. The text provides no universal numeric deadline.")
    rule("5.4","1110","Signaling recipient","Ignore unknown elective signaling options.",
         "Check Ping and Pong separately. A known but unusable option can have its own rules.")
    rule("5.4.1","1158","Ping recipient with Custody","Prefer delaying Pong until processing earlier requests and responses on that connection finishes.",
         "Keep earlier work pending. Do not equate this with processing by another hop.")
    rule("5.5","1168","Release sender","May include a diagnostic body.",
         "The diagnostic is optional. Check orderly closure independently.")
    rule("5.5","1186","Release recipient","Prefer responding to all requests received before Release before closing.",
         "Track which requests arrived before the signal. The sender can impose its own timeout.")
    rule("5.5","1188","Release recipient","May wait for the responses to its own requests.",
         "This permission is distinct from draining incoming work.")
    rule("5.5","1191","Release sender","Avoid initiating additional requests on the connection after Release.",
         "The receiving peer need not detect such requests.")
    rule("5.6","1265","Abort sender","Prefer including a diagnostic payload.",
         "Check immediate shutdown in the sending direction. Outstanding responses can be lost.")
    rule("5.6","1299","Bad-CSM-Option sender","Prefer providing diagnostic detail for the offending CSM option.",
         "The option number can identify an unknown critical option or an unusable elective one.")
    rule("7.1","1534","Reliable Observe sender","May send an empty Observe value on 2.xx notifications.",
         "Inspect option presence separately. Omitting Observe has different semantics.")
    rule("7.1","1535","Reliable Observe client","Ignore the value of Observe on 2.xx notifications.",
         "Test ordered delivery with changing values. UDP sequence comparison applies before proxy conversion.")
    rule("7.2","1557","Reliable Observe client","May abort immediately on a notification with an unrecognized token.",
         "Do not require a UDP Reset or a mandatory abort.")
    rule("7.3","1580","Observe proxy","May schedule independent checks of upstream interests.",
         "One Ping confirms a single hop. It cannot prove that downstream and upstream states agree.")
    rule("7.4","1593","Reliable Observe client","Explicitly cancel using GET with the observation token and Observe equal to 1.",
         "Check the request on the live connection. Connection loss exercises a different path.")
    rule("7.4","1600","Reliable Observe server or intermediary","Remove every observer entry for the client endpoint on connection timeout or close.",
         "Test several resources and keep a second endpoint active as a control. Verify capacity reuse.")
    rule("8.2","1704","TLS server","May serve coaps+tcp on TCP 5684 to accommodate missing ALPN support.",
         "Use the actual transport and port. UDP 5684 is a separate profile.")
    rule("8.2","1705","TLS server","May enable ALPN on TCP 5684.",
         "Inspect protocol selection independently of availability on this port.")
    rule("8.2","1706","TLS server","May offer coaps+tcp on nondefault ports.",
         "Record the effective destination port.")
    rule("8.2","1707","TLS server","Enable ALPN on coaps+tcp ports other than 5684.",
         "Check each advertised port. A default-port handshake cannot cover this rule.")
    rule("8.2","1709","TLS client","Advertise coap using ALPN on TCP ports other than 5684.",
         "Check the offered protocol list separately from the server's selection.")
    rule("8.2","1716","TLS client","Off TCP 5684, close if ALPN is absent or the server returns no_application_protocol.",
         "Check both outcomes separately. The default port has different fallback semantics.")
    rule("8.2","1718","TLS client","May advertise coap with ALPN on TCP 5684.",
         "When ALPN is absent on the default port, coaps+tcp is implicit.")
    rule("8.2","1723","TLS client","Close on no_application_protocol on TCP 5684.",
         "An explicit alert is distinct from omission of ALPN.")
    rule("8.3","1758","coap+ws URI processor","An omitted port selects 80.",
         "The WebSocket endpoint uses /.well-known/coap. Check resource path and query separately.")
    rule("8.4","1807","coaps+ws URI processor","An omitted port selects 443.",
         "Keep the secure WebSocket endpoint separate from coaps+tcp.")
    rule("9","1953","Reliable endpoint","Implement protection for CoAP over reliable transports.",
         "Record the actual protection layer and peer configuration. Do not infer support from unprotected exchanges.")
    rule("9","1954","Reliable endpoint","Enable protection by default.",
         "Verify the original default configuration independently of explicit test overrides.")
    rule("9","1956","Reliable endpoint","May use appropriate protection at other protocol layers.",
         "An alternative needs explicit justification. This does not waive the requirements of a selected TLS scheme.")
    rule("9.2","2035","coaps+ws client","Perform the TLS handshake after connecting to the server.",
         "Check the secure WebSocket exchange separately from the CoAP opening messages.")
    rule("9.2","2050","Secure WebSocket server for browsers","Apply TLS best practices for the browser use case.",
         "RFC 8323 cites RFC 7525. Review the current BCP 195 separately before qualification.")
    rule("10.1","2061","Alternative-Address recipient",
         "Do not assume that security properties carry over to the alternative connection.",
         "Check each new association independently. A successful connection proves no such inheritance.")


def context():
    rows=[
        ("3.2",531,557,"TCP framing",
         "Length counts options, the marker if present and payload. Values 13, 14 and 15 select 1, 2 and 4 additional bytes with bases 13, 269 and 65805.",
         "Account for code and token outside that count. Test split headers and coalesced messages at each threshold."),
        ("3.3",626,643,"TCP endpoints",
         "Requests can flow in both directions. Several requests can be outstanding and replies may arrive in another order.",
         "TCP supplies retransmission and deduplication. Do not copy UDP Message ID or ACK criteria."),
        ("4.2",824,827,"WebSocket transport",
         "Use binary WebSocket framing for CoAP.",
         "Check message boundaries as well as the inner length nibble."),
        ("5.3",989,1003,"CSM recipient",
         "Keep previously advertised values across CSMs that omit them. An empty later CSM changes nothing.",
         "Apply option-specific replacement semantics when a new value is present."),
        ("5.3.1",1017,1028,"Message capacity",
         "The advertised receive ceiling counts the whole message, including its header.",
         "A retained blockwise body can exceed this ceiling. Compare encoded sizes and body limits separately."),
        ("5.3.1",1035,1045,"Message capacity",
         "Start at 1152 bytes. A changed advertisement replaces the current maximum.",
         "Exercise both increases and decreases including the BERT boundary."),
        ("5.3.2",1071,1082,"Blockwise capability",
         "With Block-Wise-Transfer advertised, a maximum above 1152 indicates BERT. Lowering it to 1152 or below withdraws that indication.",
         "Offer both orders of capability messages. Absence leaves support unknown. Advertising BERT does not require using it."),
        ("5.6",1302,1311,"Reliable recipient",
         "Reject syntax errors with Abort and do not process the message.",
         "A UDP Reset test cannot establish this reliable-transport behavior."),
        ("6",1383,1395,"Reliable Block1 or Block2 control",
         "SZX 7 signals BERT. In control usage it carries the SZX 6 meaning plus BERT capability.",
         "A peer can select a different SZX. Do not apply the permission to UDP."),
        ("6",1407,1427,"Reliable Block1 or Block2 payload",
         "Position at NUM times 1024 bytes. A non-final BERT payload comprises whole 1024-byte blocks. Advance by their count. A final payload can have a partial tail.",
         "Check offsets and reconstructed bytes with multiple blocks per message and a short final transfer."),
        ("7.1",1537,1540,"Observe proxy",
         "Apply RFC 7641 ordering on the reordering side before forwarding to a reliable transport.",
         "Track input suppression and forwarded order separately for each hop."),
        ("8.1",1650,1658,"coap+tcp URI processor",
         "An absent or empty TCP port selects 5683.",
         "Keep TCP and UDP identities separate even when the port number matches."),
        ("8.5",1840,1862,"URI defaults",
         "Use the destination IP literal and TCP port as general defaults. Negotiated SNI or the WebSocket handshake Host supplies Uri-Host in the corresponding client direction.",
         "Record the actual role and binding. An explicit override is a different case."),
    ]
    return [dict(section="8323/"+s,first=a,last=b,role=role,expectation=rule,boundary=limit)
            for s,a,b,role,rule,limit in rows]
