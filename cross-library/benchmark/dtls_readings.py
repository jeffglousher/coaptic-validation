"""Role-specific checks for DTLS 1.2 and the AES-CCM profiles. Apply no 1.3 credit."""


def populate(add):
    for doc,section,first in (("6347","1.1",233),("6655","2",127)):
        words=" ".join(f"{n}.{i}" for n in (first,first+1) for i in range(1,6))
        add(doc+"/"+section,words,"Document convention","Apply RFC 2119 to the terms in the document.",
            "This list creates no new endpoint test.",kind="Terminology")

    def c(section,lines,role,rule,limit,correction=None):
        add("6655/"+section,lines,role,rule,limit,correction=correction)

    c("3","158","CCM record sender","Use a 12-byte nonce with four implicit and eight explicit bytes.",
      "Section 4 adopts this construction for PSK. The explicit field alone does not establish the full input.")
    c("3","184","CCM record sender","Preserve distinct explicit nonce values across encryptions under one key.",
      "The published sentence names GCM. Erratum 3760 proposes CCM and is held for update. Read §8.2 as well. "
      "Retransmission of identical bytes is not evidence of a second encryption.")
    c("3","187","CCM record sender","The 64-bit record number is one possible explicit value if uniqueness holds.",
      "Verified erratum 3761 clarifies lines 190–191. Form the DTLS value from the 16-bit epoch followed by "
      "the 48-bit sequence number in wire order. The choice remains optional.",correction="3761")
    c("5","258","CCM peers","Do not negotiate the listed suites with a pre-TLS-1.2 protocol.",
      "Map DTLS to the corresponding TLS generation. Do not order DTLS versions by increasing wire value.")
    c("5","259","CCM client","Offer these suites only with support for at least TLS 1.2 in the offer.",
      "An offer does not establish selection. Apply the suite rules of the actual negotiated protocol.")
    c("5","261","CCM server","Exclude the listed suites when selecting an earlier protocol version.",
      "Check the ServerHello selection, including when the client offered multiple versions.")
    c("5","265","CCM client","Check the selected version and issue fatal illegal_parameter on an incompatible version.",
      "A client error alone cannot identify an alert or its level.")

    def d(section,lines,role,rule,limit):
        add("6347/"+section,lines,role,rule,limit)

    epoch="Track each direction and association. Reconnect counts cannot show an epoch or counter boundary."
    d("4.1","465","Epoch management","Keep epoch values distinct for twice the TCP maximum segment lifetime.",
      "Consider the stronger no-wrap rule too. Reported 4104 does not delete the published wording.")
    d("4.1","472 473","Record receiver","Prefer dropping earlier epochs. With significant loss, retaining prior state for reordering is allowed up to one default TCP MSL.",
      "The incomplete-handshake rule below is distinct. Check retention and release in the actual implementation.")
    d("4.1","479","Handshake receiver","Continue to accept valid old-epoch traffic until handshake completion.",
      "Correlate against the active association and other validity rules. Late arrival by itself proves no processing.")
    d("4.1","484 486","Record receiver","New-context data arriving early can be buffered or dropped. Over reliable transports prefer deferring processing until completion.",
      "Do not send application data before the initial handshake completes. Rehandshakes have a separate exception.")
    d("4.1","498","Rehandshake receiver","Wait for Finished unless resuming the session or keeping exactly the same security parameters.",
      "Check the current association and parameters. A fresh session on a reused port cannot establish the exception.")
    d("4.1","501","Record sender","Replace cipher state by rehandshake or end the association before the sequence number wraps.",epoch)
    d("4.1","511 512","Epoch management","Prevent wrap by establishing a new association and ending the old one under §4.2.8.",epoch)
    d("4.1.1","519","Datagram sender","Contain each complete record within one datagram.",
      "Walk every record boundary. A datagram can contain several records and IP may fragment the datagram.")
    d("4.1.1","520","Upper protocol","Prefer record sizes that fit the supplied path estimate.",
      "Calculate the protected size. A relay byte cap does not measure path MTU.")
    def size(lines,role,rule,limit):
        d("4.1.1.1",lines,role,rule,limit)

    size("578","Record and handshake layers","Prefer the path-size behaviors in this section when applicable.",
         "Keep transport support, interface behavior and actual datagram sizes separate.")
    size("584","UDP adapter","Prefer exposing the IP layer path MTU estimate to the caller.",
         "Verify availability and reported value. A loopback size does not establish a remote path.")
    size("587","DCCP adapter","Prefer exposing the current path estimate.","DCCP scope only.")
    size("592","Upper protocol over TCP or SCTP","Respect the 16,384-byte record input limit even with transport reassembly.",
         "Distinguish record input from protected output and separate datagram framing.")
    size("595","Record layer","Prefer exposing the anticipated size increase to callers.",
         "Check the negotiated algorithm. Padding and compression can make this an estimate.")
    size("602","Record layer","Pass transport size errors to the upper protocol.",
         "Verify a real transport indication or send refusal. Silent loss cannot establish propagation.")
    size("604 609","Record layer","Preserve discovery mechanisms and expose supported IPv4 DF or IPv6 local-fragmentation controls.",
         "Recommendation depends on lower-layer facilities. Check endpoint control separately from the observed path.")
    size("629 632","Handshake sender","Prefer prompt fragmentation after a too-large indication using known path information.",
         "Separate the handshake decision from upper-layer application sizing.")
    size("636","Handshake sender","With unknown path size and repeated unanswered retries, prefer smaller records and fragment as needed.",
         "The example retry count is advisory. Record actual sizes and progress.")
    bad="Reported 4105 concerns duplicated prose in §§4.1.2.1 and 4.1.2.7. Apply the stated conditions together."
    d("4.1.2.1","662 667 668","Record receiver","A MAC error need not end the association. Prefer quiet discard of invalid input. Diagnostic logging is permitted.",bad)
    d("4.1.2.1","670","Receiver choosing an alert for an invalid MAC","Use fatal bad_record_mac and terminate the connection state.",
      "Check the actual cause and alert. An application timeout cannot identify either. "+bad)
    d("4.1.2.2","690","Cipher selection","Exclude RC4 from DTLS.","Check the selected suite. One selection cannot establish the whole policy.")
    add("6347/4.1.2.5","705","Cipher suite author","Declare DTLS applicability and any adaptations when registering a new suite.",
        "Registration scope. Keep implementation evidence separate.",kind="Registry procedure")
    replay="Record numbers are per epoch and direction. Verify receiver state separately from the on-wire sequence."
    d("4.1.2.6","712 715","Record receiver","Prefer sliding-window validation. Start the receive counter at zero for the session.",replay)
    d("4.1.2.6","717 719","Record receiver","Reject duplicates in the relevant sequence space. Prefer checking immediately after session matching.",replay)
    d("4.1.2.6","726 735 736","Receive window","Support at least 32 positions. Prefer 64 by default. Other sizes above the minimum are possible.",
      "Check both the configured window and behavior at its boundaries. This is not an OSCORE window requirement.")
    d("4.1.2.6","750","Record receiver","Discard records that fail integrity checks. Only authenticated records advance the window.",replay)
    d("4.1.2.7","758 759","Record receiver","Prefer silent discard while retaining the association. Diagnostic logging is optional.",bad)
    d("4.1.2.7","760 766","Receiver choosing alerts","Use fatal level if alerting on an invalid record. Avoid this choice for UDP.",
      "The recommendation is transport dependent. An encrypted Alert record does not establish its level.")
    def hello(lines,role,rule,limit):
        d("4.2.1",lines,role,rule,limit)

    hello("819","Server","HelloVerifyRequest can precede the stateful exchange.",
          "Account for the new-handshake default, deployment scope and resumption separately.")
    hello("821 903","Client","Repeat ClientHello with the cookie. Keep version, random, session ID, cipher suite list and compression choices unchanged.",
          "Compare the two messages within a handshake. Review extensions separately in light of reported 3917.")
    conflict=("Reported 4103 flags incompatible guidance within §4.2.1. Show HelloVerifyRequest and ServerHello "
              "versions separately and withhold a version-consistency verdict until the profile resolves the conflict.")
    hello("887","Server","The first version paragraph prefers DTLS 1.0 formatting for HelloVerifyRequest.",conflict)
    hello("889 892","Client","Treat the verification version as a format hint. A 1.0 hint does not imply a negotiated downgrade.",conflict)
    hello("906 919","Server","Prefer binding the listed offer parameters to the cookie and verifying them without per-client state.",
          "A matching cookie on the wire cannot establish validation policy or storage use.")
    hello("907","Server","The next version paragraph requires the verification and selection version fields to agree.",conflict)
    hello("910","Client","That paragraph also requires checking agreement on receiving ServerHello.",conflict)
    number=("The published field is the record sequence number. Reported 5186 discusses the distinct handshake "
            "message_seq. No reported substitution is treated as verified.")
    hello("912","Server","Use the triggering ClientHello record number for HelloVerifyRequest.",number)
    hello("929 932","Server","Start ServerHello at the matching ClientHello record number, then advance normally once state exists.",number)
    hello("946 948 949 950","Server","Prefer a cookie on each new handshake and enable this by default. A suitable environment or resumed session permits omission.",
          "Document which exception applies. An unchanged address alone does not demonstrate resumption.")
    hello("960 974","Client","Be ready for a cookie on every handshake. Prefer answering a further challenge with the newly supplied value.",
          "A single observed challenge cannot establish handling of multiple challenges.")
    hello("968","Server","Prefer processing an invalid cookie as an absent one.",
          "Check reachability validation independently of final application success.")
    d("4.2.2","1051","Handshake receiver","Discard messages below the expected handshake sequence number.",
      "Treat retransmission of a prior flight under §4.2.4 separately. See reported 8089 on syntax ordering.")
    d("4.2.2","1052 1052.2","Handshake receiver","Prefer queuing future sequence numbers. Discard is permitted.",
      "Preserve in-order processing. Record which behavior the endpoint exposes.")
    d("4.2.3","1057","Handshake sender","Fit each transmitted fragment in its carrying datagram.",
      "A logical handshake message may span records. Do not require it to fit in one packet.")
    d("4.2.3","1072 1073 1074","Handshake sender","Use ranges no larger than the maximum fragment. Cover the whole message and prefer disjoint ranges.",
      "Verify offsets, complete length and constant message sequence across fragments.")
    d("4.2.3","1084 1085","Handshake receiver","Accumulate fragments until complete and handle overlaps.",
      "Unfragmented handshakes cannot exercise reassembly, duplicate coverage or resource recovery.")
    d("4.2.4","1286","Last-flight sender","While finished, repeat the last flight on receipt of the peer's repeated last flight for at least twice the default TCP MSL.",
      "Usually the server, but the client in resumption. Require retransmission evidence through the applicable interval.")
    d("4.2.4","1310 1313","Receiver before Finished","Buffer or discard new-epoch application traffic pending Finished. Early data arrival may prompt immediate final-flight retransmission.",
      "Use authenticated handshake state. Wire ordering alone does not identify successful processing.")
    d("4.2.4.1","1323","Handshake timer","Prefer a one-second start and exponential doubling up to a ceiling of at least 60 seconds.",
      "Measure actual handshake retries. A client process timeout or CoAP transmission interval cannot substitute.")
    d("4.2.4.1","1332","Handshake timer","Prefer keeping the backoff value until loss-free transmission.",
      "A reset is permitted after success or a sufficiently long idle interval of at least ten current timer durations.")
    d("4.2.5","1354","Handshake sender","Handle ChangeCipherSpec in the same flight as its Finished for retransmission and timeout.",
      "Co-location in one datagram does not establish retransmission behavior.")
    add("6347/4.2.5","1363","Future mode designer","Preserve unambiguous ordering around ChangeCipherSpec.",
        "This is a design constraint on new modes.",kind="Protocol design")
    d("4.2.6","1371","Transcript calculation","Compute Finished over handshake messages in unfragmented form.",
      "Include the DTLS handshake fields. A visible record header alone cannot verify the calculation.")
    d("4.2.6","1374","Transcript calculation","When using cookies omit the initial ClientHello and HelloVerifyRequest from CertificateVerify and Finished.",
      "Distinguish the initial offer from the one carrying the cookie.")
    d("4.2.7","1381 1383","Alert handling","Prefer a fresh alert on repeated input that warrants one. Detect persistent invalid messages and prefer ending local state.",
      "Keep separate the recommendation to discard invalid records silently. Alerts themselves have no retransmit timer.")
    quartet="Requires an existing association. A stable server-visible port cannot prove prior state was live."
    d("4.2.8","1396","Server on an existing tuple","Prefer proceeding with a new epoch-zero ClientHello.",quartet)
    d("4.2.8","1396.2","Server on an existing tuple","Keep the existing association until a cookie exchange or a complete handshake demonstrates reachability.",quartet)
    d("4.2.8","1408","Server on an existing tuple","Abandon the previous association once a correct Finished arrives.",quartet)
    d("5","1525 1527","Handshake peers","Prefer cookies unless the environment justifies omission. Require client readiness on each handshake.",
      "Same conditions as §4.2.1. Do not double-count the evidence.")
    d("5","1530","Record receiver","Prefer retaining the association on invalid records.",
      "Read together with §4.1.2.7 and its constraints on optional alerts.")
    add("6347/7","1554","Registration author","Specify whether each newly assigned TLS identifier is suitable for DTLS.",
        "Review registry and source separately from runtime capability.",kind="Registry procedure")


def context():
    rows=[
        ("6347/4.1",418,426,"Version field","Read FEFD as the DTLS 1.2 record version.",
         "Reported 4642 concerns the explanatory comparison. Keep the negotiated version separate."),
        ("6347/4.1",434,446,"Record framing","Track fragment length and advance the explicit record number independently from zero for each epoch.",
         "Reported 5026 concerns the plaintext length limit. Do not compare encrypted length to a plaintext bound."),
        ("6347/4.1.1",524,533,"Association mapping","Bind the transport endpoints and parse consecutive records beginning at the start of each datagram.",
         "Preserve the server-visible tuple when using a relay. No connection identifier extension is assumed."),
        ("6347/4.2.3",1075,1081,"Handshake fragment","Keep total length and message number constant. Match offset and fragment length to the covered bytes.",
         "An unfragmented message starts at zero and covers the complete length."),
        ("6347/4.2.4",1255,1272,"Handshake progress","Timeout or a repeated flight leads to resending and restarting the timer. Partial reception alone leaves state and timer unchanged.",
         "Keep transmission, receipt, authentication and application processing distinct."),
        ("6655/3",190,191,"CCM record sender","For a DTLS sequence-based explicit field use epoch first and the 48-bit record number second.",
         "Verified correction 3761. It clarifies order and the field name without requiring the optional construction."),
        ("6655/4",233,250,"PSK profile","Separate PSK and DHE-PSK by numeric suite. Use the §3 nonce construction and the TLS 1.2 SHA-256 PRF.",
         "Reported 3987 concerns two suite names. Preserve the numeric selection independently of the displayed name."),
        ("6655/6.1",289,298,"AES-128-CCM-8","Account for an eight-byte tag appended to the encrypted bytes.",
         "The explicit nonce and record header add overhead outside this AEAD output."),
        ("6655/6.2",302,311,"AES-256-CCM-8","Use the AES-256 definition and eight-byte tag for this profile.",
         "Reported 3990 concerns the algorithm label at the end of this subsection. Keep the 128 and 256 profiles distinct."),
        ("6655/8.2",329,332,"CCM sender","Prevent counter reuse within a key context.",
         "Repeated trials with fresh endpoints cannot show the lifecycle of a key."),
    ]
    return [dict(section=s,first=a,last=b,role=r,expectation=rule,boundary=scope)
            for s,a,b,r,rule,scope in rows]
