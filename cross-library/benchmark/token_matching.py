"""Token binding across the base protocol and the conditional RFC 9175 update."""


def populate(add):
    def token(position,role,rule,limit):
        add("7252/5.3.1",position,role,rule,limit)
    token("1901","Server","Return the complete request token unchanged in each response.",
          "Distinguish a response from an Empty ACK or Reset. Extended lengths use RFC 8974.")
    token("1915","Client","Prefer distinct active tokens for requests sharing an endpoint pair.",
          "Check concurrent requests. EID 5284 was rejected. See RFC 9175 §4.2 for secure operations.")
    token("1926","Client without transport protection","Prefer unpredictable, randomized request tokens.",
          "Deterministic test values are unsuitable evidence of production randomness.")
    token("1932","Internet-connected client","Prefer at least 32 random bits in the token.",
          "Loopback fixtures do not exercise this deployment condition.")
    token("1943","Token recipient","Treat another endpoint's token as opaque.",
          "Exact echo probes sample observable behavior. They cannot prove all internal assumptions.")

    def match(position,rule,limit):
        add("7252/5.3.2",position,"Client",rule,limit)
    match("1951","Associate the response source with the endpoint addressed by the request.",
          "Test both matching and different sources. A one-source relay cannot test the latter.")
    match("1955","Match the ACK message ID to the confirmable request for piggybacked replies.",
          "A matching token alone does not suffice.")
    match("1956","Match the entire token on a piggybacked reply.",
          "A timeout after a wrong suffix and then a matching ACK with the same MID is inconclusive about acceptance.")
    match("1958","Match a separate response by token at the expected endpoint.",
          "The new response message ID does not identify the original request.")
    add("9175/4.1","1025 1025.2","Background","Contrast with the base recommendation about concurrent tokens.",
        "Both words describe the earlier specification. Apply the actual update in §4.2.",kind="Background")
    secure = ("Applies to secure client operations lacking cryptographic response binding. "
              "Unprotected UDP tests cannot qualify this behavior. See §5.1 for reuse conditions.")
    add("9175/4.2","1049","Secure client","Prevent a response from being misassociated through token use.",secure)
    add("9175/4.2","1055","Secure client","Prefer a sequence starting at zero for each new or rekeyed connection.",secure)
    add("9175/5.1","1174","Secure client","Prefer the sequence approach outside the specified exceptions.",secure)


def context():
    return [
        dict(section="7252/5.3.2",first=1967,last=1970,role="Client",
             expectation="Reject an unexpected response according to the message processing rules.",
             boundary="A client can ignore the wrong response and still fail a two-ACK fixture."),
        dict(section="9175/5.1",first=1145,last=1160,role="DTLS client",
             expectation="Without external knowledge, generic CON binding requires no retransmission and a piggybacked reply.",
             boundary="For Observe also check registration, renewals, cancellation and earlier DTLS sequence numbers."),
        dict(section="9175/5.1",first=1162,last=1172,role="Secure client",
             expectation="Single-server TLS without Observe permits reuse after the previous response. Cryptographically "
                         "bound responses have their own exception.",
             boundary="OSCORE binding does not waive the ordinary matching rules or demonstrate server liveness."),
        dict(section="9175/5.1",first=1177,last=1186,role="Secure client",
             expectation="Avoid sequence encoding collisions, including tokens containing serialized state.",
             boundary="Check actual encoding and state transitions. A single accepted exchange cannot establish this.")
    ]
