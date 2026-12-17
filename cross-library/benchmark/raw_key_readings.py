"""Raw public keys and ECDHE-ECDSA CCM in the DTLS 1.2 Plugtest reference chain."""


def populate(add):
    for doc,section,start in (("7250","2",196),("7251","1.1",151)):
        terms=" ".join(f"{j}.{k}" for j in range(start,start+2) for k in range(1,6))
        add(doc+"/"+section,terms,"Document convention","Interpret the listed terms under RFC 2119.",
            "The glossary gives no endpoint evidence.",kind="Terminology")

    def key(section,lines,role,rule,scope):
        add("7250/"+section,lines,role,rule,scope)

    key("3","255","Raw key sender","Carry DER-encoded SubjectPublicKeyInfo in the Certificate payload.",
        "Check the structure, algorithm and key, separately from peer identity validation.")
    add("7250/3","266","ASN.1 syntax","The OPTIONAL keyword qualifies the parameters field in AlgorithmIdentifier.",
        "Apply the rules for the selected algorithm. This is not an independent protocol option.",kind="Syntax")
    key("4.1","408","Client offering its own credential","Exclude types that are unavailable or not configured for use with the peer.",
        "Possessing a credential alone cannot establish permission to present it to that peer.")
    key("4.1","414","Client offering its own credential","Omit client_certificate_type if there is nothing beyond default X.509 to offer.",
        "Evaluate separately from the ability to process the server credential.")
    key("4.1","417","Client indicating accepted server credentials","Exclude types that the client cannot process.",
        "A client need not possess a credential of every type it can verify.")
    key("4.1","422","Client indicating accepted server credentials","Omit server_certificate_type if only the default or no type remains.",
        "Compare each extension independently against its configured list.")
    key("4.2","456 461 463","Negotiating server requesting a client credential",
        "Select a client type the client offered, indicate the selection and send CertificateRequest.",
        "Apply after successful type negotiation. Check the full handshake flight. CertificateRequest is a handshake message.")
    key("4.2","472","Negotiating server","Omit client_certificate_type if no request is sent or if no supported client credential matches.",
        "Distinguish this omission from failure to agree a certificate type under the opening rules of §4.2.")
    key("4.2","479","Server selecting a raw key","Carry SubjectPublicKeyInfo when the client offered and the server selected a raw server key.",
        "Check a single selected server type. Pre-shared-key exchanges cannot satisfy this check.")

    def ec(section,lines,role,rule,scope):
        add("7251/"+section,lines,role,rule,scope)

    ec("2","200","ECC peers","Prefer curves whose cofactor is one.",
       "Keep key exchange parameters separate from certificate capabilities.")
    ec("2","203 204","ECC peers","Support uncompressed points. Other point representations are optional in the original profile.",
       "Check the adopted ECC specification as well. One successful exchange does not exercise every format.")
    ec("2","206 207","ECC peers","The client should offer the curves extension and the server should expect it.",
       "Observe both the offer and server choice. Preserve the negotiated version.")
    ec("2","209","ECC client","The point-formats extension is optional in this text.",
       "Its absence alone cannot establish lack of uncompressed point support.")
    ec("2","212","Implementation","Use of the RFC 6090 algorithms is an implementation choice.",
       "A suite code cannot establish which implementation was used.")
    ec("2","216","Server using certificates","The original profile quotes RFC 4492 on ECDSA-capable server keys and ECDSA signatures.",
       "RFC 8422 obsoletes RFC 4492. Resolve effective certificate policy before grading. Do not require a certificate signature on a raw key.")
    ec("2","220 222","Certificate peers","Prefer advertising signature and hash support and applying the same criteria to a client certificate when used.",
       "Separate the certificate path from raw public keys.")
    ec("2.2","253","Profile owner","Prefer a consistent strength for the chosen AES, curve and hash parameters.",
       "The recommendations distinguish AES-128 from AES-256. Record the exact choices.")
    ec("3","266 267","Negotiating peers","Do not use these suites below TLS 1.2 or offer them without offering TLS 1.2 or later.",
       "Apply the corresponding DTLS version and suite space. This is not a TLS 1.3 suite definition.")
    ec("3","269","Server","Exclude these suites when selecting an older protocol.",
       "An offer alone cannot establish the selection.")
    ec("3","275","Client","Check the protocol version and issue a fatal illegal_parameter alert for an incompatible earlier selection.",
       "Keep version failure separate from the credential checks in DTLS_05 and DTLS_06.")
    ec("A","471","AES-128 profile","Prefer support for secp256r1 and SHA-256 for either tag length.",
       "The recommendation concerns supported parameters. Record what was actually negotiated.")
    ec("A","476 477","AES-256 profile","Prefer support for secp384r1 and SHA-384. Support for secp521r1 with SHA-512 is optional here.",
       "This does not establish applicability to the AES-128 workload.")


def context():
    items=[
        ("7250/4.1",402,406,"Client","Send separate preference-ordered lists, even for a single offered type.",
         "The two directions can have different lists."),
        ("7250/4.2",427,442,"Server","Distinguish absent extension support, no common type and successful negotiation.",
         "The stated fatal unsupported_certificate for no common type differs from failed identity validation."),
        ("7250/4.3",491,494,"Raw key server","Verify the client public key by an out-of-band mechanism.",
         "Keep DTLS_06 separate from the opposite direction."),
        ("7250/4.4",498,501,"Raw key client","Authenticate the server using a trusted out-of-band binding.",
         "The final phrase says client despite the server-authentication heading. Compare §5.1. This interpretation has no verified erratum."),
        ("7250/5.1",530,536,"Raw key client","The example client verifies the key provided by the server.",
         "The example does not require DANE as the sole mechanism."),
        ("7250/6",689,698,"Both peers","Specify the external association of identifier and key and check the association's status.",
         "Negotiation cannot establish a correct identity binding."),
        ("7250/7",737,752,"Profile owner","Use raw key type 2. The registry assigns client and server certificate-type extensions 19 and 20.",
         "Erratum 5013 is held for update. CoAP#4 DTLS_04 through DTLS_07 list historical 122 and 123."),
        ("7251/2",162,169,"Profile owner","For ECDHE-ECDSA AES-128 use C0AC for CCM and C0AE for CCM with an eight-byte tag.",
         "The raw-key Plugtest name and number conflict. Record both before assessing a modern adaptation."),
        ("7251/2",185,189,"DTLS record sender","Apply RFC 6655 with the epoch followed by the record sequence number for the DTLS field.",
         "This identifies the field layout. Check nonce use independently.")
    ]
    return [dict(section=s,first=a,last=b,role=role,expectation=rule,boundary=scope)
            for s,a,b,role,rule,scope in items]
