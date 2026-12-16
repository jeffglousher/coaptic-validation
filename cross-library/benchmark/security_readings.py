"""Base DTLS modes and security context. Keep the version and role explicit."""


def populate(add):
    def dt(section,at,role,rule,scope):
        add("7252/9"+section,at,role,rule,scope)
    key="Assess the named DTLS 1.2 profile separately from newer handshakes. One shared backend is one implementation."
    session="Verify the association in addition to message fields. A successful handshake alone is insufficient."
    dt("","3772","Unprotected endpoint","Prefer lower-layer protection where appropriate.",
       "Report the effective link and protection. Protocol-level NoSec is unprotected at that layer.")
    dt(".1.1","3901","DTLS endpoint","Carry every CoAP message in DTLS application data.",
       "Match application traffic to the negotiated connection. DTLS_01 and DTLS_04 cover different modes.")
    dt(".1.1","3906","DTLS endpoint","Match ACK and Reset only within the same DTLS session.",session)
    dt(".1.1","3907","DTLS endpoint","Match ACK and Reset only within the same epoch.",session)
    dt(".1.1","3915","DTLS endpoint","Do not retransmit a CoAP message across epochs.",
       "Distinguish handshake loss from application retransmission. DTLS_03 and DTLS_07 alone cannot prove this.")
    dt(".1.2","3938","DTLS client","Require the original session when matching a response.",session)
    dt(".1.2","3938.2","DTLS client","Require the original epoch when matching a response.",session)
    dt(".1.2","3940","DTLS responder","Protect the response using the request's DTLS session and epoch.",session)
    dt(".1.2","3943","DTLS client","Reject an unprotected reply for a DTLS request.",
       "A separate matching unprotected request is a different exchange. Check delivery to the correct consumer.")
    dt(".1.3","3948","DTLS endpoint","Prefer supporting SNI for authority indication.",
       "Check virtual hosting separately from certificate or raw key verification.")
    dt(".1.3.1","3959","PSK endpoint","Support TLS_PSK_WITH_AES_128_CCM_8.",
       "DTLS_01–03 cover success, a credential mismatch and loss. Preserve the DTLS_02 alert conflict. "+key)
    raw="DTLS_04–07 exercise raw-key cases. A certificate run cannot supply raw public key evidence."
    dt(".1.3.2","3988","Raw public key endpoint","May have multiple raw public keys configured.",raw)
    for section,role,scope,suite,capable,curve,ext,point in [
        (".1.3.2","Raw public key endpoint",raw,"3991","3993","3994","3996","3998"),
        (".1.3.3","Certificate endpoint","The seven DTLS descriptions cover PSK and raw keys. "
         "Certificate mode needs separate evidence.","4070","4078.2","4079","4081","4083")]:
        dt(section,suite,role,"Support TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8.",scope+" "+key)
        dt(section,capable,role,"Use an ECDSA-capable key.",scope)
        dt(section,curve,role,"Support secp256r1 (P-256).",scope)
        dt(section,ext,role,"Use the supported curves and supported point formats extensions.",key)
        dt(section,point,role,"Support the uncompressed point format.",key)
    def identity(line,rule):
        dt(".1.3.2.1",line,"Raw public key identity checker",rule,
           "Review identifier support independently of raw-key negotiation and application authorization.")
    identity("4046","Support sha-256-120 identifiers when checking raw public key identities.")
    identity("4047","Prefer also supporting longer identifiers.")
    identity("4048","Support for shorter identifiers is optional.")
    identity("4050","Avoid using shorter identifiers even if supported.")
    identity("4054","Prefer supporting the binary identifier format.")
    identity("4056","For a user interface, prefer also supporting the human-speakable format.")
    dt(".1.3.2.1","4066","Provisioning authority","Prefer maintaining the list of identifiers permitted for DTLS sessions.",
       "Use test identities only. Provisioning is separate from per-message matching.")
    def cert(line,rule):
        dt(".1.3.3",line,"Certificate endpoint",rule,
           "Original certificate profile only. Record the effective identity policy and applicable later standards separately.")
    cert("4077","Require ECDSA signatures with secp256r1 for this certificate profile.")
    cert("4078","Require SHA-256 for the signature.")
    cert("4107","When absolute time is available, prefer checking certificate validity dates.")
    cert("4108","Validate certificates with functionality equivalent to RFC 5280 §6 as appropriate for the security requirements.")
    cert("4112","With SubjectAltName, match the request authority to a CoAP URI authority in a URI entry.")
    cert("4115","Only when SubjectAltName is absent, the original rule uses Common Name matching without wildcards.")
    cert("4129","With both a certificate and a shared key, the original profile prefers a suite using the shared key.")
    add("7252/11.2","4505","Caching proxy","Never serve a stored value to a request below the forwarding security requirement.",
        "Exercise equivalent and differing transport policies independently of freshness.")
    add("7252/11.2","4511","Shared cache","Allow shared coaps reuse only with equivalent access control decisions.",
        "Private cacheability is separate. Keep client contexts distinct.")
    add("7252/11.3","4557","Server","Avoid disproportionate reply sizes for unauthenticated requests.",
        "RFC 9175 §2.6 adds the server recommendation at 9175-667-1. Keep client requirements unchanged.")
    add("9175/2.6","667","Server","Prefer 4.01 with Echo for unauthenticated clients to mitigate amplification.",
        "Updates RFC 7252 §11.3 on the server only. Evaluate disproportionate replies separately at 7252-4557-1.")
    add("7252/11.3","4572","Multicast server","Prefer requiring authentication or an appropriate source boundary.",
        "Record the trust model and actual multicast scope. No unicast substitution.")
    add("7252/11.3","4575","Multicast server","Where possible, restrict multicast support to resources that need it.",
        "Review per-resource service policy and membership.")
    add("7252/11.3","4584","Multicast endpoint","Prefer available destination metadata to distinguish multicast traffic.",
        "Verify the transport exposes the destination. Membership alone is insufficient.")
    add("7252/11.6","4776","Constrained node","Do not perform processes that need good entropy on a node without it.",
        "Capability and provisioning review only. A successful session cannot attest to entropy quality.")


def context():
    return [
        dict(section="7252/9",first=3768,last=3769,role="Base implementation",
             expectation="The original specification requires implementation of both NoSec and RawPublicKey.",
             boundary="A PSK handshake does not cover the raw public key requirement. Report partial scopes explicitly."),
        dict(section="7252/9.1.1",first=3909,last=3914,role="DTLS endpoint",
             expectation="Preserve the CoAP MID on a retry while using a new DTLS record sequence number.",
             boundary="Inspect the two layers separately, with session and epoch held constant."),
        dict(section="7252/9.1.1",first=3927,last=3933,role="Raw public key or certificate endpoint",
             expectation="Use mutual authentication. Prefer keeping the connection available for exchanges in either direction.",
             boundary="Resource recovery can require closing a connection. Measure setup and reuse separately."),
        dict(section="7252/9.1.3.2",first=3993,last=4029,role="Raw public key endpoint",
             expectation="Use SHA-256. Check Figure 14 for at least P-256, uncompressed point format and SHA-256/ECDSA "
                         "in the corresponding handshake extensions.",
             boundary="Original DTLS 1.2 suite. Check actual negotiation separately from supported values."),
        dict(section="7252/11.2",first=4501,last=4505,role="Caching client or proxy",
             expectation="Apply the original request access controls to the cached value across clients or security domains.",
             boundary="Check multi-domain clients as well as shared proxies. Freshness alone cannot authorize reuse."),
        dict(section="7252/9.1.3.3",first=4072,last=4077,role="Certificate endpoint",
             expectation="The original certificate profile specifies id-ecPublicKey, secp256r1, an uncompressed "
                         "point and SHA-256, with digitalSignature when Key Usage is included.",
             boundary="A valid path alone does not establish this profile.")]
