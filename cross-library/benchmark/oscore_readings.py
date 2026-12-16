"""Role and evidence limits for RFC 8613 message processing and block transfer."""


def populate(add):
    def r(section,lines,role,rule,limit):
        add("8613/"+section,lines,role,rule,limit)

    r("4.1.3.4","1088","OSCORE endpoint","Support for blockwise transfer is optional.",
      "Distinguish lack of support from failure on a declared profile.")
    r("4.1.3.4.1","1102 1104","Inner block sender","Segmentation before protection is optional. Protect the resulting block options as Inner.",
      "Authenticate and inspect each block. Outer segmentation is a separate operation.")
    r("4.1.3.4.1","1105","Inner block recipient","Process OSCORE before using the Inner block options.",
      "A decoded transcript alone cannot establish the order inside the receiving library.")
    r("4.1.3.4.2","1111","Proxy","Outer block options may segment the protected message hop by hop.",
      "These fields themselves have no end-to-end integrity protection.")
    r("4.1.3.4.2","1118","Application supporting both features","Set a maximum unfragmented size in policy accounting for endpoint limits.",
      "A successful 2,000-byte Inner transfer does not establish a configured maximum.")
    r("4.1.3.4.2","1129","Sending endpoint","Prefer Inner blocks above the policy maximum.",
      "Record the actual configured limit and the segmentation layer.")
    r("4.1.3.4.2","1133 1137","Outer block recipient","Process Outer blocks first. Continue OSCORE on full assembly within the bound and discard on overflow.",
      "Check boundary lengths, incomplete input and recovery. A pure Inner transfer cannot exercise this.")
    r("4.1.3.4.2","1142","Proxy","Mitigate ambiguity between concurrent transfers to the same server.",
      "A Request-Tag is one possible mechanism. Record the layer and overlapping operations.")
    r("7.2","1980","Context owner","Maintain nonce uniqueness per AEAD key.",
      "Public C.1 vectors intentionally recur in isolated fixtures. Equal input bytes do not establish new encryption.")
    r("7.2","1985","Concurrent sender","Read and increment the sender sequence atomically.",
      "Two distinct server processes do not exercise this operation in one context.")
    r("7.2.1","1990 1991","Context owner","Use the algorithm limit below 2^40 and stop using that Sender Context when the sequence exceeds the limit.",
      "Small fixture sequence numbers provide no exhaustion evidence.")
    r("7.2.1","1993","Context owner","Arrange a new security context in advance where needed.",
      "The context acquisition procedure is outside this specification.")
    r("7.3","2009","Observe client","Prefer periodic re-registration to renew notification freshness.",
      "A bound ordinary response gives no evidence of registration renewal. See also the corrected liveness passage.")
    r("7.4","2030 2033","Request recipient","Check freshness in the replay window and stop processing a repeated sequence number.",
      "A duplicate can be handled before OSCORE. A client timeout cannot prove which layer stopped work.")
    r("7.4","2034 2035 2037","Request recipient","A 4.01, an Outer Max-Age of zero and a diagnostic are optional on a replay failure.",
      "An additional unprotected message cannot authenticate the reason or establish the server's state.")
    r("7.4","2041","Ordered end-to-end recipient","A strict successor check is an option on a reliable ordered end-to-end path.",
      "The Windows UDP fixture cannot establish applicability of that alternative.")
    r("7.4","2054","Request recipient","Make validation and update of replay protection atomic.",
      "Check the successful update in §8.2. Serial observations give no concurrency guarantee.")
    r("8","2148","Both endpoints","Associate the Token with the security context and request Partial IV for the response.",
      "Verify the cryptographic request binding. The visible Token is insufficient.")
    r("8","2151 2153","Both endpoints","Release after successful protection or verification is permitted. Retain active observation associations.",
      "Follow all notifications and cancellation before assessing lifetime.")
    r("8.1","2161","Request sender","Select the resource context, form authenticated inputs, advance the sequence, protect and encode the request.",
      "Check encoded bytes and sequence history separately. Key management and persistent state need their own evidence.")
    r("8.2","2193","Request recipient","Discard the outer code and Class E options. Resolve context, check replay, authenticate and reconstruct before application processing.",
      "An offline decoder can establish message contents. Internal processing order needs further evidence.")
    r("8.2","2204","Request recipient","Deriving a new context is an optional way to resolve the recipient.",
      "A fixed test context exercises no derivation during lookup.")
    r("8.2","2209","Request recipient","Stop on failed decompression, decoding or context lookup.",
      "Separate failure classes and check the absence of application processing.")
    r("8.2","2212 2213 2214","Request recipient","On a decode failure a 4.02, zero Outer Max-Age and diagnostic text are optional.",
      "A particular diagnostic string is unnecessary for conformance.")
    r("8.2","2219 2220 2221","Request recipient","On missing context a 4.01, zero Outer Max-Age and diagnostic text are optional.",
      "Distinguish a missing context from a failed integrity check.")
    r("8.2","2251","Request recipient","Stop processing if decryption including integrity verification fails.",
      "A timeout alone cannot establish a rejection or a zero effect.")
    r("8.2","2252 2253 2254","Request recipient","An unprotected 4.00, zero Outer Max-Age and diagnostic text are optional on decryption failure.",
      "Record a visible response even when the client reports timeout.")
    r("8.3","2277","Response sender","Protect application replies including CoAP errors using the request association.",
      "OSCORE errors from request processing steps 2, 3 and 6 are unprotected.")
    r("8.3","2310 2312","Response sender","Include the new Partial IV when used. Omit it when using the request nonce.",
      "Check both branches separately and apply the additional Observe rules where relevant.")
    r("8.4","2361","Response recipient","Discard the outer code and Class E fields. Resolve the associated context, verify and reconstruct the response.",
      "Erratum 8230 on unusable contexts is held for an update. No context invalidation claim follows.")
    r("8.4","2395","Response recipient","Stop on the specified response verification failures.",
      "Inspect client delivery and subsequent progress. Apply §8.4.2 for observation failures.")
    r("8.4.2","2440 2442","Observe client","Stop processing on error without canceling the observation or immediately re-registering in response.",
      "A one-shot exchange cannot verify observation continuity or retry policy.")


def context():
    items=[
        ("7.1",1973,1976,"Response binding","Retain the request identifier inputs for all responses.",
         "Retaining a Token alone cannot demonstrate this binding."),
        ("7.3",1998,2002,"Application","Use a separate freshness mechanism when the security context age is insufficient.",
         "An authorized message need not be recent."),
        ("7.3",2010,2012,"Response recipient","Verified erratum 8229 rules out a server liveness inference from response binding alone.",
         "Even a valid response cannot establish when a misbehaving peer created it."),
        ("8.2",2257,2263,"Request recipient","Update the replay window after successful verification and pass the reconstructed request to CoAP.",
         "A final application value can conceal intermediate effects."),
        ("8.2.1",2267,2272,"Request recipient","Process Outer request blocks before the regular OSCORE steps.",
         "Check the maximum size as well. Inner Block1 cannot cover this rule."),
        ("8.4.1",2399,2404,"Response recipient","Process Outer response blocks before the regular OSCORE steps.",
         "Inner Block2 cannot cover this rule."),
    ]
    return [dict(section="8613/"+s,first=a,last=b,role=role,expectation=rule,boundary=scope)
            for s,a,b,role,rule,scope in items]
