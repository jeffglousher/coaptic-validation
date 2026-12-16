"""Scoped readings of RFC 9175 section 3, including rules without keywords."""


def populate(add):
    add("9175/3.2.1","738","OSCORE endpoint",
        "Inner and Outer Request-Tags are independent choices for end-to-end and hop-by-hop operations.",
        "Exercise both scopes and unrelated values through a proxy. UDP evidence is insufficient.")
    add("9175/3.3","767","Cache or proxy",
        "An assembled request can omit the tag for cache lookup.",
        "Never remove the distinction while selecting fragments. Require fresh and stale cached responses.")
    add("9175/3.3","778","Server",
        "Handle each Request-Tag as opaque bytes without interpreting its structure.",
        "Check empty, non-text, repeated and eight-byte values. One-byte ASCII tags are only a subset.")
    add("9175/3.4","816","Client relying on Request-Tag",
        "Do not recycle a tag for a matchable operation until the earlier one has concluded for the intended purpose.",
        "Include absence as a value. Concurrent completion and integrity-protected completion use different conditions.")
    add("9175/3.4","834","Response sender",
        "Never put Request-Tag in a response.",
        "Check both intermediate and final responses, including errors and separate replies.")
    add("9175/3.5.1","850","Client and server claiming request body integrity",
        "Protect each exchange end to end.",
        "Unprotected message equality, callbacks or transport receipts alone cannot establish this claim.")
    add("9175/3.5.1","853","Client claiming request body integrity",
        "Do not recycle the tag of an unfinished matchable operation.",
        "Include the absent tag and old abandoned transfers in the review.")
    add("9175/3.5.1","859","Client supporting transfer across endpoint changes",
        "If a protection mechanism permits continuation after an address change, consider all addresses in that context.",
        "Check whether the security mechanism permits this continuation before selecting cases.")
    add("9175/3.5.1","863","Client claiming request body integrity",
        "Treat the operation as unfinished while any sent message could still be accepted on replay.",
        "Empty ACK is insufficient. Check the security context, retransmissions and receive window independently.")


def context():
    entries=[
        ("1.1",169,182,"Operation identity",
         "Match the endpoints, method and options except Block1, Block2, Request-Tag and elective NoCacheKey options.",
         "Concurrent means a second operation exchanges a block while the client still intends to continue the first."),
        ("3.2.1",722,730,"Request sender and recipient",
         "Option 292 is a repeatable, elective cache-key option carrying zero to eight opaque bytes per occurrence.",
         "Check absent versus zero-length tags, repeats, ordering and malformed lengths separately."),
        ("3.3",759,765,"Server assembling a body",
         "Keep messages with different Request-Tag lists in different operations.",
         "The mismatched-final-block probe observes one tag per operation. It does not cover every list or proxy."),
        ("3.3",781,789,"Server retaining state",
         "Equal tags alone do not establish that operations are the same.",
         "Exercise changed options, new initial blocks and restart after abandonment."),
        ("3.3",791,797,"Capacity-limited server",
         "A server may defer a new operation with 5.03 and Max-Age or evict old state and later return 4.08.",
         "The fixture selects resumption of A. Failure to resume alone does not prove that operations were mixed."),
        ("3.4",801,813,"Request sender",
         "Keep the same tag selection through one operation. Absence is distinct from an empty value.",
         "Include different token strategies, absence and explicit zero length."),
        ("3.4",821,824,"Combined Block1 and Block2 client",
         "Carry the request tag into the Block2 phase.",
         "The single final receipt in this PUT fixture does not exercise a fragmented response."),
        ("3.5.2",917,926,"Concurrent client",
         "For concurrent requests, the client can choose a value unused by active matchable operations, including absence.",
         "Postponement is possible. Missing the B admission deadline leaves overlap unobserved."),
        ("3.5.3",930,944,"Forwarding proxy",
         "An additional tag can distinguish clients in some forwarding situations.",
         "No general proxy exemption. Exercise the proxy and both directions of fragmentation.")
    ]
    return [dict(section="9175/"+s,first=a,last=b,role=r,expectation=e,boundary=l) for s,a,b,r,e,l in entries]
