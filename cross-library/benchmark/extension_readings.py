"""Methods, client-specific overload and the CoAP proxy Hop-Limit option."""


def populate(add):
    for doc,section,line in (("8132","1.3",237),("8516","2",121),("8768","2",103)):
        at = " ".join(f"{n}.{i}" for n,count in ((line,5),(line+1,5),(line+2,1)) for i in range(1,count+1))
        add(doc+"/"+section,at,"Document convention","Interpret the listed requirement words in their stated scope.",
            "These entries explain terminology and give no endpoint grade.",kind="Terminology")

    add("8132/2","275","Discovery for FETCH","Prefer announcing which selector media types the resource accepts.",
        "An advertised response format does not establish the request formats.")
    add("8132/2.3.1","379","FETCH client","Include Content-Format identifying the selector body.",
        "Accept describes the desired result. Check the actual request, including any blockwise path.")
    add("8132/3","497","PATCH or iPATCH server","May create a missing target when document semantics and permissions permit.",
        "Record creation policy. Compare a patch applicable to an absent resource with one requiring existing content.")
    add("8132/3","518","PATCH or iPATCH server","Prefer an appropriate error when creation or modification fails.",
        "Check preconditions and the actual resource state, including when the response is unavailable.")
    add("8132/3","538","PATCH or iPATCH server",
        "Apply all changes atomically. No concurrent GET may observe an intermediate representation.",
        "Test a multi-change body with independently read concurrent state. Atomicity is per server.")
    add("8132/3","544","PATCH or iPATCH server","Apply no change on error or when only part of the operation is feasible.",
        "Cause a later step to fail and read back every affected field. Check reuse of capacity after refusal.")
    add("8132/3","580","Patch processor","Ensure the PATCH body suits the target's resource type.",
        "A generic byte upload cannot show patch semantics. Exercise valid syntax for an incompatible resource.")
    add("8132/3","584","Discovery for PATCH and iPATCH",
        "Prefer listing patch media types and the supported methods for each.",
        "Check PATCH and iPATCH separately per resource. A successful method call does not test discovery.")
    add("8132/3","591","Server independent of the idempotence promise","Prefer offering both PATCH and iPATCH.",
        "A constrained server relying on idempotence may specialize. The server need not prove the client's promise.")
    add("8132/3.4","850","Conflict responder","Prefer an explanation sufficient to locate the conflict.",
        "The status code alone cannot establish diagnostic quality. Use a known inconsistent target state.")
    add("8132/3.4","852","Conflict responder","May include current state to help construct a consistent modification.",
        "The diagnostic recommendation does not require disclosure of resource state.")

    add("8516/3","134","Rate-limiting server","Prefer 4.29 for a client exceeding the server's accepted request rate.",
        "Use known client-specific limits. A global capacity failure or timeout does not establish this condition.")
    add("8516/3","152","Rate-limiting server","May use a broader error such as 5.03 to slow a client that misses the signal.",
        "Separate already outstanding work from requests sent after receipt of the first 4.29.")
    add("8516/3","153","Rate-limiting server","Prefer limiting 4.29 replies in line with load shedding.",
        "Count attempts and responses over time, measure added state and verify independent client progress.")
    add("8516/4","161","Client receiving 4.29","Prefer delaying similar requests to that server until Max-Age elapses.",
        "Use 60 seconds when absent. Check explicit zero, just before expiry, at expiry and unrelated work. "
        "Receiving a response in a one-shot client does not prove backoff.")

    add("8768/1.1","91","New CoAP proxy","Implement Hop-Limit and enable it by default.",
        "Record the unmodified configuration. A direct origin and IPv6 hop-limit compression are different roles.")
    add("8768/3","132","Option recipient","Apply RFC 7252 §5.4.5 to multiple Hop-Limit occurrences.",
        "Treat excess occurrences as unrecognized elective options. Check the first value separately.")
    add("8768/3","136","Sender","Use an unsigned Hop-Limit from 1 through 255.",
        "The Table 1 length is exactly one byte. Verify both inclusive endpoints on output.")
    add("8768/3","138","Server or proxy processing Hop-Limit",
        "Reject a received value of zero or above 255 with 4.00.",
        "Declare recognition first. Check encoding and value separately. Exhaustion after a proxy decrement is different.")
    add("8768/3","151","Aware proxy","Prefer configuring insertion on relay when the option is absent.",
        "Observe both sides of the proxy and record its policy. A GET at a direct origin cannot prove insertion.")
    add("8768/3","158","Inserting proxy","Use 16 as the initial value without an explicit override.",
        "Distinguish a configured initial value from a value already present on the inbound request.")
    add("8768/3","168","Domain boundary proxy","A configured policy may remove or rewrite an incoming Hop-Limit.",
        "Require the boundary policy and direction before interpreting the outgoing value.")
    add("8768/3","176","Aware forwarding proxy","Otherwise decrement an incoming Hop-Limit by exactly one before forwarding.",
        "Observe the two messages and selected domain policy. Do not substitute changes in IP header fields.")
    add("8768/3","178","Aware caching proxy",
        "Never reuse a stored 5.08 when the new Hop-Limit exceeds the one that led to that response.",
        "Test smaller, equal and larger values with otherwise matching entries. Ordinary cache constraints still apply.")
    add("8768/3","190","Aware proxy","Stop forwarding when the decrement reaches zero.",
        "An incoming 1 exercises this rule. Check forwarding independently of the returned code.")
    add("8768/3","192","Aware proxy","Prefer recording exhaustion and replying to the peer with 5.08.",
        "Check the log and reply as distinct evidence. The forwarding prohibition is unconditional here.")
    add("8768/3","193","Implementation","Prefer supporting operator alerts for loop errors.",
        "Determine capability from configuration and a local test sink. No external notification is required.")
    add("8768/4","202","Proxy adding its identifier","Exclude ASCII space within an individual identifier.",
        "The delimiter between identifiers is a space. Test structured identifiers with synthetic names.")
    add("8768/4","220","Intermediate proxy","Do not forward a 5.08 whose diagnostic already identifies this proxy.",
        "Use exact identifier boundaries in fixture data. Also check a distinct name sharing a prefix.")
    add("8768/4","222","Intermediate proxy","Prefer logging a repeated identifier event and alerting administrators.",
        "Assess logged and locally captured alert events independently of forwarding.")
    add("8768/7","303","Boundary proxy","Policy may remove some or all of a 5.08 diagnostic before forwarding.",
        "Preserve the boundary policy. Do not publish identifying diagnostic content.")


def context():
    rows = [
        ("8516/1",91,101,"Client policy","Similarity includes the same method and request URI. An application can group a series across URIs.",
         "Declare the similarity key before the run and include independent work that should continue."),
        ("8516/1",103,108,"Overloaded server","4.29 attributes pressure to this client's rate. 5.03 covers wider service availability.",
         "Correlate offending and unaffected clients independently. A 5.03 does not identify the source of load."),
        ("8516/3",135,146,"Server","Max-Age gives the retry delay in seconds. Reserve 4.29 for the clients sending too frequently.",
         "Observe per-client signaling. Optional guidance in a payload is a separate check."),
        ("8516/4",162,164,"Client","Absent Max-Age selects 60 seconds.",
         "Do not confuse an absent option with an explicit zero or the response cache lifetime of another code."),
        ("8516/4",175,183,"Client","A first request can receive 4.29. No response is also possible under pressure.",
         "Test first use separately, including aggregation by a proxy. Silence cannot establish receipt of 4.29."),
        ("8516/5",196,206,"Client policy","Response trust depends on the underlying protection.",
         "Evaluate authenticated and unprotected signaling separately. Do not transfer an unprotected result to OSCORE."),
        ("8768/3",114,131,"Encoder","Option 16 is an elective, nonrepeatable one-byte unsigned integer with initial default 16.",
         "A 6LoWPAN test of IPv6 hop-limit compression does not exercise the CoAP option."),
        ("8768/3",141,149,"Unaware proxy","Hop-Limit is safe to forward and participates in the cache key.",
         "An unaware proxy can forward unchanged. Do not attribute loop handling to it."),
        ("8768/4",199,205,"Detecting proxy","Include a local identifier subject to RFC 7252 diagnostic conditions.",
         "The examples are illustrative. No particular identifier type is mandatory."),
        ("8768/4",207,218,"Intermediate proxy","Prepend a single identifier separated by a space when path MTU permits. Otherwise relay the diagnostic unchanged.",
         "Use synthetic identifiers and controlled sizes. Check repeated identifiers before relaying."),
        ("8768/5",233,242,"HTTP-to-CoAP proxy","Insert by default, or condition on Via or CDN-Loop by policy. Translate 5.08 to HTTP 508 with the applicable diagnostic mapping.",
         "Check request and translated response separately on the two protocol legs."),
        ("8768/5",244,257,"CoAP-to-HTTP proxy","With Hop-Limit, use Via by default or CDN-Loop under policy. Map HTTP 508 to 5.08 and apply §4.",
         "One correct mapping does not establish loop handling across repeated protocol transitions."),
        ("8132/2",254,265,"FETCH intermediary","Selection depends on the request body and options. Do not serve a cached FETCH result as a GET response.",
         "Compare the same URI with different bodies and with GET."),
        ("8132/2",287,298,"FETCH server","FETCH is safe and idempotent with respect to the target. A result body describes the selection.",
         "Compare target state before and after. Temporary calculation and result storage can still change."),
        ("8132/2",300,308,"FETCH cache","Include the body in the cache key or avoid caching FETCH responses. Apply code-specific cacheability and GET-style Max-Age.",
         "A repeated response alone does not show whether the origin was contacted."),
        ("8132/2",310,316,"Conditional FETCH","Evaluate If-Match and If-None-Match against the underlying target state.",
         "Use a case in which the target changes but the selected result stays the same."),
        ("8132/2.2",329,347,"FETCH server","Malformed input can yield 4.00. An inappropriate request format can yield 4.15.",
         "Separate syntax and media type. Use the chosen selector format and check state after errors."),
        ("8132/2.2",349,367,"FETCH server","A well-formed selection in a supported format that cannot be processed can yield 4.22. A size or computation limit can yield 4.13.",
         "A more specific applicable error can take precedence. Match the fixture's declared cause."),
        ("8132/2.3.2",401,408,"FETCH validator","An ETag refers to the selected representation. A matching selection can yield 2.03.",
         "Keep URI and tag fixed and vary the selector. Contrast with the target-state precondition."),
        ("8132/2.4",412,413,"FETCH Observe","Observe can be used as with GET.",
         "Check the selected result across changes and cancellation. A local unsupported-profile refusal is a separate outcome."),
        ("8132/2.5",417,419,"FETCH transfer","Block1 follows POST request handling. Block2 can return the selected result.",
         "Verify full selector assembly, result bytes and changed selectors across transfers."),
        ("8132/3",511,519,"PATCH or iPATCH server","Creation can yield 2.01. If-Match and If-None-Match can restrict changes.",
         "Check allowed creation separately from replacement and rejection."),
        ("8132/3",526,536,"Patch client","Both operations can change state. Only iPATCH signals idempotence.",
         "Repeat a new operation with a distinct message ID. A deduplicated retransmission cannot prove idempotence."),
        ("8132/3",548,552,"Group server","Atomicity is local to one server.",
         "Verify each target separately. No coordinated multi-server commit is implied."),
        ("8132/3",567,577,"Cache","Invalidate the indicated created resource after 2.01 and the target after 2.04. A returned body describes the action result.",
         "Test separate Location and target entries. Check cache state independently."),
        ("8132/3.4",796,825,"Patch processor","Distinguish malformed 4.00, inappropriate format 4.15 and unprocessable 4.22. More specific errors can apply.",
         "Do not collapse all failures into malformed syntax. Verify the unchanged target."),
        ("8132/3.4",827,838,"Patch processor","Distinguish a missing target that cannot be created, a failed precondition and an excessive request.",
         "Check 4.04, 4.12 and 4.13 respectively with separate causes."),
        ("8132/3.4",847,872,"Patch processor","Inconsistent state can yield 4.09. Queue or prolonged conflict resolution limits can yield 5.03.",
         "Do not infer conflict type from a generic error. Verify state after each attempt."),
        ("8132/4",907,914,"Method encoding","FETCH, PATCH and iPATCH use 0.05, 0.06 and 0.07 respectively.",
         "A process receipt with a method name cannot establish wire encoding.")
    ]
    return [dict(section=s,first=a,last=b,role=role,expectation=rule,boundary=limit)
            for s,a,b,role,rule,limit in rows]
