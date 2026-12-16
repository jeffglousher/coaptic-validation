"""Remaining RFC 7252 base message and congestion readings."""


def populate(add):
    def mark(section,at,role,rule,scope):
        add("7252/"+section,at,role,rule,scope)
    add("7252/1.2","296 296.2 296.3 296.4 296.5 297 297.2 297.3 297.4 297.5 298","Document convention",
        "Interpret the listed terms as specified by RFC 2119.","No independent endpoint grade.",kind="Terminology")
    mark("3","868","UDP sender","Use version 1 in this format.",
         "Check each outbound datagram including control messages. CORE_01 tests one exchange.")
    mark("3","870","UDP receiver","Silently ignore an unknown version.",
         "Keep separate from malformed version 1 input. Check side effects and subsequent service as well as wire silence.")
    updated=("Original base format. RFC 8974 §2.1 updates this field. Under that update 9 through 12 encode "
             "length directly, 13 and 14 introduce extensions and only 15 remains reserved. CORE_10 and CORE_11 "
             "do not establish extension support.")
    mark("3","879","Base sender","In the original format omit TKL values 9 through 15.",updated)
    mark("3","879.2","Base receiver","In the original format treat TKL 9 through 15 as a message-format error.",updated)
    error=("Distinguish a format error from an unknown option. Assess the response using the received message "
           "type and available framing under §§4.2 and 4.3. A decoder test alone gives no endpoint credit.")
    mark("3","925","UDP receiver","Treat a payload marker followed by no data as a format error.",error)
    mark("3.1","941","Option encoder","Send options in nondecreasing numeric order using deltas.",
         "Allow zero delta for a repeatable option. Inspect the encoded order before mapping numbers to values.")
    mark("3.1","1001","Option decoder","Reject delta nibble 15 as a format error except for a payload marker.",error)
    mark("3.1","1032","Option decoder","A length nibble of 15 in an option is a format error.",
         "First distinguish a payload marker at an option boundary. "+error)
    mark("3.1","1036","Option specification","An option may allow a range of encoded lengths.",
         "Apply the definition of the specific option. A length overflow can trigger §5.4.3.")
    mark("3.1","1038","Option specification","Extensions may define additional value formats.",
         "Consult the defining document before selecting a parser.")
    uint="Apply the option-specific length bounds first. Zero can be encoded as an empty sequence."
    mark("3.2","1054","Integer sender","Prefer the shortest permitted unsigned integer encoding.",uint)
    mark("3.2","1060","Integer recipient","Accept unsigned integers with leading zero bytes.",
         uint+" Compare decoded numbers, for example Content-Format in the Observe controls.")
    mark("4.1","1137","Empty message sender","Set TKL to zero for code 0.00.",
         "CORE_09 covers an Empty ACK. CORE_31 exercises Reset separately.")
    mark("4.1","1137.2","Empty message sender","End the message immediately after the MID.",
         "Inspect Empty CON, ACK and Reset. Empty NON is prohibited separately.")
    mark("4.1","1138","Empty message recipient","Any bytes following the MID are a format error.",error)
    mark("4.7","1438","Client including proxy","Limit outstanding interactions with a given server to NSTART.",
         "Count a pending CON awaiting ACK or a request awaiting its first ACK or response. Count overlap once. "
         "Default NSTART is one. Aggregate socket throughput cannot settle this per-peer obligation.")
    mark("4.7","1466","Client waiting for a response","Choose a stopping rule that respects average PROBING_RATE "
         "toward a nonresponding endpoint unless an additional congestion control mechanism modifies the rule.",
         "Covers acknowledged requests awaiting separate responses and NON requests. Measure bytes over time.")
    mark("4.7","1474","Server","Prefer application-appropriate rate limiting of responses.",
         "Measure sustained offered work and responses. A short burst does not establish a rate policy.")
    mark("4.8.1","1502","Deployment","Prefer consistent transmission parameter values in the application environment.",
         "Record both endpoint configurations. A driver deadline is not an endpoint parameter.")
    mark("4.8.1","1526","Configuration","Require congestion safety mechanisms before reducing ACK_TIMEOUT or increasing NSTART.",
         "Check RTT measurement and the declared mechanism. A successful LAN trial alone is insufficient.")
    mark("4.8.1","1531","Configuration","Never reduce ACK_RANDOM_FACTOR below one.",
         "Inspect the actual configured factor independently of individual random draws.")
    mark("4.8.1","1531.2","Configuration","Prefer a margin above one to limit synchronization.",
         "Identical-image controls with deterministic seeds cannot establish deployment jitter.")
    mark("4.8.1","1542","Configuration","When derived time values increase, make them available to all affected peers.",
         "Check nondefault exchange lifetime and retention assumptions at both endpoints.")
    mark("5.1","1706","Origin","A GET retrieves a representation without another action on the resource.",
         "CORE_01 and CORE_05 exercise GET. Inspect effects independently of returned content.")
    mark("5.1","1707","Origin","GET, PUT and DELETE must have idempotent effects.",
         "CORE_01 through CORE_03 and CORE_05 through CORE_07 cover the methods. Repeat independent requests "
         "and inspect effects. Duplicate suppression alone does not establish idempotence.")
    mark("5.2.1","1813","Client","For a CON request accept either piggybacked or separate responses.",
         "Compare CORE_01 with CORE_09 and CORE_10 with CORE_11. Match endpoint and token for both, plus the original MID for the piggybacked ACK.")
