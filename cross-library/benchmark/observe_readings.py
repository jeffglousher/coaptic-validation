"""Original RFC 7641 readings. A cited Plugtest is a related scenario, never a transferred result."""


def populate(add):
    def put(section,line,role,rule,scope,kind="Scoped interpretation"):
        add("7641/"+section,line,role,rule,scope,kind=kind)

    put("1.5","420 420.2 420.3 420.4 420.5 421 421.2 421.3 421.4 421.5","Document convention",
        "Read the listed requirement terms under RFC 2119.","No independent execution obligation.","Terminology")
    put("2","490","Cache","Strip Observe when reusing a stored notification for a plain GET.",
        "A direct uncached GET does not exercise this path. Compare OBS_10 separately.")
    # Section 3.1 is shared with the token review.
    def client(section,line,rule,scope):
        put("3."+section,line,"Observe client",rule,scope)

    expiry=("OBS_04 lines 493 and 507–508 allow a new sequence after state loss and suggest Max-Age plus "
            "100 seconds. Distinguish that timing from the RFC refresh recommendation.")
    client("3.1","576","May cache and reuse a still fresh notification.",expiry)
    client("3.1","592","After Max-Age expires, do not assume that the last representation is current.",expiry)
    client("3.1","596","May refresh the observation by sending another GET with the original token.",expiry)
    client("3.1","597","In a refresh keep all original options except for the permitted ETag changes.",expiry)
    client("3.1","599","Prefer avoiding a refresh while a current cached representation is fresh.",expiry)
    client("3.1","601","Prefer waiting at least a randomized 5 to 15 seconds after expiry before refreshing.",
           expiry+" A single delay cannot establish randomization.")
    client("3.2","611","May include one ETag per applicable stored response.",
           "Validation needs stored bodies. Check the selected entity tag before any 2.03 reuse.")
    client("4","634","Treat the most recently sent notification as freshest even if arrivals are reordered.",
           "Section 3.4 uses a strict half-range comparison on 24 bits or elapsed time strictly above 128 s. "
           "An ACK to stale data is not evidence of delivery to the application.")
    unknown="Determine token recognition at this endpoint. A forgotten relation differs from one still active."
    client("5","687","Do not acknowledge a CON notification with an unrecognized token.",unknown)
    client("5","687.2","Prefer Reset for a CON notification with an unrecognized token.",unknown)
    client("5","688","Acknowledge a recognized CON notification.",
           "OBS_01 and OBS_11. Validate the peer and MID independently of freshness.")
    client("5","690","Rejecting a NON notification by Reset is optional.",
           "OBS_02. Lack of a Reset alone does not establish delivery.")
    explicit=("OBS_12 uses the original token t at lines 763 and 770 despite line 758. One is the Observe "
              "value. Forgetting a relation is also permitted. Keep reactive and explicit cancellation separate.")
    client("6","717","May cancel explicitly using the observation token in GET with Observe set to one.",explicit)
    client("6","720","Retain every other registration option except for the permitted ETag changes.",explicit)

    def server(section,line,rule,scope):
        put("4."+section,line,"Observe server",rule,scope)

    association="Key the relation by resource, client endpoint and token. Count effects or later notifications."
    server("1","743","After accepting a registration keep its representation updated while the relation persists.",
           "OBS_01, OBS_02 and OBS_09. The protocol permits intermediate states to be skipped.")
    server("1","751","Never add a duplicate relation when an entry already matches.",association)
    server("1","751.2","Replace or update the existing matching entry on a repeat registration.",association)
    fallback="A successful plain GET cannot earn registration credit. Retest after freeing capacity."
    server("1","755","May fall back to an ordinary GET when declining to register.",fallback)
    server("1","757","Omit Observe from the ordinary GET response after declining registration.",fallback)
    cancel="OBS_12. Include a no-match control and check that unrelated observers survive."
    server("1","762","Remove any matching entry on deregistration and perform the GET normally.",cancel)
    server("1","764","Exclude Observe from the deregistration response.",cancel)
    server("2","770","Echo the entire request token on each notification, including the registration response.",
           "Observe one client at a time or track relations independently. No fan-out order is prescribed.")
    server("2","776","Prefer Content or Valid for notifications.",
           "2.03 requires a validation context. It cannot stand in for a requested application body.")
    terminal="OBS_07. Include a separate read or recreation so a missing notification cannot prove removal."
    server("2","780","Prefer notifying the observer when a normal GET would now yield a non-success status.",terminal)
    server("2","792","Remove the relation after a state change that would make a normal GET unsuccessful.",terminal)
    fmt="OBS_08. Record representation changes independently of notification and terminal status."
    server("2","795","Keep the initial Content-Format on successful notifications.",fmt)
    server("2","798","Prefer 4.06 when the initial format can no longer be served.",fmt)
    server("2","799","Remove the relation when that format can no longer be served.",fmt)
    code="Distinguish notifications from ordinary GET, registration fallback and deregistration replies."
    server("2","802","Include Observe with a sequence value on each successful notification.",code)
    server("2","804","Omit Observe on non-success notifications.",code)

    fresh="Record effective Max-Age, including the RFC 7252 default when omitted. Compare OBS_04."
    server("3.1","814","Keep the observed representation current after the initial response.",
           "A bounded series of updates cannot establish unbounded eventual consistency.")
    server("3.1","819","Specify the acceptable period of possible staleness for each representation.",fresh)
    server("3.1","821","Express the application-specific freshness period using Max-Age.",fresh)
    server("3.1","830","May renew a still unchanged representation before it expires.",fresh)
    server("3.2","853","May send Valid when the new representation matches a supplied ETag.",
           "Verify ETag selection and the absence of a payload. Unconditional counter reads do not qualify.")

    serial="Record each observed value and send order per relation. A short trace cannot reveal hidden counter wraps."
    server("4","860","Encode the low 24 bits of a strictly increasing sequence number.",serial)
    server("4","862","May start the sequence at any value.",serial)
    server("4","863","Do not advance by more than 2^23 in any interval shorter than 256 seconds.",serial)
    server("4","866","Choose a sequence greater than all previous ones for the same client, token and resource.",serial)
    server("4","869","Use a current sequence at transmission.",serial)
    server("4","870","Refresh the sequence to its current value on retransmission.",
           "OBS_05 and OBS_11. A per-resource counter can stay unchanged on retry without a state change. "
           "Check the current value separately from the decision to supersede a message.")

    eventual="A strict fixture may require each controlled change. Do not turn that service rule into a general RFC duty."
    server("5","921","May skip an intermediate notification if another will follow soon.",eventual)
    server("5","923","May notify the same state more than once.",eventual)
    server("5","925","Ensure registered clients eventually observe the latest state when change stops.",eventual)
    server("5","940","Remove the relation on notification rejection by Reset or final CON retransmission timeout.",
           "OBS_05 and OBS_06. A Reset rejecting a NON can be treated as lost. A short wait cannot prove retry exhaustion.")
    server("5","964","When relying mostly on NON, use a CON notification at least once every 24 hours.",
           "A short OBS_02 run leaves this condition open.")

    pacing=("OBS_11. Track outstanding responses and notifications per client. Determine NSTART and RTT support. "
            "The five-second diagnostic has no measured RTT. Do not promote the two-second pilot.")
    server("5.1","981","Bound outstanding notifications and responses to NSTART, default one.",
           pacing+" Count CON until ACK or final timeout and NON during the required waiting time.")
    server("5.1","990","Prefer at most one NON notification per RTT on average.",pacing)
    server("5.1","992","If unable to estimate RTT, prefer at most one NON notification every three seconds.",pacing)
    server("5.1","993","Use a more conservative NON rate when feasible in that fallback.",pacing)
    supersede="OBS_11 is related. Record retransmission state, rejection, waiting times and replacement MID."
    server("5.2","1026","May replace an older notification only after the current attempt completes, retaining retry state as specified.",supersede)
    server("5.2","1032","May supersede an outstanding transmission following the ordered steps in section 4.5.2.",supersede)

    def proxy(line,rule):
        put("5",line,"Intermediary",rule,"Requires a terminating intermediary. A transparent datagram relay cannot qualify.")
    proxy("1082","Prefer registering with the next hop as an Observe client.")
    proxy("1086","If the next hop omits Observe, may poll it instead.")
    proxy("1087","If the next hop omits Observe, may also return a response without Observe.")
    proxy("1091","Decide notification count and message types independently on each serving hop.")
    proxy("1092","Generate separate Observe sequences on each hop.")
    proxy("1093","Set Max-Age according to the age of the representation held locally.")
    proxy("1098","Use one upstream registration for multiple clients of the same resource and fan out downstream.")
    proxy("1104","May register to keep the intermediary's own cache up to date.")

    discovery="Check each link-value separately. Advertising a hint does not establish successful observation."
    put("6","1112","Discovery publisher","May signal observable resources with the obs target attribute.",discovery)
    put("6","1131","Discovery publisher","Do not assign a value to obs.",discovery)
    put("6","1132","Link parser","Ignore any value supplied for obs.",discovery)
    put("6","1132.2","Discovery publisher","Include obs at most once per link-value.",discovery)
    put("6","1133","Link parser","Ignore subsequent obs occurrences in a link-value.",discovery)
    bound="Without client authentication. Check a declared bound over sustained delivery and lost acknowledgments."
    put("7","1145","Observe server","Strictly bound notifications between acknowledgments of continued interest.",bound)
    put("7","1149","Observe server","Interleave CON notifications when using NON.",bound)
    put("7","1187","DTLS Observe server","Return all notifications in the request's DTLS connection and epoch.",
        "Requires evidence of the session and epoch. Neither unprotected UDP nor OSCORE alone qualifies.")


def context():
    rows = [
        ("2",460,466,"Codec","Option 6 is elective, unsafe to forward without understanding, non-repeatable and zero to three bytes.",
         "An omitted option has no default. A present empty option encodes zero."),
        ("2",470,484,"Server","Observe zero adds a relation and one removes it. Declining can yield an ordinary GET.",
         "An identifier alone cannot establish acceptance."),
        ("2",486,488,"Cache","Exclude Observe from the Cache-Key. Responses may be reusable across ordinary and observation requests.",
         "Match the remaining key. Apply marker 7641-490-1 when serving ordinary GET."),
        ("2",498,500,"Codec","Represent Observe as a network-order unsigned integer.",
         "Apply the CoAP uint encoding rules independently of option multiplicity."),
        ("3.1",515,520,"Client","Register with a GET carrying Observe zero. Require a successful response with Observe.",
         "A 2.05 response alone is insufficient."),
        ("3.2",539,546,"Client","Recognize a 2.03 validation notification with sequence information and no body.",
         "Look up the matching stored representation."),
        ("3.3.2",626,628,"Client","Retain every candidate representation until interest ends or re-registration changes the set of tags.",
         "Exercise eviction with multiple candidate tags and later selection by 2.03."),
        ("3.4",638,652,"Client","Use a positive modular increment below 2^23 or a gap strictly over 128 seconds.",
         "Compare local timestamps with the freshest so far. Equal serials or an exact half range alone do not prove freshness."),
        ("3.5",681,684,"Endpoints","Notification types may vary independently of the request and earlier notifications.",
         "OBS_02 lines 434–438 allow occasional CON with ACK. An all-NON fixture is narrower."),
        ("3.6",701,713,"Client","Reactive cancellation can forget a relation and reject later messages.",
         "Loss can require more than one rejection."),
        ("4.4",879,885,"Server","A per-resource counter can retain the same value on retransmission if the state is unchanged.",
         "OBS_05 uses updated values. Check server state changes and the counter strategy separately."),
        ("4.5",943,961,"Server","A server can treat a Reset rejecting a NON as lost. It can use CON for later checks.",
         "A later notification alone cannot establish nonconformance. OBS_06 specifically requires CON."),
        ("4.5.2",1035,1055,"Server","Wait for the attempt, retire a rejected or exhausted relation and use a new MID on replacement.",
         "After a timeout retain transmission state, increment the retry count and double the timeout. Otherwise restart normally."),
        ("4.5.2",1057,1062,"Server","A late ACK for a superseded CON indicates continuing interest without confirming currency.",
         "Check for inadvertent removal and test subsequent delivery independently."),
        ("7",1153,1160,"Endpoints","Avoid relying on expired representations and choose an appropriate Max-Age.",
         "Check the application's tolerance for stale state."),
        ("7",1162,1169,"Server","Access control can govern relation creation. Capacity pressure can lead to ordinary GET fallback.",
         "Inspect admission, subsequent service for other clients and recovery after release."),
        ("7",1171,1173,"Intermediary","Prevent notification forwarding loops.",
         "Caching is one possible measure. Requires intermediary behavior beyond wire relaying.")
    ]
    return [dict(section="7641/"+section,first=first,last=last,role=role,expectation=rule,boundary=scope)
            for section,first,last,role,rule,scope in rows]
