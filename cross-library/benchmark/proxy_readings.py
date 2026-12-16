"""Cross-protocol proxy behavior and registration rules under RFC 7252 and RFC 9876."""


def populate(add):
    def proxy(sec,at,role,rule,scope):
        add("7252/10"+sec,at,role,rule,scope)
    origin="Check both protocol legs and the origin state. Direct UDP Plugtests do not exercise this proxy."
    freshness="Capture the origin's remaining freshness at conversion, including time already spent in a cache."
    proxy("","4166","Forward proxy","Map request and response semantics independently of CON/NON messaging.",origin)
    def to_http(sec,at,rule,scope=origin):
        proxy(".1."+sec,at,"CoAP to HTTP proxy",rule,scope)
    transfer="Ordinary representation transfer only. Separate payloadless 2.03 validation and RFC 8613 §§11.2–11.3 OSCORE mapping."
    to_http("1","4226","Normally send 2.05 on a successful GET.","Separate validation with 2.03 from representation transfer.")
    to_http("1","4227","Return the target HTTP resource's representation as the GET response payload.",transfer)
    to_http("1","4228","Set the corresponding CoAP Content-Format on the response.",transfer)
    to_http("1","4229","Cap Max-Age at the remaining HTTP freshness lifetime.",freshness+
            " Include payloadless 2.03 validation. An omitted Max-Age defaults to 60 s and would exceed 10 s remaining.")
    to_http("1","4231","Prefer forwarding entity tags and processing request validators.",
            "CoAP tags are strong. A weak HTTP validator cannot be assumed equivalent.")
    proxy(".1.1","4238","CoAP client","May include Accept to indicate a preferred format for a proxied GET.",origin)
    proxy(".1.1","4241","CoAP client","May supply one or more tags to validate stored GET responses.",
          "A match requests 2.03 in place of the corresponding tagged 2.05. Check tag strength and scope.")
    to_http("2","4270","Return 2.01 for a PUT creating a new resource at the request URI.")
    to_http("2","4271","Return 2.04 for a PUT modifying an existing resource.")
    to_http("3","4279","Return 2.02 for successful DELETE and for a resource already absent.")
    to_http("4","4292","Return 2.04 when POST produces no URI-identifiable resource.")
    to_http("4","4293","Return 2.01 when POST creates a resource on the origin.")
    role="HTTP to CoAP proxy"
    add("7252/10.2","4304",role,"Treat unspecified strengths in this direction as recommendations.",
        "Retain explicit obligations. Document deviations on constrained implementations.",kind="Interpretation rule")
    def to_coap(sec,at,rule,scope=origin):
        proxy(".2."+sec,at,role,rule,scope)
    to_coap("1","4330","Return HTTP 501 for OPTIONS and TRACE under this mapping.")
    to_coap("2","4338","Return the target CoAP resource representation on successful GET.",transfer)
    to_coap("2","4339","Set corresponding Content-Type and Content-Encoding fields.",transfer)
    to_coap("2","4340","Cap HTTP max-age at remaining CoAP freshness.",freshness+
            " Preserve the freshness bound separately from payload and Content-Type mapping, including validation.")
    to_coap("2","4354","May retry with other media types in the HTTP Accept field.",
            "Use HTTP 406 if no acceptable response can be sent. Test combined header preferences.")
    to_coap("3","4377","Return HEAD headers without a message body.",
            "Check the HTTP response. A CoAP GET upstream can carry a payload.")
    to_coap("4","4399","Return HTTP 200 or 204 for a POST with no URI-identifiable result.")
    to_coap("4","4400","Return HTTP 201 when POST creates a resource at the origin.")
    add("8613/11.1","2604","HTTP server","Prefer 307 or 308 for OSCORE redirects to preserve the HTTP body.",
        "For CoAP to HTTP, the proxy must follow, preserve body and OSCORE header, and reach a target with the necessary context.")
    add("8613/11.3","2656",role,"Omit CoAP Content-Format. Never use the OSCORE Content-Format for this mapping.",
        "HTTP messages with the OSCORE header only. Check the decoded option as well as the omitted format.")
    policy="Applies to operational use of identifiers. Isolated experiments and receiver tolerance are separate."
    add("7252/12.2","5029","Option producer","Keep experimental option numbers 65000–65535 out of operational deployments.",policy)
    add("7252/12.3","5135","Content-Format producer","Keep experimental identifiers 65000–65535 out of operational deployments.",
        "RFC 9876 §4.1 replaces §12.3. Apply 9876-245-1 for current use.",kind="Replaced registry")
    add("9876/2","109 109.2 109.3 109.4 109.5 110 110.2 110.3 110.4 110.5 111","Reader",
        "Interpret uppercase requirement language under BCP 14.","Conventions alone have no test verdict.",kind="Conventions")
    add("9876/4.1","245","Content-Format producer","The updated registry retains the operational ban on experimental "
        "identifiers 65000–65535.",policy)


def context():
    def mapping(section,first,last,rule):
        return dict(section="7252/10."+section,first=first,last=last,role="CoAP to HTTP proxy" if section=="1"
                    else "HTTP to CoAP proxy",expectation=rule,
                    boundary="Verify both legs with a controlled origin. The opposite mapping has its own response rules.")
    def registry(section,first,last,rule):
        return dict(section="9876/"+section,first=first,last=last,role="Registry reviewer",
                    expectation=rule,boundary="Registry policy only. Do not award endpoint credit for registration.")
    return [
        mapping("1",4213,4219,"Use 5.05 for refusal, 5.04 for upstream timeout and 5.02 for an unintelligible result."),
        mapping("2",4319,4325,"Use HTTP 501 for refusal, 504 for upstream timeout and 502 for an unintelligible result."),
        mapping("2.2",4349,4354,"Map the most preferred HTTP media type to Accept. Preserve HTTP acceptability "
                "constraints that cannot be expressed directly in that option."),
        mapping("2.2",4358,4362,"Conditional tag requests can map across protocols. Date-based conditions need local cache handling."),
        mapping("2.4",4403,4405,"Map CoAP Location options to an HTTP Location header when present."),
        mapping("2.5",4413,4416,"Use HTTP 201 for creation by PUT, 200 or 204 for modification."),
        mapping("2.6",4436,4438,"For successful DELETE use HTTP 200 with a status body or 204 without one."),
        mapping("2.7",4442,4444,"Under the original HTTP to CoAP mapping answer CONNECT with HTTP 501."),
        dict(section="8613/11.2",first=2619,last=2629,role="CoAP to HTTP proxy",
             expectation="Encode the OSCORE option as unpadded base64url in the HTTP OSCORE header, using AA for an empty "
                         "option. Send application/oscore regardless of CoAP Content-Format.",
             boundary="Check the outer HTTP message. The protected inner representation has separate semantics."),
        dict(section="8613/11.3",first=2645,last=2656,role="HTTP to CoAP proxy",
             expectation="Decode the OSCORE header from unpadded base64url, treating AA as an empty CoAP OSCORE option.",
             boundary="Applies to an HTTP message carrying that header. Check omission of Content-Format at 8613-2656-1."),
        dict(section="7252/12.3",first=5103,last=5115,role="Registry reviewer",
             expectation="Read the historical content-encoding terminology as content coding under verified EID 4954.",
             boundary="Terminology only. Use RFC 9876 §4.1 for the replacement registry policy."),
        registry("4.1",169,194,"Expert review applies at 0–255, 10000–19999 and 33000–64997. "
                 "At 256–9999 combine expert review with IETF review or IESG approval."),
        registry("4.1",235,240,"First come first served at 20000–32999 is limited to eligible new registered "
                 "media types without parameters or content coding."),
        registry("4.1.3",322,343,"Check uniqueness, media type status, allowed parameters, preferred form and any coding. "
                 "Provisional standard media types are restricted to IDs below 10000."),
        registry("4.3",524,525,"Reserve 64998 and 64999 for documentation.")]
