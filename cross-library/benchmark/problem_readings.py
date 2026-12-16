"""Optional problem details and discovery metadata. Keep documents distinct from endpoint evidence."""


def populate(add):
    for ref,start in (("9290/1.1",127),("9423/1.1",112)):
        positions=" ".join(f"{line}.{i}" for line,count in ((start,5),(start+1,5),(start+2,1))
                           for i in range(1,count+1))
        add(ref,positions,"Document convention","Apply each requirement word in its stated scope.",
            "Terminology gives no endpoint grade.",kind="Terminology")

    add("9290/2","229","Problem details consumer","Avoid extracting machine-readable fields from detail text.",
        "Change the human explanation independently of structured values. Observe the consumer's decisions.")
    add("9290/2","238","Problem details generator",
        "If response-code is included, match the actual response code at generation.",
        "Compare the encoded byte at the origin. A cache or intermediary may subsequently change the outer code.")
    add("9290/3","282","Problem details consumer",
        "Ignore unknown standard entries, unknown custom entries and unknown attributes inside custom maps.",
        "Vary each independently with a recognized entry present. An invalid representation is a separate case.")
    add("9290/3","287","Problem details store or forwarder","Strongly prefer retaining unknown entries.",
        "Account for privacy filtering and formats unable to carry the unknown entries. Check the later representation.")
    add("9290/3.1.1","340","Error response generator",
        "An unprocessed-option entry can implement the diagnostic recommendation from RFC 7252 §5.4.1.",
        "This reference does not require format 257 or a complete list of problems.",kind="Quoted earlier rule")
    add("9290/3.2","373","Custom extension author","Document the semantics of every custom attribute.",
        "Inspect extension documentation and the registration when an unsigned integer identifies the extension.",
        kind="Documentation rule")
    add("9290/3.2","389","Problem details processor","Never dereference the identifying URI in normal processing.",
        "Human-assisted diagnostics are separate. Check with an offline stub and no external connections.")
    add("9290/5","501","Problem details handler","Avoid obscuring sensitive material in ways that conceal its sensitivity.",
        "Changing the encoding cannot establish redaction. Review each storage and forwarding boundary.")

    add("9423/1","95","Serialization maintainers","Prefer coordination of attribute names and meanings across serializations.",
        "Quoted from RFC 8288 §2.2. No discovery response is required by this passage.",kind="Quoted earlier rule")
    add("9423/1","96","Serialization maintainers","May manage separate target attribute registries.",
        "This permission in RFC 8288 does not impose a registry lookup on a parser.",kind="Quoted earlier rule")
    add("9423/2.3","247","RD parameter registration",
        "Also register every A-flagged RD parameter, including new ones, as a target attribute.",
        "Check the RD Parameters and Target Attributes registries together. No endpoint verdict follows.",
        kind="Registry rule")


def context():
    rows=[
        ("9290/2",135,163,"Problem details codec",
         "Use a nonempty CBOR map. Standard keys are negative integers. Custom entries carry nonempty nested maps.",
         "Check key and value types, including tagged and untagged text, against the CDDL. An ordinary diagnostic is distinct."),
        ("9290/2",220,225,"Problem details reader",
         "Absent saved or implicit context, plain text defaults to English and left-to-right. Title is advisory.",
         "Check explicit base language and direction independently of text with its own language tag."),
        ("9290/2",232,234,"Problem details reader",
         "Resolve a relative instance reference against the representation base.",
         "An instance is distinct from the absolute URI identifying a custom extension."),
        ("9290/2",242,253,"Problem details reader",
         "The advisory numeric code uses the CoAP byte value. For example, 4.04 maps to 132.",
         "Distinguish persisted original codes from later transport responses. Check missing response-code separately."),
        ("9290/3.1.1",316,325,"Unprocessed option codec",
         "Key −8 takes a single unsigned number or an array of at least two unsigned numbers.",
         "A singleton array and an empty array do not match the defined form."),
        ("9290/3.1.1",343,358,"Error response recipient",
         "The list can be unordered or incomplete and may include an option added by a proxy.",
         "No repeated instance is identified. Check the specialized response codes for Accept and Proxy-Uri separately."),
        ("9290/3.2",366,370,"Extension identifier",
         "Use an absolute URI under the author's control or a registered unsigned integer.",
         "Record which form is present. Only the integer identifier requires registration."),
        ("9290/6.4",729,736,"Media type identification",
         "Content-Format 257 identifies application/concise-problem-details+cbor.",
         "Do not infer this format from a diagnostic body or assume every CBOR response uses it."),
        ("9423/2.2",152,171,"Target attribute registration",
         "Names begin with a lowercase ASCII letter, then lowercase letters, digits or hyphens. Include a description, change controller and reference with repetition semantics.",
         "Registration syntax does not justify rejecting mixed-case names on the wire. Review the applicable serialization rules."),
    ]
    return [dict(section=s,first=a,last=b,role=role,expectation=rule,boundary=limit)
            for s,a,b,role,rule,limit in rows]
