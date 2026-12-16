"""CBOR codec, selected serialization and protocol-design rules. No implied endpoint support."""


def populate(add):
    def note(section,positions,role,rule,scope,kind="Scoped interpretation"):
        add("8949/"+section,positions,role,rule,scope,kind=kind)

    words=" ".join(f"{line}.{i}" for line,count in ((240,5),(241,5),(242,1)) for i in range(1,count+1))
    note("1.2",words,"Terminology","Apply the stated conventions in context.",
         "The word list does not create a codec or endpoint obligation.","Terminology")
    note("2.2","430","Generic data model","An integer zero and floating zero can be distinct keys.",
         "A specific model can equate them. Check the selected key model before judging duplicates.")
    note("2.2","431","Generic encoder","Do not silently turn floating zero into integer zero.",
         "A specific model may change equivalence and permit other representations.")
    note("3","445","Encoder","Emit only well-formed items.",
         "Check the complete item and its nested structure. Validity and application acceptance need separate tests.")
    note("3","446","Decoder","Do not return a decoded item for malformed input.",
         "A diagnostic display or an incomplete streaming prefix is different from a completed item.")
    note("3.3","869","Simple-value encoder","Never emit f8 followed by a value below 32.",
         "Check both sides of the 31/32 boundary. This is a syntax rule even without a preferred profile.")
    note("3.4","1012","Tag designer","Avoid adding tags whose semantics depend on serialization order.",
         "This recommendation concerns new tag definitions.","Design guidance")
    note("3.4","1020","Tag processor","May report an error on reserved all-ones tags of widths 16, 32 and 64.",
         "Check the actual tag number. There is no universal rejection requirement.")
    note("3.4.2","1043","Epoch time processor","Tag 1 needs an integer of type 0 or 1 or a type 7 floating value.",
         "Other contents are invalid for this tag. Syntax alone does not check semantics.")
    note("3.4.3","1098","Bignum-aware decoder","Decode leading zero octets in the magnitude of tags 2 and 3.",
         "Preferred output and acceptance differ. Reported 9409 does not authorize relaxing exact vector matching.")
    note("3.4.4","1145","Decimal or bigfloat processor","Use a type 0 or 1 exponent in the two-element array.",
         "The mantissa may also be a bignum. Test both positions and tags 4 and 5 separately.")

    def core(pos,rule,limit):
        note("4.2.1",pos,"Core deterministic encoder",rule,limit)
    core("1387 1389","Select preferred encodings, including shortest arguments for integers, lengths and tags.",
         "Apply only where the protocol selects this profile. Generic well-formed input can be nonpreferred.")
    for pos,low,high,width in (("1392",0,23,0),("1395",24,255,1),("1398",256,65535,2),("1401",65536,4294967295,4)):
        core(pos,f"Use {width} additional argument bytes for unsigned argument {low} through {high}.",
             f"Check both endpoints and adjacent widths. Negative integers use −1 minus the argument ({-1-high} through {-1-low}).")
    core("1404","Use the shortest floating representation that preserves the value.",
         "Test half, single and double boundaries. Consult the protocol for extra choices such as NaN policy.")
    core("1413","Use definite lengths throughout.","Include nested values. General CBOR permits some indefinite lengths.")
    core("1416","Order every map by lexicographic comparison of deterministically encoded key bytes.",
         "A shorter key can follow a longer one. Check against the distinct length-first profile.")
    note("4.2.3","1540","Length-first deterministic encoder",
         "Compare encoded key lengths first and use bytewise lexical order to break ties.",
         "Keep the remaining core rules. Select this variant only when the protocol specifies it.")

    note("5","1592","Protocol designer","Specify handling for invalid or otherwise unexpected items.",
         "Record the actual application rule. Invalidity, well-formedness and profile limits are separate.")
    note("5","1593","Protocol designer","May classify even valid items as unexpected.",
         "Use the protocol's selected subset. Do not require an implementation to cover every CBOR type.")
    note("5","1595","Protocol encoder","Produce only valid data items.",
         "The protocol cannot rely on invalid items. An intentionally invalid test input is a fixture.")
    note("5","1606","Reader","Most design advice in this section is advisory.",
         "Read each explicit exception and its own prerequisites.","Terminology")
    note("5.1","1624","Incremental consumer","Provide the required protection for each increment presented to the application.",
         "Apply when partial data is exposed. Distinguish internal buffering from application delivery.")
    note("5.3","1669","Opaque forwarding layer","Pass unprocessed CBOR through unchanged.",
         "Compare bytes at both sides of the forwarding layer. Determine the first semantic consumer separately.")
    note("5.3","1671","First semantic layer","On invalidity, substitute an error marker and continue or signal error and stop.",
         "Follow the selected protocol rule for the kind of invalidity. Never infer acceptance from opaque forwarding.")
    note("5.3","1678","Protocol designer","Specify the selected invalid-item behavior for each kind.",
         "Exercise basic validity and tag-specific validity separately.")
    note("5.6","1839","Map protocol designer","Define the handling of duplicate keys.",
         "Identify key equivalence and inspect both the decoder and consumer. Native maps can conceal duplicates.")
    note("5.6","1841","Map protocol designer","Respect the data model. A protocol can demand rejection of duplicate keys.",
         "Do not require a particular surviving duplicate entry. A generic decoder can discard evidence of duplication.")
    note("5.6","1878","Map protocol designer","Do not assign different meanings to allowed permutations of map entries.",
         "A deterministic profile can prohibit some permutations. Distinguish meaning from allowed syntax.")
    note("6","1947","CBOR and JSON converter","Conversion advice is optional.",
         "Do not substitute JSON round trips for exact byte or typed-value comparisons.","Informative advice")
    note("9.5","2379","Media type registrant","Prefer application/cbor rules for +cbor fragment identifiers.",
         "Check the applicable registration. At publication the base type defined no fragment syntax.","Registry rule")
    note("9.5","2384","Fragment consumer","Prefer a resolving +cbor rule, otherwise use the specific media type's rule.",
         "An undefined generic case also falls back to the specific type. No CoAP option test follows.","Registry rule")


def context():
    readings = [
        ("2",333,358,"Profile selection","Identify the basic model, any extensions and the protocol's selected subset.",
         "Reported 9408 concerns extension combinations. Do not treat proposed wording as a verified amendment."),
        ("3.2.1",630,640,"Container decoder","Break terminates an applicable indefinite-length container. It is not a data item.",
         "Check its enclosing structure. The end of a definite item is implicit."),
        ("3.2.3",735,778,"String decoder","Indefinite strings consist of definite chunks of the same string type.",
         "A UTF-8 code point cannot span text chunks. Keep structural and UTF-8 validity checks distinct."),
        ("3.4.3",1081,1107,"Bignum profile","Interpret the byte string as unsigned big-endian n. Tags 2 and 3 represent n and −1−n.",
         "Report 9409 separately. Do not infer bignum support or a protocol's equivalence policy from a short integer."),
        ("3.4.5.1",1190,1199,"Tag 24 consumer","Require a byte string encoding one well-formed item.",
         "Nested semantic validity is a separate question. A sequence of several items is different."),
        ("5.3.1",1684,1702,"Basic validity","Duplicate map keys and invalid UTF-8 are basic validity errors.",
         "Determine the layer doing the validation. Native conversion may already have lost information."),
        ("5.6.1",1896,1904,"Generic key comparison","Distinguish text and byte strings, integer and float, and tagged and untagged keys.",
         "A protocol can choose a more specific equivalence relation. Check the permitted key types first."),
        ("5.6.1",1906,1910,"Numeric key comparison","Signed floating zeros compare equal. Verified 8589 requires equal sign bits as well as matching right-zero-extended 64-bit significands for NaN keys.",
         "Apply only if NaN keys are admitted. Compare the original bits before any conversion that could canonicalize them."),
        ("5.6.1",1912,1924,"Structured key comparison","Compare strings by bytes, arrays by position, maps by sets of pairs and tags by number and content.",
         "A decoder interpreting a tag can collapse previously distinct representations."),
    ]
    return [dict(section="8949/"+s,first=a,last=b,role=role,expectation=rule,boundary=scope)
            for s,a,b,role,rule,scope in readings]
