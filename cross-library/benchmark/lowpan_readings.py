"""IEEE 802.15.4 adaptation rules. No link evidence follows from a UDP socket."""


def populate(add):
    for doc,first in (("4944",121),("6282",206)):
        terms=" ".join(f"{j}.{k}" for j in range(first,first+2) for k in range(1,6))
        add(doc+"/1.1",terms,"Document convention","Interpret the listed terms under RFC 2119.",
            "The vocabulary does not measure link behavior.",kind="Terminology")

    add("6775/5.4.2","1305","Host using a context","Do not compress outgoing packets with a context whose Compression bit is clear.",
        "The context can still be used for decompression. Check both directions of ND_HC_01 through ND_HC_04.")
    def mac(section,lines,role,rule,scope):
        add("4944/"+section,lines,role,rule,scope)

    mac("2","147","MAC sender","Use data frames to transport IPv6.",
        "Check frame type on the link. A requested MAC acknowledgement differs from a CoAP ACK.")
    mac("3","211 212","IPv6 multicast sender","Use broadcasts scoped to the link PAN.",
        "FORMAT_05 and FORMAT_06 require a link trace. Check PAN ID and short address separately.")
    mac("3","218","MAC sender","Specify the destination PAN of the actual link.",
        "Capture the configured PAN independently.")
    mac("3","220","MAC sender","Include short destination 0xffff for the link broadcast.",
        "The IPv6 all-nodes destination alone cannot establish this.")
    mac("3","232","Multicast mapper","Restrict §9 mapping to mesh use.",
        "This repeats §9. Do not count two independent capabilities.")
    mac("5","359","Encapsulator","Order the headers present as mesh, broadcast, fragmentation.",
        "The order does not mandate the presence of all three.")
    mac("5","368","Encapsulator","Precede protocol datagrams with a valid encapsulation header.",
        "Check the applicable dispatch assignments including later updates.")
    mesh="Use the mesh endpoints even if the immediate next hop has another address width."
    mac("5.2","526","Mesh source","Set V to zero for a 64-bit originator and one for a short originator.",mesh)
    mac("5.2","530","Mesh source","Set F to zero for a 64-bit final destination and one for a short destination.",mesh)
    mac("5.2","534","Mesh forwarder","Decrement the remaining hop count before forwarding. Stop at zero.",
        "The four-bit value 15 introduces a separate eight-bit count. Keep IPv6 Hop Limit separate.")

    def fragment(lines,role,rule,scope):
        mac("5.3",lines,role,rule,scope)

    sender="Link fragment sender"
    receiver="Link fragment receiver"
    sizes="Check FORMAT_03 and FORMAT_04 in both directions. CoAP Block options cannot establish link fragmentation."
    fragment("572",sender,"Fragment an oversized datagram at the link layer.",sizes)
    fragment("575",sender,"Use eight-octet multiples before the final fragment.",
             "Use the datagram extent. Account for compressed headers per RFC 6282 §2.")
    fragment("576",sender,"Start with the first-fragment format and implicit offset zero.",sizes)
    fragment("587",sender,"Use the subsequent-fragment format for every remaining fragment, including the last.",sizes)
    fragment("602 603",sender,"Keep one datagram size equal to 40 plus IPv6 Payload Length.",
             "Use the packet after any IP fragmentation and before adaptation compression.")
    fragment("629",sender,"Use one tag across fragments of a datagram.",
             "Do not identify a reassembly by tag alone.")
    fragment("631 632",sender,"Increment the tag for successive fragmented datagrams, wrapping 65535 to zero.",
             "The initial value is unspecified. Check each sender independently.")
    fragment("637",sender,"Express subsequent offsets in eight-octet units from the datagram start.",
             "Check uncompressed coordinates, including any compressed bytes of the first fragment.")
    fragment("644",receiver,"Group by sender, destination, size and tag. Substitute mesh originator and final destination when present.",
             "Test identical tags with distinct addresses and sizes.")
    fragment("658",receiver,"Use datagram size to determine the reassembly buffer extent.",
             "A final echo cannot reveal the allocation or capacity policy.")
    fragment("663",receiver,"Discard accumulated fragments on overlap with a different size or offset.",
             "Use offset and PHY frame length. Restarting from the new fragment is optional. Exact duplicates are a distinct case.")
    fragment("670",receiver,"On disassociation, clear received fragments for every partial datagram.",
             "Require a recorded link transition. UDP loss alone cannot substitute.")
    fragment("679",sender,"On disassociation, drop pending fragments of every partially sent datagram.",
             "Check transmit state separately from receive state.")
    fragment("684 685",receiver,"Discard fragments and flush incomplete state on timeout.",
             "Measure from first reception. Exercise subsequent reuse.")
    fragment("685.2",receiver,"Use at most 60 seconds for reassembly.",
             "Do not impose a 60-second minimum or infer state expiry from one quiet period.")
    add("4944/6","715","Address constructor","Verified EID 6194 specifies one for the U/L bit in this short-address derivation.",
        "The original says zero. RFC 6282 §3.2.2 separately uses zero for short-address IID compression. Identify the algorithm first.","6194")
    mac("6","717","Address constructor","Exclude all-zero address values in both formats.",
        "This does not prohibit zero fields within a valid address.")
    mac("6","720","Address constructor","A configured alternate MAC can supply the interface identifier.",
        "Record actual address selection and uniqueness separately.")
    mac("6","726","Autoconfiguration","Use a 64-bit prefix for stateless autoconfiguration on this link.",
        "Record prefix length independently of IID derivation.")
    mac("9","854","Multicast mapper","Use this short multicast mapping only on a mesh-enabled LoWPAN.",
        "Do not substitute it for the basic link broadcast in non-mesh tests.")
    old="Legacy §10 only. RFC 6282 §2 discourages new senders from using this encoding."
    mac("10","922","Legacy compressor","Prefer zero padding after the contiguous compressed headers for octet alignment.",old)
    mac("10.3.1","1142 1143","HC1 sender","Include Hop Limit immediately after the encoding fields.",old)
    mac("10.3.1","1145","HC1 sender","Follow Hop Limit with remaining in-line IPv6 fields in the specified order.",old)
    mac("10.3.2","1160 1161","Legacy UDP sender","Place remaining UDP fields after in-line IPv6 fields in UDP header order.",old)
    mac("11","1203","Mesh source","For a default mesh forwarder include mesh addresses for self and the ultimate destination.",
        "The immediate MAC destination identifies the forwarder.")
    mac("11.1","1257","Mesh broadcast originator","Advance the eight-bit sequence on each new broadcast or multicast packet.",
        "This does not specify the duplicate suppression algorithm.")
    mac("12","1312","Registry","Include 0xffff and 0xfffe in the short-address registry.",
        "This is a registry instruction, outside endpoint behavior.")
    mac("12","1315","Address allocator","Follow the short-address range layout.",
        "Check the assigned address type and the special reserved values separately.")
    mac("12","1319","Address allocator","Use a leading zero for unicast short addresses.",
        "Check bit order against the diagram.")
    mac("12","1323","Address allocator","Use leading bits 100 for the §9 multicast range.",
        "Mesh use only. A broadcast address is distinct.")

    def ip(section,lines,role,rule,scope):
        add("6282/"+section,lines,role,rule,scope)

    ip("2","214 215 216","New implementation","Avoid implementing RFC 4944 §10. Decoding is optional and sending is discouraged.",
       "Keep historical HC1 or HC2 handling distinct from IPHC and NHC.")
    ip("2","220","Receiver","Process incoming packets using the updated compression scheme.",
       "Demonstrate decoding even when the sender chooses less compression.")
    ip("2","221","Receiver","Additional registered NHC types are optional.",
       "Check capabilities for each additional type independently.")
    ip("2","244","Fragmenting compressor","Leave a header uncompressed if it cannot fit within the first fragment.",
       "Keep uncompressed datagram offsets and size. FORMAT_03 and FORMAT_04 disable compression.")
    ip("3.2","594","IPHC codec","Omit IPv6 Payload Length and reconstruct it from the fragmentation or frame header.",
       "Distinguish payload length from total datagram size and UDP Length.")
    ip("3.2.2","658 659","Address compressor","Outside context coverage, elide IID bits only when the link mapping reproduces them.",
       "Compare reconstructed addresses with actual pre-compression addresses, including both mixed-width directions.")
    ip("3.2.4","774","Multicast compressor","Carry the reserved bits from the multicast address format.",
       "Check the RIID separately for a multicast address containing a rendezvous point.")
    design="These are design recommendations. They do not mandate a compression ratio."
    ip("4.1","813","NHC format designer","Choose the code length with expected frequency in mind.",design)
    ip("4.1","815","NHC format designer","Preserve octet alignment across identification and encoding bits.",design)
    ext="Apply to Hop-by-Hop and Destination Options headers."
    ip("4.2","915","Extension compressor","May elide one trailing Pad1 or PadN of at most seven octets from an eight-octet-aligned header.",ext)
    ip("4.2","915.2","Extension decoder","Restore eight-octet alignment with Pad1 or PadN as needed.",ext)
    ip("4.2","918","Extension compressor","Carry interior padding in-line.",ext)
    ip("4.2","921","Extension compressor","Do not use LOWPAN_NHC when more than 255 octets follow the extension header Length field after compression.",
       "Test the boundary in octets, independently of the original header length units.")
    ip("4.2","926 927","Nested IPv6 compressor","For EID 7 clear NH and use IPHC for the inner header.",
       "Check the nested header independently of outer next-header compression.")

    def checksum(lines,role,rule,scope):
        ip("4.3.2",lines,role,rule,scope)

    udp="UDP compressor"
    restore="UDP decompressor"
    auth="Obtain separate evidence of permission and integrity. A successful exchange cannot supply either."
    checksum("980 981",udp,"Elision is optional and setting C requires upper-layer authorization.",auth)
    checksum("985","Upper layer","Authorize only a qualifying tunnel or integrity mechanism.",
             "For integrity, cover at least the checksum inputs including the pseudo-header with at least equivalent strength.")
    checksum("993","Tunnel","May authorize when the tunneled unit supplies its own addressing, security and integrity check.",
             "Do not assume that carrying a protected CoAP message qualifies.")
    checksum("1003",udp,"Protect frames carrying an elided UDP checksum with an additional integrity check.",auth)
    checksum("1019 1020",udp,"Establish additional integrity first, then verify the UDP checksum before omitting it.",auth)
    checksum("1022",udp,"Discard a packet on UDP checksum verification failure.",
             "Require observation at the compressor. A missing radio frame alone is insufficient.")
    checksum("1024",restore,"When C is set recompute the checksum and insert it in the restored UDP header.",
             "Inspect the restored packet as well as the compressed frame.")
    checksum("1027",restore,"Determine unambiguously that the additional integrity check was applied and verify it.",auth)
    checksum("1029",restore,"Prefer verifying the additional integrity check after checksum restoration.",
             "This ordering recommendation differs from the unconditional verification requirement.")
    checksum("1032",restore,"Drop on uncertain integrity protection or verification failure.",auth)
    checksum("1042 1046","Forwarder","Infer permission only for incoming C set with known and verified integrity across the checksum inputs during elision.",
             "A forwarding hop needs its own evidence. Do not propagate a bare C bit as authorization.")
    ip("4.3.3","1106","UDP NHC codec","Omit UDP Length and infer it using the link or fragment header.",
       "Check the reconstructed UDP header and all intervening headers.")
    ip("5","1156","Registry reviewer","Prefer assignments that retain the leading-ones then zero class pattern.",
       "This allocation guideline does not test endpoint support.")


def context():
    items=[
        ("6775/5.4.2",1308,1316,"Context recipient","Update by CID. Delete a matching entry immediately on zero lifetime and create a missing entry only for nonzero lifetime.",
         "Reconstruction alone cannot establish permission to send with the advertised context."),
        ("4944/5.1",499,501,"Dispatch decoder","Apply EID 4359. The six-bit selector reaches 63 before extension.",
         "The original threshold was 127. Consult RFC 6282 §2 and RFC 8066 §3 for the ESC assignment."),
        ("4944/7",737,739,"Address constructor","Append the chosen IID to FE80::/64 for the link-local address.",
         "FORMAT_01, 02, 07 and 08 cite §8. Include §7 for link-local address formation."),
        ("6282/2",235,244,"Fragment codec","Size and offsets refer to the uncompressed IP datagram.",
         "Fragment payload beyond the first carries uncompressed portions. Exercise a boundary inside a header."),
        ("6282/2",246,249,"Dispatch decoder","The replacement ESC assignment is 0x40.",
         "Read the update with RFC 8066 §3. Do not use the historical ESC value in a new decoder."),
        ("6282/3.1.1",350,358,"IPHC codec","HLIM 00 carries an octet. Values 01, 10 and 11 encode 1, 64 and 255 respectively.",
         "HC_03 and HC_04 need 63 in-line. A reply can have its own hop limit. EID 4814 was rejected."),
        ("6282/3.1.1",360,368,"Context user","Without a context extension use context zero for context-based address compression.",
         "Separate the default context number from the presence of a previously established prefix."),
        ("6282/3.1.2",567,573,"Context user","With CID set read the two four-bit context numbers after DAM and before in-line IPv6 fields.",
         "ND_HC_03 and ND_HC_04 need matching context records from both endpoints."),
        ("6282/3.2.2",661,665,"Address codec","Invert the universal/local bit to derive the IID from an extended EUI-64.",
         "Check the actual encapsulating addresses, including opposite directions."),
        ("6282/3.2.2",679,688,"Address codec","Map a short address into 0000:00ff:fe00:XXXX with a zero universal/local bit.",
         "This compression mapping is distinct from the derivation discussed by EID 6194 for RFC 4944 §6."),
        ("6282/4.3.3",1073,1085,"UDP NHC codec","The C flag chooses in-line checksum or recomputation.",
         "HC_05 through HC_08 describe C clear in their preferred encoding. Check §4.3.2 separately for C set."),
        ("6282/4.3.3",1087,1102,"UDP NHC codec","P=00 carries two full ports. P=01 or 10 shortens destination or source with prefix f0. P=11 requires both ports in f0b0 to f0bf.",
         "Port 5683 needs 16 bits. Port 61616 can use eight bits or, with a compatible peer port, four. Compression preference is separate from interoperability.")
    ]
    return [dict(section=s,first=a,last=b,role=role,expectation=rule,boundary=scope)
            for s,a,b,role,rule,scope in items]
