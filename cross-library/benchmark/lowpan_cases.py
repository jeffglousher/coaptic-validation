"""Scope and open evidence for the 29 CoAP#4 link descriptions."""
from hashlib import sha256
from pathlib import Path

from replay import require

SOURCE=Path(__file__).resolve().parents[2]/"tests/plugtest/td-coap4/6lowpan.yml"
PIN="602544d0f9baef95f95bad09505d42fe0a0215663c075f9e3163038bad6488a8"
PREFIX="TD_6LoWPAN_"
GAP=("Require both endpoints, link configuration, synchronized IEEE 802.15.4 frames and endpoint receipts. "
     "Host UDP and Ethernet traces cannot establish the link behavior.")
POLICY=("One open scenario per description. The four transport placeholders per scenario contain no trials. "
        "Keep optional compression preferences separate from delivery and reconstruction. "
        "A contact address, MAC width and compressed IID can differ. Record each independently.")
FRAGMENT=("The reply assertion names EUT1 despite EUT2 sending the reply. Attribute fragmentation to the "
          "actual sender in each direction. Do not score the ambiguous label as a second EUT1 check.")
FEATURE="Check the feature preference separately. A valid less compressed encoding can interoperate."
SCOPE=("Check the legacy registration exchange and any RFC 8505 adaptation separately. "
       "Record the initial EUI-64 solicitation even when a later global address uses a short identifier.")


def scenarios():
    rules={}

    def add(case,setup,stimulus,check,limit):
        key=PREFIX+case
        require(key not in rules,"duplicate link scenario")
        rules[key]=dict(setup=setup,stimulus=stimulus,oracle=check,limits=limit)

    for suffix,width in (("01","EUI-64"),("02","short"),("07","extended to short"),("08","short to extended")):
        add("FORMAT_"+suffix,"Two nodes, uncompressed, "+width,
            "Link-local echo with four data bytes.",
            "Check dispatch 0x41, link addresses, delivery and unchanged echo data in the reverse direction.",
            "Record the link-local derivation. The referenced §8 covers unicast mapping.")
    for suffix,data in (("03",253),("04",1232)):
        add("FORMAT_"+suffix,"Two nodes, uncompressed",
            f"Link-local echo with {data} data bytes and an IPv6 size of {data+48} bytes.",
            "EUT1 sends the request and EUT2 sends the reply. Check FRAG1 then FRAGN, size, tag and contiguous "
            "offsets per direction, eight-octet alignment before the final fragment, both reassemblies and data equality.",
            FRAGMENT)
    for suffix,width in (("05","short"),("06","EUI-64")):
        add("FORMAT_"+suffix,"Two nodes, uncompressed, "+width,
            "Send a four-byte echo payload to FF02::1.",
            "Check the destination PAN and short broadcast 0xffff, delivery to EUT2 and its unicast reply.",
            "The source cites §8. Apply §3 to the broadcast. The §9 multicast mapping requires a mesh.")
    for suffix,width in (("01","EUI-64"),("02","short"),("03","EUI-64"),("04","short"),
                         ("09","extended to short"),("10","short to extended")):
        hop=63 if suffix in ("03","04") else 64
        field="00 with 63 in-line" if hop==63 else "10 for 64"
        add("HC_"+suffix,"Two nodes, IPHC, "+width,
            f"Link-local echo with Hop Limit {hop}, zero Traffic Class and Flow Label.",
            f"Check IPHC reconstruction, both IIDs, payload and reverse receipt. The requested HLIM encoding is {field}.",
            FEATURE+" Check the actual reply Hop Limit independently.")
    for suffix,width in (("05","EUI-64"),("06","short"),("07","EUI-64"),("08","short")):
        port=5683 if suffix in ("05","06") else 61616
        mode=("Carry 5683 at full width." if port==5683 else
              "Port 61616 has suffix b0. Four bits require both ports in f0b0 to f0bf.")
        add("HC_"+suffix,"Router and "+width+" host, UDP compression",
            f"Router sends a CoAP Ping to host port {port}.",
            "Match Empty CON to Reset by message ID, reversed addresses and ports. Inspect both UDP NHC fields. "+mode,
            FEATURE+" The requested masks assume an in-line checksum. Check elision authority separately.")
    for suffix,width in (("01","EUI-64"),("02","short"),("03","EUI-64"),("04","short")):
        default=suffix in ("01","02")
        context="zero" if default else "nonzero"
        cid="CID clear and default context" if default else "CID set with the assigned context identifiers"
        add("ND_HC_"+suffix,"Host and router, "+width+", context "+context,
            "Establish the global prefix and context before a global echo with Hop Limit 64.",
            "Bind EUT1 and EUT2 to the configured roles. Check reconstruction on both paths and "+cid+".",
            FEATURE+" Require the actual context table and lifetime at both ends.")
    for suffix,width in (("01","EUI-64"),("02","short"),("06","EUI-64"),("07","short")):
        multiple=suffix in ("06","07")
        prefixes="multiple prefixes" if multiple else "a prefix"
        add("ND_"+suffix,"Host and router, "+width+", "+prefixes,
            "Initialize the interface. Collect solicitation, advertisement and each registration exchange.",
            "Check tentative addresses, individual registration statuses and subsequent global echo delivery.",
            SCOPE+(" Record support for multiple prefixes before scheduling." if multiple else ""))
    add("ND_03","Registered EUI-64 host and router",
        "Host sends repeated echo requests towards 2001:db8::1.",
        "Check host unicast Neighbor Solicitation to the router against the observed reachability state.",
        "Record the initial neighbor state, confirmation signals and timers.")
    for suffix,service in (("04","ICMP echo"),("05","CoAP Ping on 5683")):
        add("ND_"+suffix,"Registered EUI-64 host and router",
            f"The description calls for repeated {service} from the router and host service interruption after ten seconds.",
            "Check router unicast Neighbor Solicitation to the host and correlate reachability state and timers.",
            "Requires a controllable service and permission for interruption. Application silence does not prove a link outage.")
    require(len(rules)==29,"missing link scenario")
    return rules


def current():
    raw=SOURCE.read_bytes().replace(b"\r\n",b"\n")
    require(sha256(raw).hexdigest()==PIN,"changed CoAP#4 link description")
    return dict(sha256_lf=PIN,requirements=GAP,scope=POLICY,cases=scenarios())


def check(review,rows):
    import existing
    require(review==current(),"changed link review")
    source=existing.fixtures()
    seen=set()
    for row in rows:
        key=row["id"]
        if not key.startswith(PREFIX) and row.get("group")!="6LoWPAN":
            continue
        require(key in review["cases"] and key not in seen and
                all(row.get(k)==v for k,v in source[key].items()),"link description mismatch")
        require(row.get("cells")==[["NOT TESTED","6LoWPAN transport is outside these harnesses."]]*4,
                "unexpected link claim or missing placeholder")
        seen.add(key)
    require(seen==review["cases"].keys(),"link schedule mismatch")
