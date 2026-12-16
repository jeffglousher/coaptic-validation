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
            "Check the destination PAN and short broadcast 0xffff on the request. Verify uncompressed dispatch "
            "0x41 in both directions, request receipt by EUT2, its reply, receipt by EUT1 and unchanged echo data.",
            "The source cites §8. Apply §3 to the broadcast. The §9 multicast mapping requires a mesh.")
    for suffix,width in (("01","EUI-64"),("02","short"),("03","EUI-64"),("04","short"),
                         ("09","extended to short"),("10","short to extended")):
        hop=63 if suffix in ("03","04") else 64
        field="00 with 63 in-line" if hop==63 else "10 for 64"
        add("HC_"+suffix,"Two nodes, IPHC, "+width,
            f"EUT1 sends a four-byte link-local echo to EUT2 with Hop Limit {hop}, zero Traffic Class and Flow Label.",
            "Check both IPHC dispatches, reconstructed IIDs, request receipt and reverse receipt. "
            f"Preferences include TF 11, stateless IID elision and HLIM {field}.",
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
            "Establish the global prefix and context. EUT1 sends four data bytes to EUT2 with Hop Limit 64 "
            "and zero Traffic Class and Flow Label.",
            "Bind EUT1 and EUT2 to the configured roles. Check request receipt by EUT2 and its reply, both "
            "IPHC dispatches and reconstruction with "+cid+". The description omits final receipt by EUT1.",
            FEATURE+" Check prefix, CID, remaining validity and send permission in each direction. A clear 6CO "
            "Compression bit permits decompression only. Delete a zero-lifetime entry immediately. "
            "The description treats "+("CID omission as a feature." if default else "CID presence as a check."))
    for suffix,width in (("01","EUI-64"),("02","short"),("06","EUI-64"),("07","short")):
        multiple=suffix in ("06","07")
        prefixes="multiple prefixes" if multiple else "a prefix"
        add("ND_"+suffix,"Host and router, compression enabled, "+width+", "+prefixes,
            "Initialize the host. After registration the router sends a four-byte echo payload from its own global "
            "address to "+("one of the new host addresses." if multiple else "the new global host address.")+
            " Set Hop Limit 64 with zero Traffic Class and Flow Label.",
            "Check host solicitation to all routers with EUI-64 SLLAO, unicast link-local advertisement with PIO "
            "and L clear, then each tentative address. Verify each unicast ARO and SLLAO registration, "
            "status zero in its Neighbor Advertisement and host update. Require router-to-host request and "
            "host-to-router reply delivery with IPHC dispatch both ways. Assess TF and HLIM preferences separately.",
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


def source_steps(raw):
    """Index the pinned TD lines without interpreting a feature as a delivery assertion."""
    import re
    from collections import Counter
    labels={"s":"Stimulus","c":"Check","v":"Verify","f":"Feature"}
    aliases={}
    result={}
    active=None
    for i,line in enumerate(raw.decode("utf8").splitlines(),1):
        if not line.strip():
            continue
        if m:=re.fullmatch(r"  - &(\w+) (.+)",line):
            aliases[m[1]]=(i,m[2])
            continue
        if m:=re.fullmatch(r"(TD_6LoWPAN_\w+):",line):
            case=m[1]
            require(case not in result,"duplicate link sequence")
            active=None
            result[case]=[]
            continue
        if line=="  seq:":
            active=result[case]
            continue
        if line.startswith("  not:"):
            active=None
        if active is None:
            continue
        if m:=re.fullmatch(r"    - ([scvf]):(?: (.+))?",line.rstrip()):
            kind=labels[m[1]]
            group=i
            if not m[2]:
                continue
            text=m[2]
        else:
            require(line.startswith("      - "),"unexpected link step")
            text=line[8:].strip()
        anchor=None
        if text.startswith("*"):
            anchor,text=aliases[text[1:]]
        active.append(dict(kind=kind,group_line=group,line=i,alias_line=anchor,text=text.strip('"')))
    require(len(result)==29 and all(result.values()) and sum(map(len,result.values()))==390,"link sequences missing")
    counts=Counter(kind for rows in result.values()
                   for _,kind in {(r["group_line"],r["kind"]) for r in rows})
    require(counts=={"Stimulus":39,"Check":114,"Verify":69,"Feature":84},"changed link step roles")
    return result


def current():
    raw=SOURCE.read_bytes().replace(b"\r\n",b"\n")
    require(sha256(raw).hexdigest()==PIN,"changed CoAP#4 link description")
    steps=source_steps(raw)
    rules=scenarios()
    require(steps.keys()==rules.keys(),"unmatched link procedures")
    return dict(sha256_lf=PIN,requirements=GAP,scope=POLICY,cases=rules,steps=steps)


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
