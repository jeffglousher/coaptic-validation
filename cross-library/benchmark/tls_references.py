"""Narrow TLS references used by the archived DTLS record decoder."""
import argparse
from collections import Counter
from hashlib import sha256
from html import escape
import json
from pathlib import Path
import urllib.request

import errata_review
from replay import require

FILE=Path(__file__).parent/"fixtures/errata-tls-20261216.json"
SEAL="7253718900201a35b265d0e957aad932aabf03090a9a098accc34eb18fc71dee"
TEXT={
    "RFC5246":(222395,"2ebe1b8e651696aeacc8ab3848bedb465505737901ea3b691acf40c392958feb"),
    "RFC5487":(15537,"f02293e7bcf5784fb98e1a0c9fcd98f9fae9cc8bd1a854add965cfd5ebd50d26"),
}
CERT="Check CertificateRequest signature algorithms and their vector length in certificate tests. The PSK traces have no CertificateRequest."
VERIFIED={
    "1585":CERT,"2864":CERT,"2865":CERT,"4912":CERT,
    "2643":"SSL 2.0 negotiation is outside this DTLS 1.2 profile.",
    "3122":"The missing separator in the appendix has no effect on the Finished type code.",
    "3123":"The appendix syntax correction to the key exchange selection does not redefine PSK vectors.",
    "4109":"The certificate byte vector has a nonzero lower bound. The PSK captures have no certificate.",
    "4507":"A ServerHello is an expected response to a ClientHello. Apply the separate DTLS cookie exchange rules.",
    "4750":"Vector lengths must fit whole elements. An odd number of cipher suite codes is permitted.",
}
HELD={
    "2165":"CBC record processing lies outside the two AEAD profiles.",
    "2390":"The additional data clarification is held. The decoder makes no claim about the AEAD input.",
    "4007":"Keep ChangeCipherSpec in its own record. A datagram can still carry multiple records.",
    "4885":"The checker does not assess internal TLS connection state.",
    "6244":"The CBC initialization vector clarification does not apply to these AEAD profiles.",
}
PASSAGES=[
    ("5246/4.3",455,458,"Vector decoder","Apply the whole-element rule in verified erratum 4750.",
     "A list of 63 two-byte codes occupies 126 bytes and is permissible.","4750"),
    ("5246/7.4.1.2",2321,2323,"Client","Expect a ServerHello after ClientHello under verified erratum 4507.",
     "Apply RFC 6347 §4.2.1 for the DTLS cookie exchange. The code checks a specific archived sequence.","4507"),
    ("5246/7.2",1546,1566,"Alert decoder","Level 2 indicates fatal. Description 20 is bad_record_mac, 46 is certificate_unknown and 51 is decrypt_error.",
     "Only the cleartext alert bytes are classified. Opaque records do not establish an alert description.",""),
    ("5246/6.2.3.3",1387,1389,"TLS record recipient","TLS uses fatal bad_record_mac on AEAD decryption failure.",
     "Review the DTLS rule in RFC 6347 §4.1.2.7 before applying a TLS outcome to datagrams.",""),
    ("5246/7.2.2",1687,1694,"Alert decoder","bad_record_mac identifies a fatal record processing error.",
     "An unauthenticated alert cannot establish where authentication failed or which input was used.",""),
    ("5246/7.2.2",1745,1747,"Certificate recipient","certificate_unknown denotes an unspecified certificate processing issue.",
     "DTLS_05 and DTLS_06 name it. There are no raw key outcomes in these PSK rows.",""),
    ("5246/7.2.2",1772,1775,"Handshake recipient","decrypt_error identifies a fatal handshake cryptographic error.",
     "Keep the DTLS_02 expectation separate from an observed record error.",""),
    ("5487/2",141,162,"Negotiating peers","Code 00A8 designates TLS_PSK_WITH_AES_128_GCM_SHA256.",
     "A ServerHello selection differs from proof of a working authenticated session.",""),
    ("5487/2",175,184,"TLS record peers","Use the SHA-256 PRF for the SHA256 suites. TLS specifies bad_record_mac for AES-GCM processing failures.",
     "The archived DTLS alerts cannot verify the PRF or mandate a datagram response.",""),
]
SCOPE=("These supplementary readings cover selected TLS 1.2 passages used by the DTLS decoder. "
       "They are separate from the 34-document keyword index. The errata check includes all 22 records "
       "for RFC 5246 and zero for RFC 5487. No additional endpoint outcome follows.")


def source(name):
    return "https://www.rfc-editor.org/rfc/"+name.lower()+".txt"


def reviewed():
    raw=FILE.read_bytes().replace(b"\r\n",b"\n")
    require(sha256(raw).hexdigest()==SEAL,"changed TLS errata archive")
    result=json.loads(raw)
    items=result["items"]
    require(result["url"]==errata_review.URL and result["scope"]==list(TEXT)
            and len(items)==22 and all(r["doc-id"]=="RFC5246" for r in items)
            and Counter(r["errata_status_code"] for r in items)=={
                "Verified":10,"Held for Document Update":5,"Rejected":7},"review TLS errata scope")
    for r in items:
        key=r["errata_id"]
        if r["errata_status_code"]=="Verified":
            note=VERIFIED[key]
        elif r["errata_status_code"]=="Held for Document Update":
            note=HELD[key]
        else:
            note="Rejected. No change to the reference procedure."
        r.update(effect=note,url="https://www.rfc-editor.org/errata/eid"+key)
    return result


def current():
    passages=[]
    for section,start,end,role,expected,scope,correction in PASSAGES:
        doc="RFC"+section.split("/")[0]
        size,digest=TEXT[doc]
        passages.append(dict(section=section,first=start,last=end,role=role,expectation=expected,
                             limitations=scope,verified_correction=correction,source=source(doc),
                             source_bytes=size,source_sha256=digest))
    return dict(passages=passages,errata=reviewed(),evidence_sha256=SEAL)


def html(data,table):
    rows=[]
    for p in data["passages"]:
        doc,section=p["section"].split("/")
        ref=f'<a href="https://www.rfc-editor.org/rfc/rfc{doc}.html#section-{section}">RFC {doc} §{section}</a>'
        note=escape(p["expectation"])
        if key:=p["verified_correction"]:
            note+=f' <a href="https://www.rfc-editor.org/errata/eid{key}">EID {key}</a>'
        rows.append([ref+f'<small>Lines {p["first"]}–{p["last"]}</small>',p["role"],note,escape(p["limitations"])])
    return ('<details id="tls-references"><summary>TLS sources for the datagram profiles</summary><p>'+SCOPE+
            '</p><p><a href="tls-passages.csv">Text locations and hashes</a> · '
            '<a href="tls-errata.csv">Errata and dispositions</a></p>'+
            table(["Reference","Role","Reading","Limits"],rows,"TLS 1.2 references used in the DTLS review")+'</details>')


def verify_text(doc,raw):
    require((len(raw),sha256(raw).hexdigest())==TEXT[doc],"changed TLS original "+doc)
    lines=raw.decode("utf-8-sig").split("\n")
    for p in current()["passages"]:
        name,section=p["section"].split("/")
        if "RFC"+name!=doc:
            continue
        starts=[i for i,t in enumerate(lines,1) if t.startswith(section+".  ")]
        require(len(starts)==1 and starts[0]<=p["first"]<=p["last"]<=len(lines),
                "changed TLS heading or passage")


def download(url,limit):
    with urllib.request.urlopen(url,timeout=25) as r:
        require(r.status==200 and r.geturl()==url,"unexpected TLS source endpoint")
        raw=r.read(limit+1)
    require(0<len(raw)<=limit,"TLS source size")
    return raw


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    inputs=ap.add_mutually_exclusive_group(required=True)
    inputs.add_argument("--live",action="store_true")
    inputs.add_argument("--folder",type=Path,help="Contains rfc5246.txt, rfc5487.txt and errata.json")
    args=ap.parse_args()
    for doc,(size,_) in TEXT.items():
        raw=download(source(doc),size) if args.live else (args.folder/(doc.lower()+".txt")).read_bytes()
        verify_text(doc,raw)
    raw=download(errata_review.URL,errata_review.MAXIMUM) if args.live else (args.folder/"errata.json").read_bytes()
    require(len(raw)<=errata_review.MAXIMUM,"oversize errata input")
    errata_review.check(json.loads(raw),reviewed())
    print("Verified two TLS sources, nine scoped passages and 22 errata")


if __name__=="__main__":
    main()
