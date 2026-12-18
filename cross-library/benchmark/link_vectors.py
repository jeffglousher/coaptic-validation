"""Fixed discovery inputs for isolated CoRE Link Format decoders.

Each link is [target, [[attribute, value], ...]]. A null value denotes a
bare attribute. Compare unordered multisets of links and of their pairs
within each link. Preserve repeated attributes. Never merge targets.
"""
from collections import Counter
from hashlib import sha256

import combined_example
from replay import require


FIGURE="c1d0a6c622c13e7017ede94cbedf1d6e1ca6146914f4b4cd29341a7531feba1a"
HANDSHAKE="/.well-known/edhoc"
FLAGS=("ed-i","ed-r","ed-comb-req")
PEERS=("coaptic","coap-lite","aiocoap")
UNTESTED=("go-coap","libcoap")
POLICY=dict(profile="RFC 9668 Figure 5 and RFC 6690 delimiter and extension controls",
            boundary="Local decode only. No UDP, application profile selection, handshake, authorization or provider result.",
            criteria="Accept each input. Recover every target and all attribute pairs including duplicates. "
                     "Compare decoded text, distinguish no value from an empty string and ignore ordering. "
                     "Retain parser refusals and mismatches as profile failures. "
                     "A failed launcher remains open.",
            schedule="All cases in declaration order then reversed. One new process per input. "
                     "Three pinned parsers, then reverse parser order. No sampling, random seed or timing rank.",
            limits="The fixture checks data preservation, not all Link Format syntax. "
                   "The value on a presence flag is a deliberately nonconforming EDHOC advertisement. "
                   "The generic decoder must expose that text in this profile. A semantic recipient ignores the value.",
            timeout_seconds=8,max_output=4096,max_input=511,build_timeout_seconds=90,
            failures="Explicit parser refusal or different fields fail the profile. A missing job, timeout, "
                     "crash or unparseable harness transcript blocks the result. Preserve partial output.",
            references=["6690/2","9668/5","9668/6","9668/8.2"],
            source=combined_example.SOURCE,figure=FIGURE)


def cases():
    rest=[["/sensors/temp",[["osc",None]]],["/sensors/light",[["if","sensor"]]]]
    fields=[["rt","core.edhoc"],["ed-csuite","0"],["ed-csuite","2"],["ed-method","0"],
            ["ed-cred-t","0"],["ed-cred-t","1"],["ed-idcred-t","4"],*[[k,None] for k in FLAGS]]
    target=[HANDSHAKE,fields]
    rows=[]

    def add(key,raw,expected,reason):
        data=raw.encode()
        require(0<len(data)<512 and "\t" not in raw and "\n" not in raw and "\r" not in raw,"bad test encoding")
        rows.append(dict(case=key,body=raw,sha256=sha256(data).hexdigest(),links=expected,purpose=reason))

    prefix="</sensors/temp>;osc,</sensors/light>;if=sensor,"
    ed="</.well-known/edhoc>;rt=core.edhoc;ed-csuite=0;ed-csuite=2;ed-method=0;" \
       "ed-cred-t=0;ed-cred-t=1;ed-idcred-t=4;ed-i;ed-r;ed-comb-req"
    add("figure",prefix+ed,[*rest,target],"Figure 5 without display indentation or line breaks.")
    require(rows[0]["sha256"]==FIGURE,"wrong published body")
    add("first",ed+","+prefix[:-1],[target,*rest],"Move the repeated fields ahead of another link.")
    add("quoted-numerals",'</.well-known/edhoc>;rt="core.edhoc";ed-csuite="2";ed-csuite="0"',
        [[HANDSHAKE,[["rt","core.edhoc"],["ed-csuite","2"],["ed-csuite","0"]]]],
        "Repeated single values with quoted digits. The link conveys text.")
    add("flag-values",ed.replace(";ed-i;ed-r;ed-comb-req",";ed-i=no;ed-r=0;ed-comb-req=off"),
        [[HANDSHAKE,fields[:-3]+[["ed-i","no"],["ed-r","0"],["ed-comb-req","off"]]]],
        "Generic link with values prohibited on EDHOC flags. No recipient semantics are inferred.")
    add("bare-empty",'</a>;one;two="";three=0',[["/a",[["one",None],["two",""],["three","0"]]]],
        "A bare extension, a quoted empty string and a zero token must remain distinguishable.")
    add("uri-comma","</a,b>;if=sensor,</c>;obs",[["/a,b",[["if","sensor"]]],["/c",[["obs",None]]]],
        "A comma in the target is data.")
    add("quoted-separators",r'</a>;title="Room \"one\", a;b";obs,</b>',
        [["/a",[["title",'Room "one", a;b'],["obs",None]]],["/b",[]]],
        "Keep quoted delimiters and decode escaped quotes before the next link.")
    add("extension-equals","</a>;ext=a=b;c",[["/a",[["ext","a=b"],["c",None]]]],
        "Equals is allowed within a ptoken.")
    add("quoted-backslash",r'</a>;title="a\\b"',[["/a",[["title","a\\b"]]]],
        "An escaped backslash represents one backslash.")
    add("utf8",'</a>;title="Größe 23 °C";obs',[["/a",[["title","Größe 23 °C"],["obs",None]]]],
        "Preserve UTF-8 text without normalization.")
    add("repeated-target","</a>;if=sensor,</a>;if=other",
        [["/a",[["if","sensor"]]],["/a",[["if","other"]]]],
        "Keep two descriptions separate even with an identical target.")
    return rows


def verify_source(directory):
    data=(directory/"rfc9668.txt").read_bytes()
    require(sha256(data).hexdigest()==POLICY["source"],"wrong RFC 9668 document")
    lines=data.decode("utf-8-sig").split("\n")
    require(lines[876].strip()=="REQ: GET /.well-known/core" and lines[878].strip()=="RES: 2.05 Content"
            and "".join(line.strip() for line in lines[879:884])==cases()[0]["body"]
            and "Figure 5: The Web Link" in lines[885],"different Figure 5")


def signature(links):
    require(type(links) is list and len(links)<=32,"bad links")
    counts=Counter()
    for link in links:
        require(type(link) is list and len(link)==2,"malformed target")
        target,attrs=link
        require(type(target) is str and type(attrs) is list and len(attrs)<=64,"bad target or fields")
        values=Counter()
        for pair in attrs:
            require(type(pair) is list and len(pair)==2 and type(pair[0]) is str
                    and (pair[1] is None or type(pair[1]) is str),"bad field")
            values[tuple(pair)]+=1
        counts[target,frozenset(values.items())]+=1
    return counts


def plan():
    vectors=cases()
    jobs=[]
    for repeat in range(2):
        step=1 if repeat==0 else -1
        for i in range(len(vectors))[::step]:
            for peer in PEERS[::step]:
                jobs.append(dict(index=len(jobs),repeat=repeat,peer=peer,vector=i,sha256=vectors[i]["sha256"]))
    return dict(policy=POLICY,cases=vectors,jobs=jobs,open_parsers=list(UNTESTED))


def grade(actual,code,expected):
    require(type(code) is int and type(actual) is list,"bad parser result")
    if code:
        require(not actual,"failed parser returned a successful projection")
        return "FAIL" if code==2 else "BLOCKED"
    return "PASS" if signature(actual)==signature(expected) else "FAIL"
