"""Show which runs of original text are and are not touched by source annotations."""
from collections import defaultdict
from hashlib import sha256
from html import escape
import json
from pathlib import Path

from replay import require

FILE=Path(__file__).with_name("fixtures")/"original-runs.json"
PIN="66eb96b94e761c5c05f4990b2c09094d6f3dfa9b80c1dd29fab51e0cdb10947f"
BACK={"Acknowledgements","Acknowledgments","Contributors","Authors' Addresses","Author's Address"}
NOTE=("Each source block is a consecutive run of nonblank lines within one detected section of the "
      "pinned text. Recognized headings divide sections and are excluded from the blocks. References, examples, diagrams, page furniture and "
      "unnumbered material remain in the inventory. A keyword or an overlapping source reading supplies "
      "a location. Both means that a keyword and a passage occur anywhere in the same block, possibly "
      "on different lines. A reading across a page break can include a running page header or footer. "
      "A link cannot establish review of every clause. An unlinked block is a "
      "reading lead, not necessarily a requirement or an untested exchange. No score or exclusion follows.")


def ranges(items):
    return " ".join(str(a) if a==b else f"{a}-{b}" for a,b in items)


# The following three headings continue after a hard line break. Keep
# ordinary prose with no intervening blank line in the review inventory.
WRAPPED={("RFC7967",830),("RFC8949",3236),("RFC9876",521)}


def locate(lines,heading,doc=""):
    """Include preamble and tail, but separate recognized section headings from their body."""
    starts=[(0,"front matter")]
    for i,line in enumerate(lines,1):
        match=heading.match(line)
        if match or line in BACK:
            starts.append((i,match[1] if match else line))
    for (first,label),stop in zip(starts,[t[0] for t in starts[1:]]+[len(lines)+1],strict=True):
        current=None
        spans=[]
        for i in range(first+1+int((doc,first) in WRAPPED),stop):
            if lines[i-1].strip():
                if current is None:
                    current=i
            elif current is not None:
                spans.append((current,i-1))
                current=None
        if current is not None:
            spans.append((current,stop-1))
        yield [label,first,stop-1,ranges(spans)]


def rebuild(folder,originals,heading):
    index={}
    for doc,pin in sorted(originals.items()):
        raw=(folder/(doc.lower()+".txt")).read_bytes()
        require(sha256(raw).hexdigest()==pin["sha256"],"changed original "+doc)
        lines=raw.decode("utf-8-sig").split("\n")
        if lines[-1]=="":
            lines.pop()
        index[doc]=list(locate(lines,heading,doc))
    return index


def encoded(index):
    return (json.dumps(index,allow_nan=False,separators=(",",":"),sort_keys=True)+"\n").encode()


def pinned():
    raw=FILE.read_bytes().replace(b"\r\n",b"\n")
    require(sha256(raw).hexdigest()==PIN,"changed original block inventory")
    return json.loads(raw)


def unpack(text,first,last):
    stop=first
    for span in text.split():
        a,_,b=span.partition("-")
        a,b=int(a),int(b or a)
        require(stop<a<=b<=last,"overlapping or misplaced source blocks")
        yield a,b
        stop=b+1


def rows(audit):
    index=audit["blocks"]
    markers=audit["markers"]
    require(index.keys()==markers.keys(),"incomplete document inventory")
    other=defaultdict(list)
    for item in audit["context"]:
        number,sec=item["section"].split("/")
        other["RFC"+number,sec].append((item["first"],item["last"]))
    for doc,sections in sorted(index.items()):
        by_section=defaultdict(list)
        for sec,line,col,word in markers[doc]:
            by_section[sec or "front matter"].append(line)
        previous=-1
        for sec,first,last,spans in sections:
            require(first==previous+1 and last>=first,"gap in section sequence "+doc)
            previous=last
            hits=by_section.pop(sec,[])
            supplements=other.pop((doc,sec),[])
            blocks=list(unpack(spans,first,last))
            counts=defaultdict(list)
            matched=set()
            refs=set()
            for a,b in blocks:
                keywords={k for k in hits if a<=k<=b}
                readings={(i,j) for i,j in supplements if a<=j and i<=b}
                matched.update(keywords)
                refs.update(readings)
                counts[bool(keywords),bool(readings)].append((a,b))
            require(set(hits)==matched and refs==set(supplements) and
                    all(max(1,first)<=a<=b<=last for a,b in supplements),"unlocated annotation "+doc+" "+sec)
            none=counts[False,False]
            yield dict(document=doc,section=sec,first_line=max(1,first),last_line=last,heading_line=first or None,
                       heading_end=(first+int((doc,first) in WRAPPED)) if first else None,
                       section_key=f"{doc} §{sec}",
                       blocks=len(blocks),keyword_only=len(counts[True,False]),
                       passage_only=len(counts[False,True]),both=len(counts[True,True]),
                       unlinked=len(none),unlinked_lines=ranges(none),
                       source="https://www.rfc-editor.org/rfc/"+doc.lower()+".txt")
        require(not by_section,"missing marker sections "+doc)
    require(not other,"missing passage sections")


def totals(records):
    by_doc=defaultdict(list)
    for r in records:
        by_doc[r["document"]].append(r)
    for doc,rs in by_doc.items():
        yield [doc,*[str(sum(r[k] for r in rs)) for k in
                     ("blocks","keyword_only","passage_only","both","unlinked")]]


HEAD=["Document","Blocks","Keyword only","Passage only","Both","Unlinked"]


def summary(audit):
    data=list(totals(rows(audit)))
    values=[sum(int(row[k]) for row in data) for k in range(1,len(HEAD))]
    return [["All documents",*[f"{v:,}" for v in values]],*data]


def render(audit,table):
    return ('<section id="source-blocks"><h3>Source blocks and review links</h3>'
            '<p><a href="#language">RFC interpretations</a> · <a href="source-blocks.csv">Line ranges by section</a> · '
            '<a href="passages.csv">Supplemental readings</a> · '
            '<a href="requirements.csv">Keyword locations</a></p>'
            f'<p>{escape(NOTE)}</p>'+table(HEAD,summary(audit),"Original source blocks by review link")
            +'</section>')


def markdown(audit):
    yield from ["","### Source blocks and review links","",NOTE,"",
                "[Line ranges by section](source-blocks.csv) · [Readings](passages.csv) · "
                "[Keywords](requirements.csv)","","| "+" | ".join(HEAD)+" |","|"+"---|"*len(HEAD)]
    for row in summary(audit):
        yield "| "+" | ".join(row)+" |"
    yield ""
