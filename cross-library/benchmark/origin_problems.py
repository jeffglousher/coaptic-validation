"""Independent reader for the limited error-body shapes in the origin capture."""
from hashlib import sha256

from replay import require


class OutsideProfile(Exception):
    """A different encoding or field needs separate review."""


def fields(data):
    """Read definite maps of plain title, response-code and unprocessed option(s).

    Do not require deterministic CBOR. Reject duplicate keys before building a
    map. Unsupported representations remain unassessed, including tag 38.
    """
    if len(data)>2048:
        raise OutsideProfile
    at=0

    def take(size):
        nonlocal at
        require(size<=len(data)-at,"truncated problem item")
        at+=size
        return data[at-size:at]

    def item(expected):
        major,info=divmod(take(1)[0],32)
        if major!=expected or info>27:
            raise OutsideProfile
        if info<24:
            return info
        return int.from_bytes(take(1<<(info-24)),"big")

    count=item(5)
    require(count>0,"empty problem map")
    if count>3:
        raise OutsideProfile
    result={}
    for _ in range(count):
        key=-1-item(1)
        require(key not in result,"duplicate problem key")
        if key==-1:
            result[key]=take(item(3)).decode("utf8")
        elif key==-4:
            code=item(0)
            require(code<=255,"invalid response-code range")
            result[key]=code
        elif key==-8:
            require(at<len(data),"missing unprocessed option")
            if data[at]>>5==4:
                length=item(4)
                require(length>=2,"short unprocessed option list")
                if length>32:
                    raise OutsideProfile
                result[key]=[item(0) for _ in range(length)]
            else:
                result[key]=[item(0)]
        else:
            raise OutsideProfile
    require(at==len(data),"extra bytes after problem map")
    return result


def inspect(index,code,options,body):
    """Describe one matching error. Never infer a primary grade or a handler effect."""
    formats=[v for n,v in options if n==12]
    review=dict(arrival=index,code=code,body_bytes=len(body),sha256=sha256(body).hexdigest(),
                content_format=None,response_code=None,option_numbers=None,marker="",title_bytes=None)
    def note(label,description):
        return dict(review,scope=label,detail=description)

    if len(formats)>1 or (formats and len(formats[0])>2):
        return note("Unresolved","Ambiguous Content-Format.")
    if formats:
        review["content_format"]=int.from_bytes(formats[0],"big")
    if any(n in (23,31) for n,_ in options):
        return note("Unresolved","Block2 or Q-Block2 needs an assembly check.")
    if not body:
        return note("Empty","No diagnostic body.")
    fmt=review["content_format"]
    if fmt==257:
        review["marker"]="9290-238-1"
        try:
            parsed=fields(body)
        except OutsideProfile:
            return note("Unresolved","Outside the definite-map field subset.")
        except ValueError as exc:
            return note("Invalid","Malformed within the reviewed subset. "+
                        ("Invalid UTF-8 title." if isinstance(exc,UnicodeError) else str(exc)+"."))
        review.update(response_code=parsed.get(-4),option_numbers=parsed.get(-8),
                      title_bytes=len(parsed[-1].encode()) if -1 in parsed else None)
        if -4 not in parsed:
            return note("Absent","The optional response-code is absent.")
        if parsed[-4]!=code:
            return note("Mismatch",f'Embedded code {parsed[-4]} differs from origin code {code}.')
        return note("Match",f'Embedded code {code} matches. Unprocessed options {parsed.get(-8,"not stated")}.')
    if fmt is None:
        review["marker"]="7252-2252-1"
    if fmt not in (None,0):
        return note("Unresolved",f"Other Content-Format {fmt}.")
    try:
        text=body.decode("utf8")
    except UnicodeError:
        return note("Invalid","Invalid UTF-8.")
    if text.isascii() and text.isprintable():
        if text=="Bad Option":
            return note("Text","Generic Bad Option text. The body does not name the option.")
        if text=="unknown critical option(s): 65001":
            return note("Text","The body identifies option 65001.")
        return note("Text","Printable ASCII. Meaning unreviewed.")
    return note("Unresolved","Text beyond the printable ASCII subset needs further review.")


def describe(item):
    fmt=item["content_format"]
    label="absent" if fmt is None else str(fmt)
    return (f'Arrival {item["arrival"]+1} · Content-Format {label} · {item["body_bytes"]} bytes · '
            f'{item["scope"]} · {item["detail"]}')
