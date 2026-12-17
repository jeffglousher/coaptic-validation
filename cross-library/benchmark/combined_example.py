"""Reference-only framing check for RFC 9668 Figure 4. No cryptographic or endpoint result."""
from hashlib import sha256
from html import escape

import wire
from replay import require

SOURCE="8785201c9c52d5efbd068bf30df73de72680f772f0e95d9736da327b166030b9"
FRAME="73f2927e9ee8dfef99593ef16969668a4cc5d9d49ed053ca7c68074a8995cc42"
MESSAGE=bytes.fromhex("52d5535f3147e85f1cfacd9e78abf9e0a81bbf")
CIPHERTEXT=bytes.fromhex("612f1092f1776f1c1668b3825e")
OSCORE=bytes.fromhex("090001")
TITLE="Published combined request · framing only"
SCOPE=("RFC 9668 §3.4, Figure 4. The suite reconstructed one public example and checked field order, "
       "lengths and byte boundaries. The ciphertext is copied from the example. No encryption, authentication, "
       "endpoint exchange or timing was tested. All twenty original combined directions remain untested.")
URL="https://www.rfc-editor.org/rfc/rfc9668.html#section-3.4"


def compose():
    # Fixed example. The delta from option 9 to 21 fits a single nibble.
    header=wire.header(wire.CON,2,bytes.fromhex("5d1f"),bytes.fromhex("00003974"))
    return header+bytes([9<<4|len(OSCORE)])+OSCORE+bytes([(21-9)<<4,255])+MESSAGE+CIPHERTEXT


def inspect(raw):
    """Check this exact example, without requiring other encodings to match it."""
    require(type(raw) is bytes and raw[:4]==bytes.fromhex("44025d1f"),"wrong example header")
    start=4+(raw[0]&15)
    require(raw[4:start].hex()=="00003974","wrong example token")
    fields=[]
    number=0
    pos=start
    while pos<len(raw) and raw[pos]!=255:
        opt=raw[pos]
        pos+=1
        delta,pos=wire.extended(raw,pos,opt>>4)
        size,pos=wire.extended(raw,pos,opt&15)
        number+=delta
        require(pos+size<=len(raw),"short option")
        fields.append((number,raw[pos:pos+size]))
        pos+=size
    require(fields==[(9,OSCORE),(21,b"")],"different option list")
    bits,piv,kid=fields[0][1]
    require(bits==9 and piv==0 and kid==1,"wrong first OSCORE request")
    require(pos+1<len(raw) and raw[pos]==255,"missing payload")
    pos+=1
    tag=raw[pos]
    require(tag>>5==2 and tag&31<24,"expected a short CBOR byte string")
    split=pos+1+(tag&31)
    require(raw[pos:split]==MESSAGE and raw[split:]==CIPHERTEXT,"wrong message 3 boundary or ciphertext")
    require(sha256(raw).hexdigest()==FRAME,"different RFC 9668 frame")
    return dict(rfc_sha256=SOURCE,frame_sha256=FRAME,frame=raw.hex(),bytes=len(raw),partial_iv=piv,
                kid=bytes([kid]).hex(),payload_offset=pos,oscore_offset=split,message_bytes=split-pos,
                ciphertext_bytes=len(raw)-split,scope=SCOPE)


def verify_source(directory):
    text=(directory/"rfc9668.txt").read_bytes()
    require(sha256(text).hexdigest()==SOURCE,"wrong RFC 9668 original")
    lines=text.decode("utf-8-sig").split("\n")
    frame=bytes.fromhex("".join(t.split(";")[0].strip().removeprefix("0x") for t in lines[670:676]))
    require(frame==compose() and lines[676].strip()==f"({len(frame)} bytes)","wrong Figure 4 assembly")
    for n,data in [(663,OSCORE),(667,MESSAGE),(669,CIPHERTEXT)]:
        require("0x"+data.hex()+f" ({len(data)} bytes)" in lines[n-1],"wrong listed component")
    require("- (0 bytes)" in lines[664],"wrong EDHOC option length")
    return inspect(frame)


def description(row):
    return (f'{row["bytes"]} bytes. Option 9 has Partial IV {row["partial_iv"]} and kid 0x{row["kid"]}. '
            f'Option 21 is empty. At zero-based offset {row["payload_offset"]}, EDHOC message 3 occupies '
            f'{row["message_bytes"]} bytes including its CBOR header. The final {row["ciphertext_bytes"]} '
            f'bytes start at offset {row["oscore_offset"]} and carry the OSCORE ciphertext.')


def render(row):
    return ('<section id="combined-example"><h3>'+TITLE+'</h3><p>'+escape(row["scope"])+'</p>'
            '<p>'+description(row)+'</p><p><a href="'+URL+'">Original example</a> · '
            '<a href="#rfc9668-644">Assumptions</a> · <a href="#rfc9668-661">Frame layout</a> · <a href="combined-example.csv">Example data</a></p>'
            '<details><summary>Public example bytes and digest</summary><p><code>'+row["frame"]+'</code></p>'
            '<p>SHA-256 <code>'+row["frame_sha256"]+'</code></p></details></section>')


def markdown(row):
    yield from ["","### "+TITLE,"",row["scope"],"",description(row),"",
                "[Original example]("+URL+") · [Assumptions](index.html#rfc9668-644) · "
                "[Frame layout](index.html#rfc9668-661) · [Example data](combined-example.csv)",""]
