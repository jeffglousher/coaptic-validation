"""Decode one public test input using the prepared, isolated aiocoap package."""
from pathlib import Path
from hashlib import sha256
import os
import sys


def emit(value):
    return value.encode("utf8").hex()


def main():
    package=Path(sys.argv[1]).resolve(strict=True)
    sys.path.insert(0,str(package))
    from aiocoap.util import linkformat
    for module in (linkformat,linkformat.link_header):
        path=Path(module.__file__).resolve(strict=True)
        name=path.relative_to(package).as_posix()
        print("M",name,sha256(path.read_bytes()).hexdigest(),sep="\t")
    raw=sys.stdin.buffer.read(512)
    if len(raw)>=512:
        return 3
    print("R",os.environ["LINK_RECEIPT"],raw.hex(),sep="\t")
    try:
        result=linkformat.parse(raw.decode("utf8"))
    except linkformat.link_header.ParseException:
        print("REJECT")
        return 2
    for link in result.links:
        print("T",emit(link.href),sep="\t")
        for key,value in link.attr_pairs:
            if value is None:
                print("F",emit(key),sep="\t")
            else:
                print("V",emit(key),emit(value),sep="\t")
    print("END")
    return 0


if __name__=="__main__":
    raise SystemExit(main())
