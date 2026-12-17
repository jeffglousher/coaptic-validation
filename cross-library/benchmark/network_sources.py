"""Bind the historical loopback adapters and Go timer reading to source objects."""
from pathlib import Path
from zipfile import ZipFile
import base64
import hashlib
import subprocess
import sys
MODULE='github.com/plgd-dev/go-coap/v3'
VERSION='v3.6.0'
PREFIX=f"{MODULE}@{VERSION}/"
H1="h1:GczDqDxS2ZKBfaXD4LkCOuJ8WH+1HLJd3igqgtPNeQI="
GOFILES=("options/config/common.go","udp/client.go","udp/client/config.go","udp/client/conn.go")
def verify_go(folder):
    archive=folder/"cache/download"/MODULE/"@v"/(VERSION+".zip")
    with ZipFile(archive) as z:
        records={}
        for name in sorted(z.namelist()):
            if name in records or not name.startswith(PREFIX) or "\n" in name:
                raise ValueError("wrong module entry")
            records[name]=hashlib.sha256(z.read(name)).hexdigest()
        content="".join(f"{digest}  {key}\n" for key,digest in records.items())
        if "h1:"+base64.b64encode(hashlib.sha256(content.encode()).digest()).decode()!=H1:
            raise ValueError("module h1 mismatch")
        for path in GOFILES:
            if z.read(PREFIX+path)!=(folder/PREFIX/path).read_bytes():
                raise ValueError("different extracted module")
        return {key:records[PREFIX+key] for key in GOFILES}


BUILD="e074b504b86b38beed4323993f4ebdb1a90405a0"
RUNNERS=("75af47bc672efe7200c851cd189854da4699b8da","8f8b49e469a53f369eb6fb8cbd7281b1f2f71000")
SUM="tools/benchmark/peers/go/go.sum"
GO_DIGESTS={
    "options/config/common.go":"2323385839c4357491cf14d214eb639c05a230dbca4c3d51c6e1b18a441548aa",
    "udp/client.go":"6cf363afa073d5c76574c4a7ec433813f88da4807bb446c19069dc9034749802",
    "udp/client/config.go":"d5f670565f223279313fa9de59ae8fb6d93c8f34be0d72efd09eafad62e612bb",
    "udp/client/conn.go":"bc6659ff994198accdf2d6212ad6d4d3c22ba570b8a98f5af28c66f132dcfa0b",
}
ADAPTERS={
    "coaptic":("cross-library/peers/coaptic-udp/src/main.rs","CRLF","5ba542498cf2b65507ea66fbed603c103806f5035879a7af20107e52dedd2f48"),
    "coap-rs":("cross-library/peers/coap-rs-peer/src/main.rs","CRLF","11b1f3f25af23bff4d53289910db0b03864155410fcf9f43ea42bfa62b8d90a2"),
    "aiocoap":("cross-library/peers/aiocoap_peer.py","CRLF","94df89b4f70cd286ddda2e55ebb840e12402d828b5ee85822567b30c2f82713a"),
    "libcoap":("cross-library/peers/common-libcoap.c","final CRLF","7b3ad13c2f5d84a1ae7c288b92082e00b02f49b5daa3e5f4fd244395596db437"),
    "go-coap":("tools/benchmark/peers/go/cmd/common-coap/main.go","LF","c5e4fcf8a5c96ea8d15cb59d24f3e04502cc833a7de3765f50152c9cbaea0d9d"),
}


def original(rev,name):
    return subprocess.check_output(["git","show",rev+":"+name],cwd=Path(__file__).resolve().parent)


def verify(folder,archive):
    if verify_go(folder)!=GO_DIGESTS or f"{MODULE} {VERSION} {H1}" not in original(BUILD,SUM).decode().splitlines():
        raise ValueError("unexpected timer source")
    peers=archive["candidate_common"]["implementations"]
    for name,(path,ending,expected) in ADAPTERS.items():
        data=original(BUILD,path)
        if hashlib.sha256(data).hexdigest()!=expected:
            raise ValueError("different adapter source "+name)
        if ending=="CRLF":
            data=data.replace(b"\n",b"\r\n")
        elif ending=="final CRLF":
            data=data.removesuffix(b"\n")+b"\r\n"
        if hashlib.sha256(data).hexdigest()!=peers[name]["bundled_adapter_source_sha256"]:
            raise ValueError("different adapter receipt "+name)
    for key,rev in zip(("initial_link_schedule","link_schedule"),RUNNERS,strict=True):
        data=original(rev,"cross-library/benchmark/link_schedule.py")
        if hashlib.sha256(data).hexdigest()!=archive[key]["sources"]["link_schedule.py"]:
            raise ValueError("different acquisition driver")


if __name__=="__main__":
    import release_progress
    verify(Path(sys.argv[1]),release_progress.load_release())
    print("Verified five adapters, both fault drivers, the Go module checksum and four timer sources")
