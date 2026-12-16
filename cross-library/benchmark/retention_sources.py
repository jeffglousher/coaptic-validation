"""Source context for process measurements. Never derive a memory quantity from a declaration."""
import argparse
from hashlib import sha256
from pathlib import Path
import tarfile
from zipfile import ZipFile

import fresh_sources
import pace_protocol as p
from replay import require

REVISIONS = {
    "coaptic":fresh_sources.CANDIDATE,
    "libcoap":fresh_sources.LIBCOAP,
    "go-coap":"bbe2e6aa37a559784213f23fa212ef3ded17f7e5",
    "coap-rs":"62a1cfa0a389055ce9440b2ab40c77463c22f49c4b5354f319aa36e9e4777e11",
    "aiocoap":fresh_sources.AIOCOAP,
}
FILES = {
    "coaptic":[("src/storage/profiles.rs","288–298","90be0ca1f9bee8e2a7a1f61481f939faa552a6299569784c688aa9e3719d8e27")],
    "libcoap":[("src/coap_net.c","3448–3464","a4e65e4dd272880c45fc4978c9336539bc48c482196c769bbf7117a7457d5df3")],
    "go-coap":[("udp/client/conn.go","37, 256, 439–440, 829–834, 909–922, 1222",
                "bc6659ff994198accdf2d6212ad6d4d3c22ba570b8a98f5af28c66f132dcfa0b")],
    "coap-rs":[("src/server.rs","301–316, 361–369","bff30bb0db0e27fdf05fdbf03ad9b3cfd6e11b5e37048de87a184c18902dc1e4")],
    "aiocoap":[("aiocoap/messagemanager.py","96–107, 187–223, 521",
                "5edbd8fa9ccd7fed6b96354d8728c4fbe5e5915734efad23cfc2861b98c7ad84"),
               ("aiocoap/numbers/constants.py","55–63, 88–122",
                "603c2454054cd05ed1dd339dfe4cfe7aa76e88bfe31c8869c08c10d6ca31181c")],
}
NOTES = {
    "coaptic":("The Constrained profile declares four duplicate entries, two datagrams of 1,152 bytes "
               "in each direction and one 4,096-byte body per direction.",
               "These are profile declarations. The measurements do not report entry occupancy or eviction."),
    "libcoap":("The last-CON-ID comparison here is conditional on sending an early Empty ACK.",
               "The timed replies are piggybacked. That branch cannot establish a general response retention bound."),
    "go-coap":("The UDP connection stores piggybacked responses by request ID. The default message cache "
               "uses a 247 s lifetime and an expiration check.",
               "The trial does not observe actual cache size, expiration callbacks or Go heap reclamation."),
    "coap-rs":("The server initializes the default block handler and offers it both requests and responses.",
               "This path alone gives no matching duplicate-response capacity, occupancy or retention duration."),
    "aiocoap":("The message manager records requests by remote and message ID, stores matching responses "
               "and schedules entry removal after the configured exchange lifetime. Defaults give 247 s.",
               "The probe does not observe dictionary contents, timer execution or allocator reuse."),
}


def notes():
    return {actor:dict(revision=REVISIONS[actor],claim=NOTES[actor][0],limits=NOTES[actor][1],
                       files=[dict(path=path,lines=lines,lf_sha256=pin) for path,lines,pin in FILES[actor]])
            for actor in p.PEERS}


def verify(stage,modules,crate):
    require(sha256(crate.read_bytes()).hexdigest() == REVISIONS["coap-rs"],"different coap-rs crate")
    roots = {"coaptic":stage/"suite/coaptic-benchmark-source", "libcoap":stage/"libcoap",
             "go-coap":modules/"github.com/plgd-dev/go-coap/v3@v3.6.0", "aiocoap":stage/"site"}
    for actor,items in FILES.items():
        for name,_,pin in items:
            if actor == "coap-rs":
                with tarfile.open(crate,"r:gz") as package:
                    data = package.extractfile("coap-0.29.0/"+name).read()
            else:
                data = (roots[actor]/name).read_bytes()
            if actor == "go-coap":
                with ZipFile(modules/"cache/download/github.com/plgd-dev/go-coap/v3/@v/v3.6.0.zip") as archive:
                    require(archive.read("github.com/plgd-dev/go-coap/v3@v3.6.0/"+name) == data,"Go cache differs")
            require(sha256(data.replace(b"\r\n",b"\n")).hexdigest() == pin, "changed source "+actor+" "+name)
    return notes()


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for key in ("stage","modules","crate"):
        cli.add_argument(key,type=Path)
    args = cli.parse_args()
    for actor,row in verify(args.stage,args.modules,args.crate).items():
        print(actor,row["revision"],len(row["files"]))
