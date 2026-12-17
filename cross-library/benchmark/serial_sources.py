"""Recompute the earlier driver and harness identities from local Git objects."""
from hashlib import sha256

import audit_release
import early_serial as ev
from network_sources import original
from replay import require


SOURCES={
    ev.ORIGINAL:("host_control.py","ac6cd24b1a3e44e8251f9cb371db3525de5e13747ce6de5b42e156b7b2d34f6b"),
    ev.PAIRED:("host_control.py","c84f404fb70fce142c9ca753935a479414c670d861995871924f02016256f916"),
    ev.MODES:("dispatch_control.py","773b2f73b1fb028c98d3b7484a180da45577f9de9cc888f0dcb9c1c6533cd1cf"),
    ev.ACK:("compare_ack.py","ea115401fc28872eb1803dcfc00b658fc07693590c4a720beca53dae87514ad3"),
    "libcoap":("peers/libcoap/server.c","b1bfe7fc69c2711fe9034bed0fea70f0d6feb2bf89c9290389a988d193b06a3f"),
}


def verify(data):
    revs={name:item["runner"] for name,item in data["inputs"].items()}
    revs.update({ev.ACK:data["preflights"][0]["runner"],"libcoap":data["c_build"]["suite_commit"]})
    for key,(path,digest) in SOURCES.items():
        raw=original(revs[key],"tools/benchmark/"+path)
        require(sha256(raw).hexdigest()==digest,"unknown acquisition source "+key)
    for rev in (revs[ev.MODES],ev.later.perf.RUNNER,ev.later.deadline.SUITE):
        raw=original(rev,"tools/benchmark/compare_ack.py")
        require(sha256(raw).hexdigest()=="67b74f3447bca83400d92daf02155d5dbf3b1938d4b6954c8fe293ae8186d292",
                "unreviewed preflight mode mapping")
    for name in (ev.ORIGINAL,ev.PAIRED):
        parts=data["inputs"][name]["harness"]
        require(len(parts)==7,"missing harness source")
        for path,digest in parts.items():
            raw=original(revs[name],"tools/benchmark/"+path)
            require(sha256(raw.replace(b"\n",b"\r\n")).hexdigest()==digest,"different harness "+path)


if __name__=="__main__":
    archive=audit_release.load_archive()
    verify(ev.collect(archive,ev.later.collect(archive)))
    print("Matched four drivers, fourteen harness receipts and the C fixture source.")
