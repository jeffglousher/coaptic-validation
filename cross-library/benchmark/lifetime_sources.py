"""Verify the archived lifetime collectors from local Git objects and the Go module cache."""
from hashlib import sha256
from pathlib import Path
import sys

import audit_release
import client_lifetime as clients
import network_sources as net
import release_progress
from replay import require
from soak_history import RUNS


def verify_servers(archive):
    for i,(_,path,_) in enumerate(RUNS):
        doc=archive
        for step in path.split("/"):
            doc=doc[step]
        plan=doc if i==0 else doc["plan"]
        name="stability.py" if i==0 else "server_soak.py"
        source=net.original(plan["source"],"cross-library/benchmark/"+name).replace(b"\r\n",b"\n")
        # The first interrupted script was LF except for its terminal CRLF.
        require(source.endswith(b"\n"),"unexpected historical source ending")
        saved=source[:-1]+b"\r\n" if i==1 else source.replace(b"\n",b"\r\n")
        require(sha256(saved).hexdigest()==plan.get("script",plan.get("script_sha256")),
                "different lifetime collector "+path)


def verify_clients(folder,base):
    require(net.verify_go(folder)==net.GO_DIGESTS,"changed timer source")
    for name in clients.FILES:
        doc=release_progress.pinned(name,(base/(name+".json")).read_bytes())
        plan=doc["trial"]["plan"]
        expected=plan["source"]["sources"]
        require(expected==clients.check.sources(True),"changed client source list")
        for path,digest in expected.items():
            source=net.original(doc["suite"],path).replace(b"\r\n",b"\n")
            require(sha256(source).hexdigest()==digest,"changed lifetime client input "+path)
        if "supervisor" in plan:
            supervisor=net.original(doc["suite"],"cross-library/benchmark/worker_soak.py")
            require(sha256(supervisor.replace(b"\r\n",b"\n")).hexdigest()==plan["supervisor"],
                    "changed worker supervisor")
        module=net.original(doc["suite"],"tools/benchmark/peers/go/go.mod").decode()
        checks=net.original(doc["suite"],net.SUM).decode().splitlines()
        require(f"{net.MODULE} {net.VERSION}" in [s.strip() for s in module.splitlines()]
                and f"{net.MODULE} {net.VERSION} {net.H1}" in checks,"different client timer pin")


if __name__=="__main__":
    verify_servers(audit_release.load_archive())
    verify_clients(Path(sys.argv[1]),Path(__file__).resolve().parent/"evidence/windows-20261211/extended")
    print("Verified five server collectors, two client source inventories, worker supervisor and Go timer source")
