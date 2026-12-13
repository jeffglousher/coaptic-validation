"""Isolated repeat for the two aiocoap C.1 slots, no UDP or other cells."""
from datetime import datetime,timezone
from importlib.metadata import version
import json
from pathlib import Path
import sys

from common_refresh import b, require, run


def environment():
    self=Path(__file__)
    suite=b.git(b.SUITE.parent,"rev-parse","HEAD")
    require(suite and not b.git(b.SUITE.parent,"status","--porcelain"),"unclean repeat")
    require(sys.prefix!=sys.base_prefix,"separate vector environment required")
    pins={}
    for name in ("requirements.txt","requirements-oscore.txt","requirements-replay.txt"):
        for line in (b.HERE/name).read_text().splitlines():
            if "==" in line:
                key,want=line.split("==")
                pins[key]=version(key)
                require(pins[key]==want,"dependency mismatch "+key)
    probe=json.loads(b.capture([sys.executable,"-I","-B","-c",run.PROBE]))
    require(probe==["0.4.16",run.observe_peer.PACKAGE_SHA256,sys.version],"wrong aiocoap source")
    return dict(suite=suite,pins=pins,python=sys.version,package=probe[1],
                driver=b.digest(Path(sys.executable)),base=b.digest(Path(sys._base_executable)),
                script=b.digest(b.PEERS/"aiocoap_peer.py"),source=run.observe_peer.digest(self))


def collect(path):
    require(not path.exists(),"new output required")
    command=[sys.executable,"-I","-B",str(b.PEERS/"aiocoap_peer.py")]
    subject=dict(id="aiocoap",command=command,adapter="READY",bundled_adapter=True)
    case,=[c for c in b.load(b.HERE/"cases.json")["cases"] if c["id"]=="S-OSCORE-KAT"]
    meta=environment()
    started=datetime.now(timezone.utc).isoformat()
    results=list(b.run_cases([case],{"aiocoap":subject}))
    end=datetime.now(timezone.utc).isoformat()
    require(environment()==meta,"dependency drift")
    with path.open("x",encoding="utf8",newline="\n") as f:
        json.dump(dict(meta=meta,started=started,finished=end,results=results),f,sort_keys=True,indent=2)
        f.write("\n")
    print(b.digest(path),[(r["role"],r["status"]) for r in results])


if __name__=="__main__":
    collect(Path(sys.argv[1]))
