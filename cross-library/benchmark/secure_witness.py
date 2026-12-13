"""Acquire the independent, untimed OSCORE check with the exact timed binaries."""
import argparse
import gzip
from pathlib import Path

import secure_campaign as screen
import secure_wire
from replay import require


def collect(stage,path):
    require(not path.exists() and not path.is_relative_to(screen.ROOT),"choose a private file")
    paths,info=screen.identity(stage)
    suite=info["checkouts"]["suite"]["revision"]
    servers={k:paths[k] for k in (screen.RUST,screen.C)}
    proof=secure_wire.acquire(servers,paths["client"],suite)
    require(screen.grade.same(screen.identity(stage)[1],info),"changed campaign inputs")
    result=secure_wire.verify(proof,{k:screen.HASHES[k] for k in servers},
                              screen.HASHES["client"],suite)
    data=gzip.compress(screen.encoded(proof),mtime=0)
    require(len(data)<=screen.MIB,"wire budget")
    screen.save(path,data)
    print(suite,screen.native.digest(path),len(data),result)


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage",type=Path)
    parser.add_argument("proof",type=Path)
    args=parser.parse_args()
    collect(args.stage.resolve(),args.proof.resolve())
