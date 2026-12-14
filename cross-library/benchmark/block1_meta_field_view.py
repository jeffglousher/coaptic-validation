"""Use the original rotator and comparator with a different sealed Coaptic image."""
from datetime import datetime

from block1_meta_field import POLICY, candidate, f, metadata, original, require

SUITE = "3997e2365094458d8da94473460f5f0f711f13ed"
FILE = "block1-meta-field.json.gz"
SHA = "7c2390b989ae65fcf90f1900319ec98d150f51058b59c90ad1f87aafe6b6946c"
END = "431ab55cf6da69c69bc714136b6d29a152ffb200ca4790e3f05e7a3a87be9b4a"


def verify(record,root):
    previous = original.metadata(root)
    meta = metadata(root,previous,SUITE)
    control = candidate.phase.read(root/original.FILE,original.SHA)
    depth = candidate.phase.read(root/candidate.FILES[candidate.DEPTH],candidate.PACKED[candidate.DEPTH])
    start = datetime.fromisoformat(record["plan"]["started"])
    require(all(datetime.fromisoformat(r["finish"]["finished"])<start for r in (control,depth)),
            "controls must precede trial")
    rows = original.replay(record,meta,finish=END)
    for row in rows:
        row["evidence"] = FILE+f"#/windows/{row['index']}"
    return dict(suite=SUITE,core=candidate.CORE,policy=POLICY,versions=meta["versions"],
                evidence=FILE,sha256=SHA,bytes=meta["oracle"],windows=rows,
                results=[original.summary(rows,name) for name in f.ARMS],
                comparisons=original.comparisons(rows))


def load(root):
    return verify(candidate.phase.read(root/FILE,SHA),root)


def markdown(doc):
    return original.markdown(doc).replace("## Simultaneous uploads across the five servers",
                                          "## Five-server repeat with shared metadata",1)
