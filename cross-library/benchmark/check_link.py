"""Replay the complete candidate fault schedules and atomic server cases."""
from hashlib import sha256
import json
from pathlib import Path
import sys

import block1_server
import link_schedule
from replay import require

RUNNER = "75af47bc672efe7200c851cd189854da4699b8da"
DIGESTS = {'candidate_soak': '8a9625decbaeb28a456f7cf8b9f46c019dbbd723c176a2b972f4302c3be2132e',
           'reverse_tokens': 'a538d34d6648216d91a19f5e29ca294e931c2e34363a9d2c27b1e8e1f13c7141',
           'deadline_experiment': 'f6b53d33c7c814d9e6b1e9be65047474a98833a5d7241f291a606e15fefaca84',
           'atomic_server': 'c28981a3f38b45bd2ee380f63c8435c2888601281926f82fad8688ea44faccf4',
 'current_performance': 'b70d9406145db9030bfadaa86368fd34a89ffcd6b049f1e9eabd476532e93139',
 'initial_link_schedule': 'd72e2cc104b3e7788974490fad29806fa716177b23c4829be5eb16c11ed0c1de',
 'link_schedule': 'b24b39aa74c0e12eb6657ee32f8337dcf1ea172128d90dfd15832ea3879ed4fd'}


def bind(record):
    for name, expected in DIGESTS.items():
        actual = sha256(json.dumps(record[name], sort_keys=True).encode()).hexdigest()
        require(actual == expected, f"changed acquisition {name}")


def verify(record):
    bind(record)
    links, blocks = record["link_schedule"], record["atomic_server"]
    prior = record["initial_link_schedule"]
    require(prior["runner"] == blocks["runner"] == RUNNER
            and links["runner"] == "8f8b49e469a53f369eb6fb8cbd7281b1f2f71000", "unexpected capture revision")
    link_schedule.verify(prior, record["candidate_common"])
    seen = {link_schedule.signature(row[k]) for row in prior["rows"] for k in ("trial", "fresh")}
    require(all(link_schedule.signature(row[k]) not in seen for row in links["rows"]
                for k in ("trial", "fresh")), "trace copied across captures")
    totals = link_schedule.verify(links, record["candidate_common"])
    grades = block1_server.verify(blocks, record)
    return totals, grades


if __name__ == "__main__":
    counts, uploads = verify(json.loads(Path(sys.argv[1]).read_bytes()))
    print(counts, uploads)
