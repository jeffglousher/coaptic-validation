"""Inspect all option occurrences, including failures and their retransmissions."""
from pathlib import Path

import echo_modes as modes
import echo_reader as reader
import echo_tagged as tagged
import fresh_sources as src
from replay import require

PILOT = "Echo mode pilot"
CURRENT = "Echo mode comparison"
SOURCE = "bb76258c57fac5b0e7fdde493cbc7aeb99e05de8"
PLAN = "05efd99e54781646a03ea81fe0cbbd4bb3e0c043393fd8cbd8b474db96c9dc53"
RECORD = "e9eeceb9ccd727fc6d6a5ad5b0bd11eb7bd6e8d22c97fd5d0993b0dcb06ab23f"
LINKS = {PILOT+" plan":tagged.PLAN, PILOT+" record":tagged.RECORD,
         CURRENT+" plan":PLAN, CURRENT+" record":RECORD}


def observed(raw):
    """Read tag and Echo options even when a retry fails the exact-match oracle."""
    packets, seen, issued = [], {}, []
    for i,e in enumerate(raw["events"]):
        msg = modes.live.client.request(bytes.fromhex(e["rx"]))
        options = msg.options
        echoes = [value.hex() for k,value in options if k == 252]
        tags = [value.hex() for k,value in options if k == 292]
        packet = dict(mid=msg.mid.hex(),token=msg.token.hex(),tags=tags,
                      options=[n for n,v in options],echoes=echoes,
                      challenges=[issued.index(v)+1 if v in issued else None for v in echoes],
                      repeat=seen.get((e["port"],e["rx"])))
        packets.append(packet)
        seen.setdefault((e["port"],e["rx"]),i)
        if "tx" in e:
            response = modes.live.wire.decode(bytes.fromhex(e["tx"]))
            if response.code == 129:
                issued.extend(v.hex() for k,v in response.options if k == 252)
    return packets


def inspect(raw,r):
    packets = observed(raw)
    row = dict(r,packets=packets,tags=[p["tags"] for p in packets])
    if any(len(p["echoes"]) > 1 for p in packets):
        require(r["status"] == "FAIL" and r["case"] == "twice" and r["mode"] == "managed"
                and len(packets) == 4 and r["retries"] == 1 and r["replies"] == 2
                and r["application"] == "no result"
                and [p["challenges"] for p in packets] == [[],[1],[1,2],[1,2]]
                and [p["repeat"] for p in packets] == [None,None,None,2]
                and len({p["mid"] for p in packets}) == 3
                and all(p["tags"] == packets[0]["tags"] and len(p["tags"]) == 1 for p in packets)
                and packets[2]["options"] == [11,252,252,292], "unverified repeated Echo sequence")
        row.update(reason="Second retry contains two Echo options, first the old eight bytes and then the new 40.",
                   wire="One request repeated byte for byte. The fixture sent no final response.")
    return row


def project(default,pilot,current):
    before = modes.review(pilot,default,tagged.PRIOR,tagged.RECORD,tagged.PLAN)
    old = tagged.superseded(dict(raw=pilot,rows=before))
    plan = current["plan"]
    require(reader.digest(current) == RECORD and reader.digest(plan) == PLAN and plan["observer"] == SOURCE
            and plan["schedule"] == modes.schedule() and plan["policy"] == tagged.POLICY
            and plan["original"] == default["plan"]["inputs"] and plan["parent"] == tagged.RECORD
            and plan["image"] == pilot["plan"]["build"]["exe"] == tagged.IMAGE
            and plan["driver"] == modes.live.client.pins.code_hash(Path(tagged.__file__)),
            "different corrected Echo inputs")
    new = tagged.grades(current["rows"],default,pilot)
    result = [inspect(row,r) for raw,results in ((pilot,old),(current,new))
              for row,r in zip(raw["rows"],results,strict=True)]
    for i,r in enumerate(result):
        managed = r["mode"] == "managed"
        if i < 32 and managed:
            expected = "BLOCKED"
        elif r["case"] in (*modes.live.CONTROLS,"success-echo"):
            expected = "PASS"
        elif managed:
            expected = "FAIL" if r["case"] == "twice" else "PASS"
            require(r["retries"] == 1 and not r["reused_token"], "unverified first Echo retry")
        else:
            expected = "PARTIAL"
            require(r["application"] == "4.01 receipt" and r["requests"] == 1,"unexpected default behavior")
        require(r["status"] == expected and all(len(tags) == int(managed) for tags in r["tags"]),
                "changed diagnostic result")
    return result


def load(stage,folder,default):
    pilot = modes.load(stage,folder/"mode-1", default,tagged.PRIOR,tagged.RECORD,tagged.PLAN)["raw"]
    directory = folder/"mode-2"
    names = {"plan.json","record.json"} | {f"{i:03}.json" for i in range(32)}
    require({p.name for p in directory.iterdir()} == names and src.digest(directory/"plan.json") == PLAN
            and src.digest(directory/"record.json") == RECORD, "missing or changed mode inputs")
    current = src.read(directory/"record.json")
    for i,row in enumerate(current["rows"]):
        require((directory/f"{i:03}.json").read_bytes() == reader.canonical(row),"different corrected receipt")
    return dict(pilot=pilot,current=current,rows=project(default,pilot,current))


def check(data):
    modes_data = data["modes"]
    rows = project(data["raw"],modes_data["pilot"],modes_data["current"])
    require(reader.canonical(rows) == reader.canonical(modes_data["rows"]), "changed Echo mode projection")
