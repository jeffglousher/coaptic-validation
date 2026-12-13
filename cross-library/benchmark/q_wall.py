"""Bind each monotonic process launch to the UTC anchor in a Q-Block capture."""
from datetime import datetime, timezone

from replay import require


def verify(doc):
    # Q2 records UTC immediately before start, Q1 immediately after end.
    first = "utc" in doc
    anchor = datetime.fromisoformat(doc["utc" if first else "finished"])
    require(anchor.tzinfo == timezone.utc, "missing UTC anchor")
    delta = anchor - datetime(1970, 1, 1, tzinfo=timezone.utc)
    offset = (delta.days*86400 + delta.seconds)*10**9 + delta.microseconds*1000
    offset -= doc["start" if first else "end"]
    rows = doc["rows"] if first else (r[a] for r in doc["rows"].values() for a in ("classic","q1"))
    for row in rows:
        owner = row["before" if first else "binding"]
        if owner is not None:
            birth = owner["birth_us"]*1000 - offset
            require(row["start"]-20_000_000 <= birth <= row["ready"]+20_000_000,
                    "birth outside anchored launch interval")
