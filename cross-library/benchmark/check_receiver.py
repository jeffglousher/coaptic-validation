"""Review the pinned receiver supplement without rewriting the December base."""
from copy import deepcopy
from hashlib import sha256
import json

from audit_release import CAPTURE, load_archive
import block2_receiver as receiver
from replay import require
import wire

SUITE = "1712206bf2f58e6ff58f2bbb0f9af6a9d7ca5a60"
DIGEST = "43c6dc7fb6de666e13ab6d6f0f12bd43e61e374dc8522f21ae6a592a7dc7cb5c"


def verify(data, base):
    receiver.verify(data, base)
    require(data["suite"] == SUITE, "unknown collector revision")
    clocks = set()
    for row in data["rows"]:
        # This stricter byte equality is a fact about the retained experiment.
        # Another valid implementation may select a different ETag after restart.
        require(row["status"] == "PASS", "changed archived outcome")
        left, right = [arm["events"] for arm in row["arms"]]
        for arm in (left, right):
            signature = tuple(e["ns"] for e in arm)
            require(signature not in clocks, "repeated timing trace")
            clocks.add(signature)
        for n, (a, b) in enumerate(zip(left, right, strict=True)):
            sent = bytes.fromhex(a["tx"])
            probe = bytes.fromhex(b["tx"])
            require(wire.decode(sent).block2_fields == (n, False, 2), "wrong control")
            if n == 1:
                require(probe == sent[:-1] + bytes([sent[-1] ^ 8]), "changed probe")
                try:
                    wire.decode(probe)
                except wire.Mismatch as exc:
                    require(str(exc) == "Block2 request must clear M", "wrong sender oracle")
                else:
                    raise ValueError("sender oracle accepted a set M bit")
            else:
                require(sent == probe, "another request changed")
            require(a["rx"] == b["rx"], "response bytes differed")


def load_release():
    base = load_archive()
    raw = (CAPTURE / "receiver.json").read_bytes().replace(b"\r\n", b"\n")
    require(sha256(raw).hexdigest() == DIGEST, "unknown receiver supplement")
    record = json.loads(raw)
    verify(record, base)
    return dict(base, block2_receiver=record)


def main():
    base = load_release()
    original = base["block2_receiver"]
    for change in ("omit", "relabel", "arm", "binary", "copy", "deadline", "body",
                   "truncated", "outcome", "source", "probe", "control"):
        record = deepcopy(original)
        first = record["rows"][0]
        left, right = (a["events"] for a in first["arms"])
        if change == "omit":
            record["rows"].pop()
        elif change == "relabel":
            first["name"] = "candidate"
        elif change == "arm":
            first["arms"].reverse()
        elif change == "binary":
            record["inputs"]["hashes"]["candidate"] = record["inputs"]["hashes"]["coaptic"]
        elif change == "copy":
            for a, b in zip(left, right, strict=True):
                b["ns"] = a["ns"]
        elif change == "deadline":
            right[-1]["ns"] = 2_000_000_001
        elif change == "body":
            right[-1]["rx"] = right[-1]["rx"][:-2] + "00"
        elif change == "truncated":
            right.pop()
        elif change == "outcome":
            first["status"] = "PARTIAL"
        elif change == "source":
            record["suite"] = "0"*40
        elif change == "probe":
            right[1]["tx"] = left[1]["tx"]
        elif change == "control":
            left[1]["tx"] = right[1]["tx"]
        try:
            verify(record, base)
        except ValueError:
            continue
        raise AssertionError(f"accepted mutation {change}")
    print("Replayed 12 downloads with 96 identical response pairs. Rejected 12 alterations.")


if __name__ == "__main__":
    main()
