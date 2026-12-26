"""Replay the independent process upload capture and negative controls."""
from copy import deepcopy
import json
from pathlib import Path
import sys

from upload_trace import verify, Mismatch


def main(path):
    record = json.loads(path.read_bytes())
    hashes = record["process_campaign"]["build"]["binary_hashes"]
    rows = record["process_upload"]["rows"]
    verify(rows, hashes)

    def reject(change):
        altered = deepcopy(rows)
        change(altered)
        try:
            verify(altered, hashes)
        except Mismatch:
            return
        raise AssertionError("accepted altered upload")

    def replace(i, field, fn):
        def change(data):
            item = data["libcoap"]["events"][i]
            item[field] = fn(item[field])
        reject(change)

    replace(1, "received", lambda s: s + "ff58")
    replace(1, "received", lambda s: s[:-2] + "04")
    replace(1, "received", lambda s: s + "010c")
    replace(1, "received", lambda s: s[:8] + "33" + s[10:])
    replace(1, "received", lambda s: s[:4] + "0067" + s[8:])
    replace(4, "sent", lambda s: s[:-2] + ("ff" if s[-2:] != "ff" else "00"))
    replace(8, "received", lambda s: s[:-2] + "31")
    replace(9, "received", lambda s: s[:2] + "41" + s[4:])
    replace(21, "received", lambda s: s[:-2] + "33")
    replace(21, "ns", lambda _: 2000000001)
    reject(lambda d: d["coaptic"]["events"].pop())
    reject(lambda d: d["coap-rs"].update(verdict=d["coaptic"]["verdict"]))
    reject(lambda d: d["libcoap"].update(sha256=d["coaptic"]["sha256"]))
    reject(lambda d: d["libcoap"].update(events=d["coaptic"]["events"]))
    reject(lambda d: d["libcoap"]["ready"].update(port=-1))
    print("Rejected 15 altered Block1 observations")


if __name__ == "__main__":
    main(Path(sys.argv[1]))

