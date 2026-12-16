"""The receiver supplement is a paired control, separate from all sender results."""
from html import escape

import fresh_receiver as live
from replay import require

LABEL = "Block2 receiver"
PIN = live.REVIEWED
REVISION = "e89afc443fd0286809432f6aa3b7465327f6a406"


def paired(row):
    control, probe = [a["events"] for a in row["arms"]]
    require(len(control) == len(probe) == 16, "wrong paired receiver sample size")
    for n, (left, right) in enumerate(zip(control, probe, strict=True)):
        tx = bytes.fromhex(left["tx"])
        expected = tx[:-1] + b"\x1a" if n == 1 else tx
        require((n != 1 or tx[-1] == 0x12) and right["tx"] == expected.hex(),
                "wrong M-bit intervention")
        require(left["rx"] is not None and left["rx"] == right["rx"], "changed paired responses")


def reviewed(record, proof):
    require(record["observer"] == REVISION and record["proof"] == proof and record["policy"] == live.POLICY
            and record["common"] == live.pins.RECEIPT, "receiver provenance mismatch")
    live.check(record["rows"])
    for row in record["rows"]:
        # Byte identity was observed in this sealed capture. Another server
        # may choose a different valid ETag after a restart.
        require(row["status"] == "PASS", "changed sealed receiver outcome")
        paired(row)


def summary(record):
    servers = len(record["rows"])
    count = sum(len(row["arms"][0]["events"]) for row in record["rows"])
    return (f"{servers} server checks, each with one control and one probe. Only the second GET changed "
            f"from 0x12 to 0x1a in option 23. All {count} corresponding response pairs matched byte for byte. "
            "This check gives no client or loss recovery credit.")


def render(record, table, verdict):
    p = record["policy"]
    rows = []
    for i, row in enumerate(record["rows"]):
        details = "\n".join([p["applicability"], p["seed"], p["oracle"], p["expected"], p["limits"],
                             "Build · "+record["proof"]["images"][row["actor"]],
                             "Record · #/receiver/rows/"+str(i)])
        controls = [a["reason"] for a in row["arms"]]
        rows.append([escape(row["actor"]), *map(escape, controls),
                     verdict(row["status"], details, context=row["actor"]+" server · Block2 M")])
    return ("<h3>Block2 reception · independent wire client</h3><p>"+summary(record)+"</p>"+
            table(["Server", "M clear", "M set on block 1", "Receiver"], rows,
                  "RFC 7959 §§2.2 and 2.4 · paired receiver controls"))
