"""Validate the dated NON supplement independently of the acquisition tree."""
from hashlib import sha256
import json
from pathlib import Path

import observe_non as driver
from replay import require

FILE = "fixtures/non-observe-5s.json"
SEAL = "2bd16add61b63e112e01ed4061d800188f0894d1c34a493215171e0b6c667167"
REVISION = "14269a4f2e4e41b56466f0e8c52af8ea0c0d1d1d"
PILOT = dict(suite="859db91678440bfbc0c6405e7ffcc271d84ab94b",
             sha256="ffb8701c76a707539f0dd7b617901f7c234fee180395f7ce0d85d1c4b2bb41ef",
             interval_s=2, status="DIAGNOSTIC",
             limit="All six exchange checks passed at two-second spacing. No maintained RTT estimate "
                   "was established. The schedule was too aggressive for the conservative fallback in "
                   "RFC 7641 section 4.5.1. No congestion-control credit.")


def validate(record):
    driver.validate(record)
    require(record["identity"]["suite"] == REVISION and sha256(driver.encoded(record)).hexdigest() == SEAL,
            "unreviewed or reassigned NON capture")


def reviewed():
    raw = (driver.HERE/FILE).read_bytes().replace(b"\r\n", b"\n")
    require(sha256(raw).hexdigest() == SEAL, "changed NON receipt")
    doc = json.loads(raw)
    validate(doc)
    return dict(doc, pilot=PILOT, sha256=SEAL, source=FILE)


def inspect_stage(stage):
    record = driver.retained(stage/"attempt-1", SEAL)
    validate(record)
    identity = record["identity"]
    for path, expected in identity["build"].items():
        require(driver.raw_digest(stage/path) == expected, "changed build log "+path)
    require(driver.raw_digest(stage/"build/Release/non-observe.exe") == identity["binaries"]["libcoap"]
            and driver.raw_digest(stage/"build/native/libcoap/Release/coap-3.lib") == identity["archive"],
            "changed executable or library")
    stock = stage/"stock"
    require(driver.git(stock, "rev-parse", "HEAD") == identity["stock"] and
            not driver.git(stock, "status", "--porcelain"), "changed libcoap source checkout")
    return record


if __name__ == "__main__":
    import argparse
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--stage", type=Path, help="Also compare original acquisition and build files")
    args = cli.parse_args()
    doc = reviewed()
    if args.stage:
        inspect_stage(args.stage)
    for row in doc["rows"]:
        print(row["client"], "→", row["server"], row["result"]["status"], row["result"]["reason"])
