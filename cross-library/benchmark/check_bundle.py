"""Adversarial checks using a saved complete observation supplied by the caller."""
import argparse
from copy import deepcopy
from pathlib import Path

from bundle import combine, load


def check(common, host):
    combine(common, host)
    rejected = 0
    for change in (
        lambda c, h: c["results"].pop(),
        lambda c, h: c["results"].append(c["results"][0]),
        lambda c, h: c["coaptic_checkout"].update(dirty=True),
        lambda c, h: c["implementations"]["coaptic"].update(built_checkout_commit="wrong"),
        lambda c, h: next(row["observed"] for row in c["results"]
                          if row["status"] == "PASS" and row["case"] == "I-GET").update(datagrams=[]),
        lambda c, h: h["rows"].reverse(),
        lambda c, h: h["rows"].pop(),
        lambda c, h: h["rows"][0]["raw"].update(client_sha256="wrong"),
        lambda c, h: h["rows"][0]["raw"]["report"].update(bytes=1024),
        lambda c, h: h["rows"][0]["raw"]["report"].update(completed=1),
        lambda c, h: h["rows"][0]["raw"]["cpu_cost"]["server"].update(total_seconds=-1),
        lambda c, h: h["rows"][0]["raw"]["idle"].update(elapsed_ns=1),
        lambda c, h: h["rows"][0]["summary"].update(server_cpu_ns=0.01),
        lambda c, h: h.update(comparison={}),
    ):
        c, h = deepcopy(common), deepcopy(host)
        change(c, h)
        try:
            combine(c, h)
        except ValueError:
            rejected += 1
        else:
            raise AssertionError(f"mutation {rejected + 1} went undetected")
    print(f"Rejected {rejected} altered observations")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("common", type=Path)
    parser.add_argument("host", type=Path, help="complete successful host run with raw windows")
    args = parser.parse_args()
    check(load(args.common), load(args.host))
