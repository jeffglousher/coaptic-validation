"""Adversarial summary checks, including changes with recomputed local digests."""
from copy import deepcopy
import json
from pathlib import Path
import sys

import edhoc_evidence as ed
import interruption as gap
import wire


def reject(check, obj):
    try:
        check(obj)
    except (ValueError, wire.Mismatch, StopIteration, KeyError):
        return
    raise AssertionError("accepted invalid observation")


def check(report):
    campaigns = report["edhoc"]
    ed.verify(campaigns)
    controls = [
        lambda r: r.pop(),
        lambda r: r[11]["after_replay"].update(handled=2),
        lambda r: r[11]["after_replay"].update(candidate=True),
        lambda r: r[14]["counts"].update(sessions=1),
        lambda r: r[14]["inputs"].update(coaptic_role="initiator"),
    ]
    for change in controls:
        trial = deepcopy(campaigns)
        run = trial["recovery"]
        change(run["rows"])
        del run["checksum"]
        run["checksum"] = ed.checksum(run)
        reject(ed.verify, trial)
    for n, label, field in (
        (11, "wrong-pin-error-receipt", "sha256"),
        (11, "wrong-token-error-receipt", "sha256"),
        (11, "wrong-pin-error-retry", "sha256"),
        (11, "wrong-pin-initiator-error", "sha256"),
        (14, "wrong-pin-responder-error", "sha256"),
        (14, "active-context-replay-after-wrong-pin", "remainder_sha256"),
    ):
        trial = deepcopy(campaigns)
        run = trial["recovery"]
        packets = run["rows"][n]["packets"]
        next(p for p in packets if p["label"] == label)[field] = "0" * 64
        del run["checksum"]
        run["checksum"] = ed.checksum(run)
        reject(ed.verify, trial)
    for change in (
        lambda r: r["binaries"].pop("coaptic"),
        lambda r: r.pop("raw_sha256"),
        lambda r: r.pop("resource_profile"),
        lambda r: r.pop("versions"),
        lambda r: r["rows"][0].update(packets=r["rows"][0]["packets"][:1]),
        lambda r: next(p for p in r["rows"][11]["packets"] if p["label"] == "independent-protected-PUT").update(
            header="780200000102030405060708"),
        lambda r: r["rows"][11]["after_replay"].update(handled=True),
        lambda r: r["rows"][11]["packets"][0].update(elapsed_ns=-1),
        lambda r: r["rows"][11]["checks"].append({"leak": "value"}),
        lambda r: r["versions"].update(extra="0"),
        lambda r: r["resource_profile"].update(extra={"value": 1}),
    ):
        trial = deepcopy(campaigns)
        run = trial["recovery"]
        change(run)
        del run["checksum"]
        run["checksum"] = ed.checksum(run)
        reject(ed.verify, trial)
    for label in ("wrong-pin-error-receipt", "wrong-pin-candidate-M1", "wrong-pin-error-retry"):
        trial = deepcopy(campaigns)
        run = trial["recovery"]
        next(p for p in run["rows"][11]["packets"] if p["label"] == label)["header"] = "ff"
        del run["checksum"]
        run["checksum"] = ed.checksum(run)
        reject(ed.verify, trial)
    history = deepcopy(report["edhoc_history"])
    reject(lambda h: ed.verify_history(h, ed.checksum(h)), {})
    history["recovery"]["passed"] += 1
    reject(lambda h: ed.verify_history(h, ed.checksum(h)), history)
    campaign = report["interruption"]
    verify = lambda data: gap.verify(data, report["common_recheck"])
    verify(campaign)
    # Start with a valid live-schema control. Each mutation must fail for
    # its own reason, even after recalculating diagnostics and digests.
    campaign = deepcopy(campaign)

    def refresh(data):
        for row in data["rows"].values():
            row["diagnostics"] = gap.client_diagnostics(row)
        return gap.seal(data)

    verify(refresh(campaign))
    mutations = [
        lambda r: r["server"].update(gap_ns=15_999_999_999),
        lambda r: r["client"]["discard_ns"].__setitem__(1, 100),
        lambda r: r["client"].update(exit=0),
        lambda r: r["client"].update(recovery_ns=5_000_000_001),
        lambda r: r["server"]["datagrams"].pop(),
        lambda r: r["client"]["restart"]["datagrams"].pop(),
        lambda r: r.update(sha256="0"*64),
    ]
    for change in mutations:
        trial = deepcopy(campaign)
        change(trial["rows"]["coaptic"])
        reject(verify, refresh(trial))
    trial = deepcopy(campaign)
    trial["rows"]["libcoap"]["client"]["restart"] = trial["rows"]["coaptic"]["client"]["restart"]
    reject(verify, refresh(trial))
    print("Rejected 27 EDHOC and 8 interruption alterations")


if __name__ == "__main__":
    check(json.loads(Path(sys.argv[1]).read_text(encoding="utf8")))
