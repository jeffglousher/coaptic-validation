"""Native extended-token OSCORE writes and independent authenticated readbacks."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess

from token_capture import run, protected_tokens as oscore, source_hashes
from replay import require

PLAN = ((9, 0, False), (12, 100, False), (13, 200, False), (32, 300, False),
        (32, 400, True), (32, 500, False))
POLICY = dict(id="OSCORE-EXT-POST-REVERSE", rfc=["8974#section-2.1", "8974#section-2.2.2", "8613#section-8.2",
              "8613#section-8.4"], scope="IPv4 loopback, volatile public C.1 fixture, CON. "
              "Coaptic client, unpatched libcoap OSCORE server. One server process, fresh clients.",
              expected="Full token and request binding, authenticated POST and compact GET of counter. "
              "Alter one authentication tag on the fifth POST. Require no increment and fresh success.",
              limits="Token correlation is separate from OSCORE authentication. No reboot or throughput claim.",
              oracle="check_reverse.verify", steps=[list(x) for x in PLAN])


def sources():
    return dict(source_hashes(), reverse_tokens=sha256(Path(__file__).read_bytes().replace(b"\r\n", b"\n")).hexdigest())


def capture(record, client, server):
    def identity():
        root = Path(__file__).parent
        require(not subprocess.check_output(["git", "status", "--porcelain"], cwd=root), "dirty checkout")
        return subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()

    def binaries():
        return {k: dict(sha256=sha256(v.read_bytes()).hexdigest()) for k, v in
                (("coaptic", client), ("libcoap", server))}

    hashes = binaries()
    expected = record["candidate_process"]["capture"]["executables"]
    require(all(v == expected[k] for k, v in hashes.items()), "changed process binary")
    runner = identity()
    cases = []
    with run.Server(server, "oscore") as service:
        for length, sequence, tamper in PLAN:
            with oscore.TokenRelay(service.number, tamper) as relay:
                event = oscore.native(client, relay.number, length, sequence,
                                      timeout=600 if tamper else 6000)["event"]
            with oscore.TokenRelay(service.number) as compact:
                fresh = run.request(client, "oscore", compact.number, path="counter", sequence=sequence+50)
            cases.append(dict(result=event, trace=relay.trace, fresh=fresh, compact=compact.trace))
    require(identity() == runner and binaries() == hashes, "changed inputs")
    return dict(policy=POLICY, runner=runner, sources=sources(), binaries=hashes, ready=service.ready, cases=cases)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for argument in ("record", "client", "server", "output"):
        parser.add_argument(argument, type=Path)
    args = parser.parse_args()
    with args.output.open("x", encoding="utf8") as out:
        result = capture(json.loads(args.record.read_bytes()), args.client, args.server)
        json.dump(result, out, allow_nan=False)
