"""Run bounded process-level RFC 8974 cases with the retained native peer binaries."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import sys
import subprocess

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools/interop"))
import run
import profiles
import protected_tokens

LENGTHS = (9, 12, 13, 32)


def measure(client, server, length):
    with run.Server(server, "udp") as service:
        with run.Proxy(service.number, "profiles") as relay:
            result = profiles.execute(client, relay.number, "test", [f"token:{length}"])
        with run.Proxy(service.number, "profiles") as compact:
            fresh = run.request(client, "udp", compact.number)
        return dict(ready=service.ready, result=result, trace=relay.trace, fresh=fresh,
                    compact=compact.trace)


def protected(client, server):
    cases = []
    with run.Server(server, "oscore") as service:
        for length, sequence, tamper in ((32, 0, False), (64, 100, False),
                                         (32, 200, True), (32, 400, False)):
            with protected_tokens.TokenRelay(service.number, tamper) as relay:
                result = protected_tokens.native(client, relay.number, length, sequence,
                                                   timeout=600 if tamper else 6000)
            with protected_tokens.TokenRelay(service.number) as compact:
                fresh = run.request(client, "oscore", compact.number, path="counter", sequence=sequence+50)
            cases.append(dict(result=result["event"], trace=relay.trace, fresh=fresh, compact=compact.trace))
        return dict(ready=service.ready, cases=cases)


def source_hashes():
    paths = [Path(__file__), *(Path(m.__file__) for m in (run, profiles, protected_tokens))]
    return {p.name: sha256(p.read_bytes().replace(b"\r\n", b"\n")).hexdigest() for p in paths}


def capture(peers, hashes):
    def check():
        for key, path in peers.items():
            if sha256(path.read_bytes()).hexdigest() != hashes[key]:
                raise ValueError("unexpected peer executable")
    check()
    data = {}
    for client, server in (("libcoap", "coaptic"), ("coaptic", "libcoap")):
        for length in LENGTHS:
            name = f"{client}-{length}"
            profiles.ACTIVE_COMMANDS.clear()
            try:
                data[name] = measure(peers[client], peers[server], length)
            except (AssertionError, RuntimeError) as error:
                data[name] = {"error": str(error)[:512]}
    data["protected"] = protected(peers["libcoap"], peers["coaptic"])
    check()
    return data


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("record", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--coaptic", type=Path, required=True)
    parser.add_argument("--libcoap", type=Path, required=True)
    args = parser.parse_args()
    hashes = json.loads(args.record.read_bytes())["process_campaign"]["build"]["binary_hashes"]
    with args.output.open("x", encoding="utf8") as fp:
        result = capture(dict(coaptic=args.coaptic, libcoap=args.libcoap), hashes)
        runner = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=Path(__file__).parent,
                                         text=True).strip()
        json.dump(dict(rows=result, runner=runner, sources=source_hashes(),
                       binary_hashes={k: hashes[k] for k in ("coaptic", "libcoap")}), fp, indent=2)
    print("Captured", len(result), "profiles")
