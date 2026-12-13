"""Both OSCORE roles in the published RFC 8613 derivation examples."""
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import platform
import subprocess
import tempfile
import time

import cryptography
from cryptography.hazmat.primitives.ciphers.aead import AESCCM

import plgd_native as native
from plgd_vectors import PACKAGE, unique
from replay import require

HERE = Path(__file__).resolve().parent
PROBE = HERE / "fixtures" / "plgd" / "public_roles_test.go"
DRIVER = "5b25a4a434c7bbba11112a94c3fa9c1502c0f377bd971705ee8e07b8e3c12620"
FLAGS = ["test", "-p=1", "-mod=readonly", "-trimpath", "-buildvcs=false", "-c",
         "-o", "kat.test.exe", "./kat"]
RUN = ["-test.run=^TestPublicRoles$", "-test.count=1", "-test.timeout=10s"]
POLICY = dict(
    schema="plgd-roles/2", module=native.POLICY["module"], version="3.9.2",
    checksum=native.POLICY["sum"], commit=native.POLICY["commit"],
    compiler=native.POLICY["go"], tool_sha256=DRIVER, flags=FLAGS, run=RUN,
    env=native.ENV, compile_budget_s=120, test_budget_s=12,
    requirement="RFC 8613 Appendix C.1.1 to C.3.2, both roles, Partial IV zero.",
    obligation="Supplementary public reference examples, conditional on OSCORE support.",
    procedure="Compile the selected stock Go files in an isolated test package with a "
              "test-only observer. Create six contexts and check each role independently.",
    oracle="Both deriveKey outputs, context IV and both nonces must match the published "
           "bytes. Check active sender Seal with independent cryptography AESCCM and "
           "recipient Open with separate reference ciphertext. Seal and Open are additional controls.",
    limits="Package test on Windows x64. A dash in the record means absent. Volatile test "
           "contexts. No UDP, CPU, persistence or plgd 3.6.0 grade.")
SALT = "9e7ca92223786340"
# Columns are client ID, salt, context, common IV, client key, server key,
# client nonce and server nonce. Role reversal exchanges both IDs and both pairs.
EXAMPLES = (
    ("", SALT, "-", "4622d4dd6d944168eefb54987c",
     "f0910ed7295e6ad4b54fc793154302ff", "ffb14e093c94c9cac9471648b4f98710",
     "4622d4dd6d944168eefb54987c", "4722d4dd6d944169eefb54987c"),
    ("00", "-", "-", "be35ae297d2dace910c52e99f9",
     "321b26943253c7ffb6003b0b64d74041", "e57b5635815177cd679ab4bcec9d7dda",
     "bf35ae297d2dace910c52e99f9", "bf35ae297d2dace810c52e99f9"),
    ("", SALT, "37cbf3210017a2d3", "2ca58fb85ff1b81c0b7181b85e",
     "af2a1300a5e95788b356336eeecd2b92", "e39a0c7c77b43f03b4b39ab9a268699f",
     "2ca58fb85ff1b81c0b7181b85e", "2da58fb85ff1b81d0b7181b85e"),
)


def expected():
    for index, (cid, salt, context, iv, ck, sk, cn, sn) in enumerate(EXAMPLES, 1):
        for role, (sid, rid, sender, recipient, nonce, other) in enumerate((
                (cid, "01", ck, sk, cn, sn), ("01", cid, sk, ck, sn, cn)), 1):
            sealed = AESCCM(bytes.fromhex(sender), tag_length=8).encrypt(
                bytes.fromhex(nonce), b"fixture", b"C.1-C.3")
            received = AESCCM(bytes.fromhex(recipient), tag_length=8).encrypt(
                bytes.fromhex(other), b"fixture", b"C.1-C.3")
            yield dict(section=f"C.{index}.{role}", salt=salt, context=context,
                       sid=sid, rid=rid, sender=sender, recipient=recipient, iv=iv,
                       sender_nonce=nonce, recipient_nonce=other, partial="00",
                       sealed=sealed.hex(), open_input=received.hex(), opened=b"fixture".hex())


def grade(rows):
    require(type(rows) is list and len(rows) == 6, "expected six observations")
    verdicts = []
    for i, (row, target) in enumerate(zip(rows, expected(), strict=True)):
        require(type(row) is dict and set(row) == set(target)
                and all(type(value) is str for value in row.values()), "observation fields")
        require(all(row[k] == target[k] for k in ("section", "context", "salt", "open_input")),
                "wrong order, role or inputs")
        mismatch = [k for k, v in target.items() if row[k] != v]
        section = target["section"]
        verdicts.append(dict(id="plgd-3.9.2/RFC8613/"+section,
                             rfc="8613#appendix-"+section, role=("client", "server")[i % 2],
                             label="RFC 8613 "+section+" · role fixture",
                             status="FAIL" if mismatch else "PASS",
                             actual=("Different fields · "+", ".join(mismatch) if mismatch else
                                     "Both IDs, both keys, common IV, both nonces, Seal and Open agreed.")))
    return verdicts


def sha(path):
    return sha256(path.read_bytes()).hexdigest()


def tracked(path):
    return path.read_bytes().replace(b"\r\n", b"\n")


def sources():
    return {p.name: sha256(tracked(p)).hexdigest() for p in (
        PROBE, Path(__file__), PROBE.with_name("roles.mod"), native.MODULE/"go.sum")}


def capture(go, stage, out):
    require(out.parent == stage and not out.exists() and not stage.is_relative_to(native.q.ROOT),
            "fresh record outside checkout required")
    require(sha(go) == DRIVER and cryptography.__version__ == "49.0.0", "toolchain")
    require(not native.b.git(native.q.ROOT, "status", "--porcelain"), "commit collector first")
    suite = native.b.git(native.q.ROOT, "rev-parse", "HEAD")
    env = {k: v for k, v in os.environ.items()
           if not k.upper().startswith("GO") or k in ("GOCACHE", "GOMODCACHE", "GOPATH")}
    env.update(native.ENV)
    with tempfile.TemporaryDirectory(dir=stage, prefix="roles-") as tmp:
        root = Path(tmp)
        def invoke(*args, test=False):
            exe = (root/"kat.test.exe") if test else go
            budget = POLICY["test_budget_s" if test else "compile_budget_s"]
            result = subprocess.run([exe, *args], cwd=root, env=env, capture_output=True,
                                    timeout=budget)
            require(result.returncode == 0 and not result.stderr, f"Go {args[0]} failed with exit {result.returncode}")
            return result.stdout.decode("utf8").strip()

        (root/"go.mod").write_bytes(tracked(PROBE.with_name("roles.mod")))
        (root/"go.sum").write_bytes(tracked(native.MODULE/"go.sum"))
        require(invoke("version") == POLICY["compiler"] and
                invoke("mod", "verify") == "all modules verified", "module verification")
        info = json.loads(invoke("list", "-mod=readonly", "-json", PACKAGE))
        mod = info["Module"]
        require(info["ImportPath"] == PACKAGE and mod["Path"] == POLICY["module"]
                and mod["Version"] == "v"+POLICY["version"] and mod["Sum"] == POLICY["checksum"]
                and "Replace" not in mod and not info.get("EmbedFiles")
                and not info.get("CgoFiles") and not info.get("SFiles"), "module selection")
        package = root/"kat"
        package.mkdir()
        original = Path(info["Dir"])
        files = {name: sha(original/name) for name in info["GoFiles"]}
        require(len(files) == 10 and sum((original/n).stat().st_size for n in files) < 160000,
                "unexpected production file set")
        for name in files:
            (package/name).write_bytes((original/name).read_bytes())
        (package/PROBE.name).write_bytes(tracked(PROBE))
        before = sources()
        invoke(*FLAGS)
        require({p.name: sha(p) for p in package.glob("*.go") if p.name != PROBE.name} == files
                and sha(package/PROBE.name) == before[PROBE.name], "different packaged inputs")
        require(sha(root/"go.mod") == before["roles.mod"]
                and sha(root/"go.sum") == before["go.sum"], "dependency drift")
        image = sha(root/"kat.test.exe")
        start = time.perf_counter_ns()
        output = invoke(*RUN, test=True)
        duration = time.perf_counter_ns() - start
        path = root/"observed.json"
        require(output == "PASS" and not path.is_symlink() and 0 < path.stat().st_size < 8192
                and image == sha(root/"kat.test.exe"), "missing completed test")
        rows = json.loads(path.read_bytes(), object_pairs_hook=unique)
        require(sources() == before and suite == native.b.git(native.q.ROOT, "rev-parse", "HEAD")
                and not native.b.git(native.q.ROOT, "status", "--porcelain"), "source drift")
        receipt = dict(policy=POLICY, suite=suite, sources=before, package_files=files,
                       binary=image, run_ns=duration, exit=0, finished=datetime.now(timezone.utc).isoformat(),
                       python=platform.python_version(), platform=platform.platform(),
                       cryptography=cryptography.__version__, observations=rows, results=grade(rows))
    raw = native.encoded(receipt)
    require(len(raw) <= 16384, "record size")
    with out.open("xb") as target:
        target.write(raw)
    print(sha(out), len(raw))
    for r in receipt["results"]:
        print(r["id"], r["status"], r["actual"])


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("go", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    capture(args.go.resolve(), args.output.resolve().parent, args.output.resolve())
