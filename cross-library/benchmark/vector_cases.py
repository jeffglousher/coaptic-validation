"""Public OSCORE C.1 vectors and clean extended-token reference acknowledgments."""
from argparse import ArgumentParser
from datetime import datetime, timezone
from hashlib import sha256
from importlib.metadata import version
import json
from pathlib import Path
import platform
import subprocess
import sys
import time

from audit_release import load_archive
import benchmark as b
import extended_profile as wide
from replay import require
import wire

POLICY = dict(
    cases=["S-OSCORE-KAT", "P-EXT-TOKEN"],
    rfc=["8613#appendix-C.1", "8974#section-2.1", "8974#section-2.2.2", "7252#section-5.3.1"],
    requirement="Verify both key directions and common IV from the public C.1 inputs. Separately require "
                "stateful clients to accept the exact GET response with an echoed 8,9,12,13,32-byte token.",
    procedure="Native derivation in separate processes. Fresh stateful GET clients receive one matching "
              "reply per request with no preceding wrong ACK. Include native libcoap support discovery.",
    limits="No protected exchange claim. The C test initializes a context with each ID assignment and "
           "uses internal test headers to inspect derived fields. Only fixture materials are exported.",
    oracle="vector_cases.verify")
FILES = wide.FILES + ["cross-library/benchmark/vector_cases.py", "cross-library/peers/aiocoap_peer.py",
                      "cross-library/peers/kat-libcoap.c", "cross-library/peers/kat-c/CMakeLists.txt"]
ROLES = ("client", "server")
KEYS = ("coaptic", "libcoap", "aiocoap")


def sources():
    return {p: sha256((b.SUITE.parent/p).read_bytes().replace(b"\r\n",b"\n")).hexdigest() for p in FILES}


def positive(key, n, command):
    events = []
    with b.datagram_socket() as relay:
        relay.settimeout(2)
        start = time.perf_counter_ns()
        cmd = [command,"benchmark-get",f"{b.LOOPBACK}:{relay.getsockname()[1]}","test",str(n)]
        proc = subprocess.Popen(cmd,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        try:
            peer = None
            for probe in ([True,False] if key == "libcoap" else [False]):
                tx,addr = relay.recvfrom(2048)
                peer = peer or addr
                require(addr == peer and peer[0] == b.LOOPBACK, "unexpected client")
                head = wide.prefix(tx,32 if probe else n)
                rx = wide.reference(head,probe)
                relay.sendto(rx,peer)
                events.append(dict(tx=tx.hex(),rx=rx.hex()))
            stdout,_ = proc.communicate(timeout=2)
        finally:
            b.stop(proc)
            proc.stdout.close()
            proc.stderr.close()
        row = dict(client=key,length=n,events=events,exit=proc.returncode,stdout=stdout.strip(),
                   ns=time.perf_counter_ns()-start)
    row["status"] = check_get(row)
    return row


def check_get(row):
    n = row["length"]
    flags = [True,False] if row["client"] == "libcoap" else [False]
    require(type(row["ns"]) is int and row["ns"] > 0 and type(row["exit"]) is int, "bad receipt")
    for event, probe in zip(row["events"],flags,strict=True):
        tx = bytes.fromhex(event["tx"])
        head = wide.prefix(tx,32 if probe else n)
        require(tx[len(head):] == (b"\x50" if probe else b"\xb4test")
                and event["rx"] == wide.reference(head,probe).hex(), "changed exchange")
    return "PASS" if (row["exit"] == 0 and row["stdout"] == "RESULT 69 7175616c696669636174696f6e"
                      and row["ns"] <= 3_000_000_000) else "FAIL"


def check_vector(row, case):
    obs = row["observation"]
    require(obs["vector"] == "RFC 8613 Appendix C.1" and type(obs["exit"]) is int, "wrong vector")
    return "PASS" if (obs["exit"] == 0 and obs["stdout"].split() ==
                      ["OSCORE-C1",*case["expected_"+row["role"]]]) else "FAIL"


def verify(data, base):
    case = next(c for c in base["candidate_common"]["cases"] if c["id"] == "S-OSCORE-KAT")
    expected = sources()
    if data["suite"] == "fa27c7d7310f7ca19dbede10b5859955966aea93":
        expected[wide.CLIENT_SOURCE] = wide.ORIGINAL_CLIENT
        # The sealed acquisition predates the discovery-only echo correction.
        expected["cross-library/benchmark/extended_profile.py"] = (
            "4db56a2fd8ed79975aa428bde579a119b532779016f81ef1ef3c63e7c8e11944")
        expected["cross-library/benchmark/vector_cases.py"] = (
            "9167ae759597a252d41c8316c74e6175c4bd4b095b941fbae163545981dfd518")
    require(data["policy"] == POLICY and data["sources"] == expected and data["case"] == case, "wrong profile")
    require(data["kat_hashes"]["coaptic"] == base["udp_features"]["hashes"]["candidate"] and
            data["core"] == base["udp_features"]["versions"]["core"] and
            data["versions"] == {"coaptic":"0.0.10","libcoap":"libcoap 4.3.5","aiocoap":"0.4.16"},
            "wrong KDF source")
    require([(r["key"],r["role"]) for r in data["kat"]] == [(k,r) for k in KEYS for r in ROLES],
            "wrong KDF coverage")
    require([(r["client"],r["length"]) for r in data["gets"]] ==
            [(k,n) for k in wide.WIDE for n in wide.LENGTHS],"missing GET")
    for row in data["gets"]:
        require(row["status"] == check_get(row),"wrong GET grade")
    for row in data["kat"]:
        require(row["status"] == check_vector(row,case),"wrong KDF grade")


def capture(root, base):
    native = root/"upload-native"
    kdf = {"coaptic":[root/"scaled-replay/udp-features/coaptic-udp.exe"],
           "libcoap":[native/"kat/Release/kat-libcoap.exe"],
           "aiocoap":[Path(sys.executable),b.PEERS/"aiocoap_peer.py"]}
    clients = {"coaptic":root/"upload-rust/extended/coaptic-extended.exe",
               "libcoap":native/"extended/Release/extended-libcoap.exe"}
    def identity():
        require(b.git(b.SUITE.parent,"status","--porcelain","--",*FILES) == "", "dirty inputs")
        return dict(sources=sources(),suite=b.git(b.SUITE,"rev-parse","HEAD"),
                    core=base["udp_features"]["versions"]["core"],
                    versions={k:b.capture([*v,"version"]) for k,v in kdf.items()},
                    kat_hashes={k:b.digest(v[0]) for k,v in kdf.items()},
                    client_hashes={k:b.digest(v) for k,v in clients.items()})
    fixed = identity()
    case = next(c for c in base["candidate_common"]["cases"] if c["id"] == "S-OSCORE-KAT")
    data = dict(**fixed, policy=POLICY,case=case,kat=[],gets=[],os=platform.platform(),python=sys.version,
                dependencies={k:version(k) for k in ("aiocoap","cbor2","cryptography")},
                build="libcoap 851533c3cf63d16984d370ce39d586ecb3694971, Mbed TLS 3.6.7, CMake 4.4.3, "
                      "MSVC 19.44.35228 Release. Coaptic udp_features release with std and oscore.")
    for key, cmd in kdf.items():
        for role in ROLES:
            obs = {}
            try:
                b.oscore_c1(cmd, role, case, obs)
            except wire.Mismatch:
                pass
            row = dict(key=key,role=role,observation=obs)
            row["status"] = check_vector(row,case)
            data["kat"].append(row)
    for key in wide.WIDE:
        for n in wide.LENGTHS:
            data["gets"].append(positive(key,n,clients[key]))
    require(identity() == fixed, "changed binaries")
    data["finished"] = datetime.now(timezone.utc).isoformat()
    return data


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("path",type=Path)
    parser.add_argument("--capture",type=Path)
    args = parser.parse_args()
    base = load_archive()
    if args.capture:
        require(not args.path.exists(),"use a new record")
        data = capture(args.capture, base)
        verify(data,base)
        with args.path.open("x",encoding="utf8",newline="\n") as out:
            json.dump(data,out,indent=2)
            out.write("\n")
    else:
        data = json.loads(args.path.read_bytes())
        verify(data,base)
    print("C.1",[(r["key"],r["role"],r["status"]) for r in data["kat"]])
    print("Clean GET",[(r["client"],r["length"],r["status"]) for r in data["gets"]])
