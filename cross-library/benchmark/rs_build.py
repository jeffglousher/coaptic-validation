"""Build an isolated CLI variant against the verified Windows libedhoc Release archives."""
import argparse
import json
from pathlib import Path
import subprocess

import cgo_handshake as h
from provider_handshake import digest, require
from benchmark import git

HEADER = "45e6679f7c4afb1f9f853c2bfe55c18fa98de51291a5523a509576b6bd7908bd"
CONFIG = "4fc3c4b2bb37e460098838e267ccfbf46d97dc7b8e6158d60a1cb69defbbad83"
FLAGS = "-O3 -DNDEBUG -std=gnu11 -Wall -Wextra -Werror -pthread -static".split()
ARCHIVES = ["library/liblibedhoc.a", "externals/mbedtls/tf-psa-crypto/core/libtfpsacrypto.a",
            "backends/libbackend_cbor.a", "externals/libzcbor.a"]
SUITES = ["edhoc_cipher_suite.c", "cipher_suite_2/edhoc_cipher_suite_2.c"]
REPORT = r'''        if (report_cid) {
            /* Only after native M2 verification. Do not export OSCORE before M4. */
            if (edhoc_context_size() != sizeof(*context) || policy.authenticated != 1)
                fail("verified-peer", -1);
            const struct connection_id *id = &context->negotiation.peer_connection_id;
            if (id->length != 1) fail("peer-size", -1);
            const uint8_t peer = id->value[0];
            if (peer == cid || (peer > 0x17 && peer < 0x20) || peer > 0x37)
                fail("peer-id", -1);
            printf("{\"peer_cid\":\"%02x\"}\n", (unsigned)peer);
            fflush(stdout);
        }
'''


def fixture():
    for name, pin in h.C_INPUT.items():
        raw = (h.PEER/name).read_bytes().replace(b"\r\n", b"\n")
        require(digest(raw.replace(b"\n", b"\r\n")) == pin, "different C fixture")
    text = (h.PEER/"peer.c").read_text(encoding="utf8")
    for before, after in (
        ("#include <edhoc/edhoc.h>", "#include <edhoc/edhoc.h>\n#include <edhoc_context_internal.h>"),
        ("int wrong_identity = 0,", "int report_cid = 0, wrong_identity = 0,"),
        ('        } else if (strcmp(argv[index], "--unknown-kid") == 0) {',
         '''        } else if (initiator && !report_cid && strcmp(argv[index], "--report-cid") == 0) {
            report_cid = 1;
        } else if (strcmp(argv[index], "--unknown-kid") == 0) {'''),
        ('        check("compose-m3",', REPORT+'        check("compose-m3",'),
    ):
        require(text.count(before) == 1, "unexpected C source")
        text = text.replace(before, after)
    return text.encode("utf8")


def build(home, dest):
    s, b = home/"source", home/"build"
    d = b/"libedhoc"
    original = b/"libedhoc-peer.exe"
    h.manifest(original)
    require(git(s, "rev-parse", "HEAD") == h.C_REV and h.b.digest(original) == h.C_SHA,
            "unverified C checkout")
    manifest = next(h.b.load(f) for f in (b/"evidence").glob("*/manifest.json")
                    if h.b.digest(f) == h.C_MANIFEST)
    log = s/"backends/log/include/edhoc_backend_log.h"
    require(git(s, "diff", "--name-only", "HEAD") == "backends/log/include/edhoc_backend_log.h"
            and h.b.digest(log) == manifest["logging_header_sha256"], "unexpected C edits")
    require(h.b.digest(s/"library/internal/edhoc_context_internal.h") == HEADER and
            h.b.digest(d/"include/generated/edhoc_config.h") == CONFIG, "different C layout")
    psa = "externals/mbedtls/tf-psa-crypto"
    libs = [d/name for name in ARCHIVES]
    sources = [s/"library/cipher_suites"/name for name in SUITES]
    includes = [h.PEER, s/"library/internal", s/"include", d/"include/generated",
                d/psa/"include", s/psa/"include", s/psa/"drivers/builtin/include",
                s/psa/"drivers/everest/include", s/psa/"drivers/p256-m/p256-m",
                s/psa/"drivers/pqcp/include",
                *(s/"library/cipher_suites"/("cipher_suite_"+x) for x in ("0","2","4","24","pqc_1")),
                s/"library/cipher_suites/common", s/"backends/log/include"]
    cache = (b/"CMakeCache.txt").read_text(encoding="utf8").splitlines()
    compiler, = [Path(t.split("=",1)[1]) for t in cache if t.startswith("CMAKE_C_COMPILER:")]
    require(compiler.parent.parent.name == "llvm-mingw-20260616-ucrt-x86_64", "compiler")
    driver = dest/"peer-cid.c"
    exe = dest/"libedhoc-cid.exe"
    receipt = dest/"cid-build.json"
    require(not any(path.exists() for path in (driver,exe,receipt)), "output already exists")
    with driver.open("xb") as f:
        f.write(fixture())
    cmd = [compiler, *FLAGS, *("-I"+str(p) for p in includes),
           "-isystem", s/"externals/zcbor/include", "-isystem", s/"backends/cbor/include",
           driver, *sources, *libs[:2], "-lws2_32", "-lbcrypt", *libs[2:], "-o", exe]
    subprocess.run(cmd, cwd=dest, timeout=90, check=True)
    doc = dict(revision=h.C_REV, manifest=h.C_MANIFEST, inputs=h.C_INPUT,
               report="--report-cid only after native M2 processing and exactly one authenticated pin",
               driver=h.b.digest(driver), header=HEADER, config=CONFIG, flags=FLAGS,
               compiler=compiler.parent.parent.name, compiler_sha256=h.b.digest(compiler),
               inputs_sha256={p.name:h.b.digest(p) for p in sources+libs}, image=h.b.digest(exe))
    with receipt.open("x", encoding="ascii", newline="\n") as f:
        json.dump(doc, f, sort_keys=True, indent=2)
        f.write("\n")
    print(doc["image"], h.b.digest(receipt))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("c_home", type=Path)
    parser.add_argument("private_stage", type=Path)
    args = parser.parse_args()
    build(args.c_home.resolve(strict=True), args.private_stage.resolve(strict=True))
