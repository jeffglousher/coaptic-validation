"""Standalone EDHOC agreement over private stdio, without any network transport.

The aiocoap endpoint sees locally assembled request objects. Its own Lakers
integration establishes the context. The C peer is independent. Coaptic shares Lakers ancestry.
Never emit transcripts, process streams, exceptions, key material or session
digests. Only the equality decisions below may leave the live comparison.
"""
import asyncio
import json
import sys

if __name__ == "__main__":
    # Select the shipped pure Python implementation in this process only.
    if "cbor2" in sys.modules:
        raise SystemExit("cbor2 already loaded")
    sys.modules["_cbor2"] = None

from copy import deepcopy
import hmac
from importlib import metadata
import logging
from pathlib import Path
import re
import subprocess
from time import perf_counter_ns as clock, time_ns
from types import SimpleNamespace

import cgo_handshake as h
import edhoc_aiocoap as mapping
import provider_handshake as p
import rs_live

require, same = p.require, h.same
ORDER = ["coaptic->aiocoap", "aiocoap->coaptic"]
CIDS = [(b"\x00", b"\x37"), (b"\x00", b"\x01")]  # C_I, C_R by native role
NATIVE = "edhoc_peer.exe"
URI = "coap://127.0.0.1/.well-known/edhoc"
BUDGET = 8_000_000_000
SKEW = 20_000_000
FIELDS = ("send_match", "receive_match", "iv_match")
RUNTIME = dict(python="3.14.4 (tags/v3.14.4:23116f9, Apr  7 2026, 14:10:54) [MSC v.1944 64 bit (AMD64)]",
               os="Windows-11-10.0.26300-SP0", target="AMD64",
               executable_sha256="4b8c3912806b3c1591ba3cb403bff77ad309c3fe5756f87c20b7a6f8f0174262")
CONTROL = "d45c1efd05d8b2034431f99de0c546374a29e649730504df4a6c305ecb55fcd0"
POLICY = dict(case="S-EDHOC-PY-AGREEMENT", parent="S-EDHOC", obligation="Conditional",
    rfc=["9528#section-3.3.3", "9528#section-5.2", "9528#section-5.3", "9528#section-5.4",
         "9528#section-5.5", "9528#appendix-A.1", "8613#section-3.2.1"],
    requirement="Establish matching OSCORE key material and opposite IDs after EDHOC message 4.",
    profile="Coaptic 0.0.10 and aiocoap 0.4.16 with shared Lakers ancestry. Method 3, suite 2, "
            "public P-256 CCS by KID, no EAD. Pure Python cbor2 5.8.0. No network. "
            "One Python interpreter, fresh native child and both contexts per direction.",
    procedure="Pass four bare EDHOC messages through stdio. Adapt only aiocoap's framing in memory. "
              "Use the native credential and key derivation paths. Compare the two keys crosswise "
              "and the common IV directly. Confirm one-bit mismatch detection locally. Check both "
              "contexts, process identity, completion, clean streams and exit within eight seconds.",
    seed="Fresh library ephemeral inputs. C_I=00. The aiocoap initiator's one randint call for "
         "C_I is fixture-controlled. Native Coaptic C_R=01, aiocoap C_R=37 (CBOR -24).",
    expected="All four messages, trusted credentials, reversed IDs, two matching nonzero 16-byte "
             "keys, matching nonzero 13-byte IV and clean completion in each direction.",
    oracle="Live constant-time comparisons and native receipts. Replay checks the pinned projection.",
    limits="No independent crypto implementation, native CoAP mapping, combined exchange, application, "
           "persistence or speed verdict. Replay cannot repeat authentication or secret comparisons.",
    method=3, suite=2, message4=True, independent=False, order=ORDER,
    budget_ns=BUDGET, clock_skew_ns=SKEW)


BACKENDS = {
    "__init__.py": "64fece76bcc9b0b15877774b16b8807ec7cbed9f68e0730a5fef77afe5f65877",
    "_types.py": "f8b042265af7a6708a1250ab77aa9cf280238ae758ff13aac5c0a199cd7b4d94",
    "_decoder.py": "67262df8b5cdbf362dc19ea458448c72358bff2499040546371d2af483e96a36",
    "_encoder.py": "185da9ab7c2c20730fb0a3a4010709a8cc633fa78d69a920b134940559f9d3f4",
}
ACCELERATOR = "007e7a7bee934b40dfbdc6fa4edcab7ee3f50b9f5dcf6afae8396172d5eeeb4e"
INTERPRETER = "7ca24f26d6e3f463419ee4f537ddd3acd312c38fe45e678cce08572f26a8bd1a"
PROBE = dict(input="376766697874757265", first=-24, remaining=8,
             native=dict(position=9,remaining=0,status="BLOCKED"),
             python=dict(position=1,remaining=8,status="PASS"))
C_ORDER = ["libedhoc->aiocoap", "aiocoap->libedhoc"]
C_POLICY = dict(POLICY,case="S-EDHOC-C-PY",independent=True,order=C_ORDER,
    profile="Independent libedhoc 0363bd3 and aiocoap 0.4.16 with Lakers Python 0.6.2. "
            "Method 3, suite 2, mutual P-256 CCS by KID, no EAD. Pure Python cbor2 5.8.0. "
            "One Python interpreter, fresh C child and both contexts per direction.",
    procedure="Adapt local Python framing. Relay four bare EDHOC messages. Check reciprocal IDs, "
              "derive from the C exports and compare against the native aiocoap keys and common IV. "
              "Require a verified C process and clean exit within eight seconds.",
    seed=POLICY["seed"].replace("Coaptic","libedhoc"),
    oracle="Check both public CCS values in the C receipt. Independently derive directional keys "
           "and IV from libedhoc master exports with HKDF-SHA-256. Compare against the live "
           "aiocoap context in memory. Only equality results leave the process.",
    limits="No libcoap or Coaptic credit. No transport, combined exchange, application, "
           "performance or persistence verdict. The projection cannot repeat authentication.")


def framing(load):
    from io import BytesIO
    stream = BytesIO(bytes.fromhex(PROBE["input"]))
    first = load(stream)
    require(type(first) is int and first == PROBE["first"], "wrong first CBOR item")
    pos = stream.tell()
    rest = stream.read()
    return dict(position=pos,remaining=len(rest),
                status="PASS" if rest == b"\x67fixture" else "BLOCKED")


def check_backend():
    import cbor2
    from cbor2 import _decoder
    require(cbor2.load is _decoder.load and sys.modules.get("_cbor2") is None,
            "expected the pure Python backend")
    package = metadata.distribution("cbor2")
    for name, expected in BACKENDS.items():
        file = Path(package.locate_file("cbor2/"+name))
        module = "cbor2" if name == "__init__.py" else "cbor2."+name[:-3]
        require(file.samefile(sys.modules[module].__file__) and mapping.b.digest(file)==expected,
                "wrong CBOR implementation")
    require(mapping.b.digest(Path(sys._base_executable))==INTERPRETER, "observer interpreter")
    same(framing(cbor2.load), PROBE["python"], "missing second item")
    # The default backend is probed on a benign two-item sequence in a
    # separate interpreter. No incomplete EDHOC message is offered to Lakers.
    result = subprocess.run([sys.executable,"-B","-c",
        "import cbor2, _cbor2, json, py_agreement as a; "
        "a.require(cbor2.load is _cbor2.load, 'wrong backend'); "
        "print(json.dumps([a.mapping.b.digest(a.Path(_cbor2.__file__)),a.framing(cbor2.load)]))"],
        cwd=Path(__file__).resolve().parent,timeout=8,capture_output=True,check=True)
    require(not result.stderr, "unexpected CBOR output")
    same(p.decode(result.stdout), [ACCELERATOR,PROBE["native"]], "review changed CBOR behavior")


def credentials(initiator):
    import cbor2
    cred = mapping.credentials(initiator)
    for i, item in enumerate((cred.own_cred, cred.peer_cred)):
        expected = p.CCS[i if initiator else 1-i]
        require(set(item) == {14} and p.digest(cbor2.dumps(item[14], canonical=True)) == expected,
                "different public fixture identity")
    require(cred.use_combined_edhoc is False, "combined EDHOC")
    return cred


async def python_initiator(exchange):
    import aiocoap
    from aiocoap import edhoc

    class Wire:
        def request(self, request):
            return SimpleNamespace(response_raising=self.respond(request))

        async def respond(self, request):
            require(request.code == aiocoap.POST and
                    request.opt.uri_path == (".well-known", "edhoc"), "unexpected request")
            prefix, n = calls.pop(0)
            require(request.payload[:1] == prefix, "wrong framing")
            body = await exchange(n, request.payload[1:])
            return aiocoap.Message(code=aiocoap.CHANGED, payload=body)

    calls = [(b"\xf5", 1), (b"\x01", 3)]
    identity = credentials(True)
    logger = logging.getLogger("benchmark.py-agreement")
    # Only select the compact connection ID. Restore the module reference
    # before the first await or any call into the Lakers implementation.
    original = edhoc.random
    chosen = []
    def cid(lo, hi):
        edhoc.random = original
        require(not chosen and (lo, hi) == (0, 23), "unexpected CID selection")
        chosen.append(0)
        return 0
    try:
        edhoc.random = SimpleNamespace(randint=cid)
        ctx = await identity.establish_context(Wire(), None, None, None, logger)
    finally:
        edhoc.random = original
    require(chosen == [0] and not calls and ctx._init_details is None and ctx._message_3 is None,
            "unfinished Python initiator")
    return ctx


async def python_responder(read, write):
    import aiocoap
    from aiocoap import oscore
    from aiocoap.credentials import CredentialsMap
    from aiocoap.oscore_sitewrapper import OscoreSiteWrapper
    from aiocoap.resource import Site
    label = "coap://127.0.0.1/*"
    keys = CredentialsMap()
    keys[label] = credentials(False)
    site = OscoreSiteWrapper(Site(), keys)
    cr = CIDS[0][1]
    previous = None
    for n, prefix in ((1, b"\xf5"), (3, cr)):
        raw = await read(n)
        request = aiocoap.Message(code=aiocoap.POST, uri=URI, payload=prefix + raw)
        require(request.get_request_uri() == URI, "wrong local routing")
        answers = []
        def answer(message, is_last):
            require(is_last is True and not answers and message.code == aiocoap.CHANGED,
                    "wrong response")
            answers.append(message.payload)
        await site.render_to_pipe(SimpleNamespace(request=request, add_response=answer))
        ctx = keys.find_oscore({oscore.COSE_KID: cr})
        require(len(answers) == 1 and len(keys) == 2 and ctx._incomplete is (n == 1),
                "unexpected responder state")
        if n == 1:
            previous = ctx
        else:
            require(ctx is previous and list(ctx.authenticated_claims) == [label],
                    "responder credential not bound")
        await write(n+1, answers[0])
    return ctx


def native_ids(role):
    ci, cr = CIDS[role]
    return (cr, ci) if role == 0 else (ci, cr)


def check_keys(keys):
    require(len(keys) == 3 and keys[0] != keys[1], "repeated key")
    for material, size in zip(keys, (16, 16, 13), strict=True):
        require(isinstance(material, (bytes, bytearray)) and len(material) == size
                and any(material), "invalid OSCORE material")


def compare(ctx, sender_key, recipient_key, common_iv):
    """Return three booleans only. Arguments are the native peer's live material."""
    peer = (sender_key, recipient_key, common_iv)
    local = (ctx.recipient_key, ctx.sender_key, ctx.common_iv)
    check_keys(peer)
    check_keys(local)
    result = {}
    for name, a, b in zip(FIELDS, peer, local, strict=True):
        result[name] = hmac.compare_digest(a, b)
        # Comparator control only. Neither protocol endpoint sees altered bytes.
        changed = bytes([b[0] ^ 1]) + bytes(b[1:])
        require(not hmac.compare_digest(changed, b), "comparator control")
    return result


def consume_rust(raw, role, ctx):
    """Verify the entire fixed Coaptic receipt. Never propagate its contents."""
    item = dict(raw)
    keys = [p.canonical(item.pop(k), n) for k, n in
            (("sender_key", 16), ("recipient_key", 16), ("common_iv", 13))]
    exports = []
    for part, (label, count, length) in zip(item.pop("exports"), p.EXPORT, strict=True):
        data = p.canonical(part["hex"], length)
        same(part, dict(label=label, context=bytes(range(count)).hex(), length=length,
                        hex=data.hex()), "export profile")
        require(any(data) and data not in exports, "invalid export")
        exports.append(data)
    sender, recipient = native_ids(role)
    same(item, dict(complete=True, method=3, suite=2, message4=True, ead_received=[0]*4,
                    ead_authenticated=0, principal=p.PRINCIPAL[1-role], sender_id=sender.hex(),
                    recipient_id=recipient.hex()), "wrong native session")
    return compare(ctx, *keys)


def derive(secret, salt, identifier, label, length):
    # Profile-specific RFC 8613 section 3.2.1. As in tools/interop/edhoc.py,
    # encode the fixed five-item info directly and expand one SHA-256 block.
    # This observer never calls the endpoint's CBOR or HKDF implementation.
    require((label,length) in (("Key",16),("IV",13)) and len(identifier)<=1
            and (label!="IV" or not identifier),"unexpected OSCORE profile")
    info = bytes([0x85,0x40+len(identifier)]) + identifier
    info += bytes([0xf6,10,0x60+len(label)]) + label.encode("ascii") + bytes([length])
    prk = hmac.digest(salt,secret,"sha256")
    return hmac.digest(prk,info+b"\x01","sha256")[:length]


def consume_c(item,role,ctx):
    our,other=CIDS[role][role].hex(),CIDS[role][1-role].hex()
    expected=dict(h.c_session(role),sender_id=other,recipient_id=our)
    require(item["sender_id"]==other and item["recipient_id"]==our and
            ctx.sender_id==bytes.fromhex(our) and ctx.recipient_id==bytes.fromhex(other),
            "non-reciprocal connection IDs")
    # The C/Go fixture expects C_R=01. For a Python responder the native
    # identifier is negative CBOR integer -24, encoded as the byte 0x37.
    raw=dict(item)
    secret=p.canonical(raw.pop("master_secret"),16)
    salt=p.canonical(raw.pop("master_salt"),8)
    require(any(secret) and any(salt),"empty C export")
    for side,index in (("local",role),("peer",1-role)):
        cred=p.canonical(raw.pop(side+"_credential"),82)
        require(hmac.compare_digest(p.digest(cred),p.CCS[index]),"wrong C credential")
        require(side+"_pin_match" not in raw,"observer field in receipt")
        raw[side+"_pin_match"]=True
    seen=set()
    for export,(label,n,length) in zip(raw.pop("exports"),p.EXPORT,strict=True):
        export=dict(export)
        material=p.canonical(export.pop("hex"),length)
        require(any(material) and material not in seen,"empty or repeated extra export")
        seen.add(material)
        h.same(export,dict(label=label,context=bytes(range(n)).hex(),length=length),"extra export shape")
    h.same(raw,expected,"C session fields")
    return compare(ctx,derive(secret,salt,ctx.recipient_id,"Key",16),
                   derive(secret,salt,ctx.sender_id,"Key",16),derive(secret,salt,b"","IV",13))


async def agree(proc, role, consume, *, frame=h.frame, events=None):
    """Run one positive exchange. Native role is 0 initiator or 1 responder.

    Caller owns a fresh child, its timeout, process verification and clean exit.
    consume(native_receipt, role, aiocoap_context) must return public data only.
    Execute serially in a dedicated observer with diagnostics disabled.
    """
    require(type(role) is int and role in (0, 1), "native role")
    trace = [] if events is None else events
    require(not trace, "existing exchange")

    def event(n, raw, native):
        require(n == len(trace)+1 and native == (n % 2 != role), "unexpected sender")
        p.inspect(raw, n, [])
        trace.append(dict(number=n, sender="native" if native else "aiocoap",
                          length=len(raw), at=clock()))

    async def read(n):
        raw = frame(await p.receive(proc), n)
        event(n, raw, True)
        return raw

    async def write(n, raw):
        event(n, raw, False)
        await p.send(proc, raw.hex().encode("ascii"))

    async def exchange(n, raw):
        await write(n, raw)
        return await read(n+1)

    original = logging.root.manager.disable
    try:
        logging.disable(logging.CRITICAL)
        if role == 1:
            same(await p.receive(proc), {"ready": True}, "responder startup")
            ctx = await python_initiator(exchange)
        else:
            ctx = await python_responder(read, write)
        sender, recipient = native_ids(role)
        require(len(trace) == 4 and ctx._incomplete is False and ctx.id_context is None
                and ctx.sender_sequence_number == 0 and ctx.sender_id == recipient
                and ctx.recipient_id == sender, "unmatched Python session")
        check_keys((ctx.sender_key, ctx.recipient_key, ctx.common_iv))
        return consume(await p.receive(proc), role, ctx)
    except Exception:
        # Validation errors from the peer may embed raw records.
        raise ValueError("standalone exchange incomplete") from None
    finally:
        logging.disable(original)


def python_pin(suite, diagnostic=False):
    """Check the loaded implementation and its retained Windows runtime."""
    import aiocoap
    import lakers
    import psutil
    identity = mapping.observe_peer.identity()
    require(identity["suite"] == suite and (diagnostic or not identity["dirty"]), "suite state")
    same({k:identity[k] for k in RUNTIME}, RUNTIME, "Windows runtime")
    same({k:metadata.version(k) for k in mapping.VERSIONS}, mapping.VERSIONS, "package versions")
    package = metadata.distribution("lakers-python")
    native = package.locate_file("lakers/lakers.cp314-win_amd64.pyd")
    require(native.samefile(lakers.lakers.__file__) and mapping.b.digest(native) == mapping.LIBRARY
            and metadata.distribution("aiocoap").locate_file("aiocoap/__init__.py").samefile(aiocoap.__file__)
            and psutil.__version__ == "7.2.2", "unrecognized observer or binding")
    credentials(True)
    credentials(False)


def header(suite, diagnostic=False, independent=False):
    require(type(diagnostic) is bool and re.fullmatch("[0-9a-f]{40}", suite), "capture identity")
    files = [Path(__file__), *(Path(m.__file__) for m in
             (mapping, p, h, rs_live, mapping.observe_peer, mapping.edhoc_current, mapping.b)),
             mapping.b.HERE/"replay.py"]
    image = {k:p.BUILD[k] for k in ("core", "rustc", "target", "features", "rust_build", "edhoc_peer")}
    image.update(control=CONTROL, lock=mapping.edhoc_current.LOCK,
                 example_blob=p.BUILD["rust_source_blobs"]["edhoc_peer"])
    if independent:
        image=dict(revision=h.C_REV, binary=h.C_SHA, manifest=h.C_MANIFEST, inputs=h.C_INPUT,
                   compiler=h.BUILD["c_build"])
    return deepcopy(dict(schema="py-agreement/1", suite=suite, diagnostic=diagnostic,
                         policy=C_POLICY if independent else POLICY, runtime=RUNTIME, native=image,
                         decoder=dict(files=BACKENDS,accelerator=ACCELERATOR,selected="python",
                                      probe=PROBE,interpreter=INTERPRETER),
                         sources={path.name:p.source_hash(path) for path in files},
                         python_peer=dict(versions=mapping.VERSIONS, psutil="7.2.2",
                                          package=mapping.observe_peer.PACKAGE_SHA256,
                                          binding=mapping.LIBRARY)))


def pin(stage, suite, diagnostic, independent):
    doc = header(suite, diagnostic, independent)
    check_backend()
    python_pin(suite, diagnostic)
    if not diagnostic:
        here = mapping.b.HERE
        require(Path(__file__).resolve().parent == here, "uninstalled collector")
        for name, sha in doc["sources"].items():
            tracked = subprocess.check_output(["git", "-C", str(here), "show",
                "HEAD:cross-library/benchmark/"+name], stderr=subprocess.DEVNULL, timeout=5)
            require(p.digest(tracked.replace(b"\r\n", b"\n")) == sha, "driver mismatch")
    if independent:
        exe=stage/"libedhoc-peer.exe"
        require(mapping.b.digest(exe)==h.C_SHA,"unexpected C binary")
        h.manifest(exe)
        for name,expected in h.C_INPUT.items():
            data=(h.PEER/name).read_bytes().replace(b"\r\n",b"\n").replace(b"\n",b"\r\n")
            require(p.digest(data)==expected,"C fixture source")
        return doc
    raw = mapping.CONTROL.read_bytes().replace(b"\r\n", b"\n")
    require(p.digest(raw) == CONTROL, "different build record")
    receipt = p.decode(raw)
    mapping.edhoc_current.verify(receipt)
    unit = receipt["units"]["edhoc_peer"]
    same(unit["features"], p.BUILD["features"], "unexpected features")
    require(unit["fresh"] is False and receipt["core"] == p.BUILD["core"]
            and receipt["build_sha256"] == p.BUILD["rust_build"] == mapping.b.digest(stage/"build.log")
            and unit["sha256"] == p.BUILD["edhoc_peer"] == mapping.b.digest(stage/NATIVE),
            "wrong EDHOC fixture")
    return doc


async def trial(exe, role, independent):
    child = None
    row = dict(direction=(C_ORDER if independent else ORDER)[role], start=clock(), ready=None, owner=None, events=[],
               compared=None, session=None, exit=None, clean_streams=None, issue=None, end=None)
    phase = "startup"
    try:
        async with asyncio.timeout(BUDGET/1e9):
            child = await h.launch(exe, p.ROLES[role])
            row["owner"] = rs_live.owner(child, exe, p.ROLES[role], ())
            row["ready"] = clock()
            phase = "exchange"
            row["session"] = await agree(child, role, consume_c if independent else consume_rust,
                                         events=row["events"])
            row["compared"] = clock()
            phase = "shutdown"
            code, err = await h.finish(child)
            row.update(exit=code, clean_streams=not err)
    except TimeoutError:
        row["issue"] = "deadline"
    except Exception:
        row["issue"] = phase
    finally:
        if child is not None:
            await h.stop({"native":child})
            row["exit"] = child.returncode
        row["end"] = clock()
    if row["end"]-row["start"] >= BUDGET:
        row["issue"] = "deadline"
    row["status"] = grade(row)
    return row


def grade(row):
    if row["session"] is not None and not all(row["session"].values()):
        return "FAIL"
    if (row["issue"] is not None or row["exit"] != 0 or row["clean_streams"] is not True
            or row["session"] is None):
        return "PARTIAL"
    return "PASS"


def instant(value):
    return type(value) is int and 0 < value < 2**63


def verify(doc, suite, *, diagnostic=False, independent=False):
    order=C_ORDER if independent else ORDER
    same({k:v for k,v in doc.items() if k not in ("start", "utc_ns", "rows", "end")},
         header(suite, diagnostic, independent), "changed agreement inputs")
    require(instant(doc["start"]) and instant(doc["end"]) and instant(doc["utc_ns"])
            and doc["utc_ns"] >= 1_000_000_000_000_000_000
            and type(doc["rows"]) is list and len(doc["rows"]) == 2, "capture boundary")
    offset = doc["utc_ns"]-doc["start"]
    lower, upper = offset-SKEW, offset+SKEW
    owners, result = set(), {}
    previous = doc["start"]
    for role, row in enumerate(doc["rows"]):
        require(set(row) == set("direction start ready owner events compared session exit clean_streams "
                                "issue end status".split()) and row["direction"] == order[role],
                "unexpected trial")
        start, end, ready = row["start"], row["end"], row["ready"]
        require(instant(start) and instant(end) and previous <= start < end <= doc["end"],
                "overlapping trial")
        previous = end
        issue = row["issue"]
        require(issue in (None, "deadline", "startup", "exchange", "shutdown")
                and (end-start >= BUDGET) == (issue == "deadline"), "wrong deadline")
        require(row["exit"] is None or type(row["exit"]) is int, "exit status")
        owner = row["owner"]
        if owner is not None:
            require(set(owner) == {"role","pid","birth_us","image"} and owner["role"] == p.ROLES[role]
                    and owner["image"] == (h.C_SHA if independent else p.BUILD["edhoc_peer"]) and instant(owner["pid"])
                    and owner["pid"] < 2**32 and instant(owner["birth_us"])
                    and instant(ready) and start < ready < end and row["exit"] is not None,
                    "wrong process")
            # A single clock offset must explain both process births.
            birth = owner["birth_us"]*1000
            lower,upper=max(lower,birth-ready),min(upper,birth-start)
            key = (owner["pid"],owner["birth_us"])
            require(lower <= upper and key not in owners and issue != "startup",
                    "unmatched child birth")
            owners.add(key)
        else:
            require(issue in ("startup","deadline") and ready is None, "missing owner")
        events = row["events"]
        require(type(events) is list and len(events) <= 4 and (owner or not events), "events")
        last = ready
        for n, event in enumerate(events, 1):
            at = event["at"]
            require(instant(at) and last < at < end, "exchange time")
            same(event, dict(number=n, sender="native" if n % 2 != role else "aiocoap",
                             length=p.LENGTHS[n-1], at=at), "message profile")
            last = at
        session = row["session"]
        if session is not None:
            require(len(events) == 4 and set(session) == set(FIELDS)
                    and all(type(v) is bool for v in session.values()) and instant(row["compared"])
                    and last < row["compared"] < end and issue in (None, "shutdown", "deadline"),
                    "incomplete comparison")
        else:
            require(issue in ("deadline","startup","exchange") and row["compared"] is None,
                    "missing receipt")
        require((issue is not None or type(row["clean_streams"]) is bool)
                and (row["clean_streams"] is None or
                     (session is not None and type(row["clean_streams"]) is bool)), "stream evidence")
        require(row["status"] == grade(row), "stale verdict")
        result[order[role]] = row["status"]
    return result


def replay(raw, suite, sha256, *, diagnostic=False, independent=False):
    data = raw.replace(b"\r\n", b"\n")
    require(p.digest(data) == sha256, "external record pin")
    return verify(p.decode(data), suite, diagnostic=diagnostic,independent=independent)


async def collect(doc, exe, independent):
    doc["rows"] = []
    doc["start"] = clock()
    doc["utc_ns"] = time_ns()
    for role in range(2):
        require(mapping.b.digest(exe) == (h.C_SHA if independent else p.BUILD["edhoc_peer"]), "image changed")
        doc["rows"].append(await trial(exe, role, independent))
    doc["end"] = clock()


def acquire(stage, suite, *, diagnostic=False, independent=False):
    stage=Path(stage).resolve(strict=True)
    before=pin(stage,suite,diagnostic,independent)
    doc=deepcopy(before)
    exe="libedhoc-peer.exe" if independent else NATIVE
    asyncio.run(collect(doc,(stage/exe).resolve(strict=True),independent))
    same(pin(stage,suite,diagnostic,independent),before,"changed inputs")
    verify(doc,suite,diagnostic=diagnostic,independent=independent)
    return doc


def main():
    import argparse
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage",type=Path)
    parser.add_argument("output",type=Path)
    parser.add_argument("--libedhoc",action="store_true")
    parser.add_argument("--diagnostic",action="store_true")
    args=parser.parse_args()
    dest=args.output.resolve()
    require(not dest.exists() and not dest.is_relative_to(h.ROOT),"fresh private output required")
    suite=mapping.b.git(h.ROOT,"rev-parse","HEAD")
    doc=acquire(args.stage,suite,diagnostic=args.diagnostic,independent=args.libedhoc)
    data=(json.dumps(doc,indent=2,sort_keys=True,allow_nan=False)+"\n").encode()
    require(len(data)<32768,"oversized comparison")
    with dest.open("xb") as output:
        output.write(data)
    print(suite,p.digest(data),[(r["direction"],r["status"],r["issue"]) for r in doc["rows"]])


if __name__=="__main__":
    main()
