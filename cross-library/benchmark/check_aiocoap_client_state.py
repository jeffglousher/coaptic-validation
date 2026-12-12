"""Check native aiocoap client state trials against process servers."""
import copy
import json
from pathlib import Path
import sys

from check_aiocoap_state import plaintext_exchange
from process_audit import require, verify_python_event, verify_state


def verify(rows, hashes):
    require(set(rows) == {"coaptic", "libcoap"}, "server set")
    for server, row in rows.items():
        require(row["aiocoap"] == "0.4.16" and row["sha256"] == hashes[server], "source identity")
        verify_state(row, server, "aiocoap")
        put, ack, reply = plaintext_exchange(row, "aiocoap")
        body = (bytes.fromhex("a2206c556e617574686f72697a6564231881")
                if server == "coaptic" else b"Unauthorized")
        options = bytes.fromhex("c2010120") if server == "coaptic" else b""
        expected = bytes([0x60 | len(put.token), 129]) + put.mid.to_bytes(2, "big") + put.token
        require(bytes.fromhex(reply["hex"]) == expected + options + b"\xff" + body,
                "unexpected unprotected refusal")
        verify_python_event(row["plaintext_refusal"], row["plaintext"], server, 129, body)
        for trace in row["traces"]:
            for packet in trace:
                wire = bytes.fromhex(packet["hex"])
                if wire[1] == 128:
                    require(wire[4 + (wire[0] & 15):] == b"\xd0\x01\xffDecryption failed",
                            "expected zero Max-Age")


def change_block(row):
    # Re-authenticate a response with the right bytes at the wrong offset.
    import aiocoap
    from oscore_qblock1 import FixtureContext, incoming
    trace = row["traces"][4]
    context = FixtureContext(server=True)
    _, binding = context.unprotect(incoming(bytes.fromhex(trace[0]["hex"])))
    packet = next(p for p in trace if bytes.fromhex(p["hex"])[1] == 68)
    outer = incoming(bytes.fromhex(packet["hex"]))
    plain = aiocoap.Message(code=aiocoap.CONTENT, payload=b"alpha", block2=(7, False, 0))
    protected, _ = context.protect(plain, binding)
    protected.mtype, protected.mid, protected.token = outer.mtype, outer.mid, outer.token
    packet["hex"] = packet["forwarded_hex"] = protected.encode().hex()


if __name__ == "__main__":
    record = json.loads(Path(sys.argv[1]).read_bytes())
    rows = record["aiocoap_client_state"]["rows"]
    hashes = record["process_campaign"]["build"]["binary_hashes"]
    verify(rows, hashes)
    for name in rows:
        altered = copy.deepcopy(rows)
        change_block(altered[name])
        try:
            verify(altered, hashes)
        except AssertionError as exc:
            if str(exc) != "unexpected reply options":
                raise
        else:
            raise AssertionError("accepted authenticated wrong block")
        for mutate in (
            lambda r: r["results"][2].update(message="Exception"),
            lambda r: r["results"][3].update(payload_hex=""),
            lambda r: r["results"][1].update(elapsed_ns=1),
            lambda r: r["traces"][0].pop(),
            lambda r: r["traces"][4][0].update(forwarded_hex="00"),
            lambda r: r["plaintext"][1].update(time_ns=0),
            lambda r: r["plaintext_refusal"].update(code=69),
            lambda r: r.update(sha256=hashes["coap-rs"]),
        ):
            altered = copy.deepcopy(rows)
            mutate(altered[name])
            try:
                verify(altered, hashes)
            except (AssertionError, ValueError):
                continue
            raise AssertionError("altered client evidence accepted")
    print("Two native aiocoap client cases verified, 18 mutations rejected")
