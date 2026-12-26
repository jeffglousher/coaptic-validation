"""Verify the two public-fixture aiocoap state captures and exercise negative controls."""
import copy
import json
from pathlib import Path
import sys

from process_audit import expect, fixture_options, incoming, require, socket_port, verify_state


def plaintext_exchange(row, client):
    port = row["server"]["port"]
    socket_port(["127.0.0.1", port])
    before = row["traces"][3][-1]["time_ns"]
    after = row["traces"][4][0]["time_ns"]
    request, reply = row["plaintext"]
    require(before < request["time_ns"] < reply["time_ns"] < after, "plaintext order")
    for packet, direction in zip(row["plaintext"], ("request", "response")):
        require(packet["direction"] == direction and packet["action"] == "forward"
                and packet["hex"] == packet["forwarded_hex"]
                and type(packet["time_ns"]) is int, "plaintext relay")
    require(request["destination"] == reply["source"] == ["127.0.0.1", port]
            and request["source"] == reply["destination"], "plaintext endpoint")
    ports = [socket_port(a) for a in (request["source"], request["relay"], reply["relay"])]
    require(len(set(ports + [port])) == 4, "aliased socket")
    put, ack = [incoming(bytes.fromhex(p["hex"])) for p in row["plaintext"]]
    require((int(put.mtype), int(put.code), put.opt.uri_path, put.opt.content_format,
             put.payload) == (0, 3, ("methods",), 42, b"poison"), "plaintext PUT")
    fixture_options(put, client, True)
    return put, ack, reply


def verify(rows, hashes):
    require(set(rows) == {"coaptic", "libcoap"}, "client set")
    for client, row in rows.items():
        require(row["sha256"] == hashes[client], "wrong executable")
        require(row["updates"] == [b"alpha".hex()], "unexpected application write")
        verify_state(row, "aiocoap", client)
        put, ack, reply = plaintext_exchange(row, client)
        expect(row["plaintext_refusal"], 129, b"")
        require((int(ack.mtype), int(ack.code), ack.mid, ack.token, ack.payload) ==
                (2, 129, put.mid, put.token, b"") and not list(ack.opt.option_list()), "plaintext ACK")
        require(len(bytes.fromhex(reply["hex"])) == 4 + len(put.token), "noncanonical refusal")
        traces = row["traces"] + [row["plaintext"]]
        for trace, event in zip(traces, row["results"] + [row["plaintext_refusal"]]):
            span = trace[-1]["time_ns"] - trace[0]["time_ns"]
            require(span <= event["host_total_ns"], "wire interval exceeds process lifetime")
            retries = event.get("echo_retries", 0)
            require(type(retries) is int and retries == 0, "unexpected retry")
            if event["event"] == "response":
                require(span <= event["elapsed_ns"], "wire interval exceeds elapsed time")
                require(event["clock"]["name"] == ("QueryPerformanceCounter" if client == "libcoap"
                        else "std::time::Duration"), "unexpected process clock")
                require("payload_hex" in event, "missing application body")

            token = incoming(bytes.fromhex(trace[0]["hex"])).token
            require((token == b"\x01" if client == "libcoap" else len(token) == 8), "client token")


if __name__ == "__main__":
    data = json.loads(Path(sys.argv[1]).read_bytes())
    hashes = data["process_campaign"]["build"]["binary_hashes"]
    rows = data["aiocoap_state"]["rows"]
    verify(rows, hashes)
    for name in rows:
        for mutate in (
            lambda r: r["plaintext"][1].update(hex=r["plaintext"][1]["hex"] + "ff",
                                                forwarded_hex=r["plaintext"][1]["hex"] + "ff"),
            lambda r: r["results"][0].update(echo_retries=88),
            lambda r: r["results"][1].update(elapsed_ns=1),
            lambda r: r["updates"].append(""),
            lambda r: r["plaintext"].reverse(),
            lambda r: r["plaintext"][1].update(destination=["127.0.0.1", 1]),
            lambda r: r["results"][2].update(exit_code=2),
            lambda r: r["traces"][2].pop(),
            lambda r: r["traces"][4].__setitem__(1, r["traces"][3][1]),
            lambda r: r["traces"][0][0].update(forwarded_hex="00"),
            lambda r: r.update(sha256=hashes["coap-rs"]),
        ):
            changed = copy.deepcopy(rows)
            mutate(changed[name])
            try:
                verify(changed, hashes)
            except (ValueError, AssertionError, RuntimeError):
                continue
            raise AssertionError("accepted mutated state evidence")
    altered = copy.deepcopy(rows)
    put = altered["libcoap"]["plaintext"][0]
    prefix, payload = put["hex"].split("e4000b", 1)
    wire = prefix + "e9000b" + "00" * 5 + payload
    put.update(hex=wire, forwarded_hex=wire)
    try:
        verify(altered, hashes)
    except AssertionError as exc:
        if str(exc) != "expected four-byte fixture Request-Tag":
            raise
    else:
        raise AssertionError("accepted oversized Request-Tag")
    print("Two aiocoap state cases verified, 23 mutations rejected")
