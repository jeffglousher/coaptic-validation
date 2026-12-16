"""Reproduce the short discovery probe in q-1/07.json separately from GET /large."""
from pathlib import Path
import socket
import sys
import time

import q_live as live
from q_live import q
from qblock_campaign import decode

ORIGINAL = "3f4b0829329e1b211d894c6c902aa434e82b2d2a83bb81a3415f8cbc09f7b5fd"
PROBE = "41012fbb02bb2e77656c6c2d6b6e6f776e04636f7265d007"
POLICY = dict(
    seed=[PROBE, "41012fbc03bb2e77656c6c2d6b6e6f776e04636f7265d10710",
          "41012fbd04bb2e77656c6c2d6b6e6f776e04636f7265"],
    original=ORIGINAL, core=live.build.CORE, images=live.IMAGES,
    order=list(live.STACKS + live.STACKS[::-1] + live.STACKS),
    scope="Three cold trials per native server. Direct IPv4 UDP loopback. One fresh server and socket "
          "per trial. No fault injection or retries. 2 s per datagram. Fixed synthetic CON requests.",
    procedure="Repeat the observed libcoap discovery probe. Select the next 16-byte fragment with "
              "a fresh token. Compare both fragments with a full GET on the same socket.",
    expected="2.05, Content-Format 40, exact NUM 0 and 1 M1 SZX0 bytes. Require the same ETag "
             "and exact Size2 on both Q-Block2 payloads. Do not require them on the ordinary GET.",
    rules=["9177#section-4.4", "9177#section-4.6", "7252#section-5.3.2", "6690#section-4"],
    limit="Two requested fragments only. No lost-packet, timer, transport security or throughput grade.")


def group(trace):
    """Bind Empty ACKs or piggybacked answers to the three separate requests."""
    rem = list(trace)
    answers = []
    for req in POLICY["seed"]:
        first = rem.pop(0)
        q.require(first["direction"] == "request" and first["hex"] == req, "wrong discovery request")
        request = bytes.fromhex(req)
        msg = rem.pop(0)
        q.require(msg["direction"] == "response", "missing discovery response")
        if bytes.fromhex(msg["hex"]) == b"\x60\x00" + request[2:4]:
            msg = rem.pop(0)
            q.require(msg["direction"] == "response", "missing separate response")
            reply = decode(bytes.fromhex(msg["hex"]))
            q.require(reply.type == q.NON, "expected separate NON")
        else:
            reply = decode(bytes.fromhex(msg["hex"]))
            q.require(reply.type == q.ACK and reply.mid == request[2:4], "unmatched ACK")
        q.require(reply.code == 69 and reply.token == request[4:5] and reply.options.get(12) == [b"("],
                  "wrong response status, token or format")
        answers.append(reply)
    q.require(not rem, "trailing datagrams")
    q.require(len({m.mid for m in answers if m.type == q.NON}) == sum(m.type == q.NON for m in answers),
              "reused response MID")
    return answers


def metadata(reply, num, total):
    opts = reply.options
    q.require(set(opts) <= {4, 12, 14, 28, 31} and opts.get(31) == [bytes([num * 16 + 8])]
              and len(reply.body) == 16, "unexpected fragment")
    details = []
    tags = opts.get(4, [])
    sizes = opts.get(28, [])
    if len(tags) != 1 or not 1 <= len(tags[0]) <= 8:
        details.append("missing ETag" if not tags else "invalid ETag")
    if len(sizes) != 1 or len(sizes[0]) > 4 or int.from_bytes(sizes[0], "big") != total:
        details.append("missing Size2" if not sizes else "wrong Size2")
    return details


def grade(trace):
    first, second, full = group(trace)
    size = len(full.body)
    q.require(size > 32 and set(full.options) <= {4, 12, 14, 28}
              and first.body + second.body == full.body[:32], "full GET mismatch")
    findings = [f"NUM {i} {note}" for i, part in enumerate((first, second)) for note in metadata(part, i, size)]
    if 4 in first.options and 4 in second.options and first.options[4] != second.options[4]:
        findings.append("changed ETag")
    return dict(status="FAIL" if findings else "PASS", findings=findings, length=size,
                prefix=first.body.hex()+second.body.hex())


def capture(stage, output):
    images, identity = live.inputs(stage)
    output.mkdir()
    plan = live.save(output/"plan.json", dict(policy=POLICY, inputs=identity))
    print("Plan", plan, flush=True)
    trials = []
    for i, server in enumerate(POLICY["order"]):
        trace = []
        row = dict(index=i, start=time.monotonic_ns(), trace=trace)
        try:
            with q.run.Server(images[server], "udp") as service, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                address = ("127.0.0.1", service.number)
                sock.bind(("127.0.0.1", 0))
                row.update(client=sock.getsockname(), server=address)
                for req in POLICY["seed"]:
                    wire = bytes.fromhex(req)
                    q.require(sock.sendto(wire, address) == len(wire), "short send")
                    trace.append(dict(direction="request", hex=req, time_ns=time.monotonic_ns()))
                    for _ in range(2):
                        data = q.run.await_datagram(sock, address, 2)
                        trace.append(dict(direction="response", hex=data.hex(), time_ns=time.monotonic_ns()))
                        if data != b"\x60\x00" + wire[2:4]:
                            break
                q.live(service)
                row.update(server_alive=True, result=grade(trace))
        except Exception as error:
            row.update(result=dict(status="PARTIAL", reason=str(error)[:256]))
        row["stop"] = time.monotonic_ns()
        trials.append(live.save(output/f"{i:02}.json", row))
        print(i, server, row["result"], flush=True)
    q.require(live.inputs(stage)[1] == identity, "changed inputs")
    print("Record", live.save(output/"record.json", dict(plan=plan, trials=trials)), flush=True)


if __name__ == "__main__":
    capture(*(Path(arg).resolve() for arg in sys.argv[1:]))
