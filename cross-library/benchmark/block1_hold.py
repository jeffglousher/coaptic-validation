"""Offer three concurrent unfinished Block1 bodies to the five pinned servers."""
import argparse
from contextlib import ExitStack
from datetime import datetime, timezone
import json
from pathlib import Path
import select

import block1_phase as phase
from block1_paired import b, clock, now, require, retry, u, wire, x, LIMIT, NS
import block1_paired as pair


POLICY = dict(
    id="WIN-BLOCK1-HOLD", case="P-BLOCK1", role="server", rfc=pair.POLICY["rfc"]+[
        "7252#section-5.9.2.9","7252#section-5.9.3.4","7252#section-5.10.5"],
    obligation="Selected two-upload service with atomic Block1. Third admission is an observation. "
               "No RFC requirement for a particular number of slots.",
    setup="Unprotected IPv4 UDP loopback. Original five upload server images except for the "
          "verified Coaptic 472b188 two-slot readiness build. A fresh worker in each direction. "
          "One outstanding CON. Distinct sender ports and Request-Tags. A fourth port reads effects.",
    procedure="Take the first 15 blocks of three 1 KiB PUTs in turn, suspending each at 960 bytes. "
              "Count effects after every prefix. Then finish admitted operations in reverse and "
              "read the count after every final block. Reuse the third sender for a fresh PUT. "
              "Reverse server and sender order in the second round. Finish with 120 ms quiet.",
    expected="Zero early effects. First two prefixes must continue. Third may continue or receive "
             "4.13 or 5.03 without a Block1 option at block zero. Require a stored receipt and "
             "exactly one effect for each admitted operation and for the fresh third sender. "
             "Any M clear on Continue fails atomic service even if the counter advances.",
    oracle="block1_hold_view.replay", seed="Block1 pair groups 0 and 2 with lanes 0 to 2. "
           "Counter probes in ascending order. MIDs and tokens differ per request. "
           "Tags are constant per upload and fresh on reuse.",
    memory="Sample Windows server private and peak working-set bytes immediately after the initial "
           "counter, each prefix readback, all original final readbacks and the reuse readback. "
           "Report the readings separately. Do not add or subtract the overlapping measurements.",
    limits="Three accepted prefixes give a lower bound. No inference about exact allocation, "
           "retention timeout, larger bodies, CPU rank or memory parity. Equal bodies and aggregate "
           "effects cannot prove attribution. Two orders only. Outside the original schedule.",
    block_bytes=64, body_sha256=pair.POLICY["body_sha256"], deadline_ns=LIMIT, max_bytes=512*1024)


def order():
    return [[name, list(range(3))[::d]] for d in (1, -1) for name in u.STACKS[::d]]


def source():
    return {p.name:x.c.observe.digest(p) for p in map(Path, (
        __file__, phase.__file__, pair.__file__, retry.__file__, clock.__file__,
        u.__file__, wire.__file__, x.__file__, b.__file__))}


def controls(stage):
    commands, active, prior = phase.inputs(stage)
    return commands, active, dict(policy=POLICY, control=prior["control_sha256"],
        order=order(), suite=prior["suite"], core=prior["core"], source=source(),
        images=active["server"], versions=u.VERSIONS, python_worker=active["python_image"])


def receipt(req, raw, step, elapsed):
    # Max-Age can tell a sender when to retry a temporary refusal. This
    # trial starts another operation after release and never retries it.
    if step is None or raw[1:2] not in (b"\x8d", b"\xa3"):
        return pair.receipt(req, raw, step, elapsed)
    require(0 < elapsed <= LIMIT, "invalid refusal time")
    msg = wire.decode(raw, block1_response=True)
    require(msg.type == wire.ACK and msg.mid == req[2:4] and msg.token == req[4:4+(req[0]&15)]
            and all(n in (14,27) or n==60 and msg.code==141
                    or n==12 and v in (b"", b"\x01\x01") for n,v in msg.options), "refusal identity or options")
    return "4.13" if msg.code == 141 else "5.03"


def offer(lanes, exchange, sample):
    index = 0

    def counter():
        nonlocal index
        exchange(3, u.probe(index), None)
        index += 1

    def prefix(group, lane):
        for step in range(15):
            if exchange(lane, pair.put(group, lane, step), step) not in ("continue", "clear"):
                return False
        return True

    counter()
    sample()
    pending = []
    for lane in lanes:
        if prefix(0, lane):
            pending.append(lane)
        counter()
        sample()
    for lane in reversed(pending):
        exchange(lane, pair.put(0, lane, 15), 15)
        counter()
    sample()
    fresh = prefix(2, lanes[-1])
    counter()
    if fresh:
        exchange(lanes[-1], pair.put(2, lanes[-1], 15), 15)
    counter()
    sample()


def trial(cmd, active, row):
    diagnostics = {}
    name = row["actor"]
    with ExitStack() as stack:
        port, pid = stack.enter_context(b.server(cmd, diagnostics, include_pid=True, mode="serve"))
        worker, binding = x.owner(pid, "server", name, active)
        if worker.pid != pid:
            stack.callback(x.stop_child, worker)
        args = worker.cmdline()[1:]
        require(args == [str(arg) for arg in cmd[1:]] + ["serve"], "unexpected worker mode")
        driver = clock.psutil.Process()
        sockets = [stack.enter_context(b.datagram_socket()) for _ in range(4)]
        ports = [sock.getsockname()[1] for sock in sockets]

        def owned():
            return dict(server=clock.owner(worker,[port]), driver=clock.owner(driver,ports))

        row.update(port=port, ports=ports, owned=owned(), binding=binding, driver=driver.pid,
                   born_us=round(worker.create_time()*10**6), ready=now(),
                   args=[Path(a).name for a in args])

        def exchange(lane, req, step):
            sock = sockets[lane]
            sent = now()
            event = [lane, sent, req.hex()]
            row["events"].append(event)
            require(sock.sendto(req,(b.LOOPBACK,port)) == len(req), "short send")
            require(select.select(sockets,[],[],LIMIT/NS)[0] == [sock], "unexpected traffic or timeout")
            raw, addr = sock.recvfrom(1473)
            received = now()
            event.extend([received, raw.hex()])
            require(addr == (b.LOOPBACK,port) and len(raw) <= 1472, "unexpected endpoint or size")
            return receipt(req, raw, step, received-sent)

        def sample():
            info = worker.memory_info()
            row["memory"].append([len(row["events"]), now(), info.private, info.peak_wset])

        offer(row["lanes"], exchange, sample)
        retry.silence(sockets, now()+120_000_000)
        row["owned_after"] = owned()
    require(not diagnostics.get("server_stderr"), "worker diagnostic")


def capture(stage, out):
    require(not out.exists() and not out.resolve().is_relative_to(b.SUITE.parent), "new private folder")
    commands, active, plan = controls(stage)
    out.mkdir()
    clock.save(out/"plan.json", dict(**plan, started=datetime.now(timezone.utc).isoformat()))
    hashes = []
    total = 0
    for index, (name, lanes) in enumerate(order()):
        row = dict(index=index, actor=name, lanes=lanes, start=now(), memory=[], events=[])
        try:
            trial(commands[name], active, row)
            row["complete"] = True
        except (ValueError, wire.Mismatch, OSError, b.Blocked, clock.psutil.Error) as exc:
            row.update(complete=False, error=type(exc).__name__+" "+str(exc)[:96])
        row["end"] = now()
        file = out/f"{index:02}.json"
        with file.open("x",encoding="utf8",newline="\n") as stream:
            json.dump(row, stream, sort_keys=True, allow_nan=False, separators=(",",":"))
            stream.write("\n")
        hashes.append(b.digest(file))
        total += file.stat().st_size
        require(total <= POLICY["max_bytes"], "capture budget")
        print(index, name, len(row["events"]), row.get("error","complete"), flush=True)
    x.equal(controls(stage)[2], plan, "changed controls")
    clock.save(out/"finish.json", dict(plan=b.digest(out/"plan.json"), hashes=hashes,
                                       finished=datetime.now(timezone.utc).isoformat()))
    print(b.digest(out/"finish.json"), total)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", type=Path)
    parser.add_argument("out", type=Path)
    capture(**vars(parser.parse_args()))
