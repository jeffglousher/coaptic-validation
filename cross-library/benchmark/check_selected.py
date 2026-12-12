"""Audit the eight bounded same-socket selector lifecycles from wire bytes."""
from copy import deepcopy
import json
from pathlib import Path
import sys

from selected_capture import MODES, SERVERS, sources
from check_tokens import server
from replay import require
import wire


def request(index, mode):
    token = (b"left", b"rght", b"left", b"left", b"left", b"post", b"left", b"next", b"fresh")[index]
    mid = (12001 + index).to_bytes(2, "big")
    if index in (5, 7):
        return wire.header(0, 2, mid, token) + b"\xbcobs-selected"
    pick = {1: b"right", 2: b"invalid", 4: b"right"}.get(index, b"left")
    method = 1 if mode == "query" else 5
    options = (b"\xbc" if index == 4 else (b"\x61\x01" if index == 6 else b"\x60") + b"\x5c")
    options += b"obs-selected"
    if method == 1:
        options += bytes([0x45 + len(pick)]) + b"pick=" + pick
    else:
        options += b"\x11*"
    if index == 4:
        options += b"\x81\x11" if method == 1 else b"\xb1\x11"
    return wire.header(0, method, mid, token) + options + (b"\xff"+pick if method == 5 else b"")


def representation(msg, tag, observed=True):
    payload = bytes([97 + tag//2 - 1 + 12*(tag % 2)]) * 96
    require(msg.code == 69 and msg.body == payload, "wrong selected content")
    options = dict(msg.options)
    serial = options.pop(6, None)
    require(len(msg.options) == len(dict(msg.options)) and options.pop(14, b"<") == b"<"
            and options == {4: bytes([tag]), 12: b""}, "wrong representation identity")
    require((serial is not None) == observed, "wrong observe state")
    if observed:
        require(len(serial) <= 3, "invalid observe serial")
        return int.from_bytes(serial, "big")


def lifecycle(row, peer, mode):
    server(row["ready"], peer, "udp")
    trace = row["trace"]
    require(len(trace) == 21 and row["passed"] is True and "error" not in row and
            row["selection"] == mode and row["peer"] == "independent Python wire control", "coverage")
    local = trace[0]["local"]
    remote = ["127.0.0.1", row["ready"]["port"]]
    require(local[0] == remote[0] and len(local) == 2 and type(local[1]) is int
            and 0 < local[1] <= 65535 and local != remote, "socket alias")
    clock = 0
    events = iter(trace)

    def take(direction):
        nonlocal clock
        event = next(events)
        t = event["time_ns"]
        require(type(t) is int and t > clock and (not clock or t-clock <= 4_100_000_000)
                and event["direction"] == direction and event["local"] == local
                and event["peer"] == remote, "socket, clock or direction")
        clock = t
        raw = bytes.fromhex(event["hex"])
        require(raw.hex() == event["hex"], "noncanonical bytes")
        return raw

    serials, mids, stamps = {}, set(), []
    for i in range(9):
        if i == 8:
            gap = trace[-2]["time_ns"] - clock
            require(250_000_000 <= gap <= 500_000_000, "quiet interval")
        raw = take("send")
        require(raw == request(i, mode), "wrong selector or operation")
        token = raw[4:4+(raw[0] & 15)]
        ack = wire.decode(take("receive"))
        require(ack.type == 2 and ack.mid == raw[2:4] and ack.token == token, "wrong piggyback owner")
        if i == 2 or (i == 4 and ack.code == 128):
            require(ack.code == 128 and not ack.options and not ack.body, "expected fixture refusal")
            if i == 4:
                changed = dict(code=128, behavior="retained-selection-refused")
        elif i == 4:
            opts = dict(ack.options)
            require(ack.code == 69 and ack.body == b"m"*32 and len(opts) == len(ack.options)
                    and opts.pop(14, b"<") == b"<" and opts.pop(4, b"\x03") == b"\x03"
                    and opts == {12: b"", 23: b"\x19"}, "wrong independent right read")
            changed = dict(code=69, behavior="independent-right-read", block2=25,
                           etag_hex=[v.hex() for n, v in ack.options if n == 4])
        elif i in (5, 7):
            require(ack.code == 68 and not ack.options and not ack.body, "mutation acknowledgement")
            pending = {b"left": 4, b"rght": 5} if i == 5 else {b"rght": 7}
            while pending:
                msg = wire.decode(take("receive"))
                require(msg.token in pending and msg.type == 1 and msg.mid not in mids, "wrong NON owner")
                value = representation(msg, pending.pop(msg.token))
                require(0 < (value-serials[msg.token]) % (1 << 24) < 1 << 23, "stale serial")
                serials[msg.token] = value
                stamps.append(clock)
                mids.add(msg.mid)
        else:
            serials[token] = representation(ack, {0: 2, 1: 3, 3: 2, 6: 4, 8: 6}[i], i != 6)
    require(row["changed_selection"] == changed and not list(events), "outcome or trailing packet")
    return [b-a for a, b in zip(stamps, stamps[1:])]


def verify(section, common):
    output = []
    for name, commit in (("base", "293fbcd1416cbaff4a0a24fe3d172a9570212f10"),
                         ("fixed", "09e83572a908938a4053e76baca90761962c8c9f")):
        trial = section[name]
        prep = trial["prepared"]
        require(prep["core"]["commit"] == commit and trial["runner"] == prep["suite"]["commit"]
                == "24e0c979f7ec112c90eb51ac3b4dc4a89164f181" and trial["sources"] == sources()
                and prep["suite"] == section["base"]["prepared"]["suite"]
                and prep["selected_lock_sha256"] == common["prepared"]["selected_lock_sha256"]
                and trial["binary_hashes"]["libcoap"] == common["build"]["binary_hashes"]["libcoap"],
                "wrong fixture or build")
        require(trial["artifacts"] == section["base"]["artifacts"]
                and [a["name"] for a in trial["artifacts"]] == ["coaptic", "peer-coaptic"]
                and all(a["fresh"] is False for a in trial["artifacts"]), "missing rebuild")
        require(set(trial["rows"]) == {f"{p}-{m}" for p in SERVERS for m in MODES}, "wrong cases")
        for peer in SERVERS:
            for mode in MODES:
                row = trial["rows"][f"{peer}-{mode}"]
                gaps = lifecycle(row, peer, mode)
                output.append((name, peer, mode, row["changed_selection"]["code"], *gaps))
    require(section["base"]["binary_hashes"]["coaptic"] != section["fixed"]["binary_hashes"]["coaptic"],
            "same candidate binary")
    return output


if __name__ == "__main__":
    data = json.loads(Path(sys.argv[1]).read_bytes())
    case = data["selected_observe"]
    verify(case, data["process_campaign"])
    row = case["fixed"]["rows"]["coaptic-fetch"]
    for change in (
        lambda t: t.pop(),
        lambda t: t[5].update(direction="send"),
        lambda t: t[9].update(local=t[9]["peer"]),
        lambda t: t[14].update(hex=t[0]["hex"]),
        lambda t: t[15].update(hex=t[7]["hex"]),
        lambda t: t[18].update(hex=t[12]["hex"]),
        lambda t: t[19].update(time_ns=t[18]["time_ns"] + 1),
        lambda t: t[20].update(hex=t[20]["hex"][:-2]+"00"),
    ):
        copy = deepcopy(row)
        change(copy["trace"])
        try:
            lifecycle(copy, "coaptic", "fetch")
        except (ValueError, wire.Mismatch):
            continue
        raise AssertionError("accepted altered selection")
    print("Eight Observe lifecycles replayed, eight alterations rejected.")
