"""Offline CoAP#4 retransmission and restart checks for the coap-rs 0.28.1 client."""
from hashlib import sha256

import current_app
import existing
from plug_observe_view import packets
from replay import require
import rust_results
import wire


PROFILE = current_app.CURRENT_APP
GROUP = "td_coap_obs"
CONTROLS = {"06": "observe_client_restart_resets_on_same_endpoint_and_recovers",
            "11": "observe_con_and_ack_loss_preserve_nstart_and_recover"}
FAILURES = {"06": "OBS_06 restarted client acknowledged unknown CON instead of resetting it",
            "11": "OBS_11 duplicate application delivery on ACK-loss retry (2 deliveries for one notification)"}
LIMITS = ("Coaptic server tap, ephemeral IPv4 loopback. Under RFC 7641 §3.5, a restarted client "
          "that no longer recognizes the token on a CON notification MUST NOT acknowledge it and "
          "SHOULD send a Reset. OBS_06 requires the matching empty Reset and a fresh subscription "
          "for a fixture PASS. See also RFC 7641 §§3.2, 3.4, 3.6 and RFC 7252 §§4.2, 4.4, 4.5. "
          "The PCAP shows packets. It cannot prove client state, "
          "injected losses or SDK callbacks. The retry delivery count comes from the "
          "owning Rust test's stdout. Dedicated controls are separate executions.")


def inspect(raw, case, start_us, end_us):
    """Read exactly one server tap in capture order, preserving retransmissions."""
    frames = packets(raw, start_us, end_us)
    require(case in CONTROLS and len(frames) in ((8, 14) if case == "06" else (17,)),
            "unexpected Observe capture length")
    require(all(left[0] <= right[0] for left, right in zip(frames, frames[1:])), "reordered capture")
    _, client, server, _ = frames[0]
    # The same datagrams with altered capture timestamps are still one trial.
    exchange = sha256()
    for _, src, dst, data in frames:
        exchange.update(src.to_bytes(2, "big")+dst.to_bytes(2, "big")+len(data).to_bytes(2, "big")+data)
    fingerprint = exchange.hexdigest()
    mids = set()

    def at(index, source):
        _, src, dst, data = frames[index]
        require(src == source and dst == (server if source == client else client), "wrong UDP endpoint")
        return wire.decode(data)

    def registration(index, token):
        req, reply = at(index, client), at(index+1, server)
        require((req.type, req.code, req.token, req.body) == (wire.CON, 1, token, b"")
                and req.options == [(6, b""), (11, b"obs")], "registration GET")
        require((reply.type, reply.code, reply.mid, reply.token, reply.body)
                == (wire.ACK, 69, req.mid, token, b"obs-0")
                and reply.options == [(6, b""), (12, b""), (14, b"\x05")], "registration response")
        return req.mid

    def notification(index, token, previous, body):
        msg = at(index, server)
        require(msg.type == wire.CON and msg.code == 69 and msg.token == token and msg.body == body
                and msg.mid not in mids and len(msg.options) == 2 and msg.options[1] == (12, b""),
                "notification content, token or MID")
        number, value = msg.options[0]
        seq = int.from_bytes(value, "big")
        require(number == 6 and len(value) <= 3 and not value.startswith(b"\0")
                and 0 < (seq-previous) % (1 << 24) < (1 << 23), "Observe progression")
        mids.add(msg.mid)
        return msg.mid, seq

    def empty(index, mid, kind=wire.ACK):
        at(index, client)
        require(frames[index][3] == wire.header(kind, 0, mid), "missing or mismatched ACK/RST")

    def pair(index, token, seq):
        for offset, body in ((0, b"obs-1"), (2, b"obs-0")):
            mid, seq = notification(index+offset, token, seq, body)
            empty(index+offset+1, mid)
        return seq

    token = client.to_bytes(8, "big")
    request_mid = registration(0, token)
    seq = pair(2, token, 0)
    mid, seq = notification(6, token, seq, b"obs-1")
    if case == "06":
        if len(frames) == 8:
            empty(7, mid)
            return dict(exchange_sha256=fingerprint, wire="FAIL", packets=8, restart="ACK")
        empty(7, mid, wire.RST)
        # Three one-second fixture quiet intervals precede a fresh registration.
        require(frames[8][0]-frames[7][0] >= 2_950_000, "short restart quiet period")
        fresh = (1).to_bytes(8, "big")
        require(fresh != token and registration(8, fresh) != request_mid, "registration reused")
        pair(10, fresh, 0)
        return dict(exchange_sha256=fingerprint, wire="PASS", packets=14, restart="RST")

    # This fixture keeps the 2 s ACK_TIMEOUT. Allow 100 ms for capture-clock skew.
    for original, retry in ((6, 7), (9, 11)):
        require(frames[original][1:] == frames[retry][1:] and frames[retry][0]-frames[original][0] >= 1_900_000,
                "missing or changed CON retry")
    empty(8, mid)
    mid, seq = notification(9, token, seq, b"obs-0")
    empty(10, mid)
    empty(12, mid)
    pair(13, token, seq)
    return dict(exchange_sha256=fingerprint, wire="PASS", packets=17, retry_mid=int.from_bytes(mid, "big"), sequence=seq)


def verify(out, app_job, start_us, end_us):
    """Cross-check a verified current App receipt. Keep any unattributed Rust failure visible."""
    require(app_job["profile"] in (PROFILE, current_app.PREVIOUS_APP) and 0 < start_us < end_us, "wrong campaign or interval")
    log = (out/"app.log").read_bytes()
    require(sha256(log).hexdigest() == app_job["log_sha256"], "changed App log")
    text = log.decode("utf8").replace("\r\n", "\n")
    callbacks = {GROUP: [], CONTROLS["11"]: []}

    def collect(owner, line):
        if line.lstrip().startswith("obs11_callback"):
            require(owner in callbacks, "unowned callback diagnostic")
            callbacks[owner].append(line)

    rust_results.parse(text, on_output=collect)
    typed = existing.read_app(text)
    require(all(typed[k] == app_job[k] for k in typed), "different App receipt")
    rows, seen = [], set()
    for case, control in CONTROLS.items():
        td = "TD_COAP_OBS_"+case
        matches = [r for r in typed["pairs"] if r[:3] == ["OBS", td, existing.PAIRS[0]]]
        require(len(matches) == 1 and matches[0][3] in ("PASS", "FAIL"), "missing mixed trial")
        for arm, owner, suffix in (("group", GROUP, ""), ("control", control, "-control")):
            require(owner in typed["passed"] + typed["failed"], "missing Observe owner")
            reported, reason = matches[0][3:] if arm == "group" else (
                ("PASS", "") if owner in typed["passed"] else ("FAIL", "control test failed"))
            name = f"captures/obs-{case}-coap-rs{suffix}.pcap"
            row = dict(case=td, arm=arm, owner=owner, path=name, reported=reported, reason=reason,
                       status="PARTIAL", wire="NOT TESTED", sha256=None)
            rows.append(row)
            try:
                with (out/name).open("rb") as handle:
                    raw = handle.read(4097)
                require(len(raw) <= 4096, "PCAP byte limit")
                row["sha256"] = sha256(raw).hexdigest()
                require(row["sha256"] not in seen, "reused capture")
                seen.add(row["sha256"])
                # PCAP uses wall time. Allow coarse Windows job boundaries.
                result = inspect(raw, case, start_us-20_000, end_us+20_000)
                require(result["exchange_sha256"] not in seen, "reused datagrams")
                seen.add(result["exchange_sha256"])
                row.update(result)
                status = result["wire"]
                if case == "11":
                    prefix = (f"obs11_callback client=coap-rs mid={result['retry_mid']} "
                              f"sequence={result['sequence']} deliveries=")
                    require(callbacks[owner] in ([prefix+"1"], [prefix+"2"]), "callback owner, MID or sequence")
                    result["deliveries"] = int(callbacks[owner][0][-1])
                    status = "FAIL" if result["deliveries"] == 2 else "PASS"
                if arm == "group":
                    require((reported, reason) == (status, FAILURES[case] if status == "FAIL" else ""),
                            "group verdict disagrees with evidence")
                else:
                    require(reported == "PASS", "unconfirmed dedicated control")
                row.update(result, status=status)
            except (ValueError, wire.Mismatch, OSError) as error:
                if reported != "FAIL":
                    raise ValueError(f"{name}: {error}") from error
                row["limitation"] = str(error)
    return dict(profile=app_job["profile"], rows=rows, limits=LIMITS)


STOCK_OWNER = "confirmable_observe_notifications_reach_each_client_backend"
STOCK_FAULT = "OBS_01 stock server returned NON on CON registration and omitted Content-Format"


def stock_observer(raw, start_us, end_us, *, readback=False):
    """Client tap only. A two-packet prefix can demonstrate a fault, never success."""
    frames = packets(raw, start_us, end_us)
    lengths = (12,) if readback else (2, 6)
    require(len(frames) in lengths and all(a[0] <= b[0] for a, b in zip(frames, frames[1:])),
            "incomplete or reordered stock observer run")
    _, client, server, request = frames[0]
    req = wire.decode(request)
    require(client != server and req.token and req.type == wire.CON and req.code == 1
            and req.options == [(6, b""), (11, b"obs")] and not req.body, "stock registration")
    fault = wire.decode(frames[1][3]).type == wire.NON
    require(fault or len(frames) == lengths[-1], "missing stock notifications")
    mids = set()
    values = [(1, 0, b"obs-0"), (2, 1, b"obs-1"), (4, 2, b"obs-0")]
    if readback:
        get, answer = [wire.decode(frames[i][3]) for i in (6, 7)]
        require(frames[6][1:3] == (client, server) and get.type == wire.CON and get.code == 1
                and get.token and get.token != req.token and get.mid != req.mid and not get.body
                and get.options == [(11, b"obs")], "wrong same-owner GET")
        require(frames[7][1:3] == (server, client) and answer.type == wire.ACK and answer.code == 69
                and answer.mid == get.mid and answer.token == get.token and answer.body == b"obs-0"
                and answer.options == [(12, b"")], "wrong latest observation readback")
        values.extend([(8, 3, b"obs-1"), (10, 4, b"obs-0")])
    for index, seq, body in values:
        if index >= len(frames):
            break
        reply = wire.decode(frames[index][3])
        kind = (wire.NON if fault else wire.ACK) if index == 1 else wire.CON
        require(frames[index][1:3] == (server, client)
                and (reply.type, reply.code, reply.token, reply.body) == (kind, 69, req.token, body),
                "stock response source, token or representation")
        h = 0xcbf29ce484222325
        for byte in body:
            h = ((h ^ byte)*0x100000001b3) % (1 << 64)
        options = [(4, h.to_bytes(8, "big")[:4]), (6, bytes([seq]) if seq else b"")]
        if not fault:
            options.append((12, b""))
        require(reply.options == options+[(28, b"\x05")], "stock Observe options")
        if index == 1:
            require(reply.mid == req.mid, "wrong registration MID")
        else:
            # Exact signature of the known 0.28.1 failure, not a rule for healthy servers.
            if fault:
                require(int.from_bytes(reply.mid, "big") == seq, "different stock notification MID")
            require(reply.mid not in mids and frames[index+1][1:] ==
                    (client, server, wire.header(wire.ACK, 0, reply.mid)), "stock notification ACK")
            mids.add(reply.mid)
    exchange = sha256(b"".join(src.to_bytes(2, "big")+dst.to_bytes(2, "big")+
                                len(data).to_bytes(2, "big")+data for _, src, dst, data in frames))
    return dict(packets=len(frames), wire="FAIL" if fault else "PASS", exchange_sha256=exchange.hexdigest())


def verify_reverse(out, app_job, start_us, end_us, *, number="01"):
    require(number == "01" or (number == "10" and app_job["profile"] == PROFILE), "unsupported stock case")
    case = "TD_COAP_OBS_"+number
    control = STOCK_OWNER if number == "01" else "same_owner_get_preserves_observation_and_explicit_cancel_stops_it"
    matches = [r for r in app_job["pairs"] if r[:3] == ["OBS", case, existing.PAIRS[1]]]
    require(len(matches) == 1 and matches[0][3] in ("PASS", "FAIL"), "missing reverse Observe trial")
    seen = set()
    rows = []
    for arm, owner, suffix in (("group", GROUP, ""), ("control", control, "-control")):
        require(owner in app_job["passed"] + app_job["failed"], "missing reverse trial owner")
        reported, reason = matches[0][3:] if arm == "group" else (
            ("PASS", "") if owner in app_job["passed"] else ("FAIL", "control test failed"))
        name = f"captures/obs-{number}-coap-rs-server{suffix}.pcap"
        row = dict(case=case, arm=arm, owner=owner, path=name, reported=reported, reason=reason,
                   status="PARTIAL", wire="NOT TESTED", sha256=None)
        rows.append(row)
        try:
            with (out/name).open("rb") as stream:
                raw = stream.read(4097)
            row["sha256"] = sha256(raw).hexdigest()
            result = stock_observer(raw, start_us-20_000, end_us+20_000, readback=number == "10")
            require(result["exchange_sha256"] not in seen, "reused reverse exchange")
            seen.add(result["exchange_sha256"])
            row.update(result)
            if arm == "group":
                expected = STOCK_FAULT.replace("OBS_01", "OBS_"+number) if result["wire"] == "FAIL" else ""
                require((reported, reason) == (result["wire"], expected), "inconsistent stock response")
            else:
                require(reported == "PASS", "unconfirmed stock control")
            row["status"] = result["wire"]
        except (ValueError, wire.Mismatch, OSError) as error:
            if reported != "FAIL":
                raise ValueError(f"{name}: {error}") from error
            row["limitation"] = str(error)
    return rows
