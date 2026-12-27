"""Independently replay OBS_13/14 from a pinned observe-notifications archive."""
import argparse
from hashlib import sha256
import io
import json
from pathlib import Path
import re
import struct
import zipfile
import zlib

import wire


CLIENTS = ("coap-rs", "coaptic")
CASES = (13, 14)
ROOT = "observe-captures/"
LIMIT = 8 * 1024 * 1024
PCAP = struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101)


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(raw):
    return sha256(raw).hexdigest()


def document(raw):
    def unique(pairs):
        result = dict(pairs)
        require(len(pairs) == len(result), "duplicate field")
        return result

    obj = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    require(type(obj) is dict, "expected object")
    return obj


def packets(raw):
    """Read the harness's synthetic IPv4/UDP framing in file order."""
    require(raw.startswith(PCAP), "capture header")
    pos = len(PCAP)
    while pos < len(raw):
        require(pos + 16 <= len(raw), "record header")
        _, us, size, actual = struct.unpack_from("<IIII", raw, pos)
        pos += 16
        frame = raw[pos:pos + size]
        pos += size
        require(us < 1000000 and 32 <= size == actual == len(frame) <= 1500, "record size")
        require(frame[:2] == b"\x45\0" and frame[4:10] == b"\0\0\0\0\x40\x11"
                and sum(struct.unpack_from("!10H", frame)) % 65535 == 0
                and int.from_bytes(frame[2:4], "big") == size
                and frame[24:28] == struct.pack("!HH", size - 20, 0), "fixture framing")
        src = frame[12:16] + frame[20:22]
        dst = frame[16:20] + frame[22:24]
        require(src != dst and min(src[-2:], dst[-2:]) != b"\0\0", "missing peer identity")
        yield src, dst, frame[28:]


class TraceMismatch(ValueError):
    """A packet position and a fixture rule, without the captured values."""


def replay(raw, case):
    """Require the exact fixture history. Never deduplicate extra exchanges."""
    require(case in CASES, "unexpected case")
    position = 0

    def numbered():
        nonlocal position
        source = packets(raw)
        while True:
            position += 1
            item = next(source, None)
            if item is None:
                return
            yield item

    try:
        return check_history(numbered(), case)
    except wire.Mismatch as exc:
        raise TraceMismatch(f"packet {position}, invalid CoAP message") from exc
    except ValueError as exc:
        raise TraceMismatch(f"packet {position}, {exc}") from exc


def check_history(pending, case):
    transcript = sha256()
    path = b"obs-large" if case == 13 else b"obs-pumping"
    runs = [(0, 1, 2)] if case == 13 else [(0, 1, 2), (1, 2, 1)]
    old = None
    seen = set()
    large = total = 0

    def take(kind, code, options, body=b"", *, pair=None, token=None, mid=None):
        nonlocal total
        row = next(pending, None)
        require(row is not None, "missing packet")
        src, dst, packet = row
        # Port changes and new PCAP timestamps cannot establish a separate trial.
        transcript.update(len(packet).to_bytes(2, "big"))
        transcript.update(packet)
        msg = wire.decode(packet)
        total += 1
        require(pair is None or pair == (src, dst), "direction")
        require((msg.type, msg.code) == (kind, code), "type or code")
        require(token is None or msg.token == token, "token")
        require(mid is None or msg.mid == mid, "message ID")
        if kind == wire.CON:
            key = (src, dst, msg.mid)
            require(key not in seen, "reused message ID")
            seen.add(key)
        require(msg.options == options, "options")
        require(msg.body == body, "representation bytes")
        return src, dst, msg

    for versions in runs:
        client, server, reg = take(wire.CON, 1, [(6, b""), (11, path)])
        require(reg.token and reg.token != old, "registration identity")
        old = reg.token
        for seq, version in enumerate(versions):
            size = 2000 if case == 13 else (32, 2000, 64)[version]
            etag = f"{'L' if case == 13 else 'P'}{version}".encode()
            data = bytes((i + 17 * version) % 251 for i in range(size))
            opts = [(4, etag), (6, bytes([seq]) if seq else b""), (12, b""), (14, b"\x05")]
            if size > 1024:
                opts.append((23, b"\x0e"))
            _, _, first = take(wire.CON if seq else wire.ACK, 69, opts, data[:1024],
                               pair=(server, client), token=reg.token, mid=None if seq else reg.mid)
            if seq:
                take(wire.ACK, 0, [], pair=(client, server), token=b"", mid=first.mid)
            if size > 1024:
                _, _, get = take(wire.CON, 1, [(11, path), (23, b"\x16")], pair=(client, server))
                require(get.token != reg.token, "registration token reused")
                tail = [(4, etag), (12, b""), (14, b"\x05"), (23, b"\x16")]
                take(wire.ACK, 69, tail, data[1024:], pair=(server, client),
                     token=get.token, mid=get.mid)
                large += 1
    require(next(pending, None) is None, "extra packet")
    counts = dict(unique_datagrams=total, registration_gets=len(runs), undecodable=0,
                  block2_gets_distinct_from_registration=large,
                  block2_gets_matching_registration=0, block2_gets_without_registration=0)
    return counts, transcript.digest()


def request_positions(value, case, client, counts):
    positions = [(0, 2), (0, 6), (0, 10)] if case == 13 else [(0, 4), (8, 10), (8, 16)]
    require(type(value) is dict and value.keys() == {"id", "client", "relations"}
            and value["client"] == client and value["id"] == f"TD_COAP_OBS_{case}"
            and type(value["relations"]) is list and len(value["relations"]) == len(positions)
            and all(r in ("same", "different", "unresolved") for r in value["relations"]),
            "invalid request positions")
    relations = value["relations"]
    require(counts["unique_datagrams"] == (12 if case == 13 else 18)
            or relations == ["unresolved"] * 3, "unexpected fixture length")
    return [dict(registration=i, followup=j, relation=r)
            for (i, j), r in zip(positions, relations, strict=True)]


def row(files, case, client, histories):
    stem = f"TD_COAP_OBS_{case}-{client}"
    data = files.get(ROOT + stem + "-counts.json")
    raw = files.get(ROOT + f"obs-{case}-{client}.pcap")
    rec = dict(case=case, client=client, capture_sha256=None if raw is None else digest(raw),
               counter_sha256=None if data is None else digest(data))
    if data is None:
        return dict(rec, status="MISSING_COUNTERS")
    counts = document(data)
    fields = {"unique_datagrams", "undecodable", "registration_gets",
              "block2_gets_distinct_from_registration", "block2_gets_matching_registration",
              "block2_gets_without_registration"}
    require(counts.keys() - {"request_positions"} == fields | {"run_error"} and type(counts["run_error"]) is bool
            and all(type(counts[k]) is int and 0 <= counts[k] <= 65535 for k in fields)
            and sum(counts[k] for k in fields - {"unique_datagrams"}) <= counts["unique_datagrams"],
            "invalid counters")
    if "request_positions" in counts:
        value = counts.pop("request_positions")
        rec["request_positions"] = request_positions(value, case, client, counts)
        relations = [p["relation"] for p in rec["request_positions"]]
        registrations = {p["registration"] for p in rec["request_positions"] if p["relation"] != "unresolved"}
        rec["position_conflict"] = (
            len(registrations) > counts["registration_gets"]
            or relations.count("same") > counts["block2_gets_matching_registration"]
            or relations.count("different") > counts["block2_gets_distinct_from_registration"])
    rec["counts"] = counts
    if counts["run_error"]:
        require(raw is None, "unexpected capture alongside a run error")
        return dict(rec, status="RUN_ERROR")
    if raw is None:
        return dict(rec, status="MISSING_CAPTURE")
    try:
        observed, history = replay(raw, case)
    except TraceMismatch as exc:
        return dict(rec, status="TRACE_MISMATCH", discrepancy=str(exc))
    require(history not in histories, "reused capture history")
    histories.add(history)
    if counts != dict(observed, run_error=False):
        return dict(rec, status="COUNTER_MISMATCH", from_trace=observed)
    if any(p["relation"] != "different" for p in rec.get("request_positions", [])):
        return dict(rec, status="POSITION_MISMATCH")
    return dict(rec, status="WIRE_VERIFIED")


def read_archive(archive, expected, suite, library, prefixes):
    require(0 < len(archive) <= LIMIT and digest(archive) == expected, "archive digest or size")
    with zipfile.ZipFile(io.BytesIO(archive)) as z:
        names = z.namelist()
        require(len(names) == len(set(names)) <= 256 and sum(
            info.file_size for info in z.infolist()) <= LIMIT, "archive inventory")
        require(all(x.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
                    for x in z.infolist()), "archive compression")
        # Read only the exact capture paths. Do not extract the archive.
        files = {n: z.read(n) for n in names if n == "validation-source.json" or
                 n.startswith(prefixes)}
    meta = document(files.pop("validation-source.json"))
    require(all(re.fullmatch("[0-9a-f]{40}", pin) for pin in (suite, library)) and
            meta["suite_source"] == suite and meta["source"] == meta["library_revision"] == library
            and meta["dirty"] is False and type(meta["suite_dirty"]) is bool, "source mismatch")
    return meta, files


def audit(archive, expected, suite, library):
    prefixes = (ROOT + "TD_COAP_OBS_13-", ROOT + "TD_COAP_OBS_14-", ROOT + "obs-13-", ROOT + "obs-14-")
    meta, files = read_archive(archive, expected, suite, library, prefixes)
    expected_files = {ROOT + filename for case in CASES for client in CLIENTS
                      for filename in (f"TD_COAP_OBS_{case}-{client}-counts.json",
                                       f"obs-{case}-{client}.pcap")}
    require(files.keys() <= expected_files, "unexpected case or client")
    histories = set()
    rows = [row(files, case, client, histories) for case in CASES for client in CLIENTS]
    formats = {"request_positions" in r for r in rows if "counts" in r}
    require(len(formats) <= 1, "inconsistent counter formats")
    traces = [r["capture_sha256"] for r in rows if r["capture_sha256"] is not None]
    require(len(set(traces)) == len(traces), "reused capture")
    return dict(schema="observe-block-replay/1", archive_sha256=expected, suite_source=suite,
                suite_dirty=meta["suite_dirty"], library_source=library, server="coaptic",
                rows=rows, scope="Fixture replay only. No endpoint grade.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--suite", required=True)
    parser.add_argument("--library", required=True)
    args = parser.parse_args()
    try:
        with args.archive.open("rb") as stream:
            result = audit(stream.read(LIMIT + 1), args.sha256, args.suite, args.library)
    except (OSError, EOFError, KeyError, RuntimeError, ValueError, zipfile.BadZipFile, zlib.error):
        parser.exit(2, "Invalid Observe archive or source identity.\n")
    print(json.dumps(result, sort_keys=True, indent=2))
    return 0 if all(r["status"] == "WIRE_VERIFIED" for r in result["rows"]) else 1


if __name__ == "__main__":
    raise SystemExit(main())
