"""Synthetic server taps only. No sockets, library calls or live retries."""
from hashlib import sha256
from pathlib import Path
import struct
import tempfile
import unittest

import current_obs_trace as trace
import existing
import wire


START = 1_000_000
END = 9_000_000


def frames(case, reset=False, client=30001):
    server = 50000
    token = client.to_bytes(8, "big")
    records = []

    def packet(data, *, sent=False, delay=10_000):
        tick = (records[-1][0] if records else START) + delay
        src, dst = (server, client) if sent else (client, server)
        records.append([tick, src, dst, data])

    def register(mid):
        packet(b"\x48\x01"+mid+token+b"\x60\x53obs")
        packet(b"\x68\x45"+mid+token+b"\x60\x60\x21\x05\xffobs-0", sent=True)

    def update(mid, serial, *, retry=None, reply=b"\x60"):
        key = mid.to_bytes(2, "big")
        data = b"\x48\x45"+key+token+bytes([0x61, serial, 0x60, 0xff])+f"obs-{serial % 2}".encode()
        packet(data, sent=True)
        if retry == "ack":
            packet(b"\x60\0"+key)
        if retry:
            packet(data, sent=True, delay=2_000_000)
        packet(reply+b"\0"+key)

    register(b"\x00\x01")
    update(11, 1)
    update(12, 2)
    if case == "06":
        update(13, 3, reply=b"\x70" if reset else b"\x60")
        if reset:
            token = (1).to_bytes(8, "big")
            register(b"\x00\x02")
            update(14, 1)
            update(15, 2)
            for packet in records[8:]:
                packet[0] += 3_000_000
    else:
        update(13, 3, retry="con")
        update(14, 4, retry="ack")
        update(15, 5)
        update(16, 6)
    return records


def pcap(records):
    raw = bytes.fromhex("d4c3b2a1020004000000000000000000ffff000065000000")
    for stamp, src, dst, data in records:
        size = 28 + len(data)
        ip = bytearray(struct.pack("!BBHHHBBH", 0x45, 0, size, 0, 0, 64, 17, 0)+b"\x7f\0\0\1"*2)
        checksum = sum(struct.unpack("!10H", ip))
        struct.pack_into("!H", ip, 10, 65535-checksum%65535)
        raw += struct.pack("<IIII", *divmod(stamp, 1_000_000), size, size)
        raw += ip + struct.pack("!HHHH", src, dst, size-20, 0) + data
    return raw


def example(root, failed=False, deliveries=None):
    folder = root/"captures"
    folder.mkdir()
    for i, case in enumerate(("06", "11")):
        for j, suffix in enumerate(("", "-control")):
            packets = frames(case, reset=not failed, client=30001+i*2+j)
            (folder/f"obs-{case}-coap-rs{suffix}.pcap").write_bytes(pcap(packets))
    status = "FAILED" if failed else "ok"
    count = deliveries if deliveries is not None else (2 if failed else 1)
    callback = f"obs11_callback client=coap-rs mid=14 sequence=4 deliveries={count}"
    log = ["running 3 tests", f"test td_coap_obs ... {status}"]
    log.extend(f"test {owner} ... ok" for owner in trace.CONTROLS.values())
    log += ["successes:", f"---- {trace.CONTROLS['11']} stdout ----", callback]
    if failed:
        log.append("failures:")
    log.extend(["---- td_coap_obs stdout ----", callback])
    for case in ("06", "11"):
        detail = "  "+trace.FAILURES[case] if failed else ""
        head = "FAIL" if failed else "PASS"
        log.append(f"{head}  OBS TD_COAP_OBS_{case} {existing.PAIRS[0]}{detail}")
    log.append(f"test result: {status}. {3-int(failed)} passed; {int(failed)} failed; 0 ignored; "
               "0 measured; 0 filtered out; finished in 0.03s")
    text = "\n".join(log)
    (root/"app.log").write_bytes(text.encode())
    return dict(existing.read_app(text), profile=trace.PROFILE, log_sha256=sha256(text.encode()).hexdigest())


class ObserveTrace(unittest.TestCase):
    def test_outcomes_are_separate_from_wire(self):
        for failed in (True, False):
            with self.subTest(failed=failed), tempfile.TemporaryDirectory() as folder:
                root = Path(folder)
                result = trace.verify(root, example(root, failed), START, END)
                rows = result["rows"]
                self.assertEqual([r["status"] for r in rows], ["FAIL" if failed else "PASS"]*4)
                self.assertEqual(rows[2]["wire"], "PASS")
                self.assertEqual(rows[2]["deliveries"], 2 if failed else 1)
                self.assertEqual(rows[0]["restart"], "ACK" if failed else "RST")
                self.assertEqual(rows[1]["reported"], "PASS")

    def test_stock_server_registration_and_control(self):
        # Fixed literals are independent of the live SDK and Python decoder.
        client, server = 30000, 50000
        records = [
            [START, client, server, bytes.fromhex("41010009aa60536f6273")],
            [START+1, server, client, bytes.fromhex("51450009aa44f40f70f620d10905ff6f62732d30")],
            [START+2, server, client, bytes.fromhex("41450001aa44f40f71f62101d10905ff6f62732d31")],
            [START+3, client, server, bytes.fromhex("60000001")],
            [START+4, server, client, bytes.fromhex("41450002aa44f40f70f62102d10905ff6f62732d30")],
            [START+5, client, server, bytes.fromhex("60000002")],
        ]
        owner = records + [
            [START+6, client, server, bytes.fromhex("4101000abbb36f6273")],
            [START+7, server, client, bytes.fromhex("6145000abbc0ff6f62732d30")],
            [START+8, server, client, bytes.fromhex("41450003aa44f40f71f62103d10905ff6f62732d31")],
            [START+9, client, server, bytes.fromhex("60000003")],
            [START+10, server, client, bytes.fromhex("41450004aa44f40f70f62104d10905ff6f62732d30")],
            [START+11, client, server, bytes.fromhex("60000004")],
        ]

        def check(rows):
            return trace.stock_observer(pcap(rows), START, END, readback=True)

        self.assertEqual(check(owner)["wire"], "FAIL")
        for size in (2, 6, 8, 10, 11, 13):
            with self.assertRaises(ValueError):
                check((owner+owner)[:size])
        for index in range(12):
            bad = [row.copy() for row in owner]
            data = bad[index][-1]
            bad[index][-1] = data[:-1]+bytes([data[-1]^1])
            with self.assertRaises((ValueError, wire.Mismatch)):
                check(bad)
        # A matching ACK alone must not substantiate a specific stock failure.
        changed = [row.copy() for row in owner]
        for i in (2, 3):
            data = changed[i][-1]
            changed[i][-1] = data[:2]+changed[1][-1][2:4]+data[4:]
        with self.assertRaisesRegex(ValueError, "different stock notification MID"):
            check(changed)
        for index in (1, 2, 4, 8, 10):
            data = changed[index][-1].replace(bytes.fromhex("d10905"), bytes.fromhex("60d10305"))
            changed[index][-1] = bytes([0x61])+data[1:] if index == 1 else data
        self.assertEqual(check(changed)["wire"], "PASS")
        for bad_token in (True, False):
            bad = [row.copy() for row in owner]
            for i in (6, 7):
                if bad_token:
                    bad[i][-1] = bad[i][-1].replace(bytes([187]), bytes([170]))
                else:
                    bad[i][1 if i == 6 else 2] += 1
            with self.assertRaises(ValueError):
                check(bad)
        for n in (2, 6):
            self.assertEqual(trace.stock_observer(pcap(records[:n]), START, END)["wire"], "FAIL")
        for index in range(6):
            bad = [row.copy() for row in records]
            data = bad[index][-1]
            bad[index][-1] = data[:-1]+bytes([data[-1]^1])
            with self.assertRaises((ValueError, wire.Mismatch)):
                trace.stock_observer(pcap(bad), START, END)
        for index in (1, 2, 4):
            data = records[index][-1].replace(b"\xd1\x09\x05", b"\x60\xd1\x03\x05")
            records[index][-1] = b"\x61"+data[1:] if index == 1 else data
        self.assertEqual(trace.stock_observer(pcap(records), START, END)["wire"], "PASS")
        with self.assertRaises(ValueError):
            trace.stock_observer(pcap(records[:2]), START, END)

    def test_host_option_cannot_reintroduce_a_port(self):
        records = frames("06")
        data = records[0][3]
        records[0][3] = data[:12]+b"\x3d\x02127.0.0.1:50000\x30\x53obs"
        with self.assertRaisesRegex(ValueError, "registration"):
            trace.inspect(pcap(records), "06", START, END)

    def test_restart_and_recovery(self):
        records = frames("06", reset=True)
        with self.assertRaises((ValueError, wire.Mismatch)):
            trace.inspect(pcap(records[:8]), "06", START, END)
        for idx, field, wrong in ((7, 3, b"\x60\x00\x00\x0d"), (8, 1, 39999),
                                  (8, 0, records[7][0]+200), (8, 3, records[0][3]),
                                  (11, 3, records[5][3]), (13, 0, END+1)):
            edited = frames("06", reset=True)
            edited[idx][field] = wrong
            with self.subTest(index=idx, field=field), self.assertRaises((ValueError, wire.Mismatch)):
                trace.inspect(pcap(edited), "06", START, END)

    def test_malformed_replays_are_not_fault_attribution(self):
        records = frames("06")
        for index in (6, 7):
            packet = records[index][3]
            records[index][3] = packet[:2]+records[0][3][2:4]+packet[4:]
        # Opposite senders may legitimately choose the same MID.
        self.assertEqual(trace.inspect(pcap(records), "06", START, END)["restart"], "ACK")
        for index in (6, 7):
            packet = records[index][3]
            records[index][3] = packet[:2]+records[2][3][2:4]+packet[4:]
        with self.assertRaisesRegex(ValueError, "MID"):
            trace.inspect(pcap(records), "06", START, END)
        for index in (7, 11):
            records = frames("11")
            records[index][0] = records[index-1][0]+1
            with self.assertRaisesRegex(ValueError, "retry"):
                trace.inspect(pcap(records), "11", START, END)

    def test_disagreement_between_executions_remains_visible(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            job = example(root)
            path = root/"app.log"
            raw = path.read_bytes().replace(b"deliveries=1", b"deliveries=2", 1)
            path.write_bytes(raw)
            job["log_sha256"] = sha256(raw).hexdigest()
            rows = trace.verify(root, job, START, END)["rows"]
            self.assertEqual([r["status"] for r in rows[2:]], ["PASS", "FAIL"])

    def test_every_loss_datagram_is_required(self):
        for index in range(17):
            records = frames("11")
            changed = bytearray(records[index][3])
            changed[-1] ^= 1
            records[index][3] = bytes(changed)
            with self.subTest(index=index), self.assertRaises((ValueError, wire.Mismatch)):
                trace.inspect(pcap(records), "11", START, END)

    def test_callback_must_belong_to_this_retry_and_owner(self):
        for before, after in (("mid=14", "mid=13"), ("sequence=4", "sequence=3"),
                              ("deliveries=1", "deliveries=2"), ("obs11_callback", "unknown"),
                              ("client=coap-rs", "client=coaptic")):
            with self.subTest(field=before), tempfile.TemporaryDirectory() as folder:
                root = Path(folder)
                job = example(root)
                path = root/"app.log"
                # The last diagnostic belongs to the grouped trial. The first
                # belongs to a separate control that can legitimately disagree.
                raw = after.encode().join(path.read_bytes().rsplit(before.encode(), 1))
                path.write_bytes(raw)
                job["log_sha256"] = sha256(raw).hexdigest()
                with self.assertRaises(ValueError):
                    trace.verify(root, job, START, END)

    def test_capture_reuse_and_failures_without_attribution(self):
        for failed in (True, False):
            with tempfile.TemporaryDirectory() as folder:
                root = Path(folder)
                job = example(root, failed)
                path = root/"captures/obs-06-coap-rs.pcap"
                path.write_bytes(path.read_bytes()[:-1])
                if failed:
                    row = trace.verify(root, job, START, END)["rows"][0]
                    self.assertEqual((row["reported"], row["status"]), ("FAIL", "PARTIAL"))
                    self.assertIn("limitation", row)
                else:
                    with self.assertRaises(ValueError):
                        trace.verify(root, job, START, END)
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            job = example(root)
            path = root/"captures/obs-11-coap-rs-control.pcap"
            path.write_bytes((root/"captures/obs-11-coap-rs.pcap").read_bytes())
            with self.assertRaisesRegex(ValueError, "reused"):
                trace.verify(root, job, START, END)
            records = frames("11", client=30003)
            for frame in records:
                frame[0] += 10
            path.write_bytes(pcap(records))
            with self.assertRaisesRegex(ValueError, "reused datagrams"):
                trace.verify(root, job, START, END)


if __name__ == "__main__":
    unittest.main()
