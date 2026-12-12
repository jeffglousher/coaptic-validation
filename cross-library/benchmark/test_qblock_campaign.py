"""Synthetic wire controls independent of either native adapter or retained binaries."""
import unittest

import qblock_campaign as q


PAIR = "coaptic->libcoap"
BODY = bytes(i % 251 for i in range(2000))
PORT = 12000


def operation(code, body, packets):
    client, front, back, server = (["127.0.0.1", PORT + i] for i in (1, 2, 3, 0))
    result = dict(event="response", schema="coaptic-peer/2", exit_code=0, code=code, payload_hex=body.hex(),
                  elapsed_ns=1000, elapsed_us=1, host_total_ns=3000, host_total_us=3,
                  clock=dict(name="std::time::Duration", resolution_ns=None))
    trace = []
    for timestamp, (direction, raw) in enumerate(packets, 1):
        source, destination, relay = ((client, server, back) if direction == "request"
                                      else (server, client, front))
        trace.append(dict(direction=direction, time_ns=timestamp, action="forward", hex=raw,
                          forwarded_hex=raw, source=source, destination=destination, relay=relay))
    return dict(front=front, back=back, result=result, trace=trace)


def row():
    ready = dict(schema="coaptic-peer/2", event="ready", peer="libcoap", stack="libcoap 4.3.5b",
                 port=PORT, transport="udp", libcoap_patch_sha256="none")
    return dict(server=ready, alive=True)


def upload():
    fixture = row()
    for name, count, offset in (("before", b"0:0", 0), ("after", b"1:1", 6)):
        fixture[name] = operation(69, count, [
            ("request", "4101000a01b675706c6f6164"),
            ("response", "6145000a01ff" + count.hex()),
        ])
        for packet in fixture[name]["trace"]:
            packet["time_ns"] += offset
    fixture["upload"] = operation(65, b"", [
        ("request", "4102000101b675706c6f6164112a710ed21c07d0d1db41ff" + BODY[:1024].hex()),
        ("response", "60000001"),
        ("request", "4102000202b675706c6f6164112a7116d21c07d0d1db41ff" + BODY[1024:].hex()),
        ("response", "6141000202"),
    ])
    for packet in fixture["upload"]["trace"]:
        packet["time_ns"] += 2
    return fixture


def download():
    return dict(**row(), large=operation(69, BODY, [
        ("request", "4101000101b56c61726765d1070e"),
        ("response", "614500010141aad20b07d0310eff" + BODY[:1024].hex()),
        ("response", "414500020141aad20b07d03116ff" + BODY[1024:].hex()),
        ("request", "60000002"),
    ]))


def edit(data, index, old, new):
    packet = data["trace"][index]
    assert old in packet["hex"]
    packet["hex"] = packet["forwarded_hex"] = packet["hex"].replace(old, new, 1)


class QBlockTests(unittest.TestCase):
    def test_valid_native_layouts(self):
        self.assertEqual(q.grade(upload(), PAIR, "upload"), 8)
        self.assertEqual(q.grade(download(), PAIR, "large"), 4)
        separate = dict(**row(), large=operation(69, BODY, [
            ("request", "4101000101b56c61726765d1070e"),
            ("response", "60000001"),
            ("response", "514500020141aad20b07d0310eff" + BODY[:1024].hex()),
            ("response", "514500030141aad20b07d03116ff" + BODY[1024:].hex()),
        ]))
        self.assertEqual(q.grade(separate, PAIR, "large"), 4)

    def test_upload_mutations(self):
        for name, index, old, new in (
            ("upload", 0, "710ed21c", "d1030ed214"),  # classic Block1
            ("upload", 0, "710e", "7106"),            # premature final
            ("upload", 1, "60000001", "60000002"),
            ("upload", 2, "7116", "710e"),            # duplicate first block
            ("upload", 2, "07d0", "07d1"),            # wrong Size1
            ("upload", 2, "db41ff", "db42ff"),        # drifted Request-Tag
            ("upload", 2, "d1db41ff", "ff"),
            ("upload", 2, "ff1415", "ff1414"),        # same length, corrupt body
            ("upload", 3, "6141000202", "6141000201"),
            ("before", 1, "303a30", "313a31"),
            ("after", 1, "313a31", "313a32"),
        ):
            with self.subTest(name=name, old=old):
                fixture = upload()
                edit(fixture[name], index, old, new)
                with self.assertRaises(ValueError):
                    q.grade(fixture, PAIR, "upload")

    def test_download_mutations(self):
        for index, old, new in (
            (0, "d1070e", "c106"),                    # classic Block2
            (0, "d1070e", ""),                        # no Q request
            (1, "d20b07d0310e", "d1060e5207d0"),      # classic response
            (1, "310e", "3106"),                      # premature final
            (1, "310e", "310e010e"),                  # duplicate Q-Block2
            (1, "ff0001", "ff0100"),                  # wire differs from client
            (2, "4145000201", "4145000202"),          # token drift
            (2, "41aa", "41ab"),                      # ETag drift
            (2, "07d0", "07cf"),                      # inconsistent Size2
            (2, "3116", "311e"),                      # M on final block
            (3, "60000002", "60000003"),
        ):
            with self.subTest(index=index, old=old):
                fixture = download()
                edit(fixture["large"], index, old, new)
                with self.assertRaises(ValueError):
                    q.grade(fixture, PAIR, "large")

    def test_incomplete_trace_and_false_receipts(self):
        for change in (
            lambda s: s["trace"].pop(),
            lambda s: s["trace"].pop(2),
            lambda s: s["trace"][1].update(time_ns=1),
            lambda s: s["trace"][2].update(source=["127.0.0.1", PORT + 3]),
            lambda s: s["trace"][0].update(forwarded_hex="40"),
            lambda s: s["trace"][0].update(action="drop"),
            lambda s: s["result"].update(payload_hex="00"),
            lambda s: s["result"].update(exit_code=False),
        ):
            with self.subTest(change=change):
                fixture = download()
                change(fixture["large"])
                with self.assertRaises(ValueError):
                    q.grade(fixture, PAIR, "large")

    def test_no_role_or_probe_substitution(self):
        other = download()
        other["server"] = dict(schema="coaptic-peer/2", peer="coaptic", stack="coaptic UDP",
                               event="ready", port=PORT, transport="udp")
        other["large"]["result"]["clock"]["name"] = "QueryPerformanceCounter"
        with self.assertRaises(ValueError):
            q.grade(other, "libcoap->coaptic", "large")
        with self.assertRaises(ValueError):
            q.grade(other, PAIR, "large")
        with self.assertRaises(ValueError):
            q.outcomes({PAIR: {"large": download(), "upload": upload()}})
        with self.assertRaises(ValueError):
            q.grade(download(), PAIR, "large", previous=4)


if __name__ == "__main__":
    unittest.main()
