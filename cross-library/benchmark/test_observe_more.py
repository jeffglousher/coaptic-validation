"""Private synthetic counterexamples for the retained-client Observe replay."""
import json
import unittest

import observe_more as m

FIRST = "4101a033016057636f756e746572e4000c8267d45d"
CANCEL = "5101a03401610157636f756e746572e4000c8267d45d"


def example(mode, *, delivered="302c312c32", cancelled=True):
    ports = dict(relay=12345, client=12346)
    trace = []
    row = dict(client="libcoap", mode=mode, trace=trace, ports=ports)

    def step(action, body="", ns=5000):
        at = trace[-1]["at"] + trace[-1]["ns"] if trace else 1
        event = dict(action=action, at=at, ns=ns)
        if action == "receipt":
            packet = dict(event="response", code=69, schema=m.run.SCHEMA, payload_hex=delivered,
                          elapsed_ns=at, elapsed_us=at/1000,
                          clock=dict(name="QueryPerformanceCounter", resolution_ns=100))
            event.update(stdout=json.dumps(packet), exit=0)
        else:
            local = "writer" if action in ("write", "read") else "relay"
            remote = "client" if action.endswith("client") else "server"
            event.update(local=ports[local], remote=ports[remote] if body else None, wire=body)
        trace.append(event)

    step("from_client", FIRST)
    if mode == "pair":
        ports.update(writer=12347, server=12348)
        row.update(ready=dict(event="ready", schema=m.run.SCHEMA, peer="coaptic", port=12348,
                              transport="udp", stack="coaptic UDP"))
        step("to_server", FIRST)
        for i, raw in enumerate(("6145a0330160ff30", "51450fb1016101ff31", "51450fb2016102ff32")):
            if i:
                mid = f"{27000+i:04x}"
                step("write", "4102"+mid+"90b7636f756e746572")
                step("read", "6144"+mid+"90")
            step("from_server", raw)
            step("to_client", raw)
        if cancelled:
            step("from_client", CANCEL)
            step("to_server", CANCEL)
            step("from_server", "51450fb301ff32")
        else:
            step("from_client", ns=2*m.o.NS)
        step("receipt")
        step("write", "4102697b90b7636f756e746572")
        step("read", "6144697b90")
        if cancelled:
            step("from_server", ns=m.o.QUIET)
        else:
            step("from_server", "51450fb3016103ff33")
        step("write", "4101697c91b7636f756e746572")
        step("read", "6145697c91ff33")
    else:
        step("to_client", "6145a0330163fffffeff30")
        step("to_client", "41452e010163ffffffff31")
        step("from_client", "60002e01")
        step("from_client", ns=m.o.GUARD)
        if mode == "stale":
            step("to_client", "41452e020163fffffdff39")
            step("from_client", "60002e02")
        else:
            step("to_client", "41452e030160ff32")
            step("from_client", "60002e03")
        step("from_client", CANCEL)
        step("receipt")
    return row


class ClientTests(unittest.TestCase):
    def test_archived_support_stays_bound_to_original_adapter(self):
        path = m.b.HERE / "evidence/windows-20261211/extended/observe-more-1.json"
        data = json.loads(path.read_bytes())
        results = m.verify(data)
        self.assertEqual(results["coaptic"]["command"]["status"], "NOT IMPLEMENTED")
        data["sources"]["tools/interop/support.rs"] = "0" * 64
        with self.assertRaises(ValueError):
            m.verify(data)

    def test_receipt_must_match_interleaving(self):
        self.assertEqual(m.replay(example("clean"))["status"], "PASS")
        stale = example("stale", delivered="302c312c39")
        self.assertEqual(m.replay(stale)["status"], "FAIL")
        # Exit after the stale message means value 2 has not even been sent.
        with self.assertRaises(ValueError):
            m.replay(example("stale"))

    def test_exit_cannot_substitute_for_cancellation(self):
        self.assertEqual(m.replay(example("pair"))["status"], "PASS")
        partial = m.replay(example("pair", cancelled=False))
        self.assertEqual(partial["status"], "PARTIAL")
        self.assertTrue(partial["post_exit"])

    def test_wire_and_process_evidence(self):
        for i, mutation in (
            (0, dict(wire=FIRST.replace("6057", "610157"))),
            (1, dict(remote=12346)),
            (7, dict(wire="51450fb1016101ff32")),
            (12, dict(wire=CANCEL.replace("a034", "a033"))),
            (12, dict(wire=CANCEL.replace("340161", "340261"))),
            (13, dict(wire=CANCEL[:-2]+"00")),
            (14, dict(wire="51450fb3016102ff32")),
            (15, dict(exit=1)),
            (18, dict(ns=m.o.QUIET-1)),
            (20, dict(wire="6145697c91ff32")),
        ):
            row = example("pair")
            row["trace"][i].update(mutation)
            with self.subTest(index=i), self.assertRaises((ValueError, AssertionError, m.wire.Mismatch)):
                m.replay(row)


if __name__ == "__main__":
    unittest.main()
