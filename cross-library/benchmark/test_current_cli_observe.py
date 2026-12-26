"""Offline current CLI tests. No peers, sockets, Cargo, Git or live evidence needed."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import current_cli_observe as cli

NS = cli.NS


def script(arm="reference", change=None):
    """Hand-written wire inputs. The callback sees sends only after peer inputs are defined."""
    first, fresh = b"12345678", b"87654321"
    clients = [b"\x48\x01\x00\x11"+first+b"\x60\x57counter",
               b"\x48\x01\x00\x12"+first+b"\x61\x01\x57counter",
               b"\x48\x01\x00\x13"+fresh+b"\x60\x57counter"]
    ports = dict(relay=40001, client=40002)
    row = dict(arm=arm, ports=ports, trace=[], command=cli.command(ports["relay"]))
    if arm == "reference":
        clients = [clients[0], b"\x60\x00\x2e\x01", *clients[1:], b"\x60\x00\x2e\x03", b"\x60\x00\x2e\x04"]
    else:
        ports.update(server=40003, writer=40004)
        row["ready"] = dict(schema="coaptic-peer/2", event="ready", peer=arm, port=ports["server"],
                            transport="udp", stack="coaptic UDP")
        if arm == "libcoap":
            row["ready"].update(stack="libcoap 4.3.5b", libcoap_patch_sha256="none")
    inputs = dict(from_client=iter(clients),
                  from_server=iter([b"\x68\x45\x00\x11"+first+b"\x60\xff0",
                                    b"\x58\x45\x00\x21"+first+b"\x61\x01\xff1",
                                    b"\x68\x45\x00\x12"+first+b"\xff1",
                                    b"\x68\x45\x00\x13"+fresh+b"\x61\x02\xff2",
                                    b"\x58\x45\x00\x22"+fresh+b"\x61\x03\xff3",
                                    b"\x58\x45\x00\x23"+fresh+b"\x61\x04\xff4"]),
                  read=iter([b"\x61\x44"+(27000+n).to_bytes(2, "big")+b"\x90" if n < 10 else
                             b"\x61\x45"+(27000+n).to_bytes(2, "big")+b"\x91\xff"+str(n-10).encode()
                             for n in (1, 2, 12, 3, 4, 14)]),
                  quiet=iter([b""]))
    cursor, counts = 0, {}

    def emit(action, data):
        nonlocal cursor
        counts[action] = ix = counts.get(action, 0)+1
        event = dict(action=action, at=cursor, ns=100_000)
        if action == "receipt":
            result = dict(schema="coaptic-peer/2", event="response", code=69,
                          payload_hex=b"0,1,1,2,3,4".hex(), echo_retries=None, elapsed_ns=3*NS,
                          elapsed_us=3_000_000.0, clock=dict(name="std::time::Duration", resolution_ns=None))
            event.update(exit=0, stdout=json.dumps(result)+"\n")
        else:
            if action == "quiet":
                event["ns"] = 2*NS
            elif row["trace"] and row["trace"][-1]["action"] == "quiet":
                event["ns"] = NS
            peer = "client" if action.endswith("client") else "server"
            packet = next(inputs[action]) if data is None else data
            event.update(wire=packet.hex(), remote=None if action == "quiet" else ports[peer],
                         local=ports["writer" if action in ("write", "read") else "relay"])
        if change and (action, ix) == change[:2]:
            event.update(change[2])
        if action == "receipt":
            row["process"] = dict(exit=event["exit"], stdout=event["stdout"], stderr="")
        cursor += event["ns"]
        return event

    row["result"] = cli.judge(row, emit)
    row.setdefault("process", dict(exit=1, stdout="", stderr=""))
    return row


class ObserveCLI(unittest.TestCase):
    def setUp(self):
        self.proof = dict(libcoap=cli.STOCK)
        self.doc = dict(schema="cli-observe/1", policy=cli.POLICY, complete=True, inputs=self.proof,
                        rows=[script(arm) for arm in cli.ARMS])

    def test_replays_all_three(self):
        cli.verify(self.doc, self.proof)
        for row in self.doc["rows"]:
            self.assertEqual(row["result"]["status"], "PASS")
            self.assertTrue(row["result"]["active_cancel"])
            self.assertEqual(row["result"]["readbacks"], [] if row["arm"] == "reference" else [2, 4])

    def test_observed_mismatches_survive_and_cannot_be_promoted(self):
        for change in [
            ("from_client", 2, dict(remote=40005)),
            ("from_client", 2, dict(wire=b"\x48\x01\x00\x12abcdefgh\x61\x01\x57counter".hex())),
            ("from_client", 2, dict(wire=b"\x48\x01\x00\x1212345678\x60\x57counter".hex())),
            ("from_client", 3, dict(wire=b"\x48\x01\x00\x1312345678\x60\x57counter".hex())),
            ("from_server", 3, dict(wire=b"\x68\x45\x00\x1212345678\x60\xff1".hex())),
            ("from_server", 5, dict(wire=b"\x58\x45\x00\x2287654321\x61\x02\xff3".hex())),
            ("quiet", 1, dict(wire=b"\x58\x45\x00\x3312345678\x61\x02\xff2".hex(), remote=40003)),
            ("read", 3, dict(wire=b"\x61\x45\x69\x84\x91\xff9".hex())),
            ("read", 6, dict(wire=b"\x61\x45\x69\x86\x91\xff3".hex())),
            ("receipt", 1, dict(exit=1)),
            ("receipt", 1, dict(stdout='{"schema":"coaptic-peer/2","event":"error"}\n')),
            ("from_client", 1, dict(wire="", remote=None, ns=3*NS)),
        ]:
            with self.subTest(change=change):
                row = script("libcoap", change)
                self.doc["rows"][2] = row
                self.assertEqual(row["result"]["status"], "FAIL")
                cli.verify(self.doc, self.proof)
                row["result"]["status"] = "PASS"
                with self.assertRaises(ValueError):
                    cli.verify(self.doc, self.proof)

    def test_missing_confirmation_or_wrong_application_delivery(self):
        row = script(change=("from_client", 2, dict(wire="60002e02")))
        self.assertEqual(row["result"]["status"], "FAIL")
        receipt = json.loads(self.doc["rows"][0]["process"]["stdout"])
        receipt["payload_hex"] = b"0,1,1,2,3,9".hex()
        row = script(change=("receipt", 1, dict(stdout=json.dumps(receipt))))
        self.assertEqual(row["result"]["reason"], "wrong application receipt")

    def test_incomplete_or_changed_evidence(self):
        for mutate in [
            lambda d, r: d.pop("complete"),
            lambda d, r: d["rows"].pop(),
            lambda d, r: r["trace"].pop(),
            lambda d, r: r["trace"].append(r["trace"][-1]),
            lambda d, r: r["command"].pop(),
            lambda d, r: r["ports"].update(writer=r["ports"]["relay"]),
            lambda d, r: r["process"].update(exit=1),
            lambda d, r: r["ready"].update(stack="different"),
            lambda d, r: r["trace"][1].update(wire="44010001"),
            lambda d, r: next(e for e in r["trace"] if e["action"] == "quiet").update(ns=NS),
        ]:
            with self.subTest(mutate=mutate):
                doc = json.loads(json.dumps(self.doc))
                mutate(doc, doc["rows"][1])
                with self.assertRaises(ValueError):
                    cli.verify(doc, self.proof)

    def test_client_elapsed_covers_actual_delivery(self):
        row = self.doc["rows"][1]
        events = row["trace"]
        first, _, fresh = [e for e in events if e["action"] == "from_client"]
        last = [e for e in events if e["action"] == "to_client"][-1]
        slack = 3*NS+cli.POLICY["clock_tolerance_ns"]-(last["at"]-first["at"]-first["ns"])
        self.assertGreater(slack, 0)
        for shift in (slack, 1, 8*NS-slack-1):
            for event in events[events.index(fresh):]:
                event["at"] += shift
            if shift == slack:
                cli.verify(self.doc, self.proof)
            else:
                with self.assertRaises(ValueError):
                    cli.verify(self.doc, self.proof)

    def test_complete_trace_cannot_be_relabeled(self):
        for status in ("BLOCKED", "PARTIAL"):
            for arm in cli.ARMS:
                with self.subTest(arm=arm, status=status):
                    row = script(arm)
                    row["result"] = dict(status=status, reason="unrelated")
                    self.doc["rows"][cli.ARMS.index(arm)] = row
                    with self.assertRaises(ValueError):
                        cli.verify(self.doc, self.proof)
                    self.doc["rows"][cli.ARMS.index(arm)] = script(arm)

    def test_partial_replays_observed_prefix_and_metadata(self):
        row = self.doc["rows"][2]
        row["result"] = dict(status="PARTIAL", reason="OSError while sending final GET")
        row["trace"] = row["trace"][:-2]
        self.assertEqual(row["trace"][-1]["action"], "receipt")
        cli.verify(self.doc, self.proof)
        for mutate in (
            lambda r: r["command"].pop(),
            lambda r: r["ports"].update(client=40020),
            lambda r: r["ready"].update(stack="changed"),
            lambda r: r["process"].update(exit=1),
            lambda r: r["trace"][1].update(wire="44010001"),
            lambda r: r["trace"][-1].update(at=1),
            lambda r: r["trace"].clear(),
            lambda r: r["result"].update(status="BLOCKED"),
        ):
            with self.subTest(mutate=mutate):
                doc = json.loads(json.dumps(self.doc))
                mutate(doc["rows"][2])
                with self.assertRaises(ValueError):
                    cli.verify(doc, self.proof)
        row["trace"] = row["trace"][:3]
        row["process"] = dict(exit=1, stdout="", stderr="")
        cli.verify(self.doc, self.proof)
        row["trace"][2]["wire"] = "40450001"
        with self.assertRaises(ValueError):
            cli.verify(self.doc, self.proof)

    def test_unavailable_peer_is_blocked_and_exited_server_is_failure(self):
        self.proof["libcoap"] = None
        self.doc["rows"][2] = cli.capture("libcoap", None, None)
        cli.verify(self.doc, self.proof)
        row = self.doc["rows"][1]
        row["server_exit"] = 1
        with self.assertRaises(ValueError):
            cli.verify(self.doc, self.proof)
        row["result"] = cli.judge(row)
        self.assertEqual(row["result"]["status"], "FAIL")
        cli.verify(self.doc, self.proof)

    def test_metadata_is_separate_from_observe(self):
        for action, index, packet in (
            ("from_server", 1, b"\x68\x45\x00\x1112345678\x60\x60\x21\x05\xff0"),
            ("from_server", 2, b"\x58\x45\x00\x2112345678\x61\x01\x81\x05\xff1"),
            ("from_server", 3, b"\x68\x45\x00\x1212345678\xc0\xff1"),
            ("read", 6, b"\x61\x45\x69\x86\x91\xc0\x21\x05\xff4"),
        ):
            with self.subTest(action=action, index=index):
                row = script("libcoap", (action, index, dict(wire=packet.hex())))
                self.doc["rows"][2] = row
                self.assertEqual(row["result"]["status"], "PASS")
                cli.verify(self.doc, self.proof)
                if action == "from_server" and index == 3:
                    fresh = [e for e in row["trace"] if e["action"] == "from_client"][2]
                    fresh["ns"] -= NS//2
                    with self.assertRaises(ValueError):
                        cli.verify(self.doc, self.proof)
        for options, status in ((b"\xc0", "FAIL"), (b"\x60\x00", "FAIL"),
                                (b"\x60\x61\x32", "PARTIAL")):
            packet = b"\x68\x45\x00\x1112345678"+options+b"\xff0"
            row = script("libcoap", ("from_server", 1, dict(wire=packet.hex())))
            self.doc["rows"][2] = row
            self.assertEqual(row["result"]["status"], status)
            cli.verify(self.doc, self.proof)
        self.assertEqual(row["result"]["subject"], "server fixture")
        row["result"]["reason"] = "client fault"
        with self.assertRaises(ValueError):
            cli.verify(self.doc, self.proof)

    def test_build_receipt(self):
        with TemporaryDirectory() as td:
            source = Path(td).resolve()
            release = source/"target"/"release"
            (release/"deps").mkdir(parents=True)
            exe = release/("peer-coaptic.exe" if cli.os.name == "nt" else "peer-coaptic")
            lib = release/"deps"/"libcoaptic-0123456789abcdef.rlib"
            exe.touch()
            lib.touch()
            log = source/"log"
            records = []
            for name, folder, features in (("coaptic", "coaptic", ["default", "oscore", "std"]),
                                           ("peer-coaptic", "crates/peer-coaptic", [])):
                manifest = source/folder/"Cargo.toml"
                manifest.parent.mkdir(parents=True)
                version = "0.0.10" if name == "coaptic" else "0.1.0"
                kind, src, artifact = ("lib", "lib.rs", lib) if name == "coaptic" else ("bin", "main.rs", exe)
                manifest.write_text(f'[package]\nname="{name}"\nversion="{version}"', encoding="utf8")
                target = dict(name=name, kind=[kind], crate_types=[kind], src_path=str(manifest.parent/"src"/src))
                records.append(dict(reason="compiler-artifact", target=target, fresh=False,
                                    package_id="path+"+manifest.parent.as_uri()+"#"+version,
                                    profile=dict(test=False, opt_level="3", debug_assertions=False),
                                    manifest_path=str(manifest), features=features, filenames=[str(artifact)],
                                    executable=None if name == "coaptic" else str(exe)))
            records.append(dict(reason="build-finished", success=True))
            for fresh in (False, True):
                records[0]["fresh"] = fresh
                log.write_text("\n".join(map(json.dumps, records)), encoding="utf8")
                if fresh:
                    with self.assertRaises(ValueError):
                        cli.binary(source, log)
                else:
                    self.assertEqual(cli.binary(source, log)[0], exe.resolve())
            records[0]["fresh"] = False
            records[1]["package_id"] = records[1]["package_id"].replace("#", "#peer-coaptic@")
            log.write_text("\n".join(map(json.dumps, records)), encoding="utf8")
            self.assertEqual(cli.binary(source, log)[0], exe.resolve())
            for mutate in (
                lambda r: r[1]["target"].update(kind=["example"]),
                lambda r: r[1]["target"].update(src_path=str(exe)),
                lambda r: r[1].update(package_id="path+file:///other#peer-coaptic@0.1.0"),
                lambda r: r[1].update(filenames=[]),
                lambda r: r[1].update(executable=str(log), filenames=[str(log)]),
                lambda r: r[0]["target"].update(kind=["bin"]),
                lambda r: r[0].update(filenames=[str(source/"deps"/lib.name)]),
            ):
                with self.subTest(mutate=mutate):
                    bad = json.loads(json.dumps(records))
                    mutate(bad)
                    log.write_text("\n".join(map(json.dumps, bad)), encoding="utf8")
                    with self.assertRaises(ValueError):
                        cli.binary(source, log)


if __name__ == "__main__":
    unittest.main()
