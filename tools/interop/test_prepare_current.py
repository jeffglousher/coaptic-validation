"""Check isolated peer preparation without running Cargo or mutating Git."""
from hashlib import sha256
import io
import json
from pathlib import Path
import tarfile
import tempfile
import tomllib
import unittest
from unittest.mock import patch

import prepare_current as peer


def archive(files):
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w") as tar:
        for name, data in files.items():
            member = tarfile.TarInfo(name)
            if data is None:
                member.type = tarfile.SYMTYPE
                member.linkname = "../escape"
                tar.addfile(member)
            else:
                member.size = len(data)
                tar.addfile(member, io.BytesIO(data))
    return stream.getvalue()


class PeerPreparationTests(unittest.TestCase):
    def setUp(self):
        self.lock = (peer.SUITE / "Cargo.syn3.lock").read_bytes()
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        self.output = self.root / "fresh"

    def test_esp_lock_is_separate_and_pinned(self):
        source = (peer.SUITE / "tools/esphome/rust/Cargo.lock").read_bytes().replace(b"\r\n", b"\n")
        self.assertEqual(sha256(peer.selected_lock(source, esphome=True)).hexdigest(),
                         "59ef3ec58e734a4f8a33f073bdabbe16897da6d6b25e8c662a2faccc7c388e98")
        with self.assertRaises(ValueError):
            peer.selected_lock(source)
        with self.assertRaises(ValueError):
            peer.selected_lock(self.lock, esphome=True)

    def test_exact_reviewed_delta(self):
        selected = peer.selected_lock(self.lock)
        self.assertEqual(sha256(selected).hexdigest(),
                         "fd1fd2e52adbb36a9423fa40a0dea4c4cecbd71c43bd1e415933a1988dcc854b")
        changed = {"blake3", "constant_time_eq", "rustversion", "uuid"}

        def other(data):
            return [p for p in tomllib.loads(data.decode())["package"] if p["name"] not in changed]

        self.assertEqual(other(selected), other(self.lock))
        with self.assertRaisesRegex(ValueError, "Cargo.syn3.lock"):
            peer.selected_lock(self.lock + b"\n")
        with patch.object(peer, "SELECTED", "0" * 64), self.assertRaisesRegex(ValueError, "selected lock"):
            peer.selected_lock(self.lock)

    def test_unsafe_archive_members(self):
        for name, content in (("crates/../../escape", b"x"), ("crates/link", None),
                              ("crates/..\\escape", b"x"), ("crates/file:stream", b"x"),
                              ("crates/.git/config", b"x"), ("unlisted", b"x")):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "archive entry"):
                peer.unpack(archive({name: content}), self.output, ("crates",))
        self.assertFalse(self.output.exists())

    def test_unexpected_or_dirty_sources(self):
        with patch.object(peer, "git", side_effect=[b"\n", b"a" * 40, b" M file"]):
            with self.assertRaisesRegex(ValueError, "dirty"):
                peer.head(self.root, None)
        with patch.object(peer, "git", side_effect=[b"\n", b"a" * 40]):
            with self.assertRaisesRegex(ValueError, "unexpected commit"):
                peer.head(self.root, "b" * 40)

    def test_fresh_output_and_receipt(self):
        suite, core = self.root / "suite", self.root / "core"
        suite_sha, core_sha = "a" * 40, "b" * 40
        suite_tar = archive({"Cargo.toml": b"", "Cargo.syn3.lock": self.lock, "crates/lib.rs": b"",
                             "vendor/webrtc-dtls/Cargo.toml": b"", "tools/interop/run.py": b""})
        core_tar = archive({
            "Cargo.toml": b'[dependencies]\nblake3={version="=1.8.9"}\nuuid={version="=1.29.3"}',
            "crates/coaptic-io/Cargo.toml": b'[dependencies]\nsyn={version="3"}',
            "src/lib.rs": b"", "examples/peer.rs": b""})

        def git(root, *args):
            commit = suite_sha if root == suite else core_sha
            if args[0] == "archive":
                self.assertEqual(args[2], commit)
                return suite_tar if root == suite else core_tar
            if args[0] == "ls-tree":
                return b"examples\n"
            if args[-1] == "HEAD":
                return commit.encode()
            return b""

        with patch.object(peer, "git", side_effect=git):
            receipt = peer.prepare(suite, core, self.output, suite_sha, core_sha)
            with self.assertRaises(FileExistsError):
                peer.prepare(suite, core, self.output)
        self.assertEqual(receipt, json.loads((self.output / "prepared.json").read_bytes()))
        self.assertEqual(receipt["suite"]["commit"], suite_sha)
        self.assertEqual(receipt["core"]["commit"], core_sha)
        self.assertTrue((self.output / "coaptic/examples/peer.rs").is_file())
        self.assertEqual((self.output / "Cargo.syn3.lock").read_bytes(), self.lock)
        self.assertEqual((self.output / "Cargo.lock").read_bytes(), peer.selected_lock(self.lock))


if __name__ == "__main__":
    unittest.main()
