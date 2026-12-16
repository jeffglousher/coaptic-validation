"""Role builds have a closed roster and an independently retained receipt."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import roles_build as builder


class Roles(unittest.TestCase):
    def test_closed_roster(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            directory = root/"bin"
            directory.mkdir()
            names = [*builder.RUST,*builder.C,*builder.GO,"discovery-coap"]
            self.assertEqual(len(names),32)
            for name in names:
                (directory/(name+".exe")).write_bytes(name.encode())
            self.assertEqual(set(builder.images(root)),set(names))
            first,second = [directory/(name+".exe") for name in names[:2]]
            first.write_bytes(second.read_bytes())
            with self.assertRaisesRegex(ValueError,"shared role"):
                builder.images(root)
            first.unlink()
            with self.assertRaisesRegex(ValueError,"roster"):
                builder.images(root)

    def test_different_receipt_stops_before_launch(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            builder.save(root/"build.json",dict())
            with self.assertRaisesRegex(ValueError,"untrusted role"):
                builder.verify(None,root,"0"*64)

    def test_reused_library_must_match(self):
        with TemporaryDirectory() as tmp, patch.object(builder.native,"registry",return_value="verified"):
            root=Path(tmp)
            lib=root/"coap.rlib"
            lib.write_bytes(b"unreviewed")
            (root/"Cargo.lock").write_text("",encoding="utf-8")
            row=dict(reason="compiler-artifact",target=dict(name="coap"),features=[],
                     profile=builder.pins.PROFILE,package_id="a",fresh=True,filenames=[str(lib)])
            log="\n".join(map(json.dumps,[row,dict(reason="build-finished",success=True)]))
            with self.assertRaisesRegex(ValueError,"unmatched library"):
                builder.cargo_rows(log,root,root,{"coap":dict(package="a",sha256="0"*64)},root)

    def test_header_fingerprint_and_archive(self):
        with TemporaryDirectory() as tmp:
            root=Path(tmp)
            base=root/"cbuild/libcoap"
            (base/"Release").mkdir(parents=True)
            lib=base/"Release/coap-3.lib"
            lib.write_bytes(b"library")
            builder.save(root/"libcoap.json",dict(library=builder.digest(lib)))
            for item in builder.HEADERS:
                p=base/item
                p.parent.mkdir(parents=True,exist_ok=True)
                p.write_bytes(b"header")
            actual=builder.header_proof(root)
            (base/builder.HEADERS[-1]).write_bytes(b"changed")
            self.assertNotEqual(actual,builder.header_proof(root))
            lib.write_bytes(b"second")
            with self.assertRaisesRegex(ValueError,"stock archive"):
                builder.header_proof(root)
