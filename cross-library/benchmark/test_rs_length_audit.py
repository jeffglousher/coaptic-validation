"""Independent replay must reject a transcript that merely mentions the client."""
from copy import deepcopy
from pathlib import Path
import unittest

import rs_length_audit as reader


def example_log():
    root = Path(__file__).resolve().parent.parent
    release = root/reader.build.src.TARGET/"release"
    log = []
    for name,package in reader.TARGETS.items():
        crate = root/"peers"/package
        exe = str(release/"examples"/(name+".exe"))
        log.append(dict(reason="compiler-artifact",package_id="path+"+crate.as_uri()+"#0.1.0",
                        manifest_path=str(crate/"Cargo.toml"),features=[],profile=reader.build.pins.PROFILE,
                        target=dict(name=name,kind=["example"],src_path=str(crate/"examples"/(name+".rs"))),
                        executable=exe,filenames=[exe],fresh=False))
    for name in reader.LIBS:
        log.append(dict(reason="compiler-artifact",features=[],profile=reader.build.pins.PROFILE,
                        target=dict(name=name,kind=["lib"]),package_id=name,filenames=[str(release/"deps"/(name+".rlib"))],
                        fresh=True))
    log.append(dict(reason="build-finished",success=True))
    return root,log


class TestTranscript(unittest.TestCase):
    def test_changes(self):
        root,log = example_log()
        self.assertEqual(set(reader.audit(log,log,root)),set(reader.LIBS))
        for field,change in (("package_id","foreign"),("filenames",[]),
                             ("executable","other.exe"),("executable",str(root/"elsewhere.exe")),("fresh",True)):
            trial = deepcopy(log)
            trial[0][field] = change
            with self.assertRaises(ValueError):
                reader.audit(trial,log,root)
        for trial in (log[:1]+log[2:],[dict(reason="build-finished",success=False),*log],log+[log[-1]]):
            with self.assertRaises(ValueError):
                reader.audit(trial,log,root)
        trial = deepcopy(log)
        trial[-2]["features"] = ["other"]
        with self.assertRaises(ValueError):
            reader.audit(trial,log,root)
