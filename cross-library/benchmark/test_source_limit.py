"""Ensure a source-built trial cannot acquire a grade from a retained archive."""
from copy import deepcopy
from hashlib import sha256
import unittest

import source_limit as probe
from source_limit import boot
import test_libcoap_limit


def synthetic():
    names=[boot.ARCHIVE,*boot.HEADERS,"build.log","CMakeCache.txt",
           "Release/common-libcoap.exe","Release/limit-libcoap.exe"]
    files={name:sha256(name.encode()).hexdigest() for name in names}
    receipt=dict(schema="libcoap-source-build/1",revision=boot.REVISION,tree=boot.TREE,
                 sources=boot.sources(boot.ROOT),cmake=boot.CMAKE,compiler=boot.COMPILER,
                 cache=dict(boot.CACHE),files=files,version=boot.VERSION)
    row=test_libcoap_limit.fixture()
    return dict(suite="a"*40,policy=probe.policy(receipt),receipt=receipt,
                build=files["build.log"],binary=files["Release/limit-libcoap.exe"],
                sources=probe.inputs(),python="3.14.4 synthetic",python_sha256="e"*64,psutil="7.2.2",
                os="Windows-test",diagnostic=False,row=row,result=probe.native.replay(row),
                finished="2026-12-13T00:00:00Z")


class Rebuilt(unittest.TestCase):
    def test_build_swaps(self):
        doc=synthetic()
        self.assertEqual(probe.verify(doc,doc["suite"])["completions"],4)
        for path,key,value in (
            (("receipt",),"tree","d"*40),
            (("receipt","cache"),"ENABLE_DTLS","ON"),
            (("receipt","files"),"Release/limit-libcoap.exe","f"*64),
            (("receipt","files"),"build.log","1"*64),
            (("receipt","files"),boot.ARCHIVE,probe.native.ARCHIVE),
            (("policy",),"archive",probe.native.ARCHIVE),
            (("result",),"immediate_refusals",False),
            ((),"diagnostic",True),
            ((),"binary",doc["receipt"]["files"]["Release/common-libcoap.exe"]),
        ):
            bad=deepcopy(doc)
            p=bad
            for step in path:
                p=p[step]
            p[key]=value
            with self.subTest(key=key), self.assertRaises(ValueError):
                probe.verify(bad,doc["suite"])
