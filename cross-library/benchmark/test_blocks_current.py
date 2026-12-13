"""Mutation tests for the current five-server Block2 campaign."""
import copy
import json
from pathlib import Path
import unittest
from unittest.mock import patch

import audit_release
import blocks_view as view


ROOT=Path(__file__).resolve().parent/"evidence/windows-20261211/extended"


class CurrentBlocks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base=audit_release.load_archive()
        cls.folder=ROOT/view.FOLDER
        cls.receipt=json.loads((cls.folder/"build.json").read_bytes())

    def test_match_build(self):
        view.verify_build(self.receipt,self.base)
        for path,value in (
            (("core",),"0"*40),
            (("checkout",),"0"*40),
            (("graph",),""),
            (("build","coaptic","fresh"),True),
            (("build","coaptic","features"),["std"]),
            (("build","coaptic-udp","sha256"),"0"*64),
        ):
            with self.subTest(path=path):
                doc=copy.deepcopy(self.receipt)
                target=doc
                for name in path[:-1]:
                    target=target[name]
                target[path[-1]]=value
                with self.assertRaises(ValueError):
                    view.verify_build(doc,self.base)

    def test_reject_substituted_inputs(self):
        finish=view.check.read_small(self.folder/"finish.json",view.PIN)
        self.assertEqual(len(finish["digests"]),36)
        for name,wrong in (("finish.json",view.current.BUILD),("build.json",view.PIN),
                           ("plan.json",view.PIN),("01.json",finish["digests"][0])):
            with self.subTest(path=name),self.assertRaises(ValueError):
                view.check.read_small(self.folder/name,wrong)

    def test_disagreeing_cycles_cancel_a_tick_direction(self):
        windows=[dict(actor=a,status="COMPLETE",maintained=True,at_floor=True)
                 for _,a in view.run.order()]
        for direction,cycles,expected in (
                ("lower",[-5,-6,-4],"lower"),("higher",[4,3,5],"higher"),
                ("lower",[-5,-6,0],"unresolved"),("higher",[4,-1,5],"unresolved"),
                ("lower",None,"unresolved"),("higher",None,"unresolved")):
            row=dict(actor="libcoap",direction=direction,cycles=cycles)
            with self.subTest(direction=direction,cycles=cycles),patch.object(
                    view.check,"compare",return_value=[row]):
                got=view.compare(windows)[0]
                self.assertEqual(got["direction"],expected)
                self.assertEqual("cycle sign" in got["reason"],expected=="unresolved")

    def test_prefix_totals_and_missing_ownership(self):
        import gzip
        for folder,index,verified,late,stalled in (
                (self.folder,19,2060,2060,1968),(self.folder,24,2064,2064,1996),
                (ROOT/view.long_view.FOLDER,35,2000,1455,1009)):
            row=json.loads((folder/f"{index}.json").read_bytes())
            raw=gzip.decompress((folder/f"{index}.bin.gz").read_bytes())
            counts=view.partial(row,raw,16)
            self.assertEqual((counts["verified_prefix"],counts["prefix_late"],
                              counts["prefix_stalled"]),(verified,late,stalled))
            for key,bad in (("owner_before",[]),("driver_before",[]),("ports",[1,1]),
                            ("idle_ns",0),("warm_ns",0),("warm_ns",1),("before",{}),
                            ("error","arbitrary stop"),("elapsed_ns",123)):
                with self.subTest(index=index,key=key),self.assertRaises(ValueError):
                    view.partial({**row,key:bad},raw,16)
            with self.assertRaises(ValueError):
                view.partial(dict(complete=False,error="ValueError service timeout"),raw,16)

    def test_implausible_partial_counter(self):
        import gzip
        for folder,i in ((self.folder,19),(ROOT/view.long_view.FOLDER,35)):
            raw=gzip.decompress((folder/f"{i}.bin.gz").read_bytes())
            for role in ("server","driver"):
                for field,delta in ((0,500),(1,10**14)):
                    row=json.loads((folder/f"{i}.json").read_bytes())
                    row["before"][role][field]+=delta
                    with self.subTest(role=role,field=field),self.assertRaisesRegex(ValueError,"implausible prefix CPU"):
                        view.partial(row,raw,16)

    def test_timeout_cannot_follow_an_overrun(self):
        import gzip
        for folder,i in ((self.folder,19),(self.folder,24),(ROOT/view.long_view.FOLDER,35)):
            row=json.loads((folder/f"{i}.json").read_bytes())
            raw=bytearray(gzip.decompress((folder/f"{i}.bin.gz").read_bytes()))
            if i==35:
                row["error"]="ValueError service timeout"
            else:
                header=view.run.HEADER
                pos=0
                while pos<len(raw):
                    last=pos
                    lane,start,end,size=header.unpack_from(raw,pos)
                    pos+=header.size+size
                header.pack_into(raw,last,lane,start,end+view.run.CLOCK,size)
            with self.subTest(window=i),self.assertRaisesRegex(ValueError,"overrun precedes"):
                view.partial(row,raw,16)

    def test_missing_control(self):
        with self.assertRaises(ValueError):
            view.compare([dict(actor=a,round=i) for i,a in view.run.order()
                          if not (a=="repeat" and i==4)])
