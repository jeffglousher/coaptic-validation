"""Adversarial replays of a complete synthetic SmallDevice campaign."""
from copy import deepcopy
from datetime import datetime, timezone
import unittest

import inline_body as m

SUITE="1"*40


def fixture():
    doc=deepcopy(m.header(SUITE))
    doc.update(finished=datetime.now(timezone.utc).isoformat(),rows=[],builds={},
               host=dict(rustc="rustc 1.99.1 (fixture)\nhost: x86_64-pc-windows-msvc",
                         cargo="cargo 1.99.1 (fixture)",os="Windows-test",cpu="fixture",python="3.14"))
    for index,(arm,rev) in enumerate(m.REVS.items()):
        key=str(index+1)
        doc["builds"][arm]=dict(revision=rev,fresh=False,features=["oscore","std"],
                               profile=dict(opt_level="3",test=False,overflow_checks=False,
                                            debug_assertions=False,debuginfo=0),
                               units=deepcopy(m.UNITS),
                               lock=m.LOCK,archive=m.ARCHIVES[arm],library="a"+key*63,image="b"+key*63)
    for i,(arm,mode) in enumerate(m.PLAN):
        size=25648 if arm=="candidate" else 25680
        state=int(mode=="oscore")
        sizes=dict(server_app=size,client_app=size,static_body=2001,output=2000,
                   scoped_total=2*size+4001,server_bound_transport_in_app=1168,
                   client_bound_transport_in_app=1168,scratch_in_each_transport=1153,
                   witness_instance_bytes=72,server_remainder=size-1168,client_remainder=size-1168)
        observation=dict(schema="inline-body/2",mode=mode,profile="SmallDevice/Constrained",
                         bytes=sizes,each_app=dict(m.CAPACITY),block_bytes=1024,installed_per_app=state,
                         attempts=2,verified_bodies=2,useful_bytes=4000,datagrams=8,
                         too_small=1,available=1999,required=2000,unchanged=True,block2_assembled=4,
                         server_saturated=0,client_saturated=0)
        for r,name in enumerate(["recovered","reuse"]):
            body=bytes(range(251))*8
            observation[name]=dict(weighted=sum(j*b for j,b in enumerate(body[r:r+2000],1)),
                                  poll_pairs=2,handler_calls=2,requests=2,responses=2,
                                  request_bytes=(40,68)[state],response_bytes=(2034,2056)[state],
                                  server_rx=2,client_rx=2,oscore_requests=2*state,oscore_responses=2*state,
                                  sender_seq_before=r*2*state,sender_seq_after=(r+1)*2*state)
        doc["rows"].append(dict(index=i,arm=arm,mode=mode,exit=0,
                                image=doc["builds"][arm]["image"],observation=observation))
    return doc


class Layout(unittest.TestCase):
    def test_complete_and_no_improvement(self):
        doc=fixture()
        sizes=m.verify(doc,SUITE)
        self.assertEqual(sizes["before"]["scoped_total"]-sizes["candidate"]["scoped_total"],64)
        for row in doc["rows"]:
            row["observation"]["bytes"]=deepcopy(sizes["before"])
        self.assertEqual(m.verify(doc,SUITE)["candidate"],sizes["before"])

    def test_evidence(self):
        import release_progress as release
        key="body-layout-1"
        doc=release.pinned(key,(release.ROOT/(key+".json")).read_bytes())
        report=release.body_layout(doc)
        self.assertEqual(report["saved"],32)
        self.assertEqual([(r["bodies"],r["datagrams"],r["useful_bytes"],r["coap_bytes"]) for r in report["rows"]],
                         [(4,16,8000,8296),(4,16,8000,8496)]*2)
        b=doc["builds"]["candidate"]
        b["library"]=b["image"]
        with self.assertRaises(ValueError):
            release.body_layout(doc)

    def test_trial_identity(self):
        for attack in (lambda d:d["host"].pop("cpu"),
                       lambda d:d["rows"][0].update(stderr="panic"),
                       lambda d:d["builds"]["before"]["profile"].update(test=0),
                       lambda d:d["builds"]["candidate"].update(archive=m.ARCHIVES["before"]),
                       lambda d:d["rows"].pop(),lambda d:d["rows"].reverse(),
                       lambda d:d["builds"]["candidate"].update(fresh=True),
                       lambda d:d["builds"]["candidate"]["units"].pop(),
                       lambda d:d["builds"]["candidate"].update(lock="f"*64),
                       lambda d:d["policy"].update(plan=[]),
                       lambda d:d["rows"][1].update(image=d["rows"][2]["image"]),
                       lambda d:d["rows"][1].update(exit=1),lambda d:d.update(core="f"*40)):
            with self.subTest(line=attack.__code__.co_firstlineno):
                doc=fixture()
                attack(doc)
                with self.assertRaises(ValueError):
                    m.verify(doc,SUITE)

    def test_nested_bytes_and_delivery(self):
        for attack in (lambda r:r["bytes"].update(witness_instance_bytes=1),
                       lambda r:r["bytes"].update(scoped_total=55297+1168),
                       lambda r:r["bytes"].update(static_body=2000),
                       lambda r:r["bytes"].update(client_remainder=24479),
                       lambda r:r["each_app"].update(calls=2),
                       lambda r:r.update(installed_per_app=0),lambda r:r.update(unchanged=1),
                       lambda r:r.update(useful_bytes=2000),lambda r:r.update(datagrams=16),
                       lambda r:r.update(available=2000),
                       lambda r:r["reuse"].update(weighted=r["recovered"]["weighted"]),
                       lambda r:r["reuse"].update(sender_seq_before=0),
                       lambda r:r["reuse"].update(oscore_requests=0),
                       lambda r:r["reuse"].update(request_bytes=40),
                       lambda r:r["recovered"].update(handler_calls=0)):
            with self.subTest(line=attack.__code__.co_firstlineno):
                doc=fixture()
                attack(doc["rows"][3]["observation"])
                with self.assertRaises(ValueError):
                    m.verify(doc,SUITE)


if __name__=="__main__":
    unittest.main()
