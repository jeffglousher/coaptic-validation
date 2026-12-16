"""Adversarial in-memory counter traces. No endpoints or dependency on retained trials."""
from copy import deepcopy
from hashlib import sha256
import unittest

import roles_observe_server as server
from test_observe_native import separate
from test_observe_peer import server as sample


def trace(seed="010203040506",source=None):
    source = source or sample()
    row = dict(nonce=seed,events=[],diagnostics=sha256(b"").hexdigest(),window=dict(extra=[],ns=server.window.SPAN,
               ports=dict(watch=[28000,28002],write=[28001,28002])))
    t = 100
    for e in source["trace"]:
        packet = bytes.fromhex(e["wire"])
        start=t
        if server.paced(e["who"],e["action"],packet):
            t+=server.GAP
        guard = [start,t] if e["action"]=="send" and packet[0]>>4==4 else None
        row["events"].append(dict(guard=guard,who=e["who"],action=e["action"],at=t,end=t+e["elapsed"],port=e["port"],
                                  server=source["port"],packet=server.challenge(packet,bytes.fromhex(seed)).hex()))
        t+=e["elapsed"]+100
    row["ns"]=t
    row["observation"]=server.native.server_result(source)
    row["observation"]["late"]=[]
    return row


class TestServer(unittest.TestCase):
    def test_census(self):
        self.assertEqual(len(set(server.SLOTS)),5)
        self.assertEqual(server.replay(trace())["status"],"PASS")
        separate_result = server.replay(trace(source=separate("60000040")))
        self.assertEqual(separate_result["status"],"PASS")
        self.assertEqual(separate_result["size2_without_block2"],[1])
        result = server.replay(trace(source=separate()))
        self.assertEqual((result["status"],result["missing_ack_mids"]),("FAIL",[64]))
        self.assertEqual(result["final"],"5")

    def test_tampering(self):
        for i,k,val in [(1,"port",28001),(1,"server",28000),(1,"packet","61450040b160ff30"),
                        (2,"at",2000),(4,"packet","4745da32010203040506b160ff31"),
                        (9,"packet","7000da33"),(14,"packet",""),(20,"packet","6000da34"),
                        (25,"packet","67450048010203040506b3ff34")]:
            row=trace()
            e=row["events"][i]
            if i==14:
                k,val="end",e["end"]-1
            e[k]=val
            with self.subTest(i=i),self.assertRaises((ValueError,server.wire.Mismatch)):
                server.replay(row)
        row=trace()
        row["nonce"]="000000000000"
        with self.assertRaisesRegex(ValueError,"changed request"):
            server.replay(row)

    def test_extra(self):
        row=trace()
        row["window"]["extra"].append(dict(channel="watch",at=10,packet="60000040"))
        self.assertEqual(server.replay(row)["status"],"PARTIAL")
        row=trace()
        row["diagnostics"]=sha256(b"warning").hexdigest()
        self.assertEqual(server.replay(row)["status"],"PARTIAL")
        row=trace()
        row["events"].append(deepcopy(row["events"][-1]))
        with self.assertRaisesRegex(ValueError,"surplus"):
            server.replay(row)

    def test_guard_and_failure(self):
        for k in ("error","early"):
            with self.assertRaisesRegex(ValueError,"interrupted"):
                server.replay(dict(trace(),**{k:{}}))
        row=trace()
        row["events"][2]["guard"][0]+=1
        with self.assertRaisesRegex(ValueError,"queue"):
            server.replay(row)

    def test_format_and_age(self):
        row=trace()
        def opts(i,option):
            ev=row["events"][i]
            ev["packet"]=ev["packet"][:-4]+option+ev["packet"][-4:]
        opts(1,"813c")
        self.assertEqual(server.replay(row)["status"],"PASS")
        opts(4,"60")
        with self.assertRaisesRegex(ValueError,"Content-Format"):
            server.replay(row)

    def test_diagnostic_origin(self):
        for log,match in [("got RST for mid=0xda34",True),("got RST for mid=0xda35",False),
                          ("extra\ngot RST for mid=0xda34",False)]:
            row=dict(trace(),stream=log,diagnostics=sha256(log.encode()).hexdigest())
            self.assertEqual(server.classify(row).startswith("Reset log"),match)
            with self.assertRaisesRegex(ValueError,"changed server"):
                server.classify(dict(row,stream=""))

    def test_control_timing(self):
        for i in (5,9,20):
            row=trace()
            row["events"][i]["end"]+=server.NS
            with self.assertRaisesRegex(ValueError,"late ACK"):
                server.replay(row)
        for packet in ("4745da34010203040506b26102ff35","4745da35010203040506b260ff35"):
            row=trace()
            row["events"][23]["packet"]=packet
            with self.assertRaisesRegex(ValueError,"reused|stale"):
                server.replay(row)

    def test_late(self):
        for non in (False,True):
            row=trace()
            if non:
                row["events"][19]["packet"]="57"+row["events"][19]["packet"][2:]
                row["observation"]["notifications"][-1]="NON"
            row["events"][23]["packet"]="4745da35010203040506b26102ff35"
            row["observation"].update(reset=False,late=[dict(value="5",serial=2,mid="da35")],
                status="PARTIAL" if non else "FAIL",
                reason="Further update after a NON Reset write. Receipt unresolved" if non else
                       "Observed a later change after cancellation in this profile")
            self.assertEqual(server.replay(row)["status"],"PARTIAL" if non else "FAIL")
