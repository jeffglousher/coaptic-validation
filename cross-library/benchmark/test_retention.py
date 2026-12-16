"""Check the frozen roster and trace guard before launching any supervised server."""
from collections import Counter
import unittest

import retention_capture as live
import retention_policy as rules
from retention_policy import p


class Sampling(unittest.TestCase):
    def test_crossover_has_two_opposite_orders(self):
        plan=rules.schedule()
        self.assertEqual([r["index"]for r in plan],list(range(10)))
        self.assertEqual([r["actor"]for r in plan],list(p.PEERS)+list(p.PEERS[::-1]))
        self.assertEqual(Counter((r["actor"],r["sampled"])for r in plan),
                         Counter((a,b) for a in p.PEERS for b in (False,True)))
        self.assertLess((p.COUNT+p.WARM)*(p.HEADER.size+32),rules.BYTES)
        self.assertGreater(rules.POLICY["max_output_bytes"],20*rules.BYTES)
        self.assertEqual(rules.IDLE_SECONDS[-2:],[250,260])

    def test_reused_ports_have_fresh_requests(self):
        size=p.WARM+p.COUNT
        packets=[rules.request(123,3,n,i) for n in (0,1) for i in range(size)]
        self.assertEqual(len({pkt[2:4]for pkt in packets}),2*size)
        self.assertEqual(len({pkt[4:8]for pkt in packets}),2*size)
        self.assertEqual(packets[0],bytes.fromhex("4401000100780000b474657374"))
        self.assertEqual(int.from_bytes(packets[-1][2:4],"big"),2*size)
        self.assertEqual(packets[size][4:6],b"\x00\x78")
        self.assertEqual(len({rules.request(123,k,0,0)[4:6]for k in range(10)}),10)
        for args in ((0,0,0,0),(1,10,0,0),(1,0,2,0),(1,0,1,size)):
            with self.assertRaises(ValueError):
                rules.request(*args)

    def test_server_identity_is_fixed_across_idle(self):
        first=dict(owner="server",port=5683,at=4,image="binary")
        def seal(mark):
            return dict(mark,binding=live.custody.binding("server",mark))
        live.check_owner(first,seal(dict(first,at=69)),"binary")
        for change in [dict(owner="replacement"),dict(image="other"),dict(port=1234)]:
            with self.assertRaises(ValueError):
                live.check_owner(first,seal(dict(first,**change)),"binary")
        with self.assertRaises(ValueError):
            live.check_owner(first,seal(first),"other")

    def test_trailing_evidence_survives_refusal(self):
        from unittest.mock import Mock,patch
        sock=Mock()
        sock.recvfrom.return_value=b"queued",(live.benchmark.LOOPBACK,5683)
        observed=dict(server=dict(port=5683))
        with patch.object(live.select,"select",return_value=([sock],[],[])):
            with self.assertRaisesRegex(ValueError,"queued"):
                live.quiet([sock],observed)
        self.assertTrue(observed["trailing"][0]["source_match"])
        self.assertEqual(observed["trailing"][0]["data"],b"queued".hex())

    def test_no_growth_or_replacement_beyond_trace_budget(self):
        trace=live.Trace()
        trace.extend(b"test")
        trace.extend(b"x"*(rules.BYTES-4))
        with self.assertRaises(ValueError):
            trace.extend(b"!")
        self.assertEqual(trace.size,len(trace.buffer))
        self.assertEqual(trace.buffer[:4],b"test")


if __name__=="__main__":
    unittest.main()
