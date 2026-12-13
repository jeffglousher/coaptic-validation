"""Offline discovery oracle controls, no socket or build required."""
from copy import deepcopy
import unittest

import discovery_roles as m
import wire


def response(body,options=b"\xc1\x28"):
    return wire.decode(wire.response(wire.ACK,69,b"\x42\x01",b"T",body,options))


FULL=b"</test>,</nested/test>,</large>"
NESTED=b"</nested/test>"


class DiscoveryRoles(unittest.TestCase):
    def test_early_wake_does_not_hide_traffic(self):
        from unittest.mock import patch
        empty=([],[],[])
        for events in ((empty,empty),(empty,([1],[],[]))):
            with patch.object(m,"clock",side_effect=[100,42_000_100,50_000_100]), \
                 patch.object(m.select,"select",side_effect=events) as poll:
                if events[-1]==empty:
                    self.assertEqual(m.quiet([1]),[100,50_000_100])
                else:
                    with self.assertRaisesRegex(ValueError,"follow-up"):
                        m.quiet([1])
                self.assertEqual(poll.call_count,2)

    def test_query_roster(self):
        from itertools import permutations
        self.assertEqual(len(m.QUERY_PLAN),65)
        self.assertEqual(m.QUERY_PLAN[:5],m.PLAN[:5])
        self.assertEqual(set(m.QUERY_PLAN[5:]),{
            (client,server,query) for client,server in permutations(m.STACKS,2)
            for query in ("href=/nested/test","href=/nested*","href=/nested")})
        for i,q in enumerate(m.FILTERS,1):
            for j,other in enumerate(m.FILTERS,1):
                if i!=j:
                    with self.assertRaises(wire.Mismatch):
                        m.emitted(m.reference("coaptic",i),1234,other)

    def test_roster(self):
        self.assertEqual(len(m.PLAN),37)
        self.assertEqual(len(set(m.PAIRS)),20)
        self.assertTrue(all(a!=b for a,b in m.PAIRS))
        for i,q in enumerate(m.FILTERS,1):
            raw=m.reference("libcoap",i)
            self.assertEqual(m.emitted(raw,1234,q).options[-1],(15,q.encode()))
            with self.assertRaises(wire.Mismatch):
                m.emitted(raw,1234,"")

    def test_strict_prefix_empty_and_ignored(self):
        full,hit,empty=response(FULL),response(NESTED),response(b"",b"")
        baseline=m.links(full)
        self.assertEqual(m.classify([hit,hit,empty],baseline),"filtered")
        self.assertEqual(m.classify([full]*3,baseline),"ignored")
        for answers in ([hit,hit,hit],[full,hit,empty],[hit,empty,empty],
                        [hit,hit,response(b"",b"\xc0")],
                        [response(NESTED,b""),hit,empty],
                        [full,full,response(FULL+b",</test>")]):
            with self.assertRaises(wire.Mismatch):
                m.classify(answers,baseline)

    def test_receipt_and_relay(self):
        request=m.reference("aiocoap",0)
        message=wire.decode(request)
        reply=wire.response(wire.ACK,69,message.mid,message.token,FULL,b"\xc1\x28")
        row=dict(spec=["coaptic","aiocoap",""],exit=0,server=dict(port=1),client=dict(port=2),
                 result="RESULT 69 "+FULL.hex(),packets=[
                    dict(direction=key,local_port=a,peer_port=b,hex=raw.hex())
                    for key,a,b,raw in (("client-to-relay",3,2,request),("relay-to-server",4,1,request),
                                        ("server-to-relay",4,1,reply),("relay-to-client",3,2,reply))])
        directory=dict(status="PASS",links=[s.decode() for s in m.links(response(FULL))])
        def grade(r):
            return m.trial_result(r,directory)["status"]
        self.assertEqual(grade(row),"PASS")
        self.assertEqual(grade(dict(row,result="RESULT 69")),"FAIL")
        self.assertEqual(grade(dict(row,exit=1)),"FAIL")
        for edit in (lambda r:r["packets"][3].update(hex=(reply+b"x").hex()),
                     lambda r:r["client"].update(port=1),
                     lambda r:r["packets"][0].update(peer_port=7),
                     lambda r:r["packets"].pop()):
            changed=deepcopy(row)
            edit(changed)
            with self.assertRaises(ValueError):
                grade(changed)

        def substitute(packet):
            changed=deepcopy(row)
            for frame in changed["packets"][2:]:
                frame.update(hex=packet.hex())
            changed["result"]="RESULT 69 "+wire.decode(packet).body.hex()
            self.assertEqual(grade(changed),"FAIL")
        for offset in (3,4,len(reply)-2):
            copy=bytearray(reply)
            copy[offset]^=1
            substitute(bytes(copy))
        for opts in (b"",b"\xc1\x32",b"\xc1\x28\xd1\x03\x01",b"\xc1\x28\xb1\x00"):
            substitute(wire.response(wire.ACK,69,message.mid,message.token,FULL,opts))


if __name__=="__main__":
    unittest.main()
