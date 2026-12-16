"""Independent length vectors and server verdict checks, no network."""
from copy import deepcopy
import unittest

import roles_token_server as s


class ServerTokens(unittest.TestCase):
    def test_offsets_against_bytes(self):
        for length,nibble,ext in [(0,0,""),(8,8,""),(9,9,""),(12,12,""),(13,13,"00"),
                                  (32,13,"13"),(33,13,"14"),(268,13,"ff"),(269,14,"0000"),
                                  (270,14,"0001"),(65804,14,"ffff")]:
            self.assertEqual((nibble,bytes.fromhex(ext)),s.encode(length))
            payload=b"x"*length
            packet=bytes((64+nibble,1,0,1))+bytes.fromhex(ext)+payload
            self.assertEqual(s.token(packet+b"end"),(payload,b"end"))
            with self.assertRaises(s.wire.Mismatch):
                s.token(packet[:-1])
        for n in (-1,True,65805):
            with self.assertRaises(ValueError):
                s.encode(n)
        for bad in ("4f010001","4e01000100","4d010001","09010001"):
            with self.assertRaises(s.wire.Mismatch):
                s.token(bytes.fromhex(bad))

    def test_echo_checks_last_byte(self):
        for i,n in enumerate(s.LENGTHS):
            tx=s.packet(i)
            content,options=s.token(tx)
            self.assertEqual(len(content),n)
            self.assertEqual(options,b"\x50" if i==s.DISCOVERY else b"\xb4test")
            head=bytes([tx[0]+32,69])+tx[2:-len(options)]
            self.assertEqual(s.classify(tx,head+b"\xffqualification"),("echo",69))
            wrong=head[:-1]+bytes([head[-1]^1])+b"\xffqualification"
            self.assertEqual(s.classify(tx,wrong),("unmatched",None))
            self.assertEqual(s.classify(tx,b"\x70\x00"+tx[2:4]),("reset",None))

    def test_discovery_is_not_service(self):
        for code in (128,163):
            self.assertEqual(s.decision(s.DISCOVERY,"wide","refused",code,False)[0],"PASS")
            self.assertNotEqual(s.decision(4,"wide","refused",code,False)[0],"PASS")
        self.assertEqual(s.decision(7,"wide","refused",128,False)[0],"PASS")
        self.assertEqual(s.decision(7,"wide","echo",69,False)[0],"PARTIAL")
        self.assertEqual(s.decision(7,"wide","reset",None,False)[0],"FAIL")
        self.assertEqual(s.decision(7,"common","reset",None,False)[0],"PARTIAL")
        self.assertEqual(s.decision(9,"wide","echo",69,True)[0],"PARTIAL")

    def test_time_and_recovery(self):
        events=[]
        for i in range(len(s.LENGTHS)):
            tx=s.packet(i)
            reply=b"\x70\x00"+tx[2:4]
            if i in (0,1,5,11):
                reply=bytes([tx[0]+32,69])+tx[2:-5]+b"\xffqualification"
            events.append(dict(tx=tx.hex(),rx=reply.hex(),ns=500+i,span_ns=500+i,
                               series=[dict(packet=reply.hex(),at=500+i,end=500+i,action=None)],
                               window=dict(ns=s.window.SPAN+i,ports={"server":[1,2]},extra=[])))
        row=dict(events=events,actor="coaptic",profile="common",ns=3_000_000_000)
        check=s.review(row)
        self.assertEqual(check["results"][2]["verdict"],"FAIL")
        self.assertEqual(check["results"][11]["verdict"],"PASS")
        for defect in ("missing","timeout","port","time","tx","window","copied","oversize"):
            bad=deepcopy(row)
            if defect=="missing":
                bad["events"].pop()
            if defect=="timeout":
                bad["events"][5]["rx"]=None
            if defect=="port":
                bad["events"][2]["window"]["ports"]["server"][1]=3
            if defect=="time":
                bad["ns"]=1
            if defect=="tx":
                bad["events"][3]["tx"]=bad["events"][4]["tx"]
            if defect=="copied":
                bad["events"][5]["window"]=deepcopy(bad["events"][2]["window"])
            if defect=="oversize":
                tx=s.packet(9)
                bad["events"][9]["rx"]=(bytes([tx[0]+32,128])+tx[2:-5]+b"\xff"+b"x"*66000).hex()
                bad["events"][9]["series"][0]["packet"]=bad["events"][9]["rx"]
            if defect=="window":
                bad["events"][4]["window"]["ns"]=1
            with self.subTest(defect=defect),self.assertRaises(ValueError):
                s.review(bad)

    def test_archived_boundary_cannot_be_relabelled(self):
        import roles_token_run as campaign
        for original in campaign.original("token-1")["rows"]:
            row=dict(original,nonce="f"*32,port=1)
            with self.subTest(client=row["client"]),self.assertRaisesRegex(ValueError,"copied boundary"):
                campaign.compare_times(dict(servers=[],clients=[row]),{})
            if row["events"]:
                with self.assertRaisesRegex(ValueError,"copied boundary timing"):
                    campaign.compare_times(dict(servers=[],clients=[dict(row,ns=row["ns"]+100)]),{})

    def test_independent_probe_groups(self):
        import roles_token_run as campaign
        first=dict(events=[dict(ns=99+i,window=dict(ns=200+i)) for i in range(12)])
        other=dict(events=[dict(ns=400+i,window=dict(ns=800+i)) for i in range(12)])
        campaign.compare_times(dict(servers=[first,other],clients=[]),{})
        for start in (0,6):
            bad=deepcopy(other)
            for i in range(start,start+5):
                bad["events"][i]["ns"]=first["events"][i]["ns"]
            with self.assertRaisesRegex(ValueError,"copied"):
                campaign.compare_times(dict(servers=[first,bad],clients=[]),{})

    def test_missing_post_exit_drain(self):
        import roles_token_run as campaign
        for row in campaign.original("token-1")["rows"]:
            if row["result"]["status"] in ("PASS","NOT IMPLEMENTED"):
                self.assertEqual(campaign.client_result(row),row["result"])
                end=row["events"][-1]["end"] if row["events"] else 0
                bad=dict(row,ns=end+1)
                with self.assertRaisesRegex(ValueError,"short post-exit"):
                    campaign.client_result(bad)

    def test_separate_discovery_both_arrival_orders(self):
        tx=s.packet(s.DISCOVERY)
        empty="6000"+tx[2:4].hex()
        for kind,ack in [(4,"60004321"),(5,None)]:
            reply=bytes([kind*16+13,132,67,33])+tx[4:-1]
            self.assertEqual(s.classify(tx,reply),("other response",132))
            for order in [[(empty,None),(reply.hex(),ack)],[(reply.hex(),ack),(empty,None)]]:
                series=[dict(packet=raw,action=action,at=t*100,end=t*100+1)
                        for t,(raw,action) in enumerate(order,1)]
                event=dict(tx=tx.hex(),rx=series[0]["packet"],ns=100,span_ns=210,series=series,
                           window=dict(ports={"server":[5,6]},ns=s.window.SPAN,extra=[]))
                def grade(e):
                    return s.check_event(s.DISCOVERY,"wide",e)["verdict"]
                self.assertEqual(grade(event),"PASS")
                short=dict(event,series=series[:1])
                with self.assertRaisesRegex(ValueError,"missing wait"):
                    grade(short)
                self.assertEqual(grade(dict(short,span_ns=s.WAIT)),"PARTIAL")
                bad=deepcopy(event)
                bad["series"][0]["action"]="6000ffff"
                with self.assertRaisesRegex(ValueError,"acknowledgement"):
                    grade(bad)

    def test_distinct_separate_mid_namespace(self):
        events=[]
        for i in range(len(s.LENGTHS)):
            tx=s.packet(i)
            mid=b"\x13\x00"  # same as the first request, in the independent sender space
            reply=bytes([tx[0]+16*(i%2),69])+mid+tx[4:-len(s.token(tx)[1])]+b"\xffqualification"
            empty="6000"+tx[2:4].hex()
            frames=[dict(packet=empty,action=None,at=1,end=2),
                    dict(packet=reply.hex(),action="60001300" if not i%2 else None,at=3,end=4)]
            events.append(dict(tx=tx.hex(),rx=empty,ns=1,span_ns=5,series=frames,
                               window=dict(ns=s.window.SPAN+i,ports={"server":[1,2]},extra=[])))
        row=dict(events=events,actor="libcoap",profile="common",ns=3_000_000_000)
        results=s.review(row)["results"]
        self.assertEqual(results[0]["verdict"],"PASS")
        for result in results[1:]:
            self.assertEqual(result["verdict"],"FAIL")
            self.assertIn("MID reused",result["reason"])
        with self.assertRaisesRegex(ValueError,"exchange lifetime"):
            s.review(dict(row,ns=247_000_000_000))
