"""Counterexamples to schedule, build, relay and client-completion claims."""
from copy import deepcopy
from hashlib import sha256
from pathlib import Path
import unittest

import roles_token_pairs as p
import roles_token_directions as campaign
import rs_length_build as builder


def msg(n=9,mid=15,probe=False,client="coaptic"):
    length,ext = p.srv.encode(n)
    tok = bytes(range(1,n+1)) if client!="libcoap" or probe else bytes(range(160,160+n))
    return bytes([64+length,1,0,mid])+ext+tok+(b"\x50" if probe else b"\xb4test")


def frame(side,packet,at,send):
    return dict(side=side,packet=packet.hex(),at=at,wrong=None,guard=None,
                write=at+10 if send is not None else None,sent=None if send is None else send.hex(),end=at+20)


def sample(client="coaptic",n=9,other="libcoap"):
    native = other not in p.FIXTURES
    row = dict(client=client,server=other,profile="wide" if native else "fixture",length=n,
               nonce="1"*32,events=[],killed=False,exit=0,ns=200_000_000,
               window=dict(ports=dict(client=[1,2]),extra=[],ns=p.srv.window.SPAN))
    if native:
        row["window"]["ports"]["server"]=[3,4]
    at = 100
    for probe in ([True,False] if client=="libcoap" else [False]):
        tx = msg(32 if probe else n,14 if probe else 15,probe,client)
        wrong,rx = p.stimulus(row,tx,"probe" if probe else "get")
        event = frame("client",tx,at,tx if native else rx)
        row["events"].append(event)
        if native:
            row["events"].append(frame("server",rx,at+50,rx))
        elif wrong:
            event.update(wrong=wrong.hex(),guard=at+5,write=at+p.GUARD+5,end=at+p.GUARD+10)
        at += 100
    row["output"]=dict(first=100_000_000,eof=110_000_000,stdout="RESULT 69 "+p.body(row,tx).hex()+"\n",
                       stderr=sha256(b"").hexdigest())
    return row


class TestRelay(unittest.TestCase):
    def test_roster(self):
        self.assertEqual(119,len(p.SLOTS))
        self.assertEqual(list(p.prior.plan()),[(a,b,n) for a,b,_,n in p.SLOTS[:20]])
        self.assertEqual(2,p.SLOTS.count(("coap-rs","challenge","fixture",8)))
        self.assertEqual({(a,b) for a in p.LENGTHS for b in p.LENGTHS if a!=b},
                         {(a,b) for a,b,v,_ in p.SLOTS if v=="common"})
        self.assertEqual(12,len({(a,b) for a,b,v,_ in p.SLOTS if v=="common" and "coaptic" not in (a,b)}))

    def test_reuse_retained_reader(self):
        for c,s,n in p.prior.plan():
            r = p.verified(sample(c,n,s))
            self.assertEqual((r["status"],r["retained"]),("PASS","PASS"))

    def test_extended_controls(self):
        for n in (8,9,12,13):
            self.assertEqual("PASS",p.verified(sample("coap-rs",n,"challenge"))["status"])
        r = sample("coap-rs",13,"challenge")
        r["nonce"]="2"*32
        with self.assertRaises(ValueError):
            p.verified(r)

    def test_missing_extension(self):
        raw = msg(13)
        tx = raw[:4]+raw[5:]
        row = sample("coap-rs",13)
        row["events"] = [frame("client",tx,100,None)]
        status = p.verified(row)
        self.assertEqual((status["status"],status["sent"]),("FAIL",0))
        row["events"] = [frame("client",tx,100,tx)]
        with self.assertRaises(ValueError):
            p.verified(row)

    def test_relay_rejects_rewrites(self):
        for i in (0,1):
            row = sample()
            row["events"][i]["sent"]+="00"
            with self.assertRaises(ValueError):
                p.verified(row)

    def test_single_and_double_ack_scope(self):
        for client in p.LENGTHS:
            n = p.LENGTHS[client][0]
            self.assertIn((client,"reference","fixture",n),p.SLOTS)
            self.assertIn((client,"challenge","fixture",n),p.SLOTS)
        row = sample(other="reference")
        row["output"]["stdout"]="RESULT 69 77726f6e67\n"
        self.assertIn("wrong-suffix",p.verified(row)["reason"])
        row["output"]["stdout"]="TIMEOUT\n"
        self.assertIn("undetermined",p.verified(row)["reason"])
        normal = sample(other="challenge")
        self.assertIsNone(normal["events"][0]["wrong"])
        self.assertEqual("PASS",p.verified(normal)["status"])

    def test_wrong_guard(self):
        row = sample(other="reference")
        row["events"][0]["write"]-=1
        with self.assertRaises(ValueError):
            p.verified(row)

    def test_receipt_order(self):
        for server in ("reference","challenge","libcoap"):
            r = sample(other=server)
            r["output"]["first"]=r["events"][-1]["write"]-1
            self.assertEqual("FAIL",p.verified(r)["status"])

    def test_repeated_ack_after_receipt(self):
        row = sample()
        copy = deepcopy(row["events"])
        for e in copy:
            for k in ("at","write","end"):
                e[k] += 105_000_000
        row["events"].extend(copy)
        status = p.verified(row)
        self.assertTrue(status["receipt"])
        self.assertEqual("PARTIAL",status["status"])

    def test_diagnostics(self):
        r = sample()
        r["output"]["stderr"]="a"*64
        self.assertEqual("PARTIAL",p.verified(r)["status"])

    def test_bad_receipt_and_deadline(self):
        for change in ("receipt","time","exit"):
            r = sample()
            if change=="receipt":
                r["output"]["stdout"]+="another\n"
            elif change=="exit":
                r["exit"]=1
            else:
                r["ns"]=p.POLICY["deadline_ns"]+1
            self.assertEqual("FAIL",p.verified(r)["status"])

    def test_probe_is_not_service(self):
        r = sample("libcoap",32,"coaptic")
        r["events"]=r["events"][:2]
        res = p.verified(r)
        self.assertTrue(res["recognized"])
        self.assertFalse(res["useful"])
        self.assertEqual("PARTIAL",res["status"])

    def test_header_body_and_mids(self):
        for idx in (1,2,5,-1):
            r = sample()
            raw = bytearray.fromhex(r["events"][-1]["packet"])
            raw[idx]^=1
            r["events"][-1] = frame("server",raw,150,raw)
            self.assertEqual("FAIL",p.verified(r)["status"])
        r = sample("libcoap",12,"coaptic")
        raw = msg(12,14,client="libcoap")
        r["events"][2]=frame("client",raw,200,raw)
        self.assertIn("reused",p.verified(r)["reason"])

    def test_extra_and_ports(self):
        r = sample()
        r["window"]["extra"]=[dict(channel="server",at=5,packet="60000001")]
        self.assertEqual("PARTIAL",p.verified(r)["status"])
        r["window"]["ports"]["client"][1]=4
        with self.assertRaises(ValueError):
            p.verified(r)

    def test_unsent_decoy_and_impossible_timeout(self):
        from roles_token_evidence import diagnostics
        row = sample("libcoap",8,"reference")
        row["output"]["stdout"]="RESULT 69 77726f6e67\n"
        diagnostics(row)
        row["output"]["first"]=1
        with self.assertRaises(ValueError):
            diagnostics(row)
        row["output"]["first"]=100_000_000
        row["events"].pop()
        with self.assertRaises(ValueError):
            diagnostics(row)
        row = sample("coap-rs",9,"challenge")
        row["output"]["stdout"]="TIMEOUT\n"
        with self.assertRaises(ValueError):
            diagnostics(row)

    def test_copied_span(self):
        r = sample()
        duplicate = deepcopy(r)
        duplicate.update(nonce="5"*32,ns=r["ns"]+1)
        duplicate["output"]["eof"]+=1
        with self.assertRaises(ValueError):
            campaign.distinct([r,duplicate],[])

    def test_rewrapped_history(self):
        wide = campaign.base.original("wide-1")["rows"]
        self.assertEqual(len(wide),20)
        for old in wide:
            r = sample(old["client"],old["length"],old["server"])
            r["ns"] = old["ns"]
            for i,e in enumerate(old["events"]):
                src = i if old["server"]=="reference" else 2*i
                dest = i if old["server"]=="reference" else 2*i+1
                r["events"][dest]["end"] = r["events"][src]["at"]+e["ns"]
            with self.assertRaisesRegex(ValueError,"copied wide"):
                campaign.distinct([r],[])

    def test_only_length_cli_changed(self):
        root = Path(__file__).resolve().parent.parent
        before = (root/builder.EXAMPLE.replace("rs-lengths","rs-extended")).read_text()
        expected = before.replace("rs-extended PORT 8|9","rs-lengths PORT 8|9|12|13")
        expected = expected.replace('        "9" => 9,','        "9" => 9,\n        "12" => 12,\n        "13" => 13,')
        actual = (root/builder.EXAMPLE).read_text()
        expected = expected.replace('|| io::Error::new(io::ErrorKind::InvalidInput, "usage: rs-lengths PORT 8|9|12|13");',
                                    '|| {\n        io::Error::new(\n            io::ErrorKind::InvalidInput,\n'
                                    '            "usage: rs-lengths PORT 8|9|12|13",\n        )\n    };')
        self.assertEqual(expected,actual)
        self.assertEqual(builder.COMMAND[:len(builder.pins.RUST_CMD)],builder.pins.RUST_CMD)
