"""Offline controls. Run unittest alone or pass a digest-pinned acquisition directly."""
import argparse
import copy
from hashlib import sha256
import json
from pathlib import Path
import sys
import unittest

import aiocoap
import provider_oscore as p


def receipt():
    return dict(schema="coaptic-peer/2",event="response",peer=p.GO,stack=p.STACK[p.GO],
                transport="oscore",host_start=10,host_receipt=900,host_exit=1010,
                host_total_ns=1000,host_total_us=1.0,elapsed_ns=0,echo_retries=0,
                rejected_responses=0,exit_code=0,code=69,payload_hex=p.PUBLIC.hex(),
                clock=dict(name="time.Since",resolution_ns=None))


def requests():
    ctx=p.oracle.FixtureContext(server=False,sequence=10)
    messages=[]
    for value in (b"alpha",b"beta",b"",b""):
        m=aiocoap.Message(code=aiocoap.PUT if value else aiocoap.GET,
                          payload=value,uri_path=("methods",))
        if value:
            m.opt.content_format=42
        messages.append(ctx.protect(m)[0])
    return messages


def server_evidence():
    """Produce the expected packets without consulting the adapter or the acquisition routines."""
    row=dict(start=1,server=p.ready(p.GO,60002),local=60003,events=[],callbacks=[])
    t=10
    alpha,beta,first,last=requests()
    for n,m in enumerate((alpha,alpha,beta,first,beta,alpha,last),1):
        token=n.to_bytes(3,"big")
        m.mid,m.mtype,m.token=1200+n,aiocoap.CON,token
        request=m.encode()
        if n==3:
            request=request[:-1]+bytes([request[-1]^1])
        outcome,count,code,body=(
            ("write",1,65,b""),("replay",1,129,p.REPLAY),("decrypt",1,128,p.BAD),
            ("read",1,69,b"alpha"),("write",2,68,b""),("replay",2,129,p.REPLAY),
            ("read",2,69,b"beta"))[n-1]
        reply=aiocoap.Message(code=aiocoap.Code(code),payload=body)
        if code>=128:
            reply.opt.max_age=0
        else:
            context=p.oracle.FixtureContext(server=True)
            _,binding=context.unprotect(p.oracle.incoming(request))
            reply,_=context.protect(reply,binding)
        reply.mid,reply.token,reply.mtype=m.mid,token,aiocoap.ACK
        row["events"].append(dict(start=t,sent=t+50,received=t+80,closed=t+80+p.QUIET,
                                  request=request.hex(),response=reply.encode().hex(),
                                  sender=[p.ADDRESS,60002]))
        row["callbacks"].append(dict(code=code,outcome=outcome,updates=count,
                                    mid=m.mid,token_hex=token.hex(),ordinal=n,peer=p.GO,
                                    stack=p.STACK[p.GO],transport="oscore",
                                    schema="coaptic-peer/2",event="handled"))
        t+=p.QUIET+100
    return dict(row,end=t)


class TestProvider(unittest.TestCase):
    def test_raw_coarse_clock_needs_independent_causality(self):
        e=receipt()
        p.go_clock(e,1,100,800,1200)
        p.receipt(e,p.GO,69,p.PUBLIC,700,1199)
        for change in (dict(host_start=100),dict(host_receipt=800),dict(host_exit=900),
                       dict(host_total_ns=1),dict(host_receipt=False)):
            with self.assertRaises(ValueError):
                p.go_clock(dict(e,**change),1,100,800,1200)

    def test_negative_budgets_do_not_include_teardown(self):
        e = dict(receipt(), event="error", host_receipt=1_500_000_010, host_exit=1_600_000_010,
                 host_total_ns=1_600_000_000, elapsed_ns=1_500_000_000)
        p.go_clock(e, 1, 50_000_010, 1_499_999_910, 1_700_000_000)
        with self.assertRaisesRegex(ValueError, "early timeout"):
            p.go_clock(e, 1, 1_499_999_910, 1_499_999_910, 1_700_000_000)
        elapsed = 1_500_000_000
        ce = dict(schema="coaptic-peer/2",event="response",code=128,payload_hex=p.BAD.hex(),
                  exit_code=0,host_total_ns=2*p.NS,host_total_us=2e6,elapsed_ns=elapsed,
                  elapsed_us=elapsed/1000,clock=dict(name="QueryPerformanceCounter",resolution_ns=100))
        p.receipt(ce,p.C,128,p.BAD,1,2*p.NS)
        for ns in (elapsed+1,2*p.NS):
            with self.assertRaisesRegex(ValueError, "late unprotected diagnostic"):
                p.receipt(dict(ce,elapsed_ns=ns,elapsed_us=ns/1000),p.C,128,p.BAD,1,2*p.NS)

    def test_elapsed_must_fit_wire_and_receipt_even_when_exit_is_delayed(self):
        e = dict(receipt(), host_receipt=118_000_000, host_exit=1_100_000_010,
                 host_total_ns=1_100_000_000, elapsed_ns=42_000_000)
        def check(value):
            p.go_clock(dict(e, elapsed_ns=value), 1, 100, 42_000_100, 1_200_000_000)
        check(26_000_000)
        check(133_999_990)
        for value in (0, 25_999_999, 133_999_991, 1_000_000_000):
            with self.assertRaises(ValueError):
                check(value)

    def test_clock_and_receipt_substitution(self):
        e=receipt()
        for change in (dict(code=True),dict(payload_hex=""),dict(elapsed_ns=-1),
                       dict(elapsed_ns=1001),dict(rejected_responses=False),dict(exit_code=1)):
            with self.assertRaises(ValueError):
                p.receipt(dict(e,**change),p.GO,69,p.PUBLIC,700,1199)

    def test_callbacks_and_recovery(self):
        row=server_evidence()
        self.assertEqual(p.verify_server_control(row),dict(status="PASS",replays=2,bitflips=1,
                                                           writes=2,readbacks=2))
        for key,value in (("updates",2),("token_hex","00"),("mid",8),("outcome","write"),
                          ("ordinal",1),("code",65)):
            trial=copy.deepcopy(row)
            trial["callbacks"][1][key]=value
            with self.assertRaises(ValueError):
                p.verify_server_control(trial)

    def test_stale_or_altered_datagrams(self):
        row=server_evidence()
        for n,key in ((0,"response"),(1,"request"),(2,"request"),(4,"response"),(6,"response")):
            trial=copy.deepcopy(row)
            e=trial["events"][n]
            packet=bytes.fromhex(e[key])
            e[key]=(packet[:-1]+bytes([packet[-1]^1])).hex()
            with self.assertRaises((ValueError,AssertionError)):
                p.verify_server_control(trial)
        row["events"][2]["sent"]=row["events"][2]["start"]
        with self.assertRaises(ValueError):
            p.verify_server_control(row)

    def test_refusal_checked_independently(self):
        req=p.oracle.incoming(bytes.fromhex("4101123401b474657374"))
        payload=b"Decryption failed"
        error=bytes.fromhex("6180123401d001ff")+payload
        p.response_error(error,req,128,b"\xd0\x01",payload)
        for packet in (error[0:5]+error[7:],error[:2]+b"\0\0"+error[4:],error+b"x"):
            with self.assertRaises(ValueError):
                p.response_error(packet,req,128,b"\xd0\x01",payload)


def attack(doc):
    """Recheck the complete capture for common evidence substitution errors."""
    suite=doc["suite"]
    p.verify(doc,suite,allow_diagnostic=True)
    count=0

    def reject(edit):
        nonlocal count
        changed=copy.deepcopy(doc)
        edit(changed)
        try:
            p.verify(changed,suite,allow_diagnostic=True)
        except (ValueError,AssertionError):
            count+=1
            return
        raise AssertionError("accepted mutation "+str(count+1))

    def pad_exit(d):
        row = d["client_control"]
        event = row["event"]
        delta = p.NS
        event.update(elapsed_ns=delta, host_exit=event["host_exit"]+delta,
                     host_total_ns=event["host_total_ns"]+delta)
        event["host_total_us"] = event["host_total_ns"]/1000
        for obj, key in ((row, "finish"), (row, "end"), (d, "end")):
            obj[key] += delta

    for edit in (
        pad_exit,
        lambda d:d["client_control"]["event"].update(elapsed_ns=0),
        lambda d:d["manifest"]["binaries"].update({p.GO:"0"*64}),
        lambda d:d.update(build_log=d["build_log"]+"unverified"),
        lambda d:d["grades"]["server_control"].update(writes=2.0),
        lambda d:d["rows"].pop(p.DIRECTIONS[1]),
        lambda d:d["server_control"]["events"][1].update(response=d["server_control"]["events"][0]["response"]),
        lambda d:d["server_control"]["callbacks"][2].update(updates=2),
        lambda d:d["client_control"]["event"].update(rejected_responses=0),
        lambda d:d["client_control"]["flipped"].update(packet=d["client_control"]["intact"]["packet"]),
        lambda d:d["client_control"]["intact"].update(destination=[p.ADDRESS,7]),
        lambda d:d["client_control"]["event"].update(host_receipt=d["client_control"]["intact"]["start"]),
    ):
        reject(edit)
    for name in p.DIRECTIONS:
        def exchanges(d):
            return d["rows"][name]["exchanges"]
        for edit in (
            lambda d:exchanges(d)[0]["trace"][0].update(forwarded_hex="00"),
            lambda d:exchanges(d)[0]["trace"][0].update(source=exchanges(d)[0]["trace"][0]["relay"]),
            lambda d:exchanges(d)[1]["event"].update(code=69),
            lambda d:exchanges(d)[2]["trace"].pop(),
            lambda d:exchanges(d)[2]["event"].update(event="response",code=65),
            lambda d:exchanges(d)[3]["event"].update(payload_hex=""),
            lambda d:exchanges(d)[4]["trace"].reverse(),
            lambda d:exchanges(d)[5].update(finish=exchanges(d)[5]["trace"][-1]["time_ns"]),
            lambda d:exchanges(d)[5].update(closed=exchanges(d)[5]["finish"]+1),
        ):
            reject(edit)
    return count


if __name__=="__main__":
    if len(sys.argv)==1:
        unittest.main()
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("record",type=Path)
    parser.add_argument("--suite",required=True)
    parser.add_argument("--sha256",required=True)
    parser.add_argument("--diagnostic",action="store_true")
    args=parser.parse_args()
    raw=args.record.read_bytes().replace(b"\r\n",b"\n")
    p.require(sha256(raw).hexdigest()==args.sha256,"wrong digest")
    doc=json.loads(raw)
    p.verify(doc,args.suite,allow_diagnostic=args.diagnostic)
    print(attack(doc),"mutations rejected")
