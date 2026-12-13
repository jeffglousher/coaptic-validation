"""Offline reverse EDHOC replay tests. No native trials or network access."""
from copy import deepcopy
import json
import unittest
from unittest.mock import AsyncMock,Mock,patch
from types import SimpleNamespace

import reverse_handshake as r
from reverse_handshake import GO,RUST,p

SUITE="f"*40


def fixture():
    doc=r.header(SUITE,True)
    rows=doc["rows"]=[]
    for i,(client,fault) in enumerate(r.CASES,1):
        base=i*100
        bindings={impl:r.binding(impl,role,role+100,1_700_000_000_000_000+base) for role,impl in enumerate(p.sides(client))}
        events=[]
        for n in range(1,(fault or 4)+1):
            sha=p.digest(bytes([i,n]))
            out=p.digest(bytes([i,n,1])) if fault==n else sha
            events.append(r.event(n,client,fault,sha,out,base+2*n,base+2*n+1))
        work=dict(sessions=r.expected_sessions(client,fault),exits=r.exits(fault),
                  exporters=[] if fault else [dict(label=l,context_bytes=c,length=z,equal=True)
                                               for l,c,z in p.EXPORT],
                  receiver_stdout_bytes=0 if fault else None,rust_done=base+20,go_done=base+30,
                  waiting_go=dict(running=True,stdin_open=True) if fault in (2,3) else None,
                  close_go=base+25 if fault in (2,3) else None)
        rows.append(dict(initiator=client,fault=fault,start=base,ready=base+1,end=base+40,
                         bindings=bindings,events=events,issue=None,work=work,status="PASS",
                         error_delivery="NOT TESTED"))
    return doc


def verify(doc):
    return r.verify(doc,doc["suite"],diagnostic=True)


def attacks(doc):
    """Re-usable on an independently pinned diagnostic, without fabricating a new capture."""
    count=0
    def reject(change):
        nonlocal count
        trial=deepcopy(doc)
        change(trial)
        try:
            verify(trial)
        except ValueError:
            count+=1
            return
        raise AssertionError("changed evidence accepted")

    reject(lambda d:d["rows"].reverse())
    reject(lambda d:d["rows"].pop())
    reject(lambda d:d["build"].update(core="c"*40))
    reject(lambda d:d.update(driver="a"*64))
    reject(lambda d:d["host"].update(psutil="0.0.0"))
    reject(lambda d:d["policy"]["references"].remove("9528#section-9.7"))
    reject(lambda d:d["rows"][2].update(bindings=d["rows"][0]["bindings"]))
    reject(lambda d:d["rows"][4]["bindings"].update(coaptic=d["rows"][2]["bindings"][RUST]))
    reject(lambda d:d["policy"].update(error_delivery="PASS"))
    reject(lambda d:d["rows"][0]["work"]["exporters"].pop())
    reject(lambda d:d["rows"][1]["work"]["exporters"][2].update(equal=1))
    reject(lambda d:d["rows"][0]["work"]["exporters"][3].update(length=255))
    reject(lambda d:d["rows"][0]["work"]["sessions"][RUST].update(principal="a"*64))
    reject(lambda d:d["rows"][1]["work"]["sessions"][GO].update(peer_ccs_sha256="b"*64))
    reject(lambda d:d["rows"][4]["work"]["sessions"].pop(GO))
    reject(lambda d:d["rows"][4]["work"].update(close_go=d["rows"][4]["work"]["rust_done"]+1))
    reject(lambda d:d["rows"][3]["events"][0].update(
        input_sha256=d["rows"][0]["events"][0]["input_sha256"],
        output_sha256=d["rows"][0]["events"][0]["output_sha256"]))
    for index in (2,3,4):
        for mutate in (
            lambda v:v.update(error_delivery="PASS"),
            lambda v:v.update(issue="timeout"),
            lambda v:v.update(status="FAIL"),
            lambda v:v.update(fault=bool(v["fault"])),
            lambda v:v.update(initiator=v["events"][1]["sender"]),
            lambda v:v.update(end=v["start"]+r.BUDGET+1),
            lambda v:v.update(ready=v["start"]),
            lambda v:v["bindings"][GO].update(image=r.IMAGES[RUST]),
            lambda v:v["bindings"][GO].update(pid=v["bindings"][RUST]["pid"]),
            lambda v:v["bindings"][GO].update(pid=2**32),
            lambda v:v["events"].pop(),
            lambda v:v["events"][-1].update(output_sha256=v["events"][-1]["input_sha256"]),
            lambda v:v["events"][-1].update(sender=RUST),
            lambda v:v["events"][-1].update(xor_sha256="f"*64),
            lambda v:v["events"][0].update(output_sha256="e"*64),
            lambda v:v["events"][-1].update(sent=v["events"][-1]["seen"]),
            lambda v:v["work"].update(receiver_stdout_bytes=False),
            lambda v:v["work"].update(receiver_stdout_bytes=1),
            lambda v:v["work"].update(rust_done=v["events"][-1]["sent"]),
            lambda v:v["work"]["exits"][RUST].update(code=True),
            lambda v:v["work"]["exits"][RUST].update(error="peer closed input"),
            lambda v:v["work"]["exits"][RUST].update(error="Parsing"),
            lambda v:v["work"]["exits"][GO].update(error="ERROR watchdog timeout"),
            lambda v:v["work"]["sessions"].update(coaptic=p.session(RUST,0)),
            lambda v:v["work"].update(exporter_sha256="f"*64),
        ):
            reject(lambda d:mutate(d["rows"][index]))
    for i in (2,3):
        reject(lambda d:d["rows"][i]["work"].update(close_go=d["rows"][i]["work"]["rust_done"]))
        reject(lambda d:d["rows"][i]["work"]["waiting_go"].update(running=False))
        reject(lambda d:d["rows"][i]["work"]["waiting_go"].update(stdin_open=False))
    return count


class EarlyExit(unittest.IsolatedAsyncioTestCase):
    async def test_generic_go_failure_cannot_substitute_for_waiting_sender(self):
        for index in (2,3):
            row=fixture()["rows"][index]
            for code,closing in ((1,False),(None,True)):
                rust=SimpleNamespace(wait=AsyncMock(return_value=1),
                    stdout=SimpleNamespace(readline=AsyncMock(return_value=b""),
                                           read=AsyncMock(return_value=b"")),
                    stderr=SimpleNamespace(read=AsyncMock(side_effect=[b"Authentication\n",b""])))
                sender=SimpleNamespace(returncode=code,
                    stdin=SimpleNamespace(is_closing=Mock(return_value=closing),close=Mock()))
                with patch.object(r,"identity",return_value=row["bindings"][GO]):
                    with self.assertRaisesRegex(ValueError,"already stopped"):
                        await r.receipts(row,{GO:sender,RUST:rust})
                sender.stdin.close.assert_not_called()


class Reverse(unittest.TestCase):
    def test_all_control_mutations(self):
        doc=fixture()
        self.assertEqual(verify(doc),["PASS"]*5)
        self.assertEqual(attacks(doc),98)

    def test_changed_direction_and_digest(self):
        doc=fixture()
        raw=json.dumps(doc,sort_keys=True).encode()
        self.assertEqual(r.replay(raw,SUITE,p.digest(raw),diagnostic=True),["PASS"]*5)
        lf=raw+b"\n"
        self.assertEqual(r.replay(raw+b"\r\n",SUITE,p.digest(lf),diagnostic=True),["PASS"]*5)
        with self.assertRaises(ValueError):
            r.replay(raw+b"\n",SUITE,p.digest(raw),diagnostic=True)
        with self.assertRaises(ValueError):
            r.verify(doc,SUITE)
        with self.assertRaises(ValueError):
            r.verify(doc,"0"*40,diagnostic=True)

    def test_failed_clean_session_cannot_qualify_receiver(self):
        for i,affected in ((0,[2,4]),(1,[3])):
            doc=fixture()
            row=doc["rows"][i]
            row["work"]["exporters"][0]["equal"]=False
            row["status"]="FAIL"
            with self.assertRaises(ValueError):
                verify(doc)
            for j in affected:
                doc["rows"][j]["status"]="PARTIAL"
            results=verify(doc)
            self.assertEqual(results[i],"FAIL")
            self.assertEqual(results.count("PARTIAL"),len(affected))

    def test_timeout_and_early_exit_never_pass(self):
        for issue in ("relay","deadline","receipt"):
            doc=fixture()
            row=doc["rows"][2]
            row.update(issue=issue,work=None)
            with self.assertRaises(ValueError):
                verify(doc)
            row["status"]="PARTIAL"
            self.assertEqual(verify(doc)[2],"PARTIAL")
        row.update(ready=None,events=[],issue="startup",status="BLOCKED")
        self.assertEqual(verify(doc)[2],"BLOCKED")
        row["events"]={}
        with self.assertRaisesRegex(ValueError,"list"):
            verify(doc)

    def test_corrupted_message_accepted_is_not_inconclusive(self):
        for i in (2,3,4):
            doc=fixture()
            row=doc["rows"][i]
            fail=dict(at=row["start"]+15)
            if i==4:
                fail["session"]=p.session(RUST,0)
            else:
                n=row["fault"]+1
                fail.update(next_message=n,size=p.LENGTHS[n-1],next_sha256=p.digest(b"unexpected"))
            row.update(issue="accepted-corruption",work=fail,status="FAIL")
            self.assertEqual(verify(doc)[i],"FAIL")
            row["status"]="PASS"
            with self.assertRaises(ValueError):
                verify(doc)

    def test_exact_mutation_at_acquisition(self):
        for n in (2,3,4):
            prefix=p.PREFIX[n-1]
            raw=prefix+bytes(p.LENGTHS[n-1]-len(prefix))
            for fault in (0,n):
                delivered,_=r.relay(raw,n,dict(fault=fault,events=[]))
                expected=raw[:-1]+bytes([int(bool(fault))])
                self.assertEqual(delivered,expected)
            wrong=raw[:-1]+b"\x02"
            with patch.object(p,"relay",return_value=(wrong,{})):
                with self.assertRaises(ValueError):
                    r.relay(raw,n,dict(fault=n,events=[]))


if __name__=="__main__":
    unittest.main()
