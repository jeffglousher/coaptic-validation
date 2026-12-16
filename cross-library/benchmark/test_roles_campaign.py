"""Offline controls for the terminal PUT and overlap schedule."""
from contextlib import nullcontext
from copy import deepcopy
import threading
import unittest
from unittest.mock import MagicMock,patch

import roles_campaign as c
from roles_campaign import w,u


class Terminal(unittest.TestCase):
    def test_schedule(self):
        self.assertEqual(c.POLICY["schedule"],[list(p) for p in u.plan()])
        self.assertEqual(len(c.POLICY["schedule"]),30)
        self.assertEqual(len(c.clients.TRIALS),6)
        self.assertEqual(set(c.clients.TRIALS.values()),set(u.STACKS))
        self.assertEqual(c.clients.MODES["pair"],"watch-pair")
        self.assertEqual(c.clients.MODES["default"],"watch")
        self.assertEqual(c.clients.MODES["coaptic"],"put")

    def test_quiet_and_missing_sockets(self):
        names=["origin","counter","client"]
        win=dict(ports=dict(origin=[1,4],counter=[2,4],client=[3,5]),ns=w.SPAN,extra=[])
        self.assertFalse(w.verify_window(win,names))
        for key in names:
            bad=deepcopy(win)
            del bad["ports"][key]
            with self.assertRaisesRegex(ValueError,"unobserved"):
                w.verify_window(bad,names)
            extra=dict(at=0,channel=key,packet="")
            self.assertEqual(w.verdict({"status":"PASS"},dict(win,extra=[extra]),names)["status"],"FAIL")
        for ns in (True,0,w.SPAN-1,2*w.NS+1):
            with self.assertRaises(ValueError):
                w.verify_window(dict(win,ns=ns),names)
        for port in ([1,4],[2,5],[2,3],[0,4],[True,4]):
            with self.assertRaises(ValueError):
                w.verify_window(dict(win,ports=dict(win["ports"],counter=port)),names)

    def test_retained_packet_bound(self):
        packet=dict(at=1,channel="client",packet="01")
        win=dict(ports=dict(client=[1,2]),ns=1,extra=[packet]*w.CAP)
        self.assertTrue(w.verify_window(win,["client"]))
        for bad in (dict(at=2),dict(packet="1F"),dict(channel="counter"),dict(at=-1),dict(other=True)):
            with self.assertRaises(ValueError):
                w.verify_window(dict(win,extra=[dict(packet,**bad)]+win["extra"][1:]),["client"])
        for count in (w.CAP-1,w.CAP+1):
            with self.assertRaises(ValueError):
                w.verify_window(dict(win,extra=[packet]*count),["client"])

    def test_seventeenth_client_datagram_fails(self):
        # Reproduce a successful process printing the correct final digest
        # even though a second copy of the last request was queued on exit.
        client="coaptic"
        row=dict(client=client,server=u.ORIGIN)
        sock=MagicMock()
        sock.getsockname.return_value=(w.b.LOOPBACK,1111)
        sock.recvfrom.side_effect=[(u.put(i),(w.b.LOOPBACK,2222)) for i in [*range(16),15]]
        ready_for_output=threading.Event()
        def sent(packet,addr):
            if sock.sendto.call_count==16:
                ready_for_output.set()
            return len(packet)
        sock.sendto.side_effect=sent
        proc=MagicMock()
        proc.returncode=0
        def output(size):
            if size==1:
                ready_for_output.wait(timeout=2)
                return "R"
            return "ESULT 68 "+u.sha256(u.put(15)).hexdigest()[:16]
        proc.stdout.read.side_effect=output
        def ready(*args):
            return ([sock] if sock.recvfrom.call_count==16 else [],[],[])
        with (patch.object(w.b,"datagram_socket",return_value=nullcontext(sock)),
              patch.object(w.subprocess,"Popen",return_value=nullcontext(proc)),
              patch.object(w.select,"select",side_effect=ready),
              patch.object(w,"clock",side_effect=range(0,2*w.NS,10_000_000))):
            w.upload(row,{client:["fixture"]},{client:"image"})
        self.assertEqual(row["result"]["status"],"PASS")
        self.assertEqual(row["verdict"]["status"],"FAIL")
        self.assertEqual(row["window"]["extra"][0]["packet"],u.put(15).hex())
        self.assertEqual(sock.sendto.call_count,16)
        row["output"]["first_ns"]=row["output"]["reply_ns"]-1
        with self.assertRaisesRegex(ValueError,"premature client"):
            w.review(row,row["binaries"])

    def test_cross_stage_probe_substitution(self):
        earlier=c.current_upload.original()
        with self.assertRaisesRegex(ValueError,"counter probes"):
            c.current_upload.independent_intervals(dict(earlier,uploads=earlier["uploads"]+[earlier["uploads"][1]]))

    def test_early_completion_and_eof(self):
        for action,value in (("app","RESULT 0 A 68"),("app","RELEASE 1 0 0 0 0"),("exit","0")):
            trace=[dict(action="tx",start=15),dict(action=action,value=value,end=25,observed_ns=14)]
            with self.subTest(value=value),self.assertRaisesRegex(ValueError,"premature"):
                c.clients.check_output(trace)
            trace[-1]["observed_ns"]=16
            c.clients.check_output(trace)
            trace[-1]["observed_ns"]=26
            with self.assertRaisesRegex(ValueError,"reader time"):
                c.clients.check_output(trace)
        c.clients.check_output([dict(action="app",value="REFUSED 0 A",end=25,observed_ns=5)])

    def test_silent_client_is_a_failure(self):
        row=dict(client="libcoap",server=u.ORIGIN,blocks=[],checks=[],stop="missing client block",
                 output=dict(reply_ns=None,first_ns=None,eof_ns=1),
                 elapsed_ns=2*w.NS,receipt=dict(exit=1,stdout="",diagnostic="none"),
                 binaries={"libcoap":"sample"},window=dict(ports=dict(client=[555,None]),ns=w.SPAN,extra=[]))
        row["result"]=u.grade(row)
        self.assertEqual(w.review(row,row["binaries"])["status"],"FAIL")
        with self.assertRaisesRegex(ValueError,"missing request"):
            w.verdict(dict(status="PASS"),row["window"],["client"],missing_client=True)
        with self.assertRaisesRegex(ValueError,"socket pair"):
            w.verify_window(row["window"],["client"])

    def test_archive_copy_and_edited_short_stop(self):
        rows=c.archived_clients()
        for name,row in rows.items():
            with self.subTest(name=name),self.assertRaisesRegex(ValueError,"copied tag"):
                c.independent_clients({name:row})
        copy=deepcopy(rows["default"])
        for e in copy["trace"]:
            e["start"]+=5
            e["end"]+=5
        copy["trace"][-1]["end"]+=1
        with self.assertRaisesRegex(ValueError,"copied tag"):
            c.independent_clients({"default":copy})
        with self.assertRaisesRegex(ValueError,"copied intervals"):
            c.independent_uploads(dict(uploads=[],isolation={}),dict(uploads=[],isolation={}),
                                  c.current_upload.original())

    def test_reject_contradictory_interruption_and_window(self):
        r=dict(window=dict(ports=dict(client=[1,2]),ns=w.SPAN,extra=[]))
        with self.assertRaisesRegex(ValueError,"copied closing"):
            c.unique_windows([r,deepcopy(r)])
        with self.assertRaisesRegex(ValueError,"interrupted"):
            c.unique_windows([dict(r,interruption="ValueError")])

    def test_end_cannot_overlap_counter(self):
        row=deepcopy(c.current_upload.original()["uploads"][10])
        t=row["elapsed_ns"]
        row.update(output=dict(first_ns=t,eof_ns=t,reply_ns=t))
        with self.assertRaisesRegex(ValueError,"overlaps"):
            w.review(row,row["binaries"])

    def test_capacity_after_protocol_admission(self):
        trace=[dict(action="app",value="REFUSED 0 A",observed_ns=5,end=10),
               dict(action="tx",value="60000001",start=20),
               dict(action="app",value="REFUSED 0 C",observed_ns=5,end=60)]
        with self.assertRaisesRegex(ValueError,"before Empty ACK"):
            c.clients.check_output(trace)
        trace[-1]["observed_ns"]=30
        c.clients.check_output(trace)
