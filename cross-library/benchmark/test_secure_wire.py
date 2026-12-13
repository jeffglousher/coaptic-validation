"""Offline structural tests. The generated controls are not endpoint evidence."""
from copy import deepcopy
from io import BytesIO
import json
from pathlib import Path
import unittest
from unittest.mock import patch

import secure_wire as w

SUITE="a"*40
SERVERS={"coaptic-async":"1"*64,"libcoap":"2"*64}
CLIENT="3"*64


class Example:
    """Generate known encrypted wire data without opening sockets or retaining keys."""
    def __init__(self):
        self.api=w.load_oracle()
        self.a=self.api.aiocoap
        # Public, in-memory test material only, never passed to either live binary.
        with patch.object(Path,"open",lambda *a,**k: BytesIO(bytes(range(24)))):
            self.client=self.api.Context("unused")
            self.server=self.api.Context("unused",server=True)
            self.observer=w.Observer("unused")

    def exchange(self,n,size,phase,block,retry,*,bad_body=False):
        a=self.a
        get=a.Message(code=a.GET,uri_path=("bench",))
        if retry:
            get.opt.echo=b"12345678"
        if block:
            get.opt.block2=(block,False,6)
        protected,_=self.client.protect(get)
        protected.mtype=a.CON
        protected.mid=n
        protected.token=(n-block).to_bytes(4,"big")
        request=protected.encode()
        remote=a.Message.decode(request)
        remote.direction=self.api.Direction.INCOMING
        _,binding=self.server.unprotect(remote)
        if phase=="echo":
            answer=a.Message(code=a.UNAUTHORIZED)
            answer.opt.echo=b"12345678"
            binding.can_reuse_nonce=False
        else:
            payload=w.body(size,block)
            if bad_body:
                payload=bytes([payload[0]^1])+payload[1:]
            answer=a.Message(code=a.CONTENT,payload=payload,content_format=42)
            answer.opt.etag=b"fixture"
            if size>1024:
                answer.opt.block2=(block,block<3,6)
                answer.opt.size2=size
        reply,_=self.server.protect(answer,binding)
        reply.mtype=a.ACK if phase=="echo" else a.CON
        reply.mid=n if phase=="echo" else n+500
        reply.token=protected.token
        response=reply.encode()
        if phase=="echo":
            return [request,response]
        return [request,w.empty(request[2:4]),response,w.empty(response[2:4])]


def fake_row(kind,size,start):
    ports=dict(client=30001,relay=30002,server=30003)
    bindings=dict(server=dict(pid=4,image=SERVERS[kind],port=ports["server"]),
                  client=dict(pid=5,image=CLIENT,port=ports["client"]))
    ledger=(dict(schema="libcoap-bench/1",handler="stock",security="oscore",
                 representation_bytes=size,representation_heap_bytes=size,validator="fixture")
            if kind=="libcoap" else
            dict(schema="coaptic-native-server-resources/2",server_kind=kind,udp_scratch_bytes=2049))
    row=dict(server=kind,size=size,ports=ports,bindings=bindings,ledger=ledger,start=start,
             events=[],observations=[],exit=0,report=w.expectation(kind,size),result=None)
    example=Example()
    tick=start
    for index,(phase,block) in enumerate(w.plans(kind,size),1):
        if phase=="measured" and "run" not in row:
            row.update(ready=tick+1,run=tick+2+w.DRAIN)
            tick=row["run"]
        if phase=="measured" and block==0:
            tick+=w.NS//w.RATE
        packets=example.exchange(index,size,phase,block,kind=="libcoap" and phase=="bootstrap")
        for i,raw in enumerate(packets):
            first=i in (0,3)
            row["events"].append(dict(ingress=ports["relay"],egress=ports["relay"],
                src=ports["client" if first else "server"],
                dst=ports["server" if first else "client"],received=tick+1,sent=tick+2,
                wire=w.b64encode(raw).decode(),forwarded_sha256=w.digest(raw)))
            tick+=2
        row["observations"].append(example.observer.inspect(
            packets[0],packets[1 if phase=="echo" else 2],size,phase,block))
    row.update(measured=tick+1,quiet_started=tick+2,end=tick+2+w.DRAIN)
    row["result"]=w.grade(row,kind,size)
    return row


def fake_proof():
    from observe_peer import PACKAGE_SHA256
    rt=dict(python="3.14.4",python_sha256=w.LAUNCHER,interpreter_sha256=w.INTERPRETER,
            package_sha256=PACKAGE_SHA256,
            versions=dict(aiocoap="0.4.16",cryptography="49.0.0",cbor2="5.8.0",psutil="7.2.2"))
    return dict(schema=w.SCHEMA,suite=SUITE,diagnostic=True,sources=w.sources(),
                policy=deepcopy(w.POLICY),runtime=rt,server_hashes=SERVERS,client_sha256=CLIENT,
                rows=[fake_row(k,size,(i*2+j+1)*w.NS)
                      for i,size in enumerate(w.SIZES) for j,k in enumerate(w.ARMS)])


def replay(proof):
    return w.verify(proof,SERVERS,CLIENT,SUITE,diagnostic=True)


def replace(event,raw):
    event.update(wire=w.b64encode(raw).decode(),forwarded_sha256=w.digest(raw))


class NativeOSCORE(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.proof=fake_proof()

    def test_reference(self):
        scores=replay(self.proof)
        self.assertEqual([s["verified_bytes"] for s in scores],[2048,2048,131072,131072])
        self.assertEqual([r["report"]["total_sent_datagrams"] for r in self.proof["rows"]],
                         [74,75,296,297])
        self.assertNotIn(bytes(range(24)).hex(),json.dumps(self.proof))
        self.assertNotIn("12345678".encode().hex(),json.dumps([r["observations"] for r in self.proof["rows"]]))
        self.assertNotIn(str(w.ROOT),json.dumps(self.proof))

    def test_reject_forged_ciphertext_and_wrong_plaintext(self):
        for i in (0,2):
            ex=Example()
            frames=ex.exchange(1,64,"measured",0,False)
            frames[i]=frames[i][:-1]+bytes([frames[i][-1]^1])
            with self.assertRaisesRegex(ValueError,"authentication"):
                ex.observer.inspect(frames[0],frames[2],64,"measured",0)
        ex=Example()
        frames=ex.exchange(1,64,"measured",0,False,bad_body=True)
        with self.assertRaisesRegex(ValueError,"representation mismatch"):
            ex.observer.inspect(frames[0],frames[2],64,"measured",0)

    def test_scoped_counter_controls_are_not_timing_evidence(self):
        for k in w.ARMS:
            for size in w.SIZES:
                e=w.expectation(k,size,6400,32)
                factor=2 if size==64 else 8
                self.assertEqual(e["sent_datagrams"],factor*6400)
                self.assertEqual(e["total_sent_datagrams"],factor*6433+int(k=="libcoap"))
                for field in ("total_sent_datagrams","received_datagrams","bootstrap_echo_retries",
                              "completed","failed","minimum_planned_datagrams"):
                    with self.assertRaises(ValueError):
                        w.counters(dict(e,**{field:e[field]+1}),k,size,6400,32)

    def test_native_identity_and_scope(self):
        with self.assertRaises(ValueError):
            w.verify(self.proof,SERVERS,CLIENT,SUITE)
        for change in (
            lambda d:d.update(client_sha256="9"*64),
            lambda d:d["runtime"]["versions"].update(cryptography="0.0.0"),
            lambda d:d["runtime"].update(python_sha256="0"*64),
            lambda d:d["runtime"].update(interpreter_sha256="0"*64),
            lambda d:d["rows"][0]["bindings"]["client"].update(pid=2**65),
            lambda d:d["rows"][0]["bindings"]["server"].update(image=SERVERS["libcoap"]),
            lambda d:d["rows"][1]["ledger"].update(handler="handler-separate"),
            lambda d:d["rows"][3]["report"].update(bootstrap_echo_retries=False),
            lambda d:d["rows"][3]["result"].update(verified_reads=33),
            lambda d:d["rows"].reverse(),
            lambda d:d["sources"].update(extra="9"*64),
            lambda d:d["rows"][1].update(credentials="bad"),
        ):
            doc=deepcopy(self.proof)
            change(doc)
            with self.assertRaises(ValueError):
                replay(doc)

    def test_whole_exchange_required(self):
        for i in range(4):
            row=deepcopy(self.proof["rows"][0])
            row["events"].pop(i)
            with self.assertRaises(ValueError):
                w.grade(row,"coaptic-async",64)
        for field,val in (("sent",0),("src",30002),("dst",30002),("forwarded_sha256","0"*64)):
            row=deepcopy(self.proof["rows"][0])
            row["events"][2][field]=val
            with self.assertRaises(ValueError):
                w.grade(row,"coaptic-async",64)

    def test_relay_and_causal_guards(self):
        for change in (
            lambda r:r["ports"].update(relay=30004),
            lambda r:r["events"][1].update(ingress=30004),
            lambda r:r["events"][1].update(egress=30004),
            lambda r:r.update(ready=r["run"]-1),
            lambda r:r.update(quiet_started=r["end"]-1),
        ):
            row=deepcopy(self.proof["rows"][0])
            change(row)
            with self.assertRaises(ValueError):
                w.grade(row,"coaptic-async",64)
        row=deepcopy(self.proof["rows"][0])
        for i,e in enumerate(row["events"][-w.OPS*4:]):
            e.update(received=row["run"]+1+i*2,sent=row["run"]+2+i*2)
        with self.assertRaisesRegex(ValueError,"scheduled release"):
            w.grade(row,"coaptic-async",64)
        row=deepcopy(self.proof["rows"][2])
        for e in row["events"][-2:]:
            e.update(received=e["received"]+2*w.NS,sent=e["sent"]+2*w.NS)
        for k in ("measured","quiet_started","end"):
            row[k]+=2*w.NS
        with self.assertRaisesRegex(ValueError,"native deadline"):
            w.grade(row,"coaptic-async",4096)

    def test_bootstrap_includes_echo_and_fresh_piv(self):
        for offset in (0,1):
            row=deepcopy(self.proof["rows"][1])
            event=row["events"][offset]
            raw=bytearray(w.b64decode(event["wire"]))
            raw[10]=1
            replace(event,bytes(raw))
            with self.assertRaisesRegex(ValueError,"sequence"):
                w.grade(row,"libcoap",64)
        row=deepcopy(self.proof["rows"][1])
        for event in row["events"][2:]:
            event.update(received=event["received"]+w.NS,sent=event["sent"]+w.NS)
        for k in ("ready","run","measured","quiet_started","end"):
            row[k]+=w.NS
        with self.assertRaisesRegex(ValueError,"native deadline"):
            w.grade(row,"libcoap",64)
        row=deepcopy(self.proof["rows"][0])
        first,second=row["events"][0],row["events"][4]
        replace(second,w.b64decode(second["wire"])[:-15]+w.b64decode(first["wire"])[-15:])
        with self.assertRaisesRegex(ValueError,"duplicated protected"):
            w.grade(row,"coaptic-async",64)

    def test_matching_empty_ack_token_and_protected_envelopes(self):
        for index,pos,mask in ((0,0,16),(0,1,1),(0,8,16),(1,2,1),(1,1,1),
                               (2,0,32),(2,1,1),(2,4,1),(2,8,16),(3,3,1)):
            row=deepcopy(self.proof["rows"][0])
            event=row["events"][index]
            value=bytearray(w.b64decode(event["wire"]))
            value[pos]^=mask
            replace(event,bytes(value))
            with self.assertRaises(ValueError):
                w.grade(row,"coaptic-async",64)

    def test_replay_mid_and_piv(self):
        for action in ("exchange","piv","response"):
            row=deepcopy(self.proof["rows"][0])
            events=row["events"]
            if action=="piv":
                first=w.b64decode(events[0]["wire"])
                second=w.b64decode(events[4]["wire"])
                replace(events[4],second[:9]+first[9:])
            else:
                for i in (range(4) if action=="exchange" else (2,3)):
                    replace(events[i+4],w.b64decode(events[i]["wire"]))
            with self.assertRaises(ValueError):
                w.grade(row,"coaptic-async",64)

    def test_inner_coverage_and_echo_binding(self):
        for i,change in ((0,dict(code=69)),(1,dict(echo=None)),(2,dict(echo="0"*64)),
                         (4,dict(block=[3,True,6])),(7,dict(body_sha256="0"*64)),
                         (8,dict(size2=1024)),(9,dict(size2=4096.0)),(15,dict(format=0)),(20,dict(etag="00")),
                         (31,dict(get_block=None)),(90,dict(body_bytes=True))):
            row=deepcopy(self.proof["rows"][3])
            row["observations"][i].update(change)
            with self.assertRaises(ValueError):
                w.grade(row,"libcoap",4096)


if __name__=="__main__":
    unittest.main()
