"""Redacted C–Go application mutations. In-memory crypto only, no sockets."""
from copy import deepcopy
import unittest

import cgo_application as a
from cgo_application import h,p,C,GO

SUITE="a"*40


def contexts():
    def create(side):
        return a.context(dict(master_secret=bytes(range(16)).hex(),master_salt=bytes(range(16,24)).hex(),
                              sender_id=f"{1-side:02x}",recipient_id=f"{side:02x}"))
    return create(0),create(1)


def application(corrupt=0):
    import aiocoap
    first,second=contexts()
    link1=link2=None
    frames=[]
    for n in (5,6):
        packet,key=a.protect(first if n==5 else second,n,None if n==5 else link2)
        if n==5:
            link1=key
        packet.mid=21
        packet.token=b"abcdefgh"
        packet.mtype=aiocoap.CON if n==5 else aiocoap.ACK
        data=packet.encode()
        if n==corrupt:
            data=data[:-1]+bytes([data[-1]^1])
        a.parse(data,n)
        link2=a.unprotect(second if n==5 else first,data,n,None if n==5 else link1)
        frames.append(data)
    return frames


def trial(initiator,start):
    order=h.peer_order(initiator)
    ports={GO:10002,C:10003}
    events=[]
    for n in range(1,7):
        request=(n-1)//2
        mid=101+2*request if initiator==C else (65535+request)%65536
        token=p.digest(f"{initiator}-token-{request}".encode())
        events.append(dict(wire=a.envelope(n,mid,token),src=ports[order[(n-1)%2]],dst=ports[order[n%2]],
            datagram_sha256=p.digest(f"{initiator}-wire-{n}".encode()),
            payload_sha256=p.digest(f"{initiator}-payload-{n}".encode()),
            start=start+n*10,finish=start+n*10+1))
    apps={impl:a.receipt(role) for role,impl in enumerate(order)}
    apps[GO].update(mid=mid,token_sha256=token)
    return dict(initiator=initiator,ports=ports,owner=dict(pid=100,image=h.BUILD["go_binary"],port=ports[GO]),
                start=start,ready=start+1,events=events,handshake=start+45,quiet=start+70,
                drained=start+70+a.QUIET,end=start+71+a.QUIET,go=p.session(GO,order.index(GO)),c=h.c_session(order.index(C)),
                apps=apps,exits={GO:0,C:0},status="PASS")


def doc():
    return dict(**deepcopy(a.expected(SUITE,True)),rows=[trial(GO,100),trial(C,1000+a.QUIET)])


def verify(record):
    return a.verify(record,SUITE,diagnostic=True)


class Application(unittest.TestCase):
    def test_authenticated_both_directions(self):
        request,response=application()
        self.assertEqual(request[:2],b"\x48\x02")
        self.assertEqual(response[:2],b"\x68\x44")
        for n in (5,6):
            with self.assertRaisesRegex(ValueError,"authentication"):
                application(n)

    def test_no_silent_inner_change(self):
        import aiocoap
        client,server=contexts()
        msg=a.plain(5)
        msg.opt.content_format=0
        outer,_=client.protect(msg)
        outer.mid,outer.token,outer.mtype=11,b"abcdefgh",aiocoap.CON
        with self.assertRaisesRegex(ValueError,"authenticated application"):
            a.unprotect(server,outer.encode(),5,None)

    def test_wire_envelope_and_cid(self):
        for n in range(1,5):
            body=p.PREFIX[n-1]+b"\x00"*(p.LENGTHS[n-1]-len(p.PREFIX[n-1]))
            data=(b"\x48\x02" if n%2 else b"\x68\x44")+b"0123456789"+p.OPTIONS[n-1]+body
            self.assertEqual(a.parse(data,n)[1],body)
            for offset in (0,1,12,11+len(p.OPTIONS[n-1])):
                forged=bytearray(data)
                forged[offset]^=1
                with self.assertRaises(ValueError):
                    a.parse(bytes(forged),n)

    def test_paired_wire_changes_and_go_receipt_substitution(self):
        for index in range(2):
            for key,change_receipt in (("mid",False),("mid",True),("token_sha256",False),
                                       ("token_sha256",True)):
                d=doc()
                row=d["rows"][index]
                value=31415 if key=="mid" else row["events"][4]["datagram_sha256"]
                for event in row["events"][4:]:
                    event["wire"][key]=value
                if change_receipt:
                    row["apps"][GO][key]=value
                with self.assertRaises(ValueError):
                    verify(d)
            d=doc()
            for event in d["rows"][index]["events"][4:]:
                event["wire"]["token_sha256"]="5"*64
            with self.assertRaises(ValueError):
                verify(d)

    def test_credential_and_role_binding(self):
        self.assertEqual(verify(doc()),["PASS","PASS"])
        with self.assertRaises(ValueError):
            a.verify(doc(),SUITE)
        for mutate in (
            lambda r:r["owner"].update(port=r["ports"][C]),
            lambda r:r["owner"].update(image=h.C_SHA),
            lambda r:r["go"].update(peer_ccs_sha256="0"*64),
            lambda r:r["c"].update(local_pin_match=1),
            lambda r:r["c"].update(master_secret="secret"),
            lambda r:r["exits"].update(libedhoc=False),
            lambda r:r.update(handshake=r["events"][-2]["start"]),
            lambda r:r.update(end=r["quiet"]+a.QUIET-1),
            lambda r:r.update(drained=r["quiet"]+a.QUIET-1,end=r["quiet"]+a.QUIET+100),
            lambda r:r.update(drained=r["end"]),
            lambda r:r["apps"].pop(GO),
            lambda r:r["apps"][C].update(body_sha256="0"*64),
            lambda r:r["events"].pop(5),
            lambda r:r["events"][4].update(payload_sha256=p.digest(b"")),
            lambda r:r["events"][0].update(datagram_sha256=p.digest(b"")),
            lambda r:r["events"][3]["wire"].update(mid=7),
            lambda r:r["events"][5]["wire"].update(token_sha256="1"*64),
            lambda r:r["events"][2].update(src=r["ports"][C]),
            lambda r:r["events"][4].update(payload_sha256=r["events"][0]["payload_sha256"]),
            lambda r:r["events"][4].update(start=r["events"][4]["finish"]),
        ):
            record=doc()
            mutate(record["rows"][0])
            with self.assertRaises(ValueError):
                verify(record)


if __name__=="__main__":
    unittest.main()
