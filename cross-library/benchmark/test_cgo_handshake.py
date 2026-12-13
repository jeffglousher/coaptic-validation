"""Offline mutations of redacted C–Go EDHOC records. Does not invoke a peer."""
from copy import deepcopy
import json
import unittest

import cgo_handshake as h

SUITE="a"*40


def fixture(case,base):
    transport,initiator,identity=case
    order=h.peer_order(initiator)
    events=[]
    for n in range(1,h.delivery_count(case)+1):
        sha=h.p.digest(f"{base}-{n}".encode())
        events.append(dict(message=n,sender=order[(n-1)%2],size=h.p.LENGTHS[n-1],
                           input_sha256=sha,output_sha256=sha,seen=base+2*n,sent=base+2*n+1))
    if identity==h.CLEAN:
        sample=[h.p.digest(bytes([n])) for n in range(5)]
        work=dict(go=h.p.session(h.GO,order.index(h.GO)),c=h.c_session(order.index(h.C)),
                  exporters=h.exporters(sample,sample),exits={h.GO:0,h.C:0})
    else:
        work=dict(go_error=h.expected_error(case),go_stdout_bytes=0,close_c=base+20,
                  c_cleanup="input-eof",exits={h.GO:1,h.C:1})
    return dict(transport=transport,initiator=initiator,responder=order[1],identity=identity,
                events=events,start=base,end=base+40,go_done=base+10,c_done=base+30,
                work=work,status="PASS")


def example():
    return dict(**deepcopy(h.metadata(SUITE,True)),rows=[
        fixture(case,i*100) for i,case in enumerate(h.CASES,1)])


def check(doc):
    return h.verify(doc,SUITE,diagnostic=True)


class CGO(unittest.TestCase):
    def test_interrupted_collection_keeps_only_the_redacted_prefix(self):
        import tempfile
        from unittest.mock import patch
        from pathlib import Path
        import collect_cgo
        first=example()["rows"][0]
        def incomplete(*args,record,**kwargs):
            record(first)
            raise TimeoutError("sensitive native diagnostic")
        with tempfile.TemporaryDirectory() as tmp, patch.object(h.b,"git",return_value=SUITE), \
                patch.object(h,"acquire",side_effect=incomplete):
            root=Path(tmp)
            with self.assertRaises(TimeoutError):
                collect_cgo.collect(None,None,"stdio",root,True)
            self.assertFalse((root/"cgo-stdio-pilot.json").exists())
            raw=(root/"cgo-stdio-pilot.incomplete.json").read_bytes()
            self.assertNotIn(b"sensitive",raw)
            proof=json.loads(raw)
            self.assertFalse(proof["accepted"])
            self.assertEqual(proof["completed_prefix"],[first])
            with self.assertRaises(ValueError):
                check(proof)
            with self.assertRaises(FileExistsError):
                collect_cgo.collect(None,None,"stdio",root,True)

    def test_reject_injected_verdicts_and_impossible_hashes(self):
        for key in ("peer_pin_match","local_pin_match"):
            for role in range(2):
                with self.assertRaisesRegex(ValueError,"observer verdict"):
                    h.c_receipt({key:False},role)
        for value in ([],[("local_pin_match",True)]):
            with self.assertRaisesRegex(ValueError,"observer verdict"):
                h.c_receipt(value,1)
        doc=example()
        empty=h.p.digest(b"")
        doc["rows"][0]["events"][0].update(input_sha256=empty,output_sha256=empty)
        with self.assertRaises(ValueError):
            check(doc)

    def test_roles_and_privacy(self):
        doc=example()
        self.assertEqual(check(doc),["PASS"]*6)
        self.assertEqual([len(r["events"]) for r in doc["rows"]],[4,4,2,3,2,3])
        payload=json.dumps(doc)
        for word in ("master_secret","master_salt","peer_credential","local_credential","private_key",
                     "C:\\","D:\\",h.p.digest(b"\x00")):
            self.assertNotIn(word,payload)
        with self.assertRaises(ValueError):
            h.verify(doc,SUITE)

    def test_export_mismatch_is_a_loss(self):
        doc=example()
        doc["rows"][1]["work"]["exporters"][2]["equal"]=False
        with self.assertRaises(ValueError):
            check(doc)
        doc["rows"][1]["status"]="FAIL"
        self.assertEqual(check(doc)[1],"FAIL")

    def test_reject_passes_without_exact_work(self):
        for mutate in (
            lambda r:r["events"].pop(),
            lambda r:r["events"][1].update(output_sha256="f"*64),
            lambda r:r["events"][1].update(sender=r["initiator"]),
            lambda r:r["events"][3].update(seen=r["go_done"]),
            lambda r:r.update(go_done=r["events"][-1]["sent"]),
            lambda r:r.update(c_done=r["go_done"]),
            lambda r:r.update(c_done=r["go_done"]-1),
            lambda r:r["work"]["c"].update(message4=1),
            lambda r:r["work"]["c"].update(sender_id="01"),
            lambda r:r["work"]["go"].update(peer_ccs_sha256="0"*64),
            lambda r:r["work"]["exporters"].pop(),
            lambda r:r["work"]["exporters"][3].update(equal=1),
            lambda r:r["work"]["exporters"][4].update(context_bytes=255),
            lambda r:r["work"].update(master_secret="leaked"),
            lambda r:r["work"]["exits"].update(libedhoc=True),
            lambda r:r.update(end=r["start"]+h.BUDGET+1),
        ):
            doc=example()
            mutate(doc["rows"][0])
            with self.assertRaises(ValueError):
                check(doc)

    def test_reject_ambiguous_defensive_results(self):
        for i in range(2,6):
            for mutation in (
                dict(go_error="ERROR watchdog timeout"),
                dict(go_error="input-eof"),
                dict(go_stdout_bytes=False),
                dict(go_stdout_bytes=1),
                dict(c_cleanup="abort"),
                dict(exits={h.GO:0,h.C:1}),
                dict(close_c=1),
            ):
                doc=example()
                doc["rows"][i]["work"].update(mutation)
                with self.assertRaises(ValueError):
                    check(doc)
            doc=example()
            row=doc["rows"][i]
            row["work"]=dict(accepted_next=h.p.digest(b"next"),number=1+len(row["events"]))
            with self.assertRaises(ValueError):
                check(doc)
            row["status"]="FAIL"
            self.assertEqual(check(doc)[i],"FAIL")

    def test_legacy_receipt_swaps_and_missing_controls(self):
        for change in (
            lambda d:d["rows"].reverse(),
            lambda d:d["rows"].pop(),
            lambda d:d["sources"].update(extra="b"*64),
            lambda d:d["build"].update(c_binary="9"*64),
            lambda d:d["rows"][2].update(events=deepcopy(d["rows"][4]["events"])),
            lambda d:d["rows"][0]["events"][0].update(input_sha256="0"*64,output_sha256="0"*64),
        ):
            doc=example()
            change(doc)
            with self.assertRaises(ValueError):
                check(doc)

    def test_message_framing(self):
        message="03025820"+"aa"*32+"00"
        self.assertEqual(h.frame(dict(message=1,hex=message),1).hex(),message)
        for bad in (message+"00",message[:-2]+"01",message.upper(),"0202"+message[4:]):
            with self.assertRaises(ValueError):
                h.frame(dict(message=1,hex=bad),1)


if __name__=="__main__":
    unittest.main()
