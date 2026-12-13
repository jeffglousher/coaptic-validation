"""Mutation controls for the five follow-up drops."""
from copy import deepcopy
import unittest

import go_block_loss as loss
from test_progress import get


class DropControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc=get("go-loss-1")
        cls.base=loss.load_archive()

    def test_unchanged_client(self):
        loss.verify(self.doc,self.doc["suite"],self.base)
        for origin,row in self.doc["rows"].items():
            self.assertEqual(row["verdict"],dict(status="FAIL", m_set=[1], drop=1, retry_ns=None,
                timely=False, delivered=False, blocks=1, useful=0))
            self.assertEqual(sum(e["action"]=="forward" for e in row["trace"]),int(origin!="reference"))

    def test_attacks(self):
        for field in ("server","same","swap","overlap","issue","binary","unknown","diagnostic"):
            doc=deepcopy(self.doc)
            rows=doc["rows"]
            first=rows["coaptic"]
            second=rows["libcoap"]
            if field=="server": first["server_sha256"]=second["server_sha256"]
            if field=="same":
                second["trace"]=deepcopy(first["trace"])
                second["ports"]=first["ports"]
            if field=="swap": rows["coaptic"],rows["libcoap"]=second,first
            if field=="overlap": second["start"]=first["start"]+1
            if field=="issue": doc["issue"]="timeout"
            if field=="binary": doc["binaries"]["go-coap"]="a"*64
            if field=="unknown": first["oops"]=1
            if field=="diagnostic": doc["diagnostic"]=True
            with self.subTest(field=field), self.assertRaises(ValueError):
                loss.verify(doc,doc["suite"],self.base)

    def test_no_substituted_silence(self):
        for field in ("short","gap","port","receipt","ack","drop","trailing","forward","exit"):
            row=deepcopy(self.doc["rows"]["libcoap"])
            trace=row["trace"]
            events={e["action"]:e for e in trace}
            if field=="short": events["retry"]["end"]=events["retry"]["start"]+loss.NS
            if field=="gap":
                for e in trace[4:]:
                    e["start"]+=loss.NS
                    e["end"]+=loss.NS
            if field=="port": events["client"]["peer"]=row["ports"]["down"]
            if field=="receipt": events["timeout"]["value"]="arbitrary timeout"
            if field=="ack": events["deliver"]["value"]=events["deliver"]["value"][:-2]+"fe"
            if field=="drop": trace.remove(events["client"])
            if field=="trailing": trace.append(None)
            if field=="forward": events["forward"]["value"]=events["client"]["value"]
            if field=="exit": row["exit"]=True
            with self.subTest(field=field), self.assertRaises(ValueError):
                loss.replay("libcoap",row)

    def test_wrong_metadata_with_matching_token(self):
        row = deepcopy(self.doc["rows"]["coaptic"])
        donor = self.doc["rows"]["libcoap"]["trace"][2]["value"]
        for e in row["trace"]:
            if e["action"] in ("server","deliver"):
                e["value"] = e["value"][:24]+donor[24:]
        with self.assertRaisesRegex(ValueError, "representation metadata"):
            loss.replay("coaptic",row)

    def test_only_m_bit_is_tolerated(self):
        trace=self.doc["rows"]["reference"]["trace"]
        raw=bytes.fromhex(trace[2]["value"])
        self.assertTrue(loss.request(raw,1)[2])
        self.assertFalse(loss.request(raw[:-1]+b"\x12",1)[2])
        for suffix in (b"\x1b", b"\x2a", b"\x1a\x00"):
            with self.assertRaises(ValueError):
                loss.request(raw[:-1]+suffix,1)
