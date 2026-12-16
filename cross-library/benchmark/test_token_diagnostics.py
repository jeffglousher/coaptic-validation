"""Diagnostic denominators, bounded stream labels and alternate-order pairing."""
import unittest
from unittest.mock import patch

import token_diagnostics as diag
import token_diagnostic_view as view


class TestDiagnostics(unittest.TestCase):
    def test_occurrences(self):
        rows = [dict(raw=packet,token_length=n,observation=answer)
                for packet,n,answer in [("00",8,"match"),("00",8,"match"),("01",9,"reject"),("02",None,"reject")]]
        with patch.object(diag,"codec_rows",return_value=rows):
            result = diag.classes({})
        self.assertEqual(result["Ordinary"],dict(unique={"00"},results={"match":2},count=2))
        self.assertEqual(result["Extended"]["unique"],{"01"})
        self.assertEqual(result["Malformed"]["unique"],{"02"})

    def test_matching_reset_log(self):
        r = dict(client="libcoap",killed=True,events=[dict(rx="6184af0123"),dict(rx="7000af02")])
        log = b"private text got RST for mid=0xAF02\n"
        label = diag.category(r,(b"",log))
        self.assertIn("Matching Reset",label)
        self.assertNotIn("private",label)
        for row,text in [(r,log.replace(b"02",b"01")),(r,log+log),(dict(r,killed=False),log)]:
            self.assertEqual(diag.category(row,(b"",text)),"Unclassified diagnostic")

    def test_pairing(self):
        def paired(*rows):
            return list(view.differences(dict(paired=dict(rows=rows))))
        a = dict(source=5,server="coaptic",length=9,arm="original")
        b = dict(a,arm="revised")
        self.assertEqual(paired(b,a),[(a,b)])
        for other in [dict(b,source=6),dict(b,length=8),dict(b,server="libcoap"),a]:
            with self.assertRaises(ValueError):
                paired(a,other)

    def test_direction(self):
        def path(client,server,profile,source,field,sent):
            sample = dict(origin_slot=0,event=0,field=field,emitter_role=source,raw="aa",
                          scheduled_client=client,scheduled_server=server)
            event = {"sent":sent,field:"aa"}
            original = dict(rows=[dict(profile=profile,events=[event],client=client,server=server)])
            with patch.object(diag,"codec_rows",return_value=[sample]):
                [record] = diag.routes({},original)
                return record["intended_destination"],record["action"]
        self.assertEqual(path("coaptic","libcoap","wide","server","packet","aa"),
                         ("coaptic","relay wrote to client"))
        self.assertEqual(path("coap-rs","libcoap","common","client","packet",None),
                         ("libcoap","relay withheld"))
        self.assertEqual(path("coap-rs","challenge","fixture","client","packet",None),
                         ("challenge","fixture received, no reply"))
        self.assertEqual(path("aiocoap","reference","fixture","fixture","wrong","aa"),
                         ("aiocoap","fixture wrote to client"))
        self.assertIn("wrong token suffix",view.ext.expectation("coaptic","reference"))
        self.assertIn("16-byte",view.ext.expectation("coaptic","challenge"))
