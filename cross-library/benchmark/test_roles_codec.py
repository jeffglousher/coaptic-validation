"""The transcript must distinguish a malformed packet from an unsupported extension."""
import unittest

from test_roles_token_pairs import msg
import roles_codec as d


class TestCodec(unittest.TestCase):
    def test_both_directions(self):
        for n in (8,9,12,13,32):
            tx = msg(n)
            rx = d.pairs.prior.reference(tx[:-5])
            for raw in (tx,rx):
                answer = d.oracle(raw)
                self.assertEqual(answer["length"],n)
                row = dict(expected=answer,raw=raw.hex())
                result = d.interpret([row],f'0 {raw.hex()} {answer["value"]}\r\n'.encode())
                self.assertEqual(result[0]["observation"],"fields match")
                result = d.interpret([row],f'0 {raw.hex()} ERR InvalidTokenLength\n'.encode())
                self.assertEqual(result[0]["observation"],"valid rejected")

    def test_invalid_extension(self):
        raw = msg(13)
        bad = raw[:4]+raw[5:]
        self.assertIsNone(d.oracle(bad)["value"])
        row = dict(expected=d.oracle(bad),raw=bad.hex())
        result = d.interpret([row],f'0 {bad.hex()} ERR InvalidTokenLength\n'.encode())
        self.assertEqual(result[0]["observation"],"malformed rejected")

    def test_missing_substituted_and_reordered(self):
        tx = msg()
        row = dict(expected=d.oracle(tx),raw=tx.hex())
        for line in ["","0 00000000 ERR InvalidTokenLength","1 "+tx.hex()+" ERR Length",
                     "0 "+tx.hex()+" invalid","0 "+tx.hex()+" ERR Length\n0 "+tx.hex()+" ERR Length"]:
            with self.assertRaises(ValueError):
                d.interpret([row],line.encode())

    def test_empty_has_no_token(self):
        for raw in ("6100000111","79000001010203040506070809","6000000100"):
            self.assertIsNone(d.oracle(bytes.fromhex(raw))["value"])
        self.assertEqual(d.oracle(bytes.fromhex("70000001"))["length"],0)

    def test_multiplicity(self):
        r = dict(client="libcoap",server="reference",profile="fixture",window=dict(extra=[]))
        tx = msg(9)
        e = dict(side="client",packet=tx.hex(),wrong="60000001",sent="60000002")
        rows = list(d.corpus(dict(rows=[dict(r,events=[e,e])])))
        self.assertEqual([x["field"] for x in rows],["packet","wrong","sent"]*2)
        self.assertEqual(len(set(d.wire_input(rows).splitlines())),3)
        self.assertEqual(len(d.wire_input(rows).splitlines()),6)
