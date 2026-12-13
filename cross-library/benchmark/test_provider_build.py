"""Go source and package provenance checks do not need a compiler on replay."""
import json
import unittest

import provider_build as build
import provider_handshake as handshake


class Rebuild(unittest.TestCase):
    def test_edhoc_graph_is_the_complete_compiled_set(self):
        source = build.PEERS/"aq-edhoc"
        raw = (source/"rebuild.json").read_bytes().replace(b"\r\n", b"\n")
        self.assertEqual(handshake.digest(raw), handshake.BUILD["go_build"])
        info = json.loads(raw)
        self.assertEqual(info["sources"], handshake.SOURCE)
        self.assertEqual(info["go"], build.vectors.GO_SHA256)
        self.assertEqual(info["environment"], build.ENV)
        self.assertEqual(info["executable"], build.PINS["aq-edhoc"])
        sums = (source/"go.sum").read_text()
        def graph(text):
            return build.check_graph(text,sums,"aq-edhoc")
        text = info["metadata"]
        self.assertEqual(graph(text),info["modules"])
        for altered in (text.replace("v1.0.2","v1.0.1"),text.replace("h1:","h2:"),
                        text+"\n\t=> local",text.replace("dep","skip",1),
                        text+"\n\tdep extra v1 h1:unused"):
            with self.assertRaises(ValueError):
                graph(altered)

    def test_receipt_contents_independent_of_digest(self):
        info = json.loads((build.PEERS/"aq-edhoc/rebuild.json").read_bytes())
        build.verify_receipt(info,"aq-edhoc")
        for patch in (dict(executable="1"*64),dict(sources={}),dict(environment={}),
                      dict(tests=build.TESTS),dict(go="0"*64),dict(jobs=info["jobs"][:-1]),
                      dict(modules=info["modules"][:-1]),dict(name="aq-oscore")):
            with self.assertRaises(ValueError):
                build.verify_receipt(dict(info,**patch),"aq-edhoc")

    def test_go_unit_events_require_both_and_exit(self):
        passes = [json.dumps(dict(Test=t,Action="pass")) for t in build.TESTS]
        exit_ok = '{"Action":"pass"}'
        expected = "\n".join([*passes,exit_ok])
        self.assertEqual(build.results(expected),build.TESTS)
        for text in (passes[0], "\n".join(passes),expected+"\n"+exit_ok,
                     '{"Action":"skip"}\n'+expected,expected+'\n{"Action":"fail"}'):
            with self.assertRaises(ValueError):
                build.results(text)
