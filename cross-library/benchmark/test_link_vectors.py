"""Separate a decoder verdict from transport, application and build evidence."""
from copy import deepcopy
import unittest

import link_probe as runner
import link_vectors as spec
from scope_gate import seal


class LinkInputs(unittest.TestCase):
    def test_frozen_schedule(self):
        plan=spec.plan()
        self.assertEqual(seal(plan),"2f9aff0663123e165451e0b290280db56f344a3d6fb94de4138d0c23fd568c89")
        jobs=plan["jobs"]
        self.assertEqual([r["index"] for r in jobs],list(range(66)))
        self.assertEqual(len({(r["peer"],r["sha256"],r["repeat"]) for r in jobs}),66)
        for left,right in zip(jobs[:33],jobs[::-1][:33],strict=True):
            self.assertEqual((left["peer"],left["vector"],left["repeat"]),
                             (right["peer"],right["vector"],1-right["repeat"]))
        self.assertEqual({r["peer"] for r in jobs},{"coaptic","aiocoap","coap-lite"})
        self.assertEqual(set(plan["open_parsers"]),{"go-coap","libcoap"})
        self.assertEqual(len(plan["cases"][0]["body"]),177)

    def test_preserve_pairs(self):
        for case in spec.cases():
            original=case["links"]
            swapped=[[name,pairs[::-1]] for name,pairs in original[::-1]]
            self.assertEqual(spec.grade(swapped,0,original),"PASS")
            for changed in (original[1:],original+original[-1:]):
                self.assertEqual(spec.grade(changed,0,original),"FAIL")
            for i,(_,attrs) in enumerate(original):
                for j in range(len(attrs)):
                    for op in ("delete","duplicate","change"):
                        other=deepcopy(original)
                        selected=other[i][1]
                        if op=="delete":
                            selected.pop(j)
                        elif op=="duplicate":
                            selected.append(attrs[j])
                        else:
                            selected[j][1]="" if attrs[j][1] is None else None
                        self.assertEqual(spec.grade(other,0,original),"FAIL")
        for bad in ((("a",[]),),[["a",[["b",0]]]],[[True,[]]],[["b",["xy"]]]):
            with self.assertRaises(ValueError):
                spec.signature(bad)

    def test_status(self):
        raw=b"T\t2f61\nF\t6f6e65\nV\t74776f\t\nV\t7468726565\t30\nEND\n"
        case=spec.cases()[4]
        ticket="12"*16
        receipt=("R\t"+ticket+"\t"+case["body"].encode().hex()+"\n").encode()
        raw=receipt+raw
        job=dict(peer="coaptic",ticket=ticket,exit=0,stdout=raw.hex(),truncated=False)
        self.assertEqual(runner.interpret(job,case,{}),("PASS",case["links"]))
        for changes in (dict(ticket="34"*16),dict(exit=None),dict(exit=False),dict(exit=1),dict(peer="unlisted"),dict(stdout=raw[:-5].hex()),dict(truncated=True),
                        dict(stdout=(b"F\t00\n"+raw).hex()),dict(stdout=b"END\nEND\n".hex())):
            self.assertEqual(runner.interpret(dict(job,**changes),case,{})[0],"BLOCKED")
        self.assertEqual(runner.interpret(dict(job,exit=2,stdout=""),case,{})[0],"BLOCKED")
        denial=dict(job,exit=2,stdout=(receipt+b"REJECT\n").hex())
        self.assertEqual(runner.interpret(denial,case,{}),("FAIL",[]))
        self.assertEqual(runner.interpret(job,spec.cases()[0],{})[0],"BLOCKED")
        wrong=dict(job,stdout=raw.replace(b"V\t74776f\t\n",b"F\t74776f\n").hex())
        self.assertEqual(runner.interpret(wrong,case,{})[0],"FAIL")
        self.assertEqual(runner.interpret(dict(job,peer="aiocoap"),case,
                                         {"python_modules":{"parser":"digest"}})[0],"BLOCKED")
