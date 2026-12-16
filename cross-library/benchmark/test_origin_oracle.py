"""Exercise the fixed origin-server profile without starting endpoints."""
from copy import deepcopy
import unittest

import origin_oracle as rules
import origin_capture as capture
import wire

SPEC = rules.schedule()[0]


def sent(case):
    return rules.challenge(0, SPEC["order"].index(case))


def reply(case, code=69, body=b"qualification", kind=wire.ACK, options=b""):
    packet = sent(case)
    mid = packet[2:4] if kind == wire.ACK else (0x1a12+SPEC["order"].index(case)).to_bytes(2, "big")
    return wire.response(kind, code, mid, packet[4:8], body, options)


def event(case, packets):
    tx = sent(case)
    pos = SPEC["order"].index(case)
    start = pos*rules.NS
    return dict(case=case, tx=tx.hex(), start=start, end=start+rules.NS, rx=[
        dict(ns=start+n+1, data=b.hex(), source_match=True, ack=rules.ack_for(b, tx[4:8]).hex())
        for n,b in enumerate(packets)])


def fixture():
    result = []
    for name in SPEC["order"]:
        if name in ("critical-non","empty-non"):
            packets = [wire.header(wire.RST, 0, sent(name)[2:4])]
        elif name in ("empty-rst","empty-ack"):
            packets = []
        elif name == "critical-con":
            packets = [reply(name, 130, b"unsupported option")]
        elif name == "block-seven":
            packets = [reply(name,128,b"")]
        elif name == "block-control":
            packets = [reply(name,69,wire.LARGE_BODY[:64],options=b"\xd1\x0a\x0a")]
        else:
            packets = [reply(name,kind=wire.NON if name.endswith("-non") else wire.ACK)]
        result.append(event(name, packets))
    return result


class Origin(unittest.TestCase):
    def test_independent_bytes_and_roster(self):
        self.assertEqual(sent("elective-con").hex(),"440167016a420001b474657374e1fcd001")
        self.assertEqual(sent("critical-non").hex(),"540167056a420005b474657374e1fcd101")
        self.assertEqual(sent("block-seven").hex(),"4401670a6a42000ab56c61726765c107")
        self.assertEqual(sent("empty-ack").hex(),"60006707")
        self.assertEqual(sent("empty-rst").hex(),"70006708")
        schedule = rules.schedule()
        self.assertEqual(len(schedule),10)
        challenges = [rules.challenge(s["index"],i) for s in schedule for i in range(12)]
        self.assertEqual(len({tx[2:4] for tx in challenges}),120)
        self.assertEqual(len({tx[4:8] for tx in challenges if len(tx)>4}),90)
        for a,b in zip(schedule[:5],reversed(schedule[5:])):
            self.assertEqual(a["actor"],b["actor"])
            self.assertEqual(a["order"][1:-1],b["order"][-2:0:-1])

    def test_non_and_rejections(self):
        for name in SPEC["order"]:
            self.assertEqual(rules.inspect(name, sent(name), [])[0],"PARTIAL")
        for name in ("critical-non","empty-non","plain-non","empty-ack","empty-rst"):
            ack = wire.header(wire.ACK,0,sent(name)[2:4])
            self.assertEqual(rules.inspect(name, sent(name),[ack])[0],"FAIL")
        for name in ("empty-ack","empty-rst"):
            rst = wire.header(wire.RST,0,sent(name)[2:4])
            self.assertEqual(rules.inspect(name, sent(name),[rst])[0],"FAIL")
        name = "critical-non"
        for code in (69,130):
            self.assertEqual(rules.inspect(name,sent(name),[reply(name,code,kind=wire.NON)])[0],"FAIL")
        self.assertEqual(rules.inspect(name,sent(name),[b"\x70\x00\x11\x11"])[0],"PARTIAL")

    def test_required_codes_and_exact_body(self):
        for name in ("block-seven","critical-con"):
            self.assertEqual(rules.inspect(name,sent(name),[reply(name)])[0],"FAIL")
            self.assertEqual(rules.inspect(name,sent(name),[reply(name,130 if name=="block-seven" else 128)])[0],"FAIL")
        for name in ("start","elective-con","recovery"):
            self.assertEqual(rules.inspect(name,sent(name),[reply(name,body=b"changed")])[0],"FAIL")
        name = "critical-con"
        self.assertEqual(rules.inspect(name,sent(name),[reply(name,130,b"\x80")])[0],"FAIL")
        valid = reply(name,130,b"")
        self.assertEqual(rules.inspect(name,sent(name),[valid])[0],"PASS")
        for changed in [valid[:2]+b"\x00\x00"+valid[4:], valid[:-1]+b"\x42", valid[:-1]]:
            self.assertNotEqual(rules.inspect(name,sent(name),[changed])[0],"PASS")

    def test_separate_reply_order_and_ack(self):
        name = "elective-con"
        ack = wire.header(wire.ACK,0,sent(name)[2:4])
        response = reply(name,kind=wire.CON)
        for packets in ([ack,response],[response,ack]):
            e = event(name, packets)
            self.assertEqual(rules.check_case(SPEC,1,e)[0],"PASS")
            e["rx"][packets.index(response)]["ack"] = ""
            with self.assertRaises(ValueError):
                rules.check_case(SPEC,1,e)
        for packets in ([ack,reply(name)], [response], [ack,ack,response], [reply(name)]*2):
            self.assertNotEqual(rules.inspect(name,sent(name),packets)[0],"PASS")

    def test_evidence_must_identify_collector(self):
        plan = dict(policy=rules.POLICY, schedule=rules.schedule(), observer="0"*40)
        with self.assertRaisesRegex(ValueError, "collector identity"):
            capture.check_plan(plan)
        self.assertIn("origin_oracle.py",capture.code_hashes())

    def test_positive_violation_survives_noise(self):
        case = "plain-non"
        ack = wire.header(wire.ACK,0,sent(case)[2:4])
        e = event(case,[ack,b"\xf0"])
        self.assertEqual(rules.check_case(SPEC,3,e)[0],"FAIL")
        e["end"] += 1
        e["rx"][-1]["ns"] = e["end"]
        self.assertEqual(rules.check_case(SPEC,3,e)[0],"FAIL")
        request = bytes.fromhex("440111226a420001")
        self.assertEqual(rules.inspect("elective-con",sent("elective-con"),
                         [bytes.fromhex("60006701"),request])[0],"PARTIAL")

    def test_wrong_code_survives_unreadable_or_conflicting_traffic(self):
        name = "critical-con"
        wrong = reply(name)
        valid = reply(name,130,b"")
        for traffic in ([wrong,valid],[valid,wrong],[wrong,b"\xf0"],[b"\xf0",wrong]):
            self.assertEqual(rules.inspect(name,sent(name),traffic)[0],"FAIL")
        self.assertEqual(rules.inspect(name,sent(name),[valid,b"\xf0"])[0],"PARTIAL")

    def test_diagnostics_and_capability(self):
        name = "critical-con"
        for text in (b"\x00", b"\xef\xbb\xbftext", "e\u0301".encode()):
            self.assertEqual(rules.inspect(name,sent(name),[reply(name,130,text)])[0],"PARTIAL")
        fragment = reply(name,130,b"x"*15+b"\xc2",options=b"\xd1\x0a\x08")
        self.assertEqual(rules.inspect(name,sent(name),[fragment])[0],"PARTIAL")
        es = fixture()
        for i in (9,10):
            label = SPEC["order"][i]
            es[i] = event(label,[reply(label,130,b"")])
        self.assertEqual(rules.grade(SPEC,es)[10]["verdict"],"PARTIAL")

    def test_negotiated_block_sizes(self):
        name = "block-control"
        for szx in range(4):
            data = wire.LARGE_BODY[:16 << szx]
            raw = reply(name,69,data,options=wire.block2_option(0,True,szx))
            self.assertEqual(rules.inspect(name,sent(name),[raw])[0],"PASS" if szx <= 2 else "FAIL")

    def test_reset_and_noise(self):
        for name in ("critical-non","empty-non"):
            reset = wire.header(wire.RST,0,sent(name)[2:4])
            other = wire.header(wire.RST,0,b"xx")
            for packets in ([reset,other],[other,reset],[reset,reset]):
                self.assertEqual(rules.inspect(name,sent(name),packets)[0],"PARTIAL")

    def test_server_mid_reuse_and_echo_space(self):
        events = fixture()
        first, later = [events[i]["rx"][0] for i in (3,4)]
        later["data"] = later["data"][:4]+first["data"][4:8]+later["data"][8:]
        self.assertEqual(rules.grade(SPEC,events)[4]["verdict"],"FAIL")
        later["data"] = later["data"][:4]+events[0]["tx"][4:8]+later["data"][8:]
        self.assertEqual(rules.grade(SPEC,events)[4]["verdict"],"PASS")

    def test_control_dependencies_and_mutations(self):
        events = fixture()
        results = rules.grade(SPEC,events)
        self.assertEqual([r["case"] for r in results if r["verdict"]!="PASS"],["empty-ack","empty-rst"])
        for index, target in [(0,2),(1,2),(3,5),(4,5),(9,10),(11,10)]:
            forged = deepcopy(events)
            forged[index]["rx"].clear()
            self.assertEqual(rules.grade(SPEC,forged)[target]["verdict"],"PARTIAL")
        for change in (lambda es:es.pop(),lambda es:es[0].update(tx=es[1]["tx"]),
                       lambda es:es[1].update(start=0),lambda es:es[2].update(end=2*rules.NS+3),
                       lambda es:es[0]["rx"][0].update(ns=-1),lambda es:es[0]["rx"][0].update(source_match=False)):
            forged = deepcopy(events)
            change(forged)
            with self.assertRaises(ValueError):
                rules.grade(SPEC,forged)
