"""Fault injection for the finite LINK profile. No sockets or product code."""
from copy import deepcopy
import unittest

import conditional_wire
import link_evidence as ev
import link_wire as link
import wire


def samples(case="SIZE_PREFIX",profile="typed",error=False):
    q,_,text = link.expected(case,profile)
    value = q.encode()
    target = b"\xbb.well-known\x04core"
    if q:
        target += bytes([64+len(value)])+value
    req = b"\x40\x01"
    ack = b"\x60\x45"
    data = text.encode()
    log = []
    for i in range(max(1,(len(data)+63)//64)):
        mid = bytes([0,i])
        tx = req+mid+target
        rx = ack+mid+b"\xc1\x28"
        if profile!="plain":
            tx += bytes([0x81 if q else 0xc1,16*i+2])
            rx += bytes([0xb1,16*i+2+8*(len(data)>(i+1)*64)])
        if data:
            rx += b"\xff"+data[64*i:64*(i+1)]
        if error:
            rx = b"\x60\x80"+mid+link.BAD_OPTIONS
        log.extend([(10*i,1,2,tx),(10*i+5,2,1,rx)])
    return log


def parse(log,case="SIZE_PREFIX",profile="typed",server="coaptic"):
    return link.inspect(log,profile,case,"coap-rs",server)


class Discovery(unittest.TestCase):
    def test_two_size_profiles(self):
        for profile in ("historical","typed","plain"):
            for case in link.SIZE:
                row = parse(samples(case,profile),case,profile)
                self.assertEqual(row["status"],"PASS")
                self.assertEqual(row["steps"][0]["number"],None if profile=="plain" else 0)
        self.assertEqual(link.expected("SIZE_SHORT","typed")[2],"")
        self.assertEqual(link.expected("SIZE_2000","typed")[2],"</large>;sz=2000")
        self.assertEqual(link.expected("SIZE_2000","historical")[2],"")
        self.assertIn("sz=123",link.expected("SIZE_PREFIX","typed")[2])

    def test_preserve_bad_response(self):
        bad = samples("SIZE_SHORT",error=True)
        with self.assertRaisesRegex(wire.Mismatch,"repeated"):
            wire.decode(bad[1][-1])
        row = parse(bad,"SIZE_SHORT",server="coap-rs")
        self.assertEqual(row["status"],"FAIL")
        self.assertEqual(row["steps"][0]["formats"],[40,0])
        for i in range(len(bad[-1][-1])):
            mutated = bytearray(bad[-1][-1])
            mutated[i] ^= 1
            with self.assertRaises((ValueError,wire.Mismatch)):
                parse([bad[0],(*bad[1][:-1],bytes(mutated))],"SIZE_SHORT",server="coap-rs")

    def test_directory_block_train(self):
        case = "TD_COAP_LINK_01"
        data = samples(case)
        self.assertEqual(len(parse(data,case)["steps"]),3)
        for changed in [data[2:],data[:-2],data+data,data[:2]+data[4:]]:
            with self.assertRaises(ValueError):
                parse(changed,case)
        for i in range(len(data)):
            for pos in (0,1,3,5,-1):
                bad = data.copy()
                entry = data[i]
                packet = bytearray(entry[-1])
                packet[pos] ^= 1
                bad[i] = (*entry[:3],bytes(packet))
                with self.assertRaises((ValueError,wire.Mismatch)):
                    parse(bad,case)
        with self.assertRaises(ValueError):
            parse(data,"TD_COAP_LINK_09")
        for cutoff in (1,2):
            bad = [(t+1_600_000*(i>=cutoff),a,b,v) for i,(t,a,b,v) in enumerate(data)]
            with self.assertRaisesRegex(ValueError,"budget"):
                parse(bad,case)

    def test_copies_under_new_envelope(self):
        a = parse(samples("SIZE_SHORT"),"SIZE_SHORT")
        other = [(t+42,u+5,v+5,d) for t,u,v,d in samples("SIZE_SHORT")]
        b = parse(other,"SIZE_SHORT",server="coap-rs")
        with self.assertRaisesRegex(ValueError,"repeated request"):
            conditional_wire.distinct_exchanges([a,b])

    def test_profiles_and_execution(self):
        rows = [dict(case=c,client=a,server=b,profile="plain",start=i*2,end=i*2+1,
                     status="PASS",pcap=str(i)) for i,(c,a,b) in enumerate(ev.roster("plain"))]
        result = "running 1 test\ntest td_coap_link ... ok\n"
        result += "".join(f"discovery checked {c} {a} {b}\n" for c,a,b in ev.roster("plain"))
        result += "test result: ok. 1 passed; 0 failed; 0 ignored;"
        ev.coverage(rows,"plain")
        ev.result(result,rows,0)
        for bad in (rows[::-1],rows[:-1],rows+rows):
            with self.assertRaises(ValueError):
                ev.coverage(bad,"plain")
        for key,value in (("start",1),("pcap","0"),("profile","typed")):
            bad = deepcopy(rows)
            bad[1][key] = value
            with self.assertRaises(ValueError):
                ev.coverage(bad,"plain")
        for bad in (result+result,result.replace("checked","failed",1),result.replace("SIZE_SHORT","SIZE_EXACT")):
            with self.assertRaises(ValueError):
                ev.result(bad,rows,0)

    def test_expected_bodies_follow_paths_and_block_offsets(self):
        import link_view as view
        row=parse(samples("TD_COAP_LINK_01"),"TD_COAP_LINK_01")
        self.assertEqual("".join(view.step_target(row,s) for s in row["steps"]),row["expected"])
        for path,body in [("/path",link.CHILDREN),("/path/sub1","/path/sub1")]:
            self.assertEqual(view.step_target(row,dict(path=path)),body)
        empty=parse(samples("SIZE_SHORT",error=True),"SIZE_SHORT",server="coap-rs")
        self.assertEqual(view.step_target(empty,empty["steps"][0]),"")

    def test_compact_campaigns_attach_once(self):
        import current_report as report
        import link_view as view
        doc = dict(archives=ev.archives())
        rows = list(report.ledger.historical_rows(report.historical()))
        before = [(r["pointer"],r["verdict"]) for r in rows]
        old = [r for r in rows if r["evidence"].startswith("discovery-")]
        self.assertEqual(len(old),102)
        for altered in (old[:-1],old+[old[-1]], [dict(old[0],server="unknown"),*old[1:]]):
            with self.assertRaises(ValueError):
                view.enrich(deepcopy(altered),doc)
        view.enrich(rows,doc)
        self.assertEqual([(r["pointer"],r["verdict"]) for r in rows],before)
        self.assertTrue(all("#/discovery/archives/" in r["evidence"] and "See source" not in r["identities"]
                            for r in old))
        self.assertTrue(all(r["collector"]==r["suite"] for r in old))
        self.assertEqual(sum(bool(r["client_build"]) for r in old),64)
        self.assertEqual(len(list(view.compact_export(doc))),142)
        self.assertEqual(len(list(view.compact(doc))),6)
        self.assertEqual(sum(r["case"]=="I-DISCOVERY" for r in old),20)
        self.assertEqual(sum(r["case"]=="I-DISCOVERY-QUERY" for r in old),72)
