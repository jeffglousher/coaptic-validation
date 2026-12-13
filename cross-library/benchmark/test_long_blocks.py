"""Counterexamples for the longer paced two-client Windows comparison."""
from copy import deepcopy
import unittest

import check_long_blocks as audit
import long_blocks as bench


def receipt(g,lane,block,size2=False):
    mid=32*g+lane*16+block+1
    tag=mid.to_bytes(2,"big")+(mid^0xa5a5).to_bytes(2,"big")
    body=bench.wire.LARGE_BODY[64*block:64*(block+1)]
    return (b"\x62\x45"+tag+b"\x41t\x81\x2a\xb1"+bytes([block*16+2+8*(block!=15)])
            +(b"\x52\x04\x00" if size2 else b"")+b"\xff"+body)


def trace(size2=False):
    records=[]
    for g in range(bench.WARM+2):
        for k in range(16):
            start=(g*1_000_000 if g<bench.WARM else (g-bench.WARM)*bench.STEP)+k*50_000
            for lane in (1,0):
                raw=receipt(g,lane,k,size2 and (g,lane,k)==(8,1,3))
                records.append(bench.HEADER.pack(lane,start+lane*100,start+20000-lane*100,len(raw))+raw)
    return b"".join(records)


def window():
    result=dict(actor="coaptic",complete=True,server_port=40000,ports=[3000,4000],
                owner_before=[40000],owner_after=[40000],driver_before=[3000,4000],driver_after=[3000,4000],
                idle_ns=10**9,warm_ns=8_000_000,elapsed_ns=2*bench.STEP)
    for i,key in enumerate(("idle_start","idle_end","before","after")):
        result[key]={role:[i/64,1000+10000*i,8192,4096] for role in ("server","driver")}
    return result


def rotation():
    rows=[]
    for r,actor in bench.order():
        cost={"coaptic":100,"repeat":102,"libcoap":110,"aiocoap":800,"coap-rs":99,"go-coap":80}[actor]
        rows.append(dict(round=r,actor=actor,status="COMPLETE",verified=3048,late=0,
                         at_floor=True,maintained=True,beyond_200ms=0,p99_ns=1000,rate=254,
                         jitter_ns=100,service_p99_ns=900,driver=dict(cpu_us=82),
                         server=dict(ticks=cost,cpu_us=cost,cycles_each=1000*cost)))
    return rows


class LongWindows(unittest.TestCase):
    def test_schedule_and_correlation(self):
        plan=bench.order()
        self.assertEqual(len({(i%6,actor) for i,(_,actor) in enumerate(plan)}),36)
        self.assertEqual(len({(a,b) for (r,a),(s,b) in zip(plan,plan[1:]) if r==s}),30)
        ids=set()
        for group in range(bench.N+bench.WARM):
            for lane in range(2):
                for block in range(16):
                    packet=bench.packet(group,lane,block)
                    self.assertNotEqual(packet[2:4],packet[4:6])
                    ids.add(packet[2:4])
        self.assertEqual(len(ids),49024)

    def test_exact_payload_and_metadata(self):
        data=trace()
        grade=audit.grade(window(),data,16,2)
        self.assertEqual((grade["verified"],grade["late"],grade["at_floor"]),(4,0,False))
        for bad in (data[:-1],data+data[:100],trace(True)):
            with self.assertRaises(ValueError):
                audit.grade(window(),bad,16,2)
        for pos in (0,bench.HEADER.size+2,bench.HEADER.size+5,-1):
            trial=bytearray(data)
            trial[pos]^=1
            with self.assertRaises(ValueError):
                audit.grade(window(),bytes(trial),16,2)

    def test_missing_work_and_control(self):
        data=trace()
        r=dict(window(),complete=False,error="timeout")
        self.assertEqual(audit.grade(r,data[:-32*(bench.HEADER.size+77)],16,2)["verified_prefix"],2)
        with self.assertRaises(ValueError):
            audit.grade(window(),data[:-1],16,2)

    def test_clocks_ports_and_counters(self):
        data=trace()
        for patch in (dict(warm_ns=1),dict(elapsed_ns=1),dict(owner_after=[40000.0]),
                      dict(driver_before=[3000]),dict(ports=[3000,3000]),dict(error="quiet")):
            with self.assertRaises(ValueError):
                audit.grade(dict(window(),**patch),data,16,2)
        for start in (1,2,3):
            row=window()
            for key in ("idle_start","idle_end","before","after")[start:]:
                row[key]["server"][0]+=10
                row[key]["server"][1]+=10**14
            with self.assertRaises(ValueError):
                audit.grade(row,data,16,2)

    def test_all_six_pairs_and_control_noise(self):
        def decision(data):
            return {w["actor"]:w["direction"] for w in audit.compare(data)}
        rows=rotation()
        decisions=decision(rows)
        self.assertEqual(decisions["libcoap"],"lower")
        self.assertEqual(decisions["coap-rs"],"unresolved")
        self.assertEqual(decisions["go-coap"],"higher")
        tied=rotation()
        for w in tied:
            ticks={"coaptic":60,"repeat":49,"libcoap":71}.get(w["actor"],80)
            w["server"].update(ticks=ticks,cpu_us=ticks*15625/3048)
        self.assertEqual(decision(tied)["libcoap"],"unresolved")
        for patch in (dict(at_floor=False),dict(maintained=False),dict(status="PARTIAL",verified_prefix=4)):
            trial=deepcopy(rows)
            next(w for w in trial if w["actor"]=="repeat").update(patch)
            self.assertEqual(decision(trial)["libcoap"],"unresolved")
        with self.assertRaises(ValueError):
            decision(rows[:-1]+[rows[0]])
