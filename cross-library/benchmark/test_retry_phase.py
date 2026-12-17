"""Boundary controls for the prospectively rotated retry dispatch experiment."""
from collections import Counter
from copy import deepcopy
import unittest

import retry_phase as rules
import retry_phase_replay as replay


class Controls(unittest.TestCase):
    def test_complete_rotations(self):
        schedules=list(rules.schedule())
        self.assertEqual(len(schedules),18)
        groups={tuple(x["offset_ms"] for x in schedules if x["block"]==i) for i in range(6)}
        self.assertEqual(len(groups),6)
        for i in range(3):
            self.assertEqual(Counter(seq[i] for seq in groups),dict.fromkeys(rules.OFFSETS,2))
        for i in range(6):
            self.assertEqual(len({tuple(r["actors"]) for r in schedules if r["block"]==i}),1)
        for delay in rules.OFFSETS:
            self.assertEqual({r["actors"][0] for r in schedules if r["offset_ms"]==delay},set(rules.ACTORS))
        self.assertEqual(len(list(rules.schedule(True))),1)
        for r in schedules:
            self.assertEqual(set(r["actors"]),set(rules.ACTORS))

    def test_boundaries(self):
        ms=rules.MS
        target=1750*ms
        normal=dict(start=0,end=100*ms)
        op=dict(start=target,end=target+6000*ms,rx=[dict(at=target+50*ms),dict(at=target+1950*ms)])
        row=dict(ready=0,launched=-100,ops=[normal,op,normal])
        self.assertEqual(replay.timing(row,target)["status"],"DIAGNOSTIC")
        op["rx"][0]["at"]+=1
        result=replay.timing(row,target)
        self.assertFalse(result["eligible"])
        self.assertEqual(result["misses"],["early retry"])
        op["rx"][1]["at"]+=1
        self.assertEqual(replay.timing(row,target)["status"],"PARTIAL")
        op["end"]+=1
        self.assertEqual(replay.timing(row,target)["misses"],["drop"])

    def test_comparison_includes_eligible_misses(self):
        ms=rules.MS
        rows=[dict(x,actor="aiocoap",service_ns=(7000 if x["offset_ms"]==2500 else 6000)*ms,
                   status="FAIL",eligible=True) for x in rules.schedule()]
        self.assertEqual(replay.summarize(rows,"aiocoap")["contrast"],"met")
        rows[0]["service_ns"]+=1
        self.assertEqual(replay.summarize(rows,"aiocoap")["contrast"],"not met")
        rows[0]["eligible"]=False
        self.assertEqual(replay.summarize(rows,"aiocoap")["contrast"],"incomplete")
        for change in (rows[:-1],rows+[rows[0]],rows[:-1]+[deepcopy(rows[0])]):
            with self.assertRaises(ValueError):
                replay.summarize(change,"aiocoap")

    def test_interruption_after_verified_late_retry(self):
        from client_soak import challenge, wire
        actor="coaptic"
        seed=bytes(32)
        ops=[]
        row=dict(actor=actor,ops=ops,launched=3,submitted=2,loss=dict(at=103),
                 interruption=dict(kind="TimeoutError",at=8_000_000_000))
        for i,phase in enumerate(("warm","drop"),1):
            t=1 if i==1 else 9
            raw=wire.request("test",mid=bytes((0,i)),token=bytes((i,)))
            body=challenge(actor,i,raw,seed)
            ack=wire.response(wire.ACK,69,raw[2:4],raw[4:5],body).hex()
            op=dict(n=i,phase=phase,start=t*10,rx=[dict(at=t*10+1,port=49155,hex=raw.hex())],
                    reply=ack,send=t*10+2,end=t*10+3,result=f"RESULT {i} 69 {body.hex()}")
            if i==2:
                op["rx"].append(dict(op["rx"][0],at=6_000_000_200))
                op.update(send=6_000_000_201,end=6_000_000_202)
            ops.append(op)
        row["ops"].append(dict(n=3,phase="recovery",rx=[]))
        result=replay.interrupted(row,seed,0,8_100_000_000,set())
        self.assertEqual(result["status"],"FAIL")
        self.assertEqual(result["misses"],["drop"])
        self.assertFalse(result["eligible"])
        self.assertEqual(len(result["verified_prefix"]),2)
        ops[1]["result"]="wrong"
        result=replay.interrupted(row,seed,0,8_100_000_000,set())
        self.assertEqual(len(result["verified_prefix"]),1)
        self.assertEqual(result["status"],"PARTIAL")
