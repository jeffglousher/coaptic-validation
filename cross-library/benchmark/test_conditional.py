from copy import deepcopy
import unittest

import conditional_evidence as evidence
import conditional_wire as wire
from conditional_capture import CASES


def sample(client="coap-rs",wrong=False):
    # GET text and XML against one server. Independent of the driver.
    values = []
    for i,body in enumerate([wire.BASE,wire.XML]):
        token = b"12345678" if client=="coaptic" else b""
        mid = bytes([0,i])
        accept = (b"\x61\x29" if i else b"\x60") if token else b"\x62\0"+bytes([41*i])
        req = bytes([64+len(token),1])+mid+token+b"\xbc"+b"multi-format"+accept
        content = b"\xc1\x29\xff"+body if i and not wrong else b"\xc0\xff"+wire.BASE
        ack = bytes([96+len(token),69])+mid+token+content
        values.extend([(10*i,1,2,req),(10*i+6,2,1,ack)])
    if token:
        values += [(t+(2 if a==1 else -1),a,b,w) for t,a,b,w in values]
    return values


def conditional():
    # The stale request and reply use different bytes from the overwrite.
    out=[]
    for i,(m,p,c,b) in enumerate(wire.WORK["22"]):
        header=bytes([0,i])
        options={1:b"\x11a\xa8",4:b"\x11b\xa8"}.get(i,b"\xb8")+b"validate"
        if m==3:
            options+=b"\x12\x00\x00\xff"+p
        resp={0:b"\x41a",2:b"\x41b",5:b"\x41c"}.get(i,b"")
        if c==69:
            resp+=b"\x80\xff"+b
        out.extend([(i*2,1,2,bytes([64,m])+header+options),
                    (i*2+1,2,1,bytes([96,c])+header+resp)])
    return out


def replace(log,i,wire):
    log[i]=(*log[i][:3],wire)


class Conditional(unittest.TestCase):
    def test_roles_and_original_failure(self):
        self.assertEqual(set(CASES),set(evidence.ORDER))
        for client in ("coap-rs","coaptic"):
            for server in ("coap-rs","coaptic"):
                for wrong in (False,True):
                    row=wire.inspect(sample(client,wrong),"20",client,server)
                    self.assertEqual(row["status"],"FAIL" if wrong else "PASS")
                    self.assertEqual(row["copies"],1+(client=="coaptic"))

    def test_tap_integrity(self):
        good=sample("coaptic")
        shifted=good[:4]+[(t+(1 if a==1 else -1),a,b,w) for t,a,b,w in good[:4]]
        with self.assertRaisesRegex(ValueError,"constant tap"):
            wire.inspect(shifted,"20","coaptic","coap-rs")
        late=good.copy()
        late[4]=(7,*good[4][1:])
        reversed_time=good.copy()
        reversed_time[0]=(2,*good[0][1:])
        partial=good[:4]*2
        partial[4]=(1,*partial[4][1:])
        with self.assertRaisesRegex(ValueError,"inconclusive"):
            wire.inspect([(1,*p[1:]) for p in conditional()],"22","coap-rs","coaptic")
        for copy in (partial,good[:4],good[:-1],good[:4]*2,good+good,late,reversed_time,good[4:]+good[:4]):
            with self.assertRaises(ValueError):
                wire.inspect(copy,"20","coaptic","coap-rs")
        with self.assertRaises(ValueError):
            wire.inspect(good,"20","coap-rs","coaptic")

    def test_request_ids_follow_endpoints(self):
        log=conditional()
        self.assertEqual(wire.inspect(log,"22","coap-rs","coap-rs")["status"],"PASS")
        for i in [8,9]:
            data=log[i][-1]
            replace(log,i,data[:2]+log[6][-1][2:4]+data[4:])
        with self.assertRaisesRegex(ValueError,"reused MID"):
            wire.inspect(log,"22","coap-rs","coap-rs")
        log[8]=(8,3,2,log[8][-1])
        log[9]=(9,2,3,log[9][-1])
        result=wire.inspect(log,"22","coap-rs","coap-rs")
        self.assertTrue(result["repeat_four"])
        self.assertTrue(result["repeat_token_four"])

    def test_mid_and_token_aliases_are_independent(self):
        entries=[]
        for i,(t,a,b,data) in enumerate(conditional()):
            if data[1]==3:
                data=data.replace(b"\x12\0\0\xff",b"\x10\xff")
            msg=bytes([data[0]+8])+data[1:4]+(i//2).to_bytes(8,"big")+data[4:]
            entries.append((t*5,a,b,msg))
        dual=entries+[(t+(2 if a==1 else -1),a,b,msg) for t,a,b,msg in entries]
        row=wire.inspect(dual,"22","coaptic","coap-rs")
        self.assertFalse(row["repeat_token_four"])
        self.assertFalse(row["repeat_four"])

    def test_distinct_yaml_ids_separate_from_protocol(self):
        log=sample()
        log[2]=(10,3,2,log[2][-1][:3]+b"\x00"+log[2][-1][4:])
        log[3]=(16,2,3,log[3][-1][:3]+b"\x00"+log[3][-1][4:])
        self.assertFalse(wire.inspect(log,"20","coap-rs","coap-rs")["named_distinct"])

    def test_no_substitutions(self):
        log=conditional()
        for i,f in [(8,lambda d:d.replace(b"\x11b",b"\x11a")),
                    (8,lambda d:d.replace(b"validate",b"validateX")),
                    (8,lambda d:d.replace(b"\xff",b"\x31a\xff")),
                    (9,lambda d:d[:-1]+b"\x07"),
                    (9,lambda d:d.replace(b"\x8c",b"\x44")),
                    (10,lambda d:d+b"\x61\x29"),
                    (11,lambda d:d.replace(wire.NEXT,wire.STALE)),
                    (11,lambda d:d.replace(b"\x41c",b"\x41a")),
                    (11,lambda d:d.replace(b"\x80",b"\x81\x29")),
                    (11,lambda d:d.replace(b"\x80",b"\x01c\x80"))]:
            bad=log.copy()
            replace(bad,i,f(bad[i][-1]))
            self.assertNotEqual(log,bad)
            with self.assertRaises(ValueError):
                wire.inspect(bad,"22","coap-rs","coaptic")

    def test_coverage_and_log_binding(self):
        rows=[dict(case=c,client=a,server=b,start=3*i,end=3*i+2,pcap=str(i),status="PASS")
              for i,(c,a,b) in enumerate(evidence.ORDER)]
        text=("running 1 test\ntest "+evidence.capture.TEST+" ... ok\n"+
              "".join(f"conditional checked TD_COAP_CORE_{c} {a} {b}\n" for c,a,b in evidence.ORDER)
              +"test result: ok. 1 passed; 0 failed;")
        evidence.result(text,rows,0)
        for altered in (rows[:-1],rows[::-1],[rows[0],*rows[:-1]]):
            with self.assertRaises(ValueError):
                evidence.result(text,altered,0)
        for changes in [dict(start=2),dict(pcap="0"),dict(status="FAIL")]:
            altered=deepcopy(rows)
            altered[1].update(changes)
            with self.assertRaises(ValueError):
                evidence.result(text,altered,0)
        for bad in [text+text,text.replace("20","21",1),text.replace("checked","started",1)]:
            with self.assertRaises(ValueError):
                evidence.result(bad,rows,0)
        with self.assertRaises(ValueError):
            evidence.result(text,rows,101)
