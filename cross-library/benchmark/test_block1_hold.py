import unittest
import block1_hold as h


class Offered(unittest.TestCase):
    def test_distinct_uploads_and_counter_boundaries(self):
        self.assertEqual(len(h.order()),10)
        for name, lanes in h.order():
            for refuse in (True, False):
                with self.subTest(name=name, lanes=lanes, refuse=refuse):
                    traffic, counters, samples = [], [], []

                    def visit(lane, message, step):
                        if step is None:
                            self.assertEqual(lane,3)
                            self.assertEqual(message,h.u.probe(len(counters)))
                            counters.append(len(traffic))
                            return 0
                        mid, token, tags, _, n, more, szx, payload = h.u.request(message)
                        self.assertEqual((n, more, szx, payload),
                                         (step, step<15, 2, h.u.BODY[64*n:64*n+64]))
                        traffic.append((lane, n, mid, token, tags[0]))
                        if refuse and len(traffic)==31:
                            return "4.13"
                        return "stored" if step==15 else "continue"

                    h.offer(lanes,visit,lambda:samples.append(len(traffic)+len(counters)))
                    self.assertEqual(samples, [1,17,33,35,39,57] if refuse else [1,17,33,49,55,73])
                    self.assertEqual(counters, [0,15,30,31,32,33,48,49] if refuse else
                                     [0,15,30,45,46,47,48,63,64])
                    for field in (2,3):
                        self.assertEqual(len({item[field] for item in traffic}),len(traffic))
                    self.assertEqual(len({item[-1] for item in traffic}),4)
                    self.assertEqual([lane for lane,n,*_ in traffic if n==15],
                                     list(reversed(lanes[:2] if refuse else lanes))+lanes[-1:])

    def test_retry_hint(self):
        req = h.pair.put(0,2,0)
        for raw,code in (("62a36020c020d10101","5.03"), ("628d6020c020d10101","4.13")):
            self.assertEqual(h.receipt(req,bytes.fromhex(raw),0,1), code)
            with self.assertRaises(ValueError):
                h.receipt(req,bytes.fromhex(raw.replace("c020","c021")),0,1)
            with self.assertRaises(h.wire.Mismatch):
                h.receipt(req,bytes.fromhex(raw+"0101"),0,1)
