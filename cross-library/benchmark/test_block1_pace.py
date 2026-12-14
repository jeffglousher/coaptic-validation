import unittest
import block1_pace as pace


class Pace(unittest.TestCase):
    def test_distinct_ids_and_wire(self):
        mids,tags=set(),set()
        for n in range(2*pace.N+1):
            g,step=divmod(n-1,2)
            tx,rx=pace.packet(g,step,2,True)
            self.assertEqual(pace.wire.decode(tx).options,[(11,b"sink")])
            reply=pace.wire.decode(rx)
            self.assertEqual(reply.body,str(2*(n//2)).encode())
            self.assertEqual(reply.mid,tx[2:4])
            mids.add(reply.mid)
        for i in range(2*pace.N):
            group,lane=divmod(i,2)
            for n in range(16):
                tx,rx=pace.packet(group,n,lane,True)
                mid,token,keys,_,index,m,exp,body=pace.u.request(tx)
                self.assertEqual((token,index,m,exp,body),(mid,n,n<15,2,pace.u.BODY[n*64:n*64+64]))
                self.assertEqual(keys,[(i+1).to_bytes(2,"big")])
                self.assertEqual(pace.pair.receipt(tx,rx,n,1),"continue" if m else "stored")
                if not m:
                    self.assertEqual(pace.pair.receipt(tx,pace.packet(group,n,lane,False)[1],n,1),"stored")
                mids.add(mid)
                tags.add(keys[0])
        self.assertEqual(len(mids),52225)
        self.assertEqual(len(tags),3072)
