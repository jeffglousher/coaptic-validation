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


class Receipt(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import pace_guard as g
        import block1_pace_view as v
        cls.guard = g
        cls.reader = v
        cls.data = pace.phase.read(pace.x.BASE/v.PILOT_FILE,v.PILOT_SHA)
        cls.meta = v.metadata(pace.x.BASE)

    def test_exact_transcripts(self):
        # No request builder, decoder or helper shared with acquisition.
        from hashlib import sha256
        body=bytes((i+53*(i//256))%256 for i in range(1024))
        for server,expected in self.guard.TRANSCRIPT.items():
            h=sha256()
            sent=received=count=0
            def message(slot,tx,rx):
                nonlocal sent,received,count
                sent+=len(tx)
                received+=len(rx)
                count+=1
                h.update(bytes([slot,len(tx),len(rx)])+tx+rx)

            def probe(n):
                ident=(0xc001+n).to_bytes(2,"big")*2
                message(2,b"\x42\x01"+ident+b"\xb4sink",
                        b"\x62\x45"+ident+b"\xff"+str(n//2*2).encode())

            probe(0)
            for g in range(1536):
                for n in range(16):
                    if n==15:
                        probe(2*g+1)
                    opt=bytes([n*16+(10 if n<15 else 2)])
                    for slot in range(2):
                        tag=2*g+slot+1
                        ident=(32*g+16*slot+n+1).to_bytes(2,"big")*2
                        tx=(b"\x42\x03"+ident+b"\xb4sink\x11\x2a\xd1\x02"+opt+b"\xd2\xfc"
                            +tag.to_bytes(2,"big")+b"\xff"+body[64*n:64*(n+1)])
                        rx=(b"\x62\x5f" if n<15 else b"\x62\x44")+ident
                        if n<15 or server=="coaptic":
                            rx+=b"\xd1\x0e"+opt
                        message(slot,tx,rx if n<15 else rx+b"\xffstored")
                probe(2*g+2)
            self.assertEqual(h.hexdigest(),expected)
            self.assertEqual((sent,received,count),(4211723,496565 if server=="coaptic" else 487349,52225))

    def test_wrong_or_incomplete_pilots(self):
        from copy import deepcopy
        g=self.guard
        self.assertEqual(g.allow(self.data,self.meta),g.PIN)
        for field,bad in (("transcript",g.TRANSCRIPT["libcoap"]),("exchanges",52224),("complete",False),
                          ("idle_ns",1),("args",["short","serve"]),("owned_after",{}),
                          ("groups",[]),("round",1),("driver",0)):
            raw=deepcopy(self.data)
            raw["windows"][0][field]=bad
            raw["finish"]["hashes"][0]=g.slots.digest(raw["windows"][0],True)
            with self.subTest(field=field), self.assertRaises(ValueError):
                g.verify_windows(raw,g.pilot_meta(self.meta),True)
        with self.assertRaises(ValueError):
            g.allow(self.data,dict(self.meta,images={}))

    def test_late_at_next_release(self):
        from copy import deepcopy
        raw=deepcopy(self.data["windows"][0])
        r=self.reader.window(raw)
        self.assertEqual((r["misses"],r["misses_125"]),(0,0))
        raw["groups"][0][2]=10**9//97
        self.assertEqual(self.reader.window(raw)["misses"],1)
        raw["groups"][0][2]-=1
        self.assertEqual(self.reader.window(raw)["misses"],0)
        raw["groups"][0][2]=125000000
        self.assertEqual(self.reader.window(raw)["misses_125"],1)

    def test_full_rotations(self):
        v=self.reader
        doc=v.load(pace.x.BASE)
        rows=doc["rows"]
        self.assertEqual(sum(r["verified"] for r in rows),49152)
        self.assertEqual(sum(r["exchanges"] for r in rows),835600)
        self.assertEqual(len(doc["pilot"]),2)
        for role in v.ROLES:
            item=v.compare(rows,role)
            for turn in range(4):
                by_name={r["arm"]:r[role]["cpu_ns"] for r in rows if r["round"]==turn}
                pair=item["pairs"][turn]
                self.assertEqual(pair["difference_ns"],by_name["three"]-by_name["libcoap"])
                self.assertEqual(pair["libcoap_repeat_ns"],abs(by_name["libcoap"]-by_name["libcoap-repeat"]))
            self.assertEqual(item["at_floor"],sum(r[role]["cpu_ns"]>=312500000 for r in rows))
        self.assertEqual(doc["cpu_rank"],"UNRESOLVED")
        self.assertEqual([g["uploads"] for g in doc["overview"]],[24576,24576])
        self.assertEqual([g["max_ns"] for g in doc["overview"]],[9574489,9084684])
        self.assertEqual([g["misses"] for g in doc["overview"]],[0,0])
        self.assertEqual(doc["floor_met"],all(r[role]["at_floor"] for r in rows for role in v.ROLES))

    def test_verify_each_group_time(self):
        from copy import deepcopy
        g=self.guard
        for kind in ("before-release","overlap","early-finish"):
            bad=deepcopy(self.data)
            groups=bad["windows"][0]["groups"]
            if kind=="before-release":
                groups[1][0]=10**9//97-1
            elif kind=="overlap":
                groups[0][2]=groups[1][0]+1
            else:
                groups[0][2]=groups[0][1]
            bad["finish"]["hashes"][0]=g.slots.digest(bad["windows"][0],True)
            with self.assertRaisesRegex(ValueError,"group timing"):
                g.verify_windows(bad,g.pilot_meta(self.meta),True)

    def test_process_accounting(self):
        from copy import deepcopy
        for what in ("different pid","cpu","cycles","peak","fractional"):
            rows=deepcopy(self.data["windows"])
            if what=="different pid":
                for row in rows:
                    row["driver"]=0
            elif what=="fractional":
                rows[0]["after"]["server"][0]+=1
            else:
                rows[1]["idle_start"]["driver"][{"cpu":0,"cycles":1,"peak":3}[what]]=0
            with self.subTest(what=what), self.assertRaises(ValueError):
                self.reader.check_accounting(rows)

    def test_rate_uses_unrounded_durations(self):
        from statistics import median
        doc=self.reader.load(pace.x.BASE)
        for group in doc["overview"]:
            durations=[r["elapsed_ns"] for r in doc["rows"] if r["actor"]==group["actor"]]
            self.assertEqual(group["rate"][0],median(3072*10**9/t for t in durations))

    def test_repeat_and_primary_remain_paired_per_counter(self):
        doc=self.reader.load(pace.x.BASE)
        server, driver = doc["sensitivity"]
        self.assertEqual(doc["cpu_rank"], "UNRESOLVED")
        self.assertEqual((server["opposite_signs"],driver["opposite_signs"]), (0,1))
        self.assertEqual([m["reversals"] for s in (server,driver) for m in s["measures"]], [2,2,3,2])
        for s in (server, driver):
            self.assertEqual(s["work"],3072)
            for m in s["measures"]:
                self.assertEqual((m["ties"],m["beyond"]),(0,0))
                self.assertEqual(sorted(k for p in m["pairs"] for k in p["indices"]),list(range(16)))
                for pair in m["pairs"]:
                    a,b,ar,br=[doc["rows"][i][s["role"]][m["metric"]] for i in pair["indices"]]
                    self.assertEqual((pair["primary"],pair["repeat"]), (a-b,ar-br))
        self.assertEqual(server["measures"][0]["max_gap"],718750000)
        self.assertEqual(server["measures"][1]["pairs"][0]["primary"],-1433310800)

    def test_counter_ties_and_bad_pairings(self):
        from copy import deepcopy
        rows=self.reader.load(pace.x.BASE)["rows"]
        for name in ("wrong role","missing","copied","different work","invalid reading"):
            bad=deepcopy(rows)
            if name=="missing":
                bad.pop()
            elif name=="copied":
                bad[1]=bad[0]
            elif name=="different work":
                bad[0]["verified"]-=1
            elif name=="invalid reading":
                bad[0]["server"]["cycles"]=True
            with self.subTest(name=name),self.assertRaises(ValueError):
                self.reader.sensitivity(bad,"wrong" if name=="wrong role" else "server")
        for r in rows:
            r["server"]["cycles"]=100
        ties=self.reader.sensitivity(rows,"server")
        m=ties["measures"][1]
        self.assertEqual((m["ties"],m["reversals"],m["beyond"],ties["opposite_signs"]), (8,0,0,0))
        for r in rows:
            if r["actor"]=="coaptic":
                r["server"]["cycles"]+=1
        self.assertEqual(self.reader.sensitivity(rows,"server")["measures"][1]["beyond"],8)
