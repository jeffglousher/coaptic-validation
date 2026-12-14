from copy import deepcopy
import struct
import unittest

from block1_phase import read
import plug_observe_view as obs
import plug_window_view as plug
import plgd_window_view as wire
from release_progress import ROOT


class CandidateCampaigns(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = read(ROOT/wire.FILE,wire.PACKED)
        cls.prior = wire.previous.read(ROOT/wire.previous.WIRE,wire.previous.ack.WIRE)
        cls.captures = read(ROOT/obs.FILE,obs.PACKED)
        cls.plug = read(ROOT/plug.FILE,plug.PACKED)
        cls.control = (ROOT/plug.prior.FILE).read_bytes().replace(b"\r\n",b"\n")

    def test_wire_and_prior_failure(self):
        rows = wire.load(ROOT)["rows"]
        self.assertEqual(len(rows),12)
        self.assertTrue(all(r["status"]=="PASS" for r in rows))
        self.assertEqual(sum(r["datagrams"] for r in rows),84)
        key = wire.previous.ack.CASE
        earlier = next(r for r in self.prior["summary"] if r["id"]==key)
        self.assertEqual((earlier["status"],earlier["datagrams"]),("FAIL",13))
        self.assertEqual(next(r for r in rows if r["id"]==key)["datagrams"],14)

    def test_incorrect_claims_and_build_inputs_rejected(self):
        for which in ("profile","image","core","summary","event","ack"):
            d = deepcopy(self.doc)
            step = d["runs"][wire.previous.ack.CASE]["steps"][0]
            if which=="profile":
                d["inputs"]["rust"]["units"]["coaptic"]["fresh"] = True
            elif which=="image":
                d["inputs"]["images"]["qmatch"] = "a"*64
            elif which=="core":
                d["inputs"]["rust"]["core"] = wire.w.CORE
            elif which=="summary":
                d["summary"][0]["datagrams"] += 1
            elif which=="event":
                step["trace"][0]["extra"] = True
            else:
                step["trace"].pop()
                d["summary"] = wire.w.regrade(d["runs"])
            with self.subTest(which=which),self.assertRaises(ValueError):
                wire.verify(d,self.prior)

    def test_candidate_retains_all_td_directions(self):
        result = plug.load(ROOT)
        with self.assertRaises(ValueError):
            plug.verify(self.plug,self.control+b" ")
        self.assertEqual(result["counts"],dict(enginePassed=52,appPass=138,appSkip=39,appFail=0))
        self.assertEqual(result["differences"],{})
        self.assertEqual([r["counts"]["PASS"] for r in result["breakdown"]],[52,44,40,54])
        for name in ("app","engine"):
            altered = deepcopy(self.plug)
            altered["run"]["jobs"][name]["passed"].pop()
            with self.assertRaises(ValueError):
                plug.verify(altered,self.control)
            for field in ("log","test_binary"):
                altered = deepcopy(self.plug)
                if field=="log":
                    altered["run"]["jobs"][name]["log_sha256"] = "a"*64
                else:
                    unit = next(u for u in altered["run"]["rebuild"][name] if u["executable"])
                    unit["executable"] = "a"*64
                with self.subTest(name=name,field=field),self.assertRaises(ValueError):
                    plug.verify(altered,self.control)

    def test_observe_counts_each_datagram_once(self):
        rows = obs.load(ROOT)["rows"]
        self.assertEqual(len(rows),18)
        self.assertEqual([sum(r[k] for r in rows) for k in
                          ("records","datagrams","notifications","acks","readbacks")],
                         [216,144,48,36,12])
        for r in rows:
            self.assertEqual(r["records"],r["datagrams"]*(2 if r["client"]=="coaptic" else 1))

    def test_missing_one_copy_or_extra_capture_fails(self):
        data = bytes.fromhex(self.captures[-1]["pcaps"]["obs-01-coaptic.pcap"])
        cut = 24
        for _ in range(6):
            cut += 16+struct.unpack_from("<I",data,cut+8)[0]
        swapped = data[:24]+data[cut:]+data[24:cut]
        duplicate = data[:cut]+data[24:cut]
        for bad in (swapped,duplicate,data[:cut],data+data[24:cut],data[:-1],data[:-1]+b"\x00\x00"):
            with self.assertRaises(ValueError):
                obs.inspect(bad,"01","coaptic",0,2**63)

    def test_mirrored_errors_and_one_sided_edits_are_rejected(self):
        for client in ("coaptic","coap-rs"):
            data = bytes.fromhex(self.captures[-1]["pcaps"][f"obs-09-{client}.pcap"])
            at = 24
            starts = []
            while at<len(data):
                starts.append(at+44)
                at += 16+struct.unpack_from("<I",data,at+8)[0]
            # Bad notification token, bad ACK MID, wrong Observe serial,
            # reused GET token and altered readback payload.
            for pos,offset in [(2,4),(3,2),(6,13),(8,4),(13,20)]:
                for mirrored in (False,True):
                    bad = bytearray(data)
                    for j in (range(0,len(starts),14) if mirrored else [0]):
                        origin = starts[pos+j]
                        if pos==8:
                            reg = starts[j]
                            bad[origin+4:origin+12] = data[reg+4:reg+12]
                        else:
                            bad[origin+offset] ^= 1
                    with self.subTest(pos=pos,client=client,mirror=mirrored),self.assertRaises(ValueError):
                        obs.inspect(bad,"09",client,0,2**63)
