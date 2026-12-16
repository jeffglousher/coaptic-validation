"""Occurrences, challenge attribution and packet duplication are different facts."""
from copy import deepcopy
import unittest

import echo_diagnosis as diag
import echo_modes as modes
import echo_tagged as tagged
import echo_view
from test_echo import trial


def duplicate():
    source = next(c for c in modes.schedule() if c["mode"] == "managed" and c["case"] == "twice")
    row = trial(source)
    first, retry, bad = row["events"]
    first["rx"] += "e4000c01020304"
    retry["rx"] += "d41b01020304"
    path,echo = bad["rx"].split("b6637265617465",1)
    bad["rx"] = (path+"b6637265617465d8e4"+row["values"][0]+"0d1b"+echo[6:]+"d41b01020304")
    del bad["tx"],bad["tx_ns"]
    row["events"].append(dict(bad,rx_ns=2_400_000_000))
    row.update(ended_ns=3_100_000_000,elapsed_ns=3_200_000_000,stdout=b"NO_RESULT\n".hex())
    return row


class Projection(unittest.TestCase):
    def test_duplicate_and_retransmission_keep_both_echoes_and_tag(self):
        row = duplicate()
        normalized,_ = tagged.normalize(row)
        result = modes.replay.outcome(normalized)
        item = diag.inspect(row,{**row,**result})
        self.assertEqual(item["status"],"FAIL")
        self.assertEqual(item["tags"],[["01020304"]]*4)
        self.assertEqual([p["challenges"] for p in item["packets"]],[[],[1],[1,2],[1,2]])
        self.assertEqual(item["packets"][-1]["repeat"],2)
        self.assertEqual(item["packets"][-1]["options"],[11,252,252,292])
        self.assertEqual(item["retries"],1)
        self.assertIn("4 request datagrams · 3 distinct requests · 1 repeat · 1 exact retry",echo_view.line(item))
        self.assertIn("2/2 challenges issued · 8 then 40 bytes",echo_view.line(item))
        for n,word in [(0,"0/2 challenges issued"),(1,"1/2 challenges issued · 8 bytes")]:
            info = echo_view.line({**item,"replies":n}).split("round")[0]
            self.assertIn(word,info)
            self.assertNotIn("40",info)

    def test_no_credit_for_wrong_or_unsent_challenge(self):
        row = duplicate()
        result = modes.replay.outcome(tagged.normalize(row)[0])
        for i in (0,1):
            changed = deepcopy(row)
            for e in changed["events"][2:]:
                e["rx"] = e["rx"].replace(row["values"][i],"ab"*len(bytes.fromhex(row["values"][i])))
            with self.assertRaises(ValueError):
                diag.inspect(changed, {**row,**result})
        del row["events"][1]["tx"]
        self.assertEqual(diag.observed(row)[2]["challenges"],[1,None])

    def test_altered_retransmission_is_not_a_repeat(self):
        row = duplicate()
        row["events"][-1]["rx"] = row["events"][-1]["rx"][:-2]+"05"
        self.assertIsNone(diag.observed(row)[-1]["repeat"])
        with self.assertRaises(ValueError):
            diag.inspect(row,{**row,**modes.replay.outcome(tagged.normalize(row)[0])})

    def test_disjoint_evidence(self):
        self.assertEqual(len(set(echo_view.LINKS.values())),6)
        self.assertEqual(len(set(echo_view.NAMES.values())),8)
        self.assertNotIn("twice",echo_view.CONTROL)
