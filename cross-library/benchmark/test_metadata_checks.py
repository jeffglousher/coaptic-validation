from copy import deepcopy
import unittest

from plgd_report import ROOT
import metadata_checks as m


class TestReceipts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = m.phase.read(ROOT/m.FILE,m.PACKED)

    def test_jobs(self):
        d = m.verify(self.doc)
        self.assertEqual(d["jobs"]["idle"]["guards"],[m.IDLE])
        self.assertEqual(d["jobs"]["all"]["ignored"],[m.IDLE])
        self.assertIn(m.CORE,m.markdown(d))

    def test_guard_and_count(self):
        for kind in ("probe","guard","duplicate","skip","counter","truncated","lock","copy","platform","hash","base"):
            with self.subTest(kind=kind):
                d = deepcopy(self.doc)
                lines = d["tests"]["all"]["lines"]
                guard = lines.index("test "+m.PROTECTED+" ... ok")
                if kind=="copy":
                    lines[2] = lines[1]
                if kind=="platform":
                    d["platform"] = "other"
                if kind=="hash":
                    d["tests"]["bare"]["sha256"] = "0"*64
                if kind=="base":
                    d["probe"]["base"] = m.CORE
                if kind=="probe":
                    d["probe"]["lines"] = []
                if kind=="guard":
                    lines[guard] = lines[guard].replace(m.PROTECTED,"other")
                if kind=="duplicate":
                    lines[guard+1] = lines[guard]
                if kind=="skip":
                    lines[guard] = lines[guard].replace(" ... ok"," ... ignored")
                if kind=="counter":
                    lines[0] = "running 1299 tests"
                if kind=="truncated":
                    lines.pop()
                if kind=="lock":
                    d["lock"] = "changed"
                with self.assertRaises(ValueError):
                    m.verify(d)
