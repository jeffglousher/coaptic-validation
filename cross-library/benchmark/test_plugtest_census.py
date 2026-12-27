import io
import json
import unittest
import zipfile

import plugtest_census as census


SUITE = "1" * 40
LIBRARY = "2" * 40


def archive(reports):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("validation-source.json", json.dumps(dict(
            suite_source=SUITE, suite_dirty=True, library_revision=LIBRARY, source=LIBRARY, dirty=False)))
        for group, receipt in reports.items():
            z.writestr(census.PREFIX + group + ".json", json.dumps(receipt))
    return buf.getvalue()


def run(reports):
    raw = archive(reports)
    return census.audit(raw, census.digest(raw), SUITE, LIBRARY)


def reports():
    return {group: dict(schema="plugtest-census/1", group=group, rows=[
        dict(id=n, client=c, server=s, status="SKIP" if census.skip_allowed(n, s) else "PASS")
        for n, c, s in planned]) for group, planned in census.schedule().items()}


class Census(unittest.TestCase):
    def test_default_matrix_is_distinct_from_the_focused_control(self):
        result = run(reports())
        self.assertEqual(result["scheduled"], 177)
        self.assertEqual(result["counts"], {"PASS": 150, "SKIP": 27})
        for group, count in {"CORE": 72, "BLOCK": 18, "LINK": 27, "OBS": 39, "DTLS": 21}.items():
            self.assertEqual(len(census.schedule()[group]), count)
        self.assertEqual(sum(r["id"] == "TD_COAP_CORE_01" for r in result["rows"]), 3)

    def test_failures_and_gaps_remain_visible(self):
        self.assertEqual(run({})["counts"], {"MISSING": 177})
        data = reports()
        del data["BLOCK"]
        rows = data["CORE"]["rows"]
        rows.pop()
        for status, row in zip(("FAIL", "UNEXPECTED_SKIP", "EMPTY_CAPTURE"), rows):
            row["status"] = status
        result = run(data)
        self.assertIsNone(result["groups"]["BLOCK"])
        self.assertEqual(result["counts"], dict(MISSING=19, FAIL=1, UNEXPECTED_SKIP=1,
                                                EMPTY_CAPTURE=1, PASS=128, SKIP=27))

    def test_wrong_source_and_wrong_group_are_rejected(self):
        raw = archive(reports())
        for pins in [("0" * 64, SUITE, LIBRARY), (census.digest(raw), LIBRARY, SUITE)]:
            with self.assertRaises(ValueError):
                census.audit(raw, *pins)
        data = reports()
        data["OBS"] = data["CORE"]
        with self.assertRaises(ValueError):
            run(data)
        with self.assertRaises(ValueError):
            run({"CORE_01": data["CORE"]})

    def test_duplicate_unknown_and_leaking_rows_are_rejected(self):
        for update in (dict(client="coap-rs", server="coap-rs"), dict(status="SKIP"),
                       dict(status=True), dict(diagnostic="untrusted"), dict(id="TD_COAP_CORE_02")):
            data = reports()
            data["CORE"]["rows"][0].update(update)
            with self.subTest(update=update), self.assertRaises(ValueError):
                run(data)
        data = reports()
        skip = next(r for r in data["DTLS"]["rows"] if r["status"] == "SKIP")
        skip["status"] = "PASS"
        with self.assertRaises(ValueError):
            run(data)
