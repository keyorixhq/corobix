"""fz.py reported: records that a report went upstream and starts the disclosure clock."""
import datetime as dt, json, os, sys, unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers import TempRepo


def rec(i, **kw):
    r = {"id": i, "title": "example/lib: Foo is quadratic", "module": "example.com/lib", "scope": "upstream",
         "class": "algorithmic-complexity", "severity": "low", "disposition": "active",
         "dates": {"found": "2026-12-01", "reproduced": "2026-12-01"}, "repro": {"private_path": "crashers/x/y"},
         "notes": "n"}
    r.update(kw)
    return r


class ReportedTest(unittest.TestCase):
    def setUp(self):
        self.t = TempRepo()

    def tearDown(self):
        self.t.cleanup()

    def load(self, i):
        with open(os.path.join(self.t.reg, "findings", i + ".json")) as f:
            return json.load(f)

    def test_vulnerability_gets_a_90_day_clock(self):
        self.t.add_record(rec("KFZ-2026-901"))
        rc, out = self.t.fz("reported", "KFZ-2026-901", "--channel", "GitHub private advisory on example/lib",
                            "--url", "https://github.com/example/lib/security/advisories/GHSA-xxxx", "--date", "2026-12-10")
        self.assertEqual(rc, 0, out)
        r = self.load("KFZ-2026-901")
        self.assertEqual(r["dates"]["reported"], "2026-12-10")
        self.assertEqual(r["channel"], "GitHub private advisory on example/lib")
        self.assertEqual(r["next"]["date"], "2026-12-24")
        self.assertEqual(r["links"][0]["type"], "report")
        self.assertIn("2027-03-10", out)   # 2026-12-10 + 90 days

    def test_defect_has_no_clock(self):
        self.t.add_record(rec("KFZ-2026-902", security=False, security_note="no attacker-reachable path"))
        rc, out = self.t.fz("reported", "KFZ-2026-902", "--channel", "public issue example/lib#1", "--date", "2026-12-10")
        self.assertEqual(rc, 0, out)
        self.assertIn("no disclosure clock", out)

    def test_rejects_inactive_bad_date_and_non_https(self):
        self.t.add_record(rec("KFZ-2026-903", disposition="duplicate"))
        self.t.add_record(rec("KFZ-2026-904"))
        self.assertNotEqual(self.t.fz("reported", "KFZ-2026-903", "--channel", "x")[0], 0)
        self.assertNotEqual(self.t.fz("reported", "KFZ-2026-904", "--channel", "x", "--date", "10/12/2026")[0], 0)
        self.assertNotEqual(self.t.fz("reported", "KFZ-2026-904", "--channel", "x", "--url", "http://x")[0], 0)
        self.assertNotIn("reported", self.load("KFZ-2026-904")["dates"])

    def test_same_url_is_not_added_twice(self):
        self.t.add_record(rec("KFZ-2026-905"))
        for _ in range(2):
            self.t.fz("reported", "KFZ-2026-905", "--channel", "c", "--url", "https://github.com/e/l/issues/1", "--date", "2026-12-10")
        self.assertEqual(len(self.load("KFZ-2026-905")["links"]), 1)


if __name__ == "__main__":
    unittest.main()
