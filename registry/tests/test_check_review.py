"""check: a finding from code review has no crasher, so no 'no repro path' warning; a fuzz finding still gets it."""
import os, sys, unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers import TempRepo


def record(i, source, repro=None):
    r = {"id": "KFZ-2026-%03d" % i, "title": "t", "module": "m", "scope": "first-party", "class": "c",
         "severity": "low", "disposition": "active", "security": False, "dates": {"found": "2026-11-01"},
         "notes": "n", "source": source}
    if repro:
        r["repro"] = {"private_path": repro}
    return r


class CheckReview(unittest.TestCase):
    def setUp(self):
        self.t = TempRepo()
        self.addCleanup(self.t.cleanup)

    def check(self, *recs):
        for r in recs:
            self.t.add_record(r)
        return self.t.fz("check")

    def test_review_without_repro_is_quiet(self):
        code, out = self.check(record(1, "review"))
        self.assertEqual(code, 0, out)
        self.assertNotIn("no repro path", out)

    def test_fuzz_without_repro_still_warns(self):
        code, out = self.check(record(2, "fuzz"))
        self.assertEqual(code, 0, out)
        self.assertIn("KFZ-2026-002: no repro path recorded", out)

    def test_no_source_still_warns(self):
        r = record(3, "fuzz")
        del r["source"]
        code, out = self.check(r)
        self.assertIn("KFZ-2026-003: no repro path recorded", out)


if __name__ == "__main__":
    unittest.main()
