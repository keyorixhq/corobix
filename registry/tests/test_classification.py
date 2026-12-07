"""Registry classification guards (added 2026-12-04 after the classification audit).

Found by the audit: 41 records used scope "product"/"keyorix"/"third-party", which defect_counters
(scope == "first-party" else upstream) silently counted in the wrong block; 10 severities differed
only by case; two active records had no security flag and were counted as vulnerabilities without a
word. Each test below is the failure that actually happened, and has a green twin."""
import copy, os, sys, unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import fz

BASE = {"id": "KFZ-2026-900", "title": "t", "module": "m", "scope": "upstream", "class": "c",
        "severity": "low", "disposition": "active", "security": False, "notes": "n",
        "dates": {"found": "2026-11-01"}, "repro": {"private_path": "registry/notes/x"},
        "_path": "/x/findings/KFZ-2026-900.json"}


def rec(**kw):
    r = copy.deepcopy(BASE)
    r.update(kw)
    return r


def errs_of(r):
    return fz.check([r])[0]


def warns_of(r):
    return fz.check([r])[1]


class ScopeVocabulary(unittest.TestCase):
    def test_variant_scope_is_an_error(self):
        for bad in ("product", "keyorix", "third-party", "First-party", ""):
            self.assertTrue(any("scope must be one of" in e for e in errs_of(rec(scope=bad))), bad)

    def test_allowed_scopes_are_clean(self):
        for ok in ("upstream", "first-party"):
            self.assertFalse(any("scope" in e for e in errs_of(rec(scope=ok))), ok)

    def test_variant_scope_really_moved_the_count(self):
        """Why the rule exists: a first-party defect labelled 'product' lands in the upstream block."""
        r = rec(scope="product", dates={"found": "2026-11-01", "reproduced": "2026-11-01"})
        r["progression"] = {"kind": "script", "script": "s.sh"}
        dc = fz.defect_counters([r])
        self.assertEqual(dc["upstream"]["found"] + len(dc["unverified"]), 1)
        self.assertEqual(dc["first-party"]["found"], 0)


class SeverityVocabulary(unittest.TestCase):
    def test_case_variant_is_an_error(self):
        for bad in ("Moderate", "High", "Low", "info"):
            self.assertTrue(any("severity must be one of" in e for e in errs_of(rec(severity=bad))), bad)

    def test_lowercase_vocabulary_is_clean(self):
        for ok in fz.SEVERITIES:
            self.assertFalse(any("severity" in e for e in errs_of(rec(severity=ok))), ok)


class UnclassifiedIsVisible(unittest.TestCase):
    def test_active_without_security_warns_and_is_listed(self):
        r = rec()
        del r["security"]
        self.assertTrue(any("no security flag" in w for w in warns_of(r)))
        self.assertTrue(any("unclassified" in line and "KFZ-2026-900" in line for line in fz.counter_lines([r])))

    def test_classified_record_is_silent(self):
        for sec in (True, False):
            r = rec(security=sec)
            self.assertFalse(any("no security flag" in w for w in warns_of(r)))
            self.assertFalse(any("unclassified" in line for line in fz.counter_lines([r])))

    def test_inactive_record_without_flag_is_not_flagged(self):
        r = rec(disposition="false-positive")
        del r["security"]
        self.assertFalse(any("no security flag" in w for w in warns_of(r)))


if __name__ == "__main__":
    unittest.main()
