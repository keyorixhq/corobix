"""Tests for fz_ai_triage_eval.py: ground-truth parsing and class mapping only (no model, no network)."""
import collections, os, sys, unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import fz_ai_triage_eval as ev


@unittest.skipUnless(os.path.isfile(ev.REVIEW), "set FZ_REPO to the data repo (fuzz-corpus): the review note lives in its docs/triage")
class TestEval(unittest.TestCase):
    def test_truth_counts(self):
        rows = ev.parse_truth()
        self.assertEqual(len(rows), 65)
        self.assertEqual(sum(r["disposition"] == "false-positive" for r in rows), 43)
        c = collections.Counter(r["verdict"] for r in rows)
        self.assertEqual(c, {"false-positive": 42, "real": 5, "not-reportable": 3, "unresolved": 15})

    def test_map_note(self):
        self.assertEqual(ev.map_note({"root_cause_class": "oracle-too-strict"}), "false-positive")
        self.assertEqual(ev.map_note({"root_cause_class": "panic-nil-deref"}), "real")
        self.assertEqual(ev.map_note({"status": "skipped"}), "no-output")
        self.assertEqual(ev.map_note(None), "no-output")

    def test_loo_never_uses_own_label(self):
        rows = [{"title": "FuzzA x", "verdict": "real"}, {"title": "FuzzA y", "verdict": "false-positive"}]
        self.assertEqual(ev.loo_function_majority(rows), ["false-positive", "real"])


if __name__ == "__main__":
    unittest.main()
