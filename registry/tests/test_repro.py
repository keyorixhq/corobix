import json, os, sys, unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import fz_repro

CASES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "engine", "repro", "testdata", "derive_cases.json")


def e(method, runs, fails, **kw):
    d = {"method": method, "commit": "23fb8b9", "date": "2026-12-12", "runs": runs, "fails": fails}
    d.update(kw)
    return d


class Entries(unittest.TestCase):
    def test_good_entry_and_hash(self):
        self.assertEqual(fz_repro.check_entry(e("cold-input", 3, 0, input_hash="ab" * 32)), [])

    def test_missing_and_bad_fields(self):
        for bad in (e("hot", 3, 0), e("cold-input", 0, 0), e("cold-input", 3, 4), e("cold-input", 3, 0, commit="main"),
                    e("cold-input", 3, 0, date="12/12"), e("cold-input", 3, 0, input_hash="SECRET input"),
                    e("cold-input", True, 0), {"method": "cold-input", "runs": 3}):
            self.assertTrue(fz_repro.check_entry(bad), bad)

    def test_legacy_entries_stay_valid(self):
        self.assertEqual(fz_repro.check_entry({"date": "2026-12-08", "main": "abc", "verdict": "PASS"}), [])   # old index row
        self.assertEqual(fz_repro.check_entry({"legacy": True, "verdict": "FAIL"}), [])
        self.assertTrue(fz_repro.check_entry({"verdict": "PASS", "runs": 3}))                  # neither legacy nor structured
        self.assertTrue(fz_repro.check_entry({"legacy": True, "method": "cold-input"}))


class Derive(unittest.TestCase):
    def test_shared_cases_equal_the_go_package(self):
        for c in json.load(open(CASES)):
            v = fz_repro.derive([e({"parallel": "load"}.get(m, m), r, f) for m, r, f in c["modes"]])
            self.assertEqual(v["kind"], c["kind"], c["name"])
            self.assertAlmostEqual(v["rate"], c["rate"], places=9, msg=c["name"])
            self.assertAlmostEqual(v["bound"], c["bound"], places=9, msg=c["name"])

    def test_legacy_only_derives_to_legacy(self):
        self.assertEqual(fz_repro.derive([{"date": "2026-12-08", "main": "abc", "verdict": "PASS"}])["kind"], "legacy")

    def test_bad_entry_does_not_derive(self):
        with self.assertRaises(ValueError):
            fz_repro.derive([e("cold-input", 0, 0)])

    def test_load_is_the_parallel_mode(self):
        self.assertEqual(fz_repro.derive([e("cold-input", 3, 0), e("load", 20, 1)])["kind"], "load-dependent")


class Closing(unittest.TestCase):
    def v(self, *ms):
        return fz_repro.derive([e(m, r, f) for m, r, f in ms])

    def test_protocol_needs_cold_and_starved(self):
        for cls in ("protocol", "timing"):
            self.assertFalse(fz_repro.can_close(cls, self.v(("cold-input", 3, 0), ("warm-function", 1, 0)))[0])
            self.assertFalse(fz_repro.can_close(cls, self.v(("starved", 300, 0)))[0])
            self.assertFalse(fz_repro.can_close(cls, self.v(("cold-input", 3, 0), ("starved", 299, 0)))[0])
            self.assertTrue(fz_repro.can_close(cls, self.v(("cold-input", 3, 0), ("starved", 300, 0)))[0])

    def test_other_classes_and_failures(self):
        self.assertTrue(fz_repro.can_close("other", self.v(("cold-input", 3, 0), ("warm-function", 1, 0)))[0])
        self.assertFalse(fz_repro.can_close("other", self.v(("cold-input", 3, 1)))[0])
        self.assertFalse(fz_repro.can_close("other", fz_repro.derive([{"legacy": True}]))[0])


class Phrases(unittest.TestCase):
    def test_bare_phrases_rejected(self):
        for s in ("not reproducible", "Not reproducible.", "unknown-flaky", "", "not reproduced", "not-reproduced in cold-input",
                  "not reproducible in cold-input, 3 runs"):
            self.assertIsNotNone(fz_repro.check_phrase(s), s)

    def test_a_derived_phrase_passes(self):
        self.assertIsNone(fz_repro.check_phrase("not reproduced in cold-input and warm-function, 3 and 1 runs, bound 100%"))


class RecordHook(unittest.TestCase):
    def test_record_without_replays_is_fine_and_typed_verdict_is_not(self):
        self.assertEqual(fz_repro.check_record({"repro": {"private_path": "x"}}), [])
        self.assertEqual(fz_repro.check_record({"repro": {"replays": [e("cold-input", 3, 0)]}}), [])
        self.assertTrue(fz_repro.check_record({"repro": {"replays": [e("cold-input", 3, 0, verdict="PASS")]}}))
        self.assertTrue(fz_repro.check_record({"repro": {"replays": [e("cold-input", 0, 0)]}}))


if __name__ == "__main__":
    unittest.main()
