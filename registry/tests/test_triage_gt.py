"""Tests for registry/eval: triage ground-truth case format, split, frozen ledger, scorer.
Only the synthetic fixture (12 invented cases, ids SYN-*) is used; no real record, no model, no network.
Expected numbers in TestGoldenHandComputed were computed by hand from the fixture table (comment below),
not by running the scorer."""
import copy, json, math, os, sys, tempfile, unittest, datetime

HERE = os.path.dirname(os.path.abspath(__file__))
EVAL = os.path.join(HERE, "..", "eval")
sys.path.insert(0, EVAL)
import triage_gt as gt
import triage_score as ts

CASES = os.path.join(EVAL, "testdata", "triage-gt-SYNTHETIC-fixture.jsonl")
PREDS = os.path.join(EVAL, "testdata", "triage-pred-SYNTHETIC-fixture.jsonl")
TODAY = datetime.date(2026, 12, 12)


def good_case():
    with open(CASES) as f:
        return json.loads(f.readline())


def resealed(c):
    c["snapshot_sha256"] = gt.snapshot_hash(c["snapshot"])
    return c


class TestValidatorRejectsPostCreationFields(unittest.TestCase):
    def test_fixture_is_valid_and_synthetic(self):
        cases = gt.load_cases(CASES)
        self.assertEqual(len(cases), 12)
        self.assertTrue(all(c["synthetic"] and c["id"].startswith("SYN-") for c in cases))
        self.assertEqual(gt.validate_case(good_case()), [])

    def test_snapshot_fields_that_exist_only_later_are_rejected(self):
        for key, val in (("disposition", "closed"), ("cause_code", "O-SPEC"), ("review_text", "looked at it"),
                         ("final_verdict", "x"), ("status", "fixed"), ("Cause", "x")):
            c = good_case()
            c["snapshot"][key] = val
            resealed(c)
            errs = gt.validate_case(c)
            self.assertTrue(any("post-creation" in e for e in errs), (key, errs))

    def test_nested_leak_in_budget_is_rejected(self):
        c = good_case()
        c["snapshot"]["budget"]["review_note"] = 3
        resealed(c)
        self.assertTrue(any("post-creation" in e for e in gt.validate_case(c)))

    def test_leak_in_log_excerpt_value_is_rejected(self):
        for text in ("see O-SPEC", "this is a false positive", "Not Reportable upstream", "disposition: x"):
            c = good_case()
            c["snapshot"]["log_excerpt"] = text
            resealed(c)
            self.assertTrue(any("names a label" in e for e in gt.validate_case(c)), text)

    def test_unknown_top_level_key_rejected(self):
        c = good_case()
        c["disposition"] = "closed"
        self.assertTrue(any("unknown top-level" in e for e in gt.validate_case(c)))

    def test_snapshot_hash_detects_edit(self):
        c = good_case()
        c["snapshot"]["function"] = "FuzzOther"
        self.assertTrue(any("snapshot_sha256" in e for e in gt.validate_case(c)))

    def test_model_input_carries_no_label(self):
        c = good_case()
        blob = json.dumps(gt.model_input(c))
        self.assertNotIn("labels", gt.model_input(c))
        self.assertNotIn(c["labels"]["cause"], blob)
        self.assertEqual(set(gt.model_input(c)), {"id", "input_hash", "snapshot"})

    def test_label_rules(self):
        c = good_case()
        c["labels"]["label_date"] = "2025-01-01"
        self.assertTrue(any("before snapshot.created" in e for e in gt.validate_case(c)))
        c = good_case(); c["labels"]["label_version"] = 2
        self.assertTrue(any("change_reason" in e for e in gt.validate_case(c)))
        c["labels"]["change_reason"] = "re-checked under the contract"
        self.assertEqual(gt.validate_case(c), [])
        c = good_case(); c["labels"]["verdict"] = None          # null verdict only for UNK
        self.assertTrue(any("verdict" in e for e in gt.validate_case(c)))
        c = good_case(); c["labels"]["verdict"] = "maybe"
        self.assertTrue(gt.validate_case(c))
        c = good_case(); del c["synthetic"]
        self.assertTrue(any("SYN-" in e for e in gt.validate_case(c)))

    def test_load_rejects_duplicate_ids_and_forbids_synthetic(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "x.jsonl")
            line = open(CASES).readline()
            open(p, "w").write(line + line)
            with self.assertRaises(gt.GTError) as cm:
                gt.load_cases(p)
            self.assertIn("duplicate id", str(cm.exception))
            with self.assertRaises(gt.GTError) as cm:
                gt.load_cases(CASES, allow_synthetic=False)
            self.assertIn("synthetic", str(cm.exception))


class TestSplit(unittest.TestCase):
    def test_pinned_assignments(self):          # a change here means the split moved: never allowed
        self.assertEqual(gt.split_of("SYN-007"), "frozen")
        self.assertEqual(gt.split_of("SYN-001"), "dev")

    def test_pure_function_of_id_unaffected_by_additions(self):
        ids = ["R-%04d" % i for i in range(300)]
        before = {i: gt.split_of(i) for i in ids}
        more = {i: gt.split_of(i) for i in ids + ["NEW-1", "NEW-2"]}
        self.assertTrue(all(more[i] == before[i] for i in ids))

    def test_fraction_is_about_20_of_65(self):
        n = 6500
        frozen = sum(gt.split_of("K-%d" % i) == "frozen" for i in range(n))
        self.assertLess(abs(frozen / n - 20 / 65), 0.02)

    def test_report_flags_missing_cause(self):
        table, flags = gt.split_report(gt.load_cases(CASES))
        self.assertEqual(sum(r["dev"] for r in table.values()), 8)
        self.assertEqual(sum(r["frozen"] for r in table.values()), 4)
        self.assertIn("cause UNK has no case in the frozen part", flags)


class TestFrozenLedger(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.ledger = os.path.join(self.d, "ledger.jsonl")

    def run_frozen(self, version, ledger="default"):
        return ts.run(CASES, PREDS, "frozen", version, self.ledger if ledger == "default" else ledger, TODAY)

    def test_second_score_of_same_version_refused_new_version_allowed(self):
        self.run_frozen("p1")
        with self.assertRaises(gt.LedgerRefused):
            self.run_frozen("p1")
        self.run_frozen("p2")
        self.assertEqual(len(open(self.ledger).read().splitlines()), 2)

    def test_all_includes_frozen_and_needs_the_ledger(self):
        with self.assertRaises(gt.LedgerRefused):
            ts.run(CASES, PREDS, "all", "p1", None, TODAY)
        ts.run(CASES, PREDS, "all", "p1", self.ledger, TODAY)
        with self.assertRaises(gt.LedgerRefused):
            ts.run(CASES, PREDS, "frozen", "p1", self.ledger, TODAY)

    def test_frozen_without_ledger_refused(self):
        with self.assertRaises(gt.LedgerRefused):
            self.run_frozen("p1", ledger=None)

    def test_dev_scoring_is_repeatable_and_leaves_no_ledger(self):
        for _ in range(3):
            ts.run(CASES, PREDS, "dev", "p1", self.ledger, TODAY)
        self.assertFalse(os.path.exists(self.ledger))

    def test_corrupt_ledger_fails_closed(self):
        open(self.ledger, "w").write("not json\n")
        with self.assertRaises(gt.LedgerRefused):
            self.run_frozen("p9")

    def test_missing_prediction_does_not_burn_the_claim(self):
        p = os.path.join(self.d, "short.jsonl")
        lines = open(PREDS).read().splitlines()
        open(p, "w").write("\n".join(l for l in lines if "SYN-007" not in l) + "\n")
        with self.assertRaises(gt.GTError):
            ts.run(CASES, p, "frozen", "p1", self.ledger, TODAY)
        self.run_frozen("p1")      # still allowed


class TestIntervals(unittest.TestCase):
    def test_closed_forms(self):
        lo, hi = ts.binom_interval(0, 2)
        self.assertEqual(lo, 0.0)
        self.assertAlmostEqual(hi, 1 - math.sqrt(0.025), places=9)
        lo, hi = ts.binom_interval(5, 5)
        self.assertEqual(hi, 1.0)
        self.assertAlmostEqual(lo, 0.025 ** 0.2, places=9)
        lo, hi = ts.binom_interval(2, 3)                  # upper: p^3 = 0.975
        self.assertAlmostEqual(hi, 0.975 ** (1 / 3), places=9)
        self.assertAlmostEqual(3 * lo ** 2 - 2 * lo ** 3, 0.025, places=9)

    def test_published_value(self):                       # Clopper-Pearson 3/10: 0.0667, 0.6525
        lo, hi = ts.binom_interval(3, 10)
        self.assertAlmostEqual(lo, 0.0667, places=4)
        self.assertAlmostEqual(hi, 0.6525, places=4)

    def test_no_rate_without_n(self):
        r = ts.rate(0, 0)
        self.assertNotIn("rate", r)
        self.assertIn("no rate", ts.fmt_rate(r))
        self.assertIn("1/4", ts.fmt_rate(ts.rate(1, 4)))


# Fixture table (verdict truth / cause / function; prediction verdict / cause):
#  dev  001 A real FIX          -> real FIX              003 B FP O-SPEC -> FP O-SPEC
#       002 B real P-OK         -> needs-human -         004 C FP O-SYS  -> real O-SYS
#       005 C FP B-CAL          -> FP B-CAL              006 D handled O-GAP -> not-reportable O-SYS
#       009 D FP R-ENV (weak)   -> FP R-ENV              010 A UNK       -> FP O-SPEC
#  frozen 007 A real FIX -> handled O-GAP; 008 B FP O-SPEC -> FP O-GAP; 012 C handled O-GAP -> handled O-GAP;
#         013 D not-reportable FIX -> not-reportable FIX
# Baseline pool = dev, strong, non-UNK: 001 002 003 004 005 006 (leave-one-out for dev cases).
class TestGoldenHandComputed(unittest.TestCase):
    def go(self, part):
        with tempfile.TemporaryDirectory() as d:
            return ts.run(CASES, PREDS, part, "p1", os.path.join(d, "l"), TODAY)

    def kn(self, r):
        return (r["k"], r["n"])

    def test_dev(self):
        res, text = self.go("dev")
        s = res["scored"]
        self.assertEqual(s["n_cases"], 6)                          # 009 weak and 010 UNK are not here
        self.assertEqual(self.kn(s["lost_finding"]), (0, 2))       # positives 001, 002; none dropped
        self.assertEqual(s["lost_finding"]["lost_ids"], [])
        self.assertEqual(self.kn(s["noise_removed"]), (2, 3))      # FPs 003 004 005; 003, 005 removed
        self.assertEqual(self.kn(s["agreement"]), (3, 6))          # 001 003 005
        cr = s["cause_recognition"]
        self.assertEqual(self.kn(cr["overall"]), (4, 6))
        self.assertEqual(cr["never_recognised"], ["O-GAP", "P-OK"])
        b = s["baseline_majority_function"]                        # 001->FP, 002->FP, 003->real, 004 FP, 005 FP, 006->FP
        self.assertEqual(self.kn(b["lost_finding"]), (2, 2))
        self.assertEqual(b["lost_finding"]["lost_ids"], ["SYN-001", "SYN-002"])
        self.assertEqual(self.kn(b["noise_removed"]), (2, 3))
        self.assertEqual(self.kn(b["agreement"]), (2, 6))
        h = s["baseline_always_human"]
        self.assertEqual((self.kn(h["lost_finding"]), self.kn(h["noise_removed"]), self.kn(h["agreement"])),
                         ((0, 2), (0, 3), (0, 6)))
        self.assertEqual(s["lost_finding"]["lo"], 0.0)
        self.assertAlmostEqual(s["lost_finding"]["hi"], 0.8419, places=4)   # 1 - sqrt(0.025)
        self.assertAlmostEqual(s["noise_removed"]["hi"], 0.9916, places=4)  # 0.975^(1/3)
        w = res["weak_labels"]                                     # 009 alone, scored apart
        self.assertEqual((w["n_cases"], self.kn(w["noise_removed"]), self.kn(w["agreement"])), (1, (1, 1), (1, 1)))
        self.assertEqual(self.kn(w["lost_finding"]), (0, 0))
        self.assertEqual(res["unk"], {"n": 1, "ids": ["SYN-010"], "predicted_verdicts": {"false-positive": 1}})
        self.assertEqual(res["cost"]["n_with_cost"], 7)            # 010 has no cost
        self.assertAlmostEqual(res["cost"]["total"], 0.017, places=9)
        self.assertAlmostEqual(res["cost"]["per_case"], 0.017 / 7, places=6)
        self.assertIn("a report, not a gate, until at least 20 positives", text)
        self.assertIn("[positives: 2]", text)
        self.assertIn("noise removed", text)

    def test_frozen(self):
        res, text = self.go("frozen")
        s = res["scored"]
        self.assertEqual(s["n_cases"], 4)
        self.assertEqual(self.kn(s["lost_finding"]), (1, 1))
        self.assertEqual(s["lost_finding"]["lost_ids"], ["SYN-007"])
        self.assertEqual(self.kn(s["noise_removed"]), (1, 1))
        self.assertEqual(self.kn(s["agreement"]), (3, 4))
        self.assertEqual(self.kn(s["cause_recognition"]["overall"]), (2, 4))
        self.assertEqual(s["cause_recognition"]["per_cause"]["FIX"]["k"], 1)
        self.assertEqual(s["cause_recognition"]["never_recognised"], ["O-SPEC"])
        b = s["baseline_majority_function"]     # 007 A->real; 008 B tie real/FP->real; 012 C->FP; 013 D->handled
        self.assertEqual((self.kn(b["lost_finding"]), self.kn(b["noise_removed"]), self.kn(b["agreement"])),
                         ((0, 1), (0, 1), (1, 4)))
        self.assertAlmostEqual(res["cost"]["per_case"], 0.002, places=9)
        self.assertEqual(res["ignored_predictions_outside_part"], 8)

    def test_unk_is_never_scored(self):
        # flipping the system's answer on the UNK case changes nothing in any scored number
        with open(PREDS) as f:
            preds, _ = ts.load_predictions(PREDS)
        cases = [c for c in gt.load_cases(CASES) if gt.split_of(c["id"]) == "dev"]
        a = ts.score(cases, preds, "dev", gt.load_cases(CASES))
        preds["SYN-010"] = {"id": "SYN-010", "verdict": "real", "cause": "FIX"}
        b = ts.score(cases, preds, "dev", gt.load_cases(CASES))
        self.assertEqual(a["scored"], b["scored"])
        self.assertEqual(a["weak_labels"], b["weak_labels"])
        self.assertNotEqual(a["unk"], b["unk"])

    def test_gate_sentence_only_below_20_positives(self):
        base = gt.load_cases(CASES)
        cases = []
        for i in range(25):
            c = copy.deepcopy(base[0]); c["id"] = "SYN-X%03d" % i
            c["labels"].update(verdict="real", cause="FIX", weak=False)
            cases.append(c)
        preds = {c["id"]: {"id": c["id"], "verdict": "real"} for c in cases}
        res = ts.score(cases, preds, "all", cases)
        self.assertTrue(res["lost_finding_is_gate"])
        self.assertNotIn("report, not a gate", ts.render(res, "p"))

    def test_predictions_strict(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "p.jsonl")
            for bad in ('{"id":"a","verdict":"yes"}', '{"id":"a","verdict":"real","cost":-1}',
                        '{"id":"a","verdict":"real","extra":1}',
                        '{"id":"a","verdict":"real"}\n{"id":"a","verdict":"real"}'):
                open(p, "w").write(bad + "\n")
                with self.assertRaises(gt.GTError):
                    ts.load_predictions(p)
        cases = [c for c in gt.load_cases(CASES) if gt.split_of(c["id"]) == "dev"]
        with self.assertRaises(gt.GTError):
            ts.score(cases, {}, "dev")


if __name__ == "__main__":
    unittest.main()
