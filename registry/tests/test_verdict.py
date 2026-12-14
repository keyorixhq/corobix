"""Verdict structure: validation, the cutoff, overdue rechecks, the intake flags, verdicts-report.
All data is synthetic; no input bytes anywhere."""
import copy, datetime as dt, json, os, sys, unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from helpers import TempRepo, write
import fz_verdict

TODAY = dt.date.today()
GOOD = {"state": "not-reproducible", "method": ["cold-input", "warm-function", "load"],
        "commit": "4c6117702", "date": "2026-12-01", "inputs": 2,
        "runs": {"cold-input": 3, "warm-function": 2, "load": 4},
        "result": {"pass": 10, "fail": 0}, "function": "FuzzTiny", "class": "unknown-flaky"}
# 2 inputs x (3 cold + 2 warm) = 10 input runs; load is function-level so is not part of the sum
GOOD["result"] = {"pass": 10, "fail": 0}
GOOD_INPUT_ONLY = dict(GOOD, method=["cold-input", "warm-function"], runs={"cold-input": 3, "warm-function": 2})


def rec(n, disposition="false-positive", notes="n", found="2026-11-01", cls="oracle-gap", **extra):
    r = {"id": "KFZ-2026-%03d" % n, "title": "t", "module": "m", "scope": "first-party", "class": cls,
         "severity": "unrated", "disposition": disposition, "dates": {"found": found}, "notes": notes}
    if disposition == "handled-elsewhere":
        r["ref"] = "PR 1"
    r.update(extra)
    return r


class Base(unittest.TestCase):
    def setUp(self):
        self.repo = TempRepo()

    def tearDown(self):
        self.repo.cleanup()

    def check(self, *recs):
        for r in recs:
            self.repo.add_record(r)
        return self.repo.fz("check")


class Validation(Base):
    def test_valid_verdict_passes(self):
        rc, out = self.check(rec(1, verdict=copy.deepcopy(GOOD_INPUT_ONLY)))
        self.assertEqual(rc, 0, out)
        rc, out = self.repo.fz("show", "KFZ-2026-001")
        self.assertIn('"verdict"', out)

    def test_set_adds_a_verdict_to_a_legacy_record(self):
        # the README's path for a legacy record: fz.py set ID verdict='{...}'
        self.repo.add_record(rec(1, notes="not reproducible", found="2026-11-01"))
        self.assertIn("legacy: 1 ", self.repo.fz("check")[1])
        rc, out = self.repo.fz("set", "KFZ-2026-001", "verdict=" + json.dumps(GOOD_INPUT_ONLY))
        self.assertEqual(rc, 0, out)
        rc, out = self.repo.fz("check")
        self.assertEqual(rc, 0, out)
        self.assertNotIn("legacy:", out)

    def test_valid_with_function_level_method_skips_count_sum(self):
        # load is not an input replay, so inputs x runs is not enforced
        v = dict(GOOD, result={"pass": 7, "fail": 3})
        rc, out = self.check(rec(1, verdict=v))
        self.assertEqual(rc, 0, out)

    def test_invalid_verdicts(self):
        bad = {
            "unknown key": dict(GOOD, extra=1),
            "bad state": dict(GOOD, state="gone"),
            "empty method": dict(GOOD, method=[], runs={}),
            "bad method": dict(GOOD, method=["warm"], runs={"warm": 1}),
            "duplicate method": dict(GOOD, method=["load", "load"], runs={"load": 1}),
            "no commit": {k: v for k, v in GOOD.items() if k != "commit"},
            "short commit": dict(GOOD, commit="abc12"),
            "non-hex commit": dict(GOOD, commit="main"),
            "future date": dict(GOOD, date=(TODAY + dt.timedelta(days=2)).isoformat()),
            "bad date": dict(GOOD, date="2026-13-40"),
            "cold-input with 0 inputs": dict(GOOD, inputs=0),
            "inputs bool": dict(GOOD, inputs=True),
            "runs keys differ": dict(GOOD, runs={"cold-input": 3}),
            "zero runs": dict(GOOD, runs={"cold-input": 0, "warm-function": 2, "load": 4}),
            "result not pass/fail": dict(GOOD, result={"pass": 1}),
            "negative result": dict(GOOD, result={"pass": -1, "fail": 0}),
            "empty result": dict(GOOD, result={"pass": 0, "fail": 0}),
            "result sum mismatch": dict(GOOD_INPUT_ONLY, result={"pass": 9, "fail": 0}),
            "no function": {k: v for k, v in GOOD.items() if k != "function"},
            "function with quote": dict(GOOD, function='Fuzz"X'),
            "function with space": dict(GOOD, function="Fuzz X"),
            "class with bytes": dict(GOOD, **{"class": "\\x00\\x01"}),
            "recheck_by before date": dict(GOOD, recheck_by="2026-11-01"),
            "recheck_by bad": dict(GOOD, recheck_by="soon"),
            "not an object": "passed",
        }
        for name, v in bad.items():
            with self.subTest(name):
                self.repo.cleanup(); self.repo = TempRepo()
                rc, out = self.check(rec(1, verdict=v))
                self.assertEqual(rc, 1, "%s: %s" % (name, out))
                self.assertIn("verdict", out)

    def test_verdict_on_active_record_is_an_error(self):
        r = rec(1, disposition="active", verdict=GOOD)
        rc, out = self.check(r)
        self.assertEqual(rc, 1)
        self.assertIn("only applies to false-positive or handled-elsewhere", out)

    def test_not_reproducible_on_warm_replay_only_warns(self):
        v = dict(GOOD_INPUT_ONLY, method=["warm-function"], runs={"warm-function": 3},
                 result={"pass": 6, "fail": 0})
        rc, out = self.check(rec(1, verdict=v))
        self.assertEqual(rc, 0, out)
        self.assertIn("did not run cold-input and load or starved", out)

    def test_bad_closed_date(self):
        rc, out = self.check(rec(1, dates={"found": "2026-11-01", "closed": "yesterday"}))
        self.assertEqual(rc, 1)
        self.assertIn("bad date closed", out)


class Cutoff(Base):
    def test_before_cutoff_is_legacy_and_counted(self):
        rc, out = self.check(rec(1, notes="not reproducible on main", found="2026-12-09"),
                             rec(2, disposition="handled-elsewhere", notes="x", cls="unknown-flaky",
                                 found="2026-11-01"))
        self.assertEqual(rc, 0, out)
        self.assertIn("legacy: 2 ", out)

    def test_on_cutoff_requires_verdict(self):
        rc, out = self.check(rec(1, notes="not reproducible on main", found="2026-12-10"))
        self.assertEqual(rc, 1)
        self.assertIn("KFZ-2026-001", out)
        self.assertIn("has no verdict", out)
        self.assertNotIn("legacy:", out)

    def test_closed_date_overrides_found(self):
        r = rec(1, notes="transient, passes now", found="2026-10-01")
        r["dates"]["closed"] = "2026-12-10"
        rc, out = self.check(r)
        self.assertEqual(rc, 1)
        self.assertIn("has no verdict", out)

    def test_old_closed_date_keeps_it_legacy(self):
        r = rec(1, notes="transient", found="2026-12-12")   # found late but closed before the rule
        r["dates"]["closed"] = "2026-12-09"
        rc, out = self.check(r)
        self.assertEqual(rc, 0, out)
        self.assertIn("legacy: 1 ", out)

    def test_class_alone_triggers(self):
        rc, out = self.check(rec(1, notes="n", cls="unknown-flaky", found="2026-12-11"))
        self.assertEqual(rc, 1)

    def test_other_closures_and_active_records_are_not_affected(self):
        rc, out = self.check(rec(1, notes="harness bug, fixed", found="2026-12-11"),
                             rec(2, disposition="active", notes="flaky, not reproducible", found="2026-12-11",
                                 security=False, repro={"private_path": "crashers/x"}))
        self.assertEqual(rc, 0, out)
        self.assertNotIn("legacy:", out)

    def test_new_record_with_valid_verdict_passes(self):
        rc, out = self.check(rec(1, notes="not reproducible", found="2026-12-11", verdict=GOOD_INPUT_ONLY))
        self.assertEqual(rc, 0, out)


class Recheck(Base):
    def verdict(self, **kw):
        return dict(GOOD_INPUT_ONLY, state="unknown-flaky", **kw)

    def test_default_recheck_is_30_days_unknown_flaky_and_90_not_reproducible(self):
        v = self.verdict(date="2026-12-01")
        self.assertEqual(fz_verdict.recheck_date(v), dt.date(2026, 12, 31))
        self.assertEqual(fz_verdict.recheck_date(dict(v, state="not-reproducible")), dt.date(2027, 3, 1))
        self.assertEqual(fz_verdict.recheck_date(dict(v, recheck_by="2026-12-05")), dt.date(2026, 12, 5))

    def test_overdue_warns_and_is_listed_by_due(self):
        self.repo.add_record(rec(1, verdict=self.verdict(date="2026-01-01")))            # default 30d: long gone
        self.repo.add_record(rec(2, verdict=self.verdict(date="2026-01-01", recheck_by="2999-01-01")))
        rc, out = self.repo.fz("check")
        self.assertEqual(rc, 0, out)                                                    # a warning, not an error
        self.assertIn("KFZ-2026-001: verdict recheck overdue since 2026-01-31", out)
        self.assertNotIn("KFZ-2026-002: verdict recheck overdue", out)
        rc, out = self.repo.fz("due")
        self.assertIn("KFZ-2026-001 VERDICT RECHECK (OVERDUE", out)
        self.assertIn("replay cold and under load", out)
        self.assertNotIn("KFZ-2026-002", out)

    def test_due_window_includes_upcoming(self):
        soon = (TODAY + dt.timedelta(days=5)).isoformat()
        self.repo.add_record(rec(1, verdict=self.verdict(date="2026-12-01", recheck_by=soon)))
        rc, out = self.repo.fz("due", "--days", "10")
        self.assertIn("VERDICT RECHECK (in 5d", out)
        rc, out = self.repo.fz("due", "--days", "3")
        self.assertNotIn("KFZ-2026-001", out)

    def test_list_shows_the_state(self):
        self.repo.add_record(rec(1, verdict=self.verdict(date="2026-01-01")))
        self.repo.add_record(rec(2, verdict=dict(self.verdict(date="2026-12-01"), state="not-reproducible",
                                                 recheck_by="2999-01-01")))
        self.repo.add_record(rec(3, notes="not reproducible", found="2026-11-01"))
        rc, out = self.repo.fz("list")                       # no --all: open unknown-flaky is still shown
        self.assertIn("unknown-flaky until 2026-01-31 OVERDUE", out)
        self.assertNotIn("KFZ-2026-002", out)
        rc, out = self.repo.fz("list", "--all")
        self.assertIn("not-reproducible until 2999-01-01", out)
        self.assertIn("legacy (no verdict)", out)
        self.assertIn("Verdict", out)


def crasher(repo, fn="FuzzStale"):
    d = os.path.join(repo.root, "crashers", "proj", "pkg", fn, "20260101T000000Z")
    write(os.path.join(d, "aaaaaaaaaaaaaaaa"), "go test fuzz v1\n[]byte(\"q\")\n")
    return "crashers/proj/pkg/%s" % fn


FLAGS = ["--verdict-method", "cold-input,warm-function", "--verdict-commit", "27ab27ebf",
         "--verdict-inputs", "2", "--verdict-runs", "cold-input=3,warm-function=2",
         "--verdict-pass", "10", "--verdict-fail", "0", "--verdict-function", "FuzzStale",
         "--verdict-class", "unknown-flaky"]


class IntakeFlags(Base):
    def test_false_positive_refuses_not_reproducible_without_verdict(self):
        rel = crasher(self.repo)
        rc, out = self.repo.fz("intake", "--mark-false-positive", rel, "--reason",
                               "not reproducible on main", "--apply")
        self.assertEqual(rc, 2, out)
        self.assertIn("has no verdict", out)
        self.assertIn("--verdict-method", out)
        self.assertEqual(self.repo.records(), {})
        self.assertEqual(self.repo.index("crashers.json"), {})

    def test_false_positive_with_flags_stores_a_valid_verdict(self):
        rel = crasher(self.repo)
        rc, out = self.repo.fz("intake", "--mark-false-positive", rel, "--reason",
                               "flaky, passes on main", "--apply", *FLAGS)
        self.assertEqual(rc, 0, out)
        r = next(iter(self.repo.records().values()))
        v = r["verdict"]
        self.assertEqual(v["state"], "unknown-flaky")          # the reason says flaky
        self.assertEqual(v["method"], ["cold-input", "warm-function"])
        self.assertEqual(v["runs"], {"cold-input": 3, "warm-function": 2})
        self.assertEqual(v["result"], {"pass": 10, "fail": 0})
        self.assertEqual(v["date"], TODAY.isoformat())
        self.assertEqual(r["dates"]["closed"], TODAY.isoformat())
        self.assertIn("recheck_by=%s" % (TODAY + dt.timedelta(days=30)).isoformat(), out)
        self.assertEqual(self.repo.fz("check")[0], 0)

    def test_dry_run_writes_nothing_but_validates(self):
        rel = crasher(self.repo)
        rc, out = self.repo.fz("intake", "--mark-false-positive", rel, "--reason", "not reproducible", *FLAGS)
        self.assertEqual(rc, 0, out)
        self.assertIn("verdict: ", out)
        self.assertEqual(self.repo.records(), {})

    def test_invalid_flags_are_refused(self):
        rel = crasher(self.repo)
        bad = list(FLAGS)
        bad[bad.index("--verdict-commit") + 1] = "main"
        rc, out = self.repo.fz("intake", "--mark-false-positive", rel, "--reason", "not reproducible",
                               "--apply", *bad)
        self.assertEqual(rc, 2, out)
        self.assertIn("verdict.commit", out)
        self.assertEqual(self.repo.records(), {})
        rc, out = self.repo.fz("intake", "--mark-false-positive", rel, "--reason", "x", "--apply",
                               "--verdict-runs", "cold-input")
        self.assertEqual(rc, 2, out)
        self.assertIn("--verdict-runs", out)

    def test_verdict_json_and_flag_override(self):
        rel = crasher(self.repo)
        v = dict(GOOD_INPUT_ONLY, commit="deadbeef1", function="FuzzStale")
        v.pop("date")
        p = os.path.join(self.repo.root, "v.json")
        write(p, json.dumps(v))
        rc, out = self.repo.fz("intake", "--mark-false-positive", rel, "--reason", "not reproducible",
                               "--apply", "--verdict-json", p, "--verdict-commit", "27ab27ebf")
        self.assertEqual(rc, 0, out)
        r = next(iter(self.repo.records().values()))
        self.assertEqual(r["verdict"]["commit"], "27ab27ebf")      # flag wins over the file
        self.assertEqual(r["verdict"]["state"], "not-reproducible")  # the file's, no "flaky" in the reason
        rc, out = self.repo.fz("intake", "--mark-false-positive", rel, "--reason", "x", "--apply",
                               "--verdict-json", os.path.join(self.repo.root, "missing.json"))
        self.assertEqual(rc, 2)

    def test_other_reasons_need_no_verdict(self):
        rel = crasher(self.repo)
        rc, out = self.repo.fz("intake", "--mark-false-positive", rel, "--reason", "harness noise", "--apply")
        self.assertEqual(rc, 0, out)
        r = next(iter(self.repo.records().values()))
        self.assertNotIn("verdict", r)
        self.assertEqual(self.repo.fz("check")[0], 0)

    def test_old_notes_that_say_flaky_also_need_a_verdict(self):
        # the record is judged as it will be saved, not by the new reason alone
        rel = crasher(self.repo)
        known = rel + "/20260101T000000Z"
        self.repo.add_record(rec(1, disposition="active", notes="3 of 5 flaky", found="2026-11-01",
                                 crashers=[known]))
        write(os.path.join(self.repo.reg, "index", "crashers.json"), json.dumps({known: "KFZ-2026-001"}))
        rc, out = self.repo.fz("intake", "--mark-false-positive", rel, "--reason", "harness noise", "--apply")
        self.assertEqual(rc, 2, out)
        self.assertEqual(self.repo.records()["KFZ-2026-001"]["disposition"], "active")

    def test_handled_requires_verdict_for_not_reproducible(self):
        crasher(self.repo, "FuzzA")
        args = ("intake", "--mark-handled", "crashers/proj/pkg/FuzzA", "--ref", "ledger row 60",
                "--reason", "replayed 3/3 PASS on main", "--apply")
        rc, out = self.repo.fz(*args)
        self.assertEqual(rc, 2, out)
        self.assertEqual(self.repo.records(), {})
        rc, out = self.repo.fz(*args, *FLAGS)
        self.assertEqual(rc, 0, out)
        r = next(iter(self.repo.records().values()))
        self.assertEqual(r["disposition"], "handled-elsewhere")
        self.assertEqual(r["verdict"]["function"], "FuzzStale")
        self.assertEqual(r["dates"]["closed"], TODAY.isoformat())
        self.assertEqual(self.repo.fz("check")[0], 0)

    def test_handled_without_such_a_reason_is_unchanged(self):
        crasher(self.repo, "FuzzA")
        rc, out = self.repo.fz("intake", "--mark-handled", "crashers/proj/pkg/FuzzA", "--ref", "PR 1",
                               "--reason", "fixed first-party", "--apply")
        self.assertEqual(rc, 0, out)
        self.assertNotIn("verdict", next(iter(self.repo.records().values())))

    def test_attach_of_a_not_reproducible_claim_to_an_active_record_is_refused(self):
        crasher(self.repo, "FuzzA")
        self.repo.add_record(rec(1, disposition="active", notes="n"))
        rc, out = self.repo.fz("intake", "--mark-handled", "crashers/proj/pkg/FuzzA", "--attach", "KFZ-2026-001",
                               "--reason", "not reproducible", "--apply", *FLAGS)
        self.assertEqual(rc, 2, out)
        self.assertIn("is active", out)
        self.assertEqual(self.repo.index("crashers.json"), {})


class Report(Base):
    def snapshot(self):
        out, d = {}, os.path.join(self.repo.reg, "findings")
        for n in os.listdir(d):
            with open(os.path.join(d, n)) as f:
                out[n] = f.read()
        return out

    def test_lists_records_and_changes_nothing(self):
        self.repo.add_record(rec(1, notes="SENTINEL-NOTE not reproducible, replayed 3x on main 4c6117702 "
                                          "2026-11-16", cls="unknown-flaky", crashers=["crashers/p/pkg/FuzzOne/ts"]))
        self.repo.add_record(rec(2, disposition="handled-elsewhere", notes="PROBABLE match, not replayed"))
        self.repo.add_record(rec(3, notes="harness bug"))                                 # not a claim
        self.repo.add_record(rec(4, notes="not reproducible", verdict=GOOD_INPUT_ONLY))   # has one
        self.repo.add_record(rec(5, notes="transient", found="2026-12-11"))               # required now
        before = self.snapshot()
        rc, out = self.repo.fz("verdicts-report")
        self.assertEqual(rc, 0, out)
        after = self.snapshot()
        self.assertEqual(before, after)
        self.assertEqual(os.listdir(self.repo.reg), ["findings"])                         # no index, no VIEW
        self.assertIn("KFZ-2026-001 [false-positive, legacy] function=FuzzOne class=unknown-flaky", out)
        self.assertIn("candidates 4c6117702", out)
        self.assertIn("date: 2026-11-16 (in the notes)", out)
        self.assertIn("KFZ-2026-002 [handled-elsewhere, legacy]", out)
        self.assertIn("KFZ-2026-005 [false-positive, required]", out)
        self.assertNotIn("KFZ-2026-003", out)
        self.assertNotIn("KFZ-2026-004", out)
        self.assertIn("3 record(s) would need a verdict", out)
        self.assertIn("required now (closed on or after 2026-12-10): 1 | legacy (closed earlier, stay valid): 2", out)
        self.assertIn("method unknown: 2 | method guessed from wording: 1", out)
        self.assertIn("commit unknown: 2 | commit candidates in notes: 1", out)
        self.assertNotIn("SENTINEL-NOTE", out)                                            # never echoes notes

    def test_empty_registry(self):
        rc, out = self.repo.fz("verdicts-report")
        self.assertEqual(rc, 0, out)
        self.assertIn("0 record(s) would need a verdict", out)


if __name__ == "__main__":
    unittest.main()
