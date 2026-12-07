"""fz_triage (duplicate + already-fixed-upstream detection), fz_watch (upstream may already cover a
record) and the `new` refusal. Everything is stubbed: no network, no go toolchain."""
import datetime as dt, os, sys, types, unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import fz
import fz_triage, fz_watch

H = {"module_dir": "/nonexistent", "module": "h"}
E = {"fn": "FuzzX", "project": "p"}


def rec(**kw):
    r = {"id": "KFZ-2026-900", "title": "jsonschema panics (nil big.Rat dereference) validating a huge-exponent number",
         "module": "github.com/santhosh-tekuri/jsonschema/v6", "scope": "upstream", "class": "panic-dos",
         "severity": "low", "disposition": "active", "dates": {"found": "2026-11-14"}, "notes": ""}
    r.update(kw)
    return r


def fake_latest(release, head, versions=None):
    versions = versions or {"example.com/lib": "v1.2.3"}

    def f(h, fn, entry, query="latest"):
        st = release if query == "latest" else head
        return {"state": st, "versions": versions, "sig": ""}
    return f


class DuplicateTests(unittest.TestCase):
    def test_same_module_found_same_class_first(self):
        recs = [rec(id="KFZ-2026-001", **{"class": "other"}), rec(id="KFZ-2026-002")]
        same = fz_triage.possible_duplicates(recs, "github.com/santhosh-tekuri/jsonschema/v6", "panic-dos")
        self.assertEqual([x["id"] for x in same], ["KFZ-2026-002", "KFZ-2026-001"])
        self.assertIn("same-class", fz_triage.duplicate_line("KFZ-2026-900", "panic-dos", same))

    def test_other_module_is_not_a_duplicate(self):
        self.assertEqual(fz_triage.possible_duplicates([rec()], "github.com/other/lib", "panic-dos"), [])

    def test_new_refuses_same_module_without_force(self):
        text = fz.duplicate_report("github.com/santhosh-tekuri/jsonschema/v6", "panic-dos", [rec()])
        self.assertIn("refused", text)
        self.assertIn("SAME CLASS", text)
        self.assertIn("--force", text)


class LatestCheckTests(unittest.TestCase):
    def check(self, release, head):
        r = rec(id="KFZ-2026-901")
        v, line = fz_triage.latest_check(fz, r, H, E, fake_latest(release, head))
        return v, r

    def test_fixed_in_release_becomes_not_reportable(self):
        v, r = self.check("clean", "clean")
        self.assertEqual(v, "pin-only")
        self.assertEqual(r["disposition"], "not-reportable")
        self.assertEqual(r["next"]["text"], "bump pin")

    def test_fixed_on_head_only_is_unreleased_fix(self):
        v, r = self.check("fails", "clean")
        self.assertEqual(v, "fixed-on-head")
        self.assertEqual(r["disposition"], "not-reportable")
        self.assertIn("unreleased", r["notes"])

    def test_still_failing_stays_active(self):
        v, r = self.check("fails", "fails")
        self.assertEqual(v, "both")
        self.assertEqual(r["disposition"], "active")

    def test_build_error_leaves_record_alone(self):
        v, r = self.check("error", "error")
        self.assertEqual(v, "latest-error")
        self.assertEqual(r["disposition"], "active")
        self.assertNotIn("next", r)


class WatchTests(unittest.TestCase):
    def gh(self, issues, commits):
        def f(args):
            return issues if "/issues?" in args[0] else commits
        return f

    def test_keywords_drop_owner_and_repo_words(self):
        kws = fz_watch.keywords(rec())
        self.assertNotIn("jsonschema", kws)
        self.assertIn("exponent", kws)

    def test_closed_issue_with_matching_words_is_a_candidate(self):
        issues = [{"number": 275, "state": "closed", "title": "Validate panics on a huge exponent number",
                   "body": "big.Rat nil dereference"}]
        status, hits = fz_watch.watch_record(fz, rec(), self.gh(issues, []))
        self.assertEqual(status, "ok")
        self.assertIn("santhosh-tekuri/jsonschema#275", hits[0][1])

    def test_unrelated_issue_is_not(self):
        issues = [{"number": 1, "state": "open", "title": "Docs typo", "body": ""}]
        status, hits = fz_watch.watch_record(fz, rec(), self.gh(issues, []))
        self.assertEqual(hits, [])

    def test_matching_commit_is_a_candidate(self):
        commits = [{"sha": "9ae86900abc", "commit": {"message": "validator/fix: big.Rat fails to parse large exponents causing panic"}}]
        status, hits = fz_watch.watch_record(fz, rec(), self.gh([], commits))
        self.assertTrue(hits and hits[0][1].startswith("commit"))

    def test_gh_failure_is_an_error_not_a_pass(self):
        status, hits = fz_watch.watch_record(fz, rec(), lambda args: None)
        self.assertEqual(status, "error")

    def test_non_github_module_is_skipped(self):
        status, hits = fz_watch.watch_record(fz, rec(module="golang.org/x/net"), self.gh([], []))
        self.assertIsNone(status)


class RepoTests(unittest.TestCase):
    def test_repo_of(self):
        self.assertEqual(fz_watch.repo_of("github.com/a/b/v6"), "a/b")
        self.assertIsNone(fz_watch.repo_of("golang.org/x/net"))


if __name__ == "__main__":
    unittest.main()
