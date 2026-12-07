"""Progression tests, fully offline: a file:// GOPROXY serves a synthetic module whose
Add() is wrong in v1.0.0 and v1.0.1 (control and 'still present') and fixed in v1.1.0."""
import json, os, sys, tempfile, unittest, zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from helpers import TempRepo, rmtree, write
import fz_progress

MOD = "example.com/fzlib"
BUGGY = "package fzlib\n\nfunc Add(a, b int) int { return a - b }\n"
FIXED = "package fzlib\n\nfunc Add(a, b int) int { return a + b }\n"
REPRO = ('package fzlib\n\nimport "testing"\n\n'
         "func TestAddRepro(t *testing.T) {\n\tif Add(2, 3) != 5 {\n\t\tt.Fatalf(\"wrong sum\")\n\t}\n}\n")


BRANCH_PSEUDO = "v1.0.1-0.20260301000000-abcdef123456"


def make_proxy(root, versions, branch_src=None):
    """versions: released versions. branch_src: source of the default branch ("main"), served as a
    pseudo-version that is NOT in the release list (so @latest ignores it)."""
    base = os.path.join(root, "proxy", MOD, "@v")
    os.makedirs(base)
    with open(os.path.join(base, "list"), "w") as f:
        f.write("\n".join(versions) + "\n")
    everything = dict(versions)
    if branch_src is not None:
        everything[BRANCH_PSEUDO] = branch_src
        with open(os.path.join(base, "main.info"), "w") as f:
            json.dump({"Version": BRANCH_PSEUDO, "Time": "2026-03-01T00:00:00Z"}, f)
    for v, src in everything.items():
        gomod = "module %s\n\ngo 1.21\n" % MOD
        with open(os.path.join(base, v + ".info"), "w") as f:
            json.dump({"Version": v, "Time": "2026-01-01T00:00:00Z"}, f)
        with open(os.path.join(base, v + ".mod"), "w") as f:
            f.write(gomod)
        with zipfile.ZipFile(os.path.join(base, v + ".zip"), "w") as z:
            z.writestr("%s@%s/go.mod" % (MOD, v), gomod)
            z.writestr("%s@%s/fzlib.go" % (MOD, v), src)
    return "file://" + os.path.join(root, "proxy")


class ProgressBase(unittest.TestCase):
    versions = {}

    def setUp(self):
        self.repo = TempRepo()
        self.proxy = make_proxy(self.repo.root, self.versions, getattr(self, "branch_src", None))
        self.modcache = os.path.join(self.repo.root, "modcache")
        self.testfile = os.path.join(self.repo.root, "repro", "add_repro_test.go")
        write(self.testfile, REPRO)
        self.genv = {"GOPROXY": self.proxy, "GOSUMDB": "off", "GOFLAGS": "-mod=mod",
                     "GOMODCACHE": self.modcache, "GOPATH": os.path.join(self.repo.root, "gopath"),
                     "GONOSUMDB": "*", "GONOSUMCHECK": "1", "GOTOOLCHAIN": "local"}
        self._saved = {k: os.environ.get(k) for k in self.genv}
        os.environ.update(self.genv)

    def tearDown(self):
        for k, v in self._saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        self.repo.cleanup()

    def prog(self, affected):
        return {"kind": "go-test", "module": MOD, "affected_version": affected,
                "test_file": self.testfile, "test_name": "TestAddRepro"}


class NotReproducedAtLatest(ProgressBase):
    versions = {"v1.0.0": BUGGY, "v1.1.0": FIXED}

    def test_control_then_fixed(self):
        res = fz_progress.check_gotest(self.prog("v1.0.0"))
        self.assertEqual(res["control_result"], "reproduced")
        self.assertEqual(res["control_version"], "v1.0.0")
        self.assertEqual(res["latest_version"], "v1.1.0")
        self.assertEqual(res["latest_result"], "not reproduced")

    def test_failed_control_is_inconclusive(self):
        # affected version already carries the fix, so the control cannot reproduce
        res = fz_progress.check_gotest(self.prog("v1.1.0"))
        self.assertEqual(res["control_result"], "not reproduced")
        self.assertEqual(res["latest_result"], "not run")
        self.assertIn("inconclusive: control failed", res["note"])

    def test_cli_records_last_and_never_sets_fixed(self):
        rec = {"id": "KFZ-2026-001", "title": "t", "module": MOD, "scope": "upstream", "class": "c",
               "severity": "unrated", "disposition": "active", "dates": {"found": "2026-01-01"},
               "progression": self.prog("v1.0.0")}
        self.repo.add_record(rec)
        rc, out = self.repo.fz("progress", "--id", "KFZ-2026-001", **self.genv)
        self.assertEqual(rc, 0, out)
        self.assertIn("mode: dry-run", out)
        self.assertNotIn("last", self.repo.records()["KFZ-2026-001"]["progression"])   # dry-run writes nothing
        rc, out = self.repo.fz("progress", "--id", "KFZ-2026-001", "--apply", "--no-notify", **self.genv)
        self.assertEqual(rc, 0, out)
        self.assertIn("dates.fixed", out)   # suggestion only
        r = self.repo.records()["KFZ-2026-001"]
        self.assertEqual(r["dates"], {"found": "2026-01-01"})
        last = r["progression"]["last"]
        self.assertEqual((last["latest_version"], last["control_result"], last["latest_result"]),
                         ("v1.1.0", "reproduced", "not reproduced"))
        self.assertEqual(self.repo.fz("check")[0], 0)
        # max-age skips a fresh check
        rc, out = self.repo.fz("progress", "--all", "--max-age-days", "7", **self.genv)
        self.assertIn("skipped", out)


MARKER_REPRO = ('package fzlib\n\nimport "testing"\n\n'
                "// always passes; logs a class-level marker only while the defect is present\n"
                "func TestAddMarker(t *testing.T) {\n\tif Add(2, 3) != 5 {\n"
                "\t\tt.Logf(\"detected: runtime error: index out of range in Add\")\n\t}\n}\n")


class ExpectModes(ProgressBase):
    versions = {"v1.0.0": BUGGY, "v1.1.0": FIXED}

    def prog_match(self, affected, patterns=("runtime error: index out of range", "in Add")):
        tf = os.path.join(self.repo.root, "repro", "add_marker_test.go")
        write(tf, MARKER_REPRO)
        p = self.prog(affected)
        p.update(test_file=tf, test_name="TestAddMarker", expect="match", match=list(patterns))
        return p

    def test_match_present_then_absent(self):
        res = fz_progress.check_gotest(self.prog_match("v1.0.0"))
        self.assertEqual((res["control_result"], res["latest_result"]), ("reproduced", "not reproduced"))

    def test_match_failed_control_is_inconclusive(self):
        res = fz_progress.check_gotest(self.prog_match("v1.1.0"))   # fixed: marker absent
        self.assertEqual((res["control_result"], res["latest_result"]), ("not reproduced", "not run"))
        self.assertIn("inconclusive: control failed", res["note"])

    def test_match_ignores_test_pass_fail(self):
        # TestAddRepro FAILS on the buggy version but prints no marker: not present in match mode
        p = self.prog("v1.0.0")
        p.update(expect="match", match=["runtime error: index out of range"])
        self.assertEqual(fz_progress.check_gotest(p)["control_result"], "not reproduced")
        p["expect"] = "fail"
        self.assertEqual(fz_progress.check_gotest(p)["control_result"], "reproduced")

    def test_match_records_matched_patterns_in_note_and_output(self):
        res = fz_progress.check_gotest(self.prog_match("v1.0.0", ("no such marker", "in Add", "index out of range")))
        self.assertIn("matched: in Add | index out of range", res["note"])
        self.assertNotIn("no such marker", res["note"])
        self.assertEqual(res["_matched"]["control"], ["in Add", "index out of range"])
        rec = {"id": "KFZ-2026-004", "title": "t", "module": MOD, "scope": "upstream", "class": "c",
               "severity": "unrated", "disposition": "active", "dates": {"found": "2026-01-01"},
               "progression": self.prog_match("v1.0.0", ("no such marker", "in Add"))}
        self.repo.add_record(rec)
        rc, out = self.repo.fz("progress", "--id", "KFZ-2026-004", "--show-control-output", "--apply",
                               "--no-notify", **self.genv)
        self.assertEqual(rc, 0, out)
        self.assertIn("control: matched pattern: in Add", out)
        self.assertNotIn("matched pattern: no such marker", out)
        last = self.repo.records()["KFZ-2026-004"]["progression"]["last"]
        self.assertIn("matched: in Add", last["note"])
        self.assertNotIn("detected:", last["note"])   # test log text is never stored

    def test_match_any_pattern_is_enough(self):
        res = fz_progress.check_gotest(self.prog_match("v1.0.0", ("no such marker", "in Add")))
        self.assertEqual(res["control_result"], "reproduced")
        res = fz_progress.check_gotest(self.prog_match("v1.0.0", ("no such marker",)))
        self.assertEqual(res["control_result"], "not reproduced")

    def test_check_validates_expect_and_match(self):
        import fz
        base = {"id": "KFZ-2026-001", "title": "t", "module": "m", "scope": "upstream", "class": "c",
                "severity": "unrated", "disposition": "active", "dates": {"found": "2026-01-01"},
                "_path": "/x/KFZ-2026-001.json", "notes": "n"}

        def errs(**over):
            return fz.check([dict(base, progression=dict(self.prog("v1.0.0"), **over))])[0]
        self.assertEqual(errs(), [])
        self.assertEqual(errs(expect="match", match=["runtime error: index out of range", "ReadInt"]), [])
        self.assertTrue(any("expect must be" in e for e in errs(expect="pass")))
        self.assertTrue(any("non-empty list" in e for e in errs(expect="match")))
        self.assertTrue(any("non-empty list" in e for e in errs(expect="match", match=[])))
        self.assertTrue(any("requires expect" in e for e in errs(match=["x"])))
        self.assertTrue(any("class-level" in e for e in errs(expect="match", match=["0xfc"])))
        self.assertTrue(any("class-level" in e for e in errs(expect="match", match=["a\\x41"])))
        self.assertTrue(any("class-level" in e for e in errs(expect="match", match=['say "hi"'])))
        self.assertTrue(any("valid regex" in e for e in errs(expect="match", match=["(unclosed"])))
        script = dict(base, progression={"kind": "script", "script": "x.sh", "track": "release"})
        self.assertTrue(any("only applies to kind go-test" in e for e in fz.check([script])[0]))

    def test_show_control_output_prints_names_and_status_only(self):
        rec = {"id": "KFZ-2026-003", "title": "t", "module": MOD, "scope": "upstream", "class": "c",
               "severity": "unrated", "disposition": "active", "dates": {"found": "2026-01-01"},
               "progression": self.prog("v1.0.0")}
        self.repo.add_record(rec)
        rc, out = self.repo.fz("progress", "--id", "KFZ-2026-003", "--show-control-output", **self.genv)
        self.assertEqual(rc, 0, out)
        self.assertIn("control: TestAddRepro FAIL", out)
        self.assertIn("latest: TestAddRepro PASS", out)
        self.assertNotIn("wrong sum", out)   # test log text is never printed


class TrackDefaultBranch(ProgressBase):
    """Only v1.0.0 is released (so @latest == affected); the default branch carries the fix."""
    versions = {"v1.0.0": BUGGY}
    branch_src = FIXED

    def test_release_track_sees_no_newer_version(self):
        res = fz_progress.check_gotest(self.prog("v1.0.0"))
        self.assertEqual((res["latest_version"], res["latest_result"]), ("v1.0.0", "still present"))

    def test_default_branch_track_compares_against_pseudo_version(self):
        p = dict(self.prog("v1.0.0"), track="default-branch")
        res = fz_progress.check_gotest(p)
        self.assertEqual((res["control_result"], res["latest_version"], res["latest_result"]),
                         ("reproduced", BRANCH_PSEUDO, "not reproduced"))

    def test_unresolvable_branch_is_an_error_not_a_verdict(self):
        p = dict(self.prog("v1.0.0"), track="default-branch", branch="no-such-branch")
        res = fz_progress.check_gotest(p)
        self.assertTrue(res["latest_result"].startswith("error"))

    def test_check_validates_track(self):
        import fz
        base = {"id": "KFZ-2026-001", "title": "t", "module": "m", "scope": "upstream", "class": "c",
                "severity": "unrated", "disposition": "active", "dates": {"found": "2026-01-01"},
                "_path": "/x/KFZ-2026-001.json", "notes": "n"}
        ok = dict(base, progression=dict(self.prog("v1.0.0"), track="default-branch"))
        bad = dict(base, progression=dict(self.prog("v1.0.0"), track="nightly"))
        self.assertEqual(fz.check([ok])[0], [])
        self.assertTrue(any("track must be" in e for e in fz.check([bad])[0]))


class NoNewerReleaseLabel(ProgressBase):
    versions = {"v1.0.0": BUGGY}   # newest release == affected version

    def test_label_and_compatible_stored_value(self):
        self.repo.add_record({"id": "KFZ-2026-005", "title": "t", "module": MOD, "scope": "upstream",
                              "class": "c", "severity": "unrated", "disposition": "active",
                              "dates": {"found": "2026-01-01", "reproduced": "2026-01-02"},
                              "security": False, "notes": "n", "progression": self.prog("v1.0.0")})
        rc, out = self.repo.fz("progress", "--id", "KFZ-2026-005", "--apply", "--no-notify", **self.genv)
        self.assertEqual(rc, 0, out)
        self.assertIn("latest_result=no newer release (present at affected)", out)
        self.assertNotIn("latest_result=still present", out)
        r = self.repo.records()["KFZ-2026-005"]
        self.assertEqual(r["progression"]["last"]["latest_result"], "still present")   # stored value unchanged
        self.repo.fz("render")
        with open(os.path.join(self.repo.reg, "VIEW.md")) as f:
            view = f.read()
        self.assertIn("v1.0.0 no newer release (present at affected)", view)
        self.assertNotIn("v1.0.0 still present", view)
        # still counts as a verified upstream defect: the control reproduced
        import fz
        self.assertEqual(fz.defect_status(r), "counted")

    def test_no_regression_alert_without_a_newer_version(self):
        self.repo.add_record({"id": "KFZ-2026-006", "title": "t", "module": MOD, "scope": "upstream",
                              "class": "c", "severity": "unrated", "disposition": "active",
                              "dates": {"found": "2026-01-01", "fixed": "2026-02-01"},
                              "progression": self.prog("v1.0.0")})
        rc, out = self.repo.fz("progress", "--all", "--no-notify", **self.genv)
        self.assertEqual(rc, 0, out)
        self.assertNotIn("ALERT", out)


class StillPresentOnNewerLabel(ProgressBase):
    versions = {"v1.0.0": BUGGY, "v1.0.1": BUGGY}

    def test_label_is_still_present(self):
        self.repo.add_record({"id": "KFZ-2026-005", "title": "t", "module": MOD, "scope": "upstream",
                              "class": "c", "severity": "unrated", "disposition": "active",
                              "dates": {"found": "2026-01-01"}, "progression": self.prog("v1.0.0")})
        rc, out = self.repo.fz("progress", "--id", "KFZ-2026-005", "--apply", "--no-notify", **self.genv)
        self.assertIn("latest=v1.0.1", out)
        self.assertIn("latest_result=still present", out)
        self.assertNotIn("no newer release", out)
        self.repo.fz("render")
        with open(os.path.join(self.repo.reg, "VIEW.md")) as f:
            view = f.read()
        self.assertIn("v1.0.1 still present", view)
        self.assertNotIn("no newer release", view)


class LabelUnit(unittest.TestCase):
    def test_latest_label(self):
        import fz
        same = {"latest_result": "still present", "latest_version": "v1", "control_version": "v1"}
        newer = {"latest_result": "still present", "latest_version": "v2", "control_version": "v1"}
        script = {"latest_result": "still present", "latest_version": "latest", "control_version": "n/a (script)"}
        self.assertEqual(fz.latest_label(same), "no newer release (present at affected)")
        self.assertEqual(fz.latest_label(newer), "still present")
        self.assertEqual(fz.latest_label(script), "still present")
        self.assertEqual(fz.latest_label({"latest_result": "not reproduced", "latest_version": "v1",
                                          "control_version": "v1"}), "not reproduced")


class StillPresentAndRegression(ProgressBase):
    versions = {"v1.0.0": BUGGY, "v1.0.1": BUGGY}

    def test_still_present(self):
        res = fz_progress.check_gotest(self.prog("v1.0.0"))
        self.assertEqual((res["control_result"], res["latest_result"], res["latest_version"]),
                         ("reproduced", "still present", "v1.0.1"))

    def test_regression_alert_when_fixed_date_set(self):
        rec = {"id": "KFZ-2026-002", "title": "t", "module": MOD, "scope": "upstream", "class": "c",
               "severity": "unrated", "disposition": "active",
               "dates": {"found": "2025-11-01", "fixed": "2025-12-01"}, "progression": self.prog("v1.0.0")}
        self.repo.add_record(rec)
        rc, out = self.repo.fz("progress", "--all", "--no-notify", **self.genv)
        self.assertEqual(rc, 2, out)
        self.assertIn("ALERT KFZ-2026-002", out)


class DueAndRender(unittest.TestCase):
    def test_due_flags_stale_and_render_has_column(self):
        repo = TempRepo()
        try:
            last = {"checked_at": "2020-01-01", "latest_version": "v9.9.9", "control_result": "reproduced",
                    "latest_result": "still present"}
            repo.add_record({"id": "KFZ-2026-001", "title": "t", "module": "m", "scope": "upstream", "class": "c",
                             "severity": "unrated", "disposition": "active", "dates": {"found": "2026-01-01"},
                             "progression": {"kind": "script", "script": "x.sh", "last": last}})
            rc, out = repo.fz("due", "--days", "1")
            self.assertIn("PROGRESSION stale", out)
            repo.fz("render")
            with open(os.path.join(repo.reg, "VIEW.md")) as f:
                view = f.read()
            self.assertIn("Progression", view)
            self.assertIn("v9.9.9 still present 2020-01-01", view)
        finally:
            repo.cleanup()


if __name__ == "__main__":
    unittest.main()


class PredatesFix(unittest.TestCase):
    def test_release_before_fix_date_is_not_a_regression(self):
        self.assertTrue(fz_progress.predates_fix({"latest_released": "2026-11-02"}, "2026-11-10"))

    def test_release_after_fix_date_is_a_regression(self):
        self.assertFalse(fz_progress.predates_fix({"latest_released": "2026-11-12"}, "2026-11-10"))

    def test_unknown_release_date_keeps_the_alert(self):
        self.assertFalse(fz_progress.predates_fix({}, "2026-11-10"))


class PreReleaseProbe(ProgressBase):
    # the fix ships first as a pre-release; @latest keeps pointing at the buggy stable release
    versions = {"v1.0.0": BUGGY, "v1.0.1": BUGGY, "v1.1.0-beta.1": FIXED, "v1.1.0-beta.2": FIXED}

    def test_latest_ignores_prerelease_but_probe_finds_it(self):
        res = fz_progress.check_gotest(self.prog("v1.0.0"))
        self.assertEqual((res["latest_version"], res["latest_result"]), ("v1.0.1", "still present"))
        self.assertNotIn("prerelease", res)
        res = fz_progress.check_gotest(self.prog("v1.0.0"), prerelease=True)
        self.assertEqual(res["latest_result"], "still present")
        self.assertEqual(res["prerelease"], {"version": "v1.1.0-beta.2", "result": "not reproduced"})

    def _record(self, **extra):
        rec = {"id": "KFZ-2026-001", "title": "t", "module": MOD, "scope": "upstream", "class": "c",
               "severity": "unrated", "disposition": "active", "dates": {"found": "2026-01-01"},
               "progression": self.prog("v1.0.0")}
        rec.update(extra)
        self.repo.add_record(rec)

    def test_cli_message_names_exemptions_once(self):
        ex = [{"repo": "keyorixhq/keyorix", "path": "fuzz/hostile/azcore.go", "symbol": "KnownNested"}]
        self._record(exemptions=ex)
        self.assertEqual(self.repo.fz("check")[0], 0)
        rc, out = self.repo.fz("progress", "--id", "KFZ-2026-001", "--apply", "--no-notify", **self.genv)
        self.assertEqual(rc, 0, out)
        self.assertIn("pre-release v1.1.0-beta.2", out)
        self.assertIn("keyorixhq/keyorix fuzz/hostile/azcore.go:KnownNested", out)
        last = self.repo.records()["KFZ-2026-001"]["progression"]["last"]
        self.assertEqual(last["prerelease"]["version"], "v1.1.0-beta.2")
        # same pre-release again: no second message
        rc, out = self.repo.fz("progress", "--id", "KFZ-2026-001", "--apply", "--no-notify", **self.genv)
        self.assertNotIn("pre-release", out)

    def test_no_probe_without_fix_pr_or_exemptions(self):
        self._record()
        rc, out = self.repo.fz("progress", "--id", "KFZ-2026-001", "--apply", "--no-notify", **self.genv)
        self.assertNotIn("pre-release", out)
        self.assertNotIn("prerelease", self.repo.records()["KFZ-2026-001"]["progression"]["last"])


class NotReproducedNamesExemptions(ProgressBase):
    versions = {"v1.0.0": BUGGY, "v1.1.0": FIXED}

    def test_hint_on_first_detection(self):
        rec = {"id": "KFZ-2026-001", "title": "t", "module": MOD, "scope": "upstream", "class": "c",
               "severity": "unrated", "disposition": "active", "dates": {"found": "2026-01-01"},
               "progression": self.prog("v1.0.0"),
               "exemptions": [{"repo": "keyorixhq/keyorix", "path": "a/b.go"}]}
        self.repo.add_record(rec)
        rc, out = self.repo.fz("progress", "--id", "KFZ-2026-001", **self.genv)
        self.assertIn("remove the exemptions tagged KFZ-2026-001: keyorixhq/keyorix a/b.go", out)


class PreReleaseUnits(unittest.TestCase):
    def test_core(self):
        self.assertEqual(fz_progress._core("v1.24.1-beta.1"), ((1, 24, 1), "beta.1"))
        self.assertEqual(fz_progress._core("v1.24.0"), ((1, 24, 0), ""))
        self.assertIsNone(fz_progress._core("main"))


class ExemptionValidation(unittest.TestCase):
    def test_errors(self):
        import fz
        ok = [{"repo": "o/r", "path": "a/b.go", "symbol": "S", "note": "n"}]
        self.assertEqual(fz.exemption_errors("X", ok), [])
        self.assertTrue(fz.exemption_errors("X", [{"repo": "o", "path": "a"}]))
        self.assertTrue(fz.exemption_errors("X", [{"repo": "o/r", "path": "/etc/x"}]))
        self.assertTrue(fz.exemption_errors("X", [{"repo": "o/r", "path": "../x"}]))
        self.assertTrue(fz.exemption_errors("X", [{"repo": "o/r", "path": "a", "extra": 1}]))
        self.assertTrue(fz.exemption_errors("X", "nope"))
