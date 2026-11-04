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


def make_proxy(root, versions):
    base = os.path.join(root, "proxy", MOD, "@v")
    os.makedirs(base)
    with open(os.path.join(base, "list"), "w") as f:
        f.write("\n".join(versions) + "\n")
    for v, src in versions.items():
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
        self.proxy = make_proxy(self.repo.root, self.versions)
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


class StillPresentAndRegression(ProgressBase):
    versions = {"v1.0.0": BUGGY, "v1.0.1": BUGGY}

    def test_still_present(self):
        res = fz_progress.check_gotest(self.prog("v1.0.0"))
        self.assertEqual((res["control_result"], res["latest_result"], res["latest_version"]),
                         ("reproduced", "still present", "v1.0.1"))

    def test_regression_alert_when_fixed_date_set(self):
        rec = {"id": "KFZ-2026-002", "title": "t", "module": MOD, "scope": "upstream", "class": "c",
               "severity": "unrated", "disposition": "active",
               "dates": {"found": "2026-01-01", "fixed": "2026-02-01"}, "progression": self.prog("v1.0.0")}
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
