"""Coverage table tests, offline: a stub coverage.sh stands in for the real harness."""
import json, os, stat, subprocess, sys, unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from helpers import FZ, TempRepo, write
import fz_coverage

REPORT = """== targets/libs ==
TARGET                               COV      scope
FuzzAlpha                            12.5%    lib
FuzzBeta                             40.0%    self:pkg/x
FuzzGamma                            ?        lib (no coverage line)
FuzzDelta                            CRASH?   nonzero exit - check FuzzDelta
"""


def make_harness(root, pct):
    h = os.path.join(root, "harness")
    write(os.path.join(h, "targets", "libs", "go.mod"), "module x\n")
    write(os.path.join(h, "targets", "notamodule", "readme"), "x")
    sh = os.path.join(h, "scripts", "coverage.sh")
    write(sh, "#!/bin/sh\ncat <<'EOF'\n" + REPORT.replace("12.5%", pct) + "EOF\n")
    os.chmod(sh, os.stat(sh).st_mode | stat.S_IXUSR)
    return h


class ParseTests(unittest.TestCase):
    def test_parse(self):
        rows, bad = fz_coverage.parse_report(REPORT)
        self.assertEqual([(r["target"], r["cov"], r["scope"]) for r in rows],
                         [("FuzzAlpha", 12.5, "lib"), ("FuzzBeta", 40.0, "self:pkg/x")])
        self.assertEqual(bad, ["FuzzGamma", "FuzzDelta"])

    def test_drops(self):
        prev = [{"module": "m", "target": "T", "cov": 30.0}]
        self.assertEqual(fz_coverage.drops(prev, [{"module": "m", "target": "T", "cov": 27.0}], 2.0),
                         [("m/T", 30.0, 27.0)])
        self.assertEqual(fz_coverage.drops(prev, [{"module": "m", "target": "T", "cov": 28.5}], 2.0), [])


class CliTests(unittest.TestCase):
    def setUp(self):
        self.t = TempRepo()
        write(os.path.join(self.t.root, "corpus", "libs", "proj", "FuzzAlpha", "a1"), "x")
        write(os.path.join(self.t.root, "corpus", "libs", "proj", "FuzzAlpha", "a2"), "y")

    def tearDown(self):
        self.t.cleanup()

    def run_cov(self, h, *extra):
        return subprocess.run([sys.executable, FZ, "coverage", "--harness-dir", h] + list(extra),
                              env=self.t.env(), capture_output=True, text=True)

    def test_dry_run_writes_nothing_and_flags_unnumbered(self):
        h = make_harness(self.t.root, "12.5%")
        p = self.run_cov(h)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)   # no-number targets are listed, not fatal
        self.assertIn("NO-NUMBER  libs/FuzzGamma", p.stdout)
        self.assertIn("corpus=2", p.stdout)
        self.assertFalse(os.path.exists(os.path.join(self.t.reg, "COVERAGE.md")))

    def test_apply_then_drop_detected(self):
        h = make_harness(self.t.root, "12.5%")
        self.run_cov(h, "--apply")
        md = open(os.path.join(self.t.reg, "COVERAGE.md")).read()
        self.assertIn("| libs | FuzzAlpha | 12.5% | new | lib | 2 |", md)
        self.assertIn("| libs | FuzzGamma | n/a |", md)
        h = make_harness(self.t.root, "5.0%")
        p = self.run_cov(h, "--apply")
        self.assertIn("DROP       libs/FuzzAlpha 12.5% -> 5.0%", p.stdout)
        md = open(os.path.join(self.t.reg, "COVERAGE.md")).read()
        self.assertIn("-7.5", md)
        data = json.load(open(os.path.join(self.t.reg, "index", "coverage.json")))
        self.assertEqual(len(data["rows"]), 2)


if __name__ == "__main__":
    unittest.main()
