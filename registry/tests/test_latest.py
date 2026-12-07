"""fz_latest tests: verdict mapping, go.mod target parsing, version resolution. The go runner and
the replay are stubbed: no network, no go toolchain, no real crasher."""
import io, os, subprocess, sys, tempfile, unittest, contextlib

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import fz_latest

HERE = os.path.dirname(os.path.abspath(__file__))
GO_MOD = """module upstreamwave1/synth

go 1.27

require (
	fuzzcorpus/fuzzguard v0.0.0
	github.com/example/lib/v3 v3.0.2
	github.com/example/other v1.2.3 // indirect
)

require github.com/example/second v0.4.0
"""


def tmpmod(text=GO_MOD):
    d = tempfile.mkdtemp()
    with open(os.path.join(d, "go.mod"), "w") as f:
        f.write(text)
    return d


class Verdicts(unittest.TestCase):
    def test_table(self):
        v = fz_latest.verdict
        self.assertEqual(v(True, "fails"), "both")
        self.assertEqual(v(True, "clean"), "pin-only")
        self.assertEqual(v(False, "fails"), "latest-only")
        self.assertEqual(v(False, "clean"), "no-repro")
        self.assertEqual(v(True, "error"), "latest-error")

    def test_pin_fails(self):
        f = fz_latest.pin_fails
        self.assertTrue(f({"verdict": "new", "n": 3}))
        self.assertTrue(f({"verdict": "known-waived", "n": 0}))
        self.assertFalse(f({"verdict": "no-repro", "n": 0}))
        self.assertFalse(f({"verdict": "pre-minimization-artifact", "n": 1}))
        self.assertFalse(f({"verdict": "unmapped", "n": 0}))

    def test_pin_only_proposal(self):
        p = fz_latest.proposal("pin-only", {"github.com/example/lib/v3": "v3.1.0"})
        self.assertIn("not-reportable", p)
        self.assertIn("fixed upstream in github.com/example/lib/v3 v3.1.0", p)
        self.assertIn("bump pin", p)


class Targets(unittest.TestCase):
    def test_third_party_direct_requires_only(self):
        self.assertEqual(fz_latest.target_modules(tmpmod()), ["github.com/example/lib/v3", "github.com/example/second"])

    def test_missing_go_mod(self):
        self.assertEqual(fz_latest.target_modules(tempfile.mkdtemp()), [])


class Prepare(unittest.TestCase):
    def runner(self, fail=()):
        calls = []

        def run(args, cwd, env, timeout=600):
            calls.append(args)
            if args[0] == "get" and any(f in args[1] for f in fail):
                return 1, "", "no such"
            return 0, "v9.9.9\n", ""
        return run, calls

    def test_latest_resolves_and_never_touches_checkout(self):
        run, calls = self.runner()
        found = {}
        err = fz_latest.make_prepare(["a.b/c"], "latest", found, run, {})("/nonexistent")
        self.assertIsNone(err)
        self.assertEqual(found, {"a.b/c": "v9.9.9"})
        self.assertEqual(calls[0], ["get", "a.b/c@latest"])

    def test_default_branch_tries_main_then_master(self):
        run, calls = self.runner(fail=("@main",))
        found = {}
        self.assertIsNone(fz_latest.make_prepare(["a.b/c"], "default-branch", found, run, {})("/x"))
        self.assertEqual([c[1] for c in calls if c[0] == "get"], ["a.b/c@main", "a.b/c@master"])

    def test_unresolvable(self):
        run, _ = self.runner(fail=("a.b/c",))
        err = fz_latest.make_prepare(["a.b/c"], "latest", {}, run, {})("/x")
        self.assertIn("cannot resolve a.b/c@latest", err)


class Replay(unittest.TestCase):
    H = None

    def setUp(self):
        self.h = {"module_dir": tmpmod(), "module": "synth", "test_file": "x_test.go"}
        self.e = {"input": "/nonexistent", "project": "synth", "fn": "FuzzSynth", "path": "/nonexistent",
                  "name": "20261104T100000Z"}

    def stub(self, failed, text="", versions=None):
        def replay(h, fn, entry, runs=1, env=None, prepare=None):
            self.env = env
            if versions:
                prepare.__closure__  # prepare exists
            return [(failed, text)]
        return replay

    def test_waivers_off_and_states(self):
        self.assertEqual(fz_latest.latest_replay(self.h, "FuzzSynth", self.e, replay=self.stub(False))["state"], "clean")
        self.assertEqual(self.env["WAVE1_NO_WAIVERS"], "1")
        self.assertEqual(fz_latest.latest_replay(self.h, "FuzzSynth", self.e,
                                                 replay=self.stub(True, "panic: boom"))["state"], "fails")
        self.assertEqual(fz_latest.latest_replay(self.h, "FuzzSynth", self.e,
                                                 replay=self.stub(True, "harness-error: cannot resolve"))["state"], "error")

    def test_no_target_modules_is_error(self):
        self.h["module_dir"] = tmpmod("module upstreamwave1/none\n\ngo 1.27\n")
        self.assertEqual(fz_latest.latest_replay(self.h, "F", self.e, replay=self.stub(False))["state"], "error")


class Report(unittest.TestCase):
    def test_annotate_and_print_prints_no_input(self):
        results = [
            {"verdict": "new", "n": 3, "entry": {"project": "synth", "fn": "FuzzA"}},
            {"verdict": "no-repro", "n": 0, "entry": {"project": "synth", "fn": "FuzzB"}},
            {"verdict": "unmapped", "n": 0, "entry": {"project": "synth", "fn": "FuzzC"}},
        ]
        states = {"FuzzA": "clean", "FuzzB": "fails"}

        def latest(h, fn, e, q):
            return {"state": states[fn], "versions": {"github.com/example/lib": "v2.0.0" if q == "latest" else "v2.0.1-0.x"},
                    "sig": ""}
        buf = io.StringIO()
        fz_latest.annotate("/repo", results, head=True, harness_dir=lambda r, m: "/mod",
                           latest=latest, find=lambda fn, r, d: {"module_dir": d})
        with contextlib.redirect_stdout(buf):
            fz_latest.print_latest(results)
        out = buf.getvalue()
        self.assertEqual(results[0]["latest_verdict"], "pin-only")
        self.assertEqual(results[1]["latest_verdict"], "latest-only")
        self.assertNotIn("latest", results[2])
        self.assertIn("pin-only", out)
        self.assertIn("fixed upstream in github.com/example/lib v2.0.0", out)
        self.assertIn("default branch: clean", out)
        self.assertIn("latest summary: both 0 | pin-only 1 | latest-only 1 | no-repro 0 | latest-error 0", out)
        self.assertNotIn("go test fuzz v1", out)


class Cli(unittest.TestCase):
    def test_latest_needs_wave1(self):
        p = subprocess.run([sys.executable, os.path.join(HERE, "..", "fz.py"), "intake", "--latest"],
                           capture_output=True, text=True)
        self.assertEqual(p.returncode, 2)
        self.assertIn("need --wave1", p.stderr)


if __name__ == "__main__":
    unittest.main()
