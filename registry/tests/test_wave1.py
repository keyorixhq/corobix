"""Wave-1 triage tests (canaries, intake --wave1, shapes, waiver-checklist). Every Go
fixture is synthetic and harmless; nothing here models a real library defect or copies a
real crasher."""
import datetime, os, sys, unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from helpers import TempRepo, write
import fz_wave1

LIBDIR = "example-synthetic-v1.0.0"
GO_MOD = "module synthgate\n\ngo 1.21\n"
GATES = """package synthgate

import (
	"os"
	"path/filepath"
	"testing"
)

func savedInput(t *testing.T) []byte {
	t.Helper()
	dir := os.Getenv("WAVE1_KNOWN_FINDINGS_DIR")
	if dir == "" {
		dir = filepath.Join("..", "..", "..", "crashers", "upstream-wave1", "%s")
	}
	b, err := os.ReadFile(filepath.Join(dir, "saved.txt"))
	if err != nil {
		t.Skip("saved input not present")
	}
	return b
}

func TestKnownFindingSynth1Canary(t *testing.T) {
	if len(savedInput(t)) == 0 {
		t.Fatal("empty")
	}
}

func TestSynthInlineCanary(t *testing.T) {}

func TestSynthWaiverNarrow(t *testing.T) {}

func TestUnrelated(t *testing.T) { t.Fatal("must not run") }
""" % LIBDIR


class Canaries(unittest.TestCase):
    def setUp(self):
        self.repo = TempRepo()
        h = os.path.join(self.repo.root, "harnesses", "upstream-wave1", "synth")
        write(os.path.join(h, "go.mod"), GO_MOD)
        write(os.path.join(h, "gates_test.go"), GATES)

    def tearDown(self):
        self.repo.cleanup()

    def test_discovery_marks_input_and_inline(self):
        pk = fz_wave1.gate_packages(self.repo.root)
        self.assertEqual(len(pk), 1)
        _, label, libs, tests = pk[0]
        self.assertEqual(label, "upstream-wave1/synth")
        self.assertEqual(libs, [LIBDIR])
        self.assertEqual(dict(tests), {"TestKnownFindingSynth1Canary": True,
                                       "TestSynthInlineCanary": False,
                                       "TestSynthWaiverNarrow": False})

    def test_empty_root_skips_and_fails(self):
        empty = os.path.join(self.repo.root, "empty")
        os.makedirs(empty)
        rc, out = self.repo.fz("canaries", "--inputs-root", empty)
        self.assertEqual(rc, 1, out)
        self.assertRegex(out, r"TestKnownFindingSynth1Canary\s+input\s+SKIP")
        self.assertRegex(out, r"TestSynthWaiverNarrow\s+inline\s+PASS")
        self.assertIn("missing input: upstream-wave1/synth", out)
        self.assertIn("1 input-reading canaries: PASS 0 | SKIP 1", out)
        self.assertNotIn("TestUnrelated", out)

    def test_populated_root_is_green(self):
        write(os.path.join(self.repo.root, "crashers", "upstream-wave1", LIBDIR, "saved.txt"), "synthetic\n")
        rc, out = self.repo.fz("canaries")   # default: the checkout (FZ_REPO)
        self.assertEqual(rc, 0, out)
        self.assertRegex(out, r"TestKnownFindingSynth1Canary\s+input\s+PASS")
        self.assertNotIn("synthetic", out)


W1_GO_MOD = "module synthw1\n\ngo 1.21\n"
W1_LIB = """package lib

// Synthetic, harmless conditions: each function fails in its own frame.
var empty []int

func A(n int) int { return empty[n] }
func B(n int) int { return empty[n+1] }
func C(n int) int { return empty[n+2] }

func Nil() int {
	var p *int
	return *p
}
"""
W1_FUZZ = """package synthw1

import (
	"os"
	"testing"

	"synthw1/lib"
)

func waiversOff() bool { return os.Getenv("WAVE1_NO_WAIVERS") == "1" }

// FuzzSynth fails by input length only: 7, 8, 9 always (three frames of one class);
// 5 only with waivers off; 4 on the first run of a process sequence (flaky).
func FuzzSynth(f *testing.F) {
	f.Fuzz(func(t *testing.T, b []byte) {
		switch len(b) {
		case 7:
			lib.A(len(b))
		case 8:
			lib.B(len(b))
		case 9:
			lib.C(len(b))
		case 5:
			if waiversOff() {
				lib.Nil()
			}
		case 4:
			p := os.Getenv("SYNTH_FLAKY_FILE")
			if _, err := os.Stat(p); err != nil {
				_ = os.WriteFile(p, nil, 0o600)
				lib.Nil()
			}
		}
	})
}
"""
MARKER = "fuzzing process hung or terminated unexpectedly while minimizing\n"


def corpus(n):
    return "go test fuzz v1\n[]byte(\"" + "q" * n + "\")\n"


class Wave1Fixture:
    """A temp repo with a synthetic wave-1 harness and a private tree beside it."""

    def __init__(self, pins_ok=True):
        self.repo = TempRepo()
        r = self.repo.root
        h = os.path.join(r, "harnesses", "upstream-wave1", "synth")
        write(os.path.join(h, "go.mod"), W1_GO_MOD)
        write(os.path.join(h, "lib", "lib.go"), W1_LIB)
        write(os.path.join(h, "synth_fuzz_test.go"), W1_FUZZ)
        cp = os.path.join(r, "harnesses", "upstream-wave1", "check-pins.sh")
        write(cp, "#!/bin/sh\necho 'ok       synth'\nexit 0\n" if pins_ok
              else "#!/bin/sh\necho 'MISMATCH synth vs ref:'\nexit 1\n")
        os.chmod(cp, 0o755)
        self.private = os.path.join(r, "private")
        self.flaky = os.path.join(r, "flaky-state")

    def crasher(self, ts, n, marker=False, hexname="0123456789abcdef"):
        write(os.path.join(self.private, "crashers", "synth", "FuzzSynth", ts, hexname), corpus(n))
        if marker:
            write(os.path.join(self.private, "runs", ts, "synth.FuzzSynth.%s.log" % ts), MARKER)
        return os.path.join(self.private, "crashers", "synth", "FuzzSynth", ts)

    def fz(self, *args):
        return self.repo.fz(*args, SYNTH_FLAKY_FILE=self.flaky)


def verdict_of(out, path):
    """The verdict line above a crasher path in an intake --wave1 report."""
    cur = None
    for ln in out.splitlines():
        if not ln.startswith(" "):
            cur = ln
        elif ln.strip().startswith(path + " "):
            return cur.split()
    return None


class IntakeWave1(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fx = Wave1Fixture()
        fx = cls.fx
        cls.p_new = fx.crasher("20261104T100000Z", 7)
        cls.p_waived = fx.crasher("20261104T100100Z", 5)
        cls.p_premin = fx.crasher("20261104T100200Z", 3, marker=True)
        cls.p_norepro = fx.crasher("20261104T100300Z", 3)
        cls.p_flaky = fx.crasher("20261104T100400Z", 4)
        cls.rc, cls.out = fx.fz("intake", "--wave1", "--private-root", fx.private)

    @classmethod
    def tearDownClass(cls):
        cls.fx.repo.cleanup()

    def test_report(self):
        self.assertEqual(self.rc, 0, self.out)
        self.assertIn("pins: ok       synth", self.out)
        self.assertEqual(verdict_of(self.out, self.p_new)[:3][::2], ["new", "panic-index-slice-out-of-range"])
        self.assertEqual(verdict_of(self.out, self.p_waived)[0], "known-waived")
        self.assertEqual(verdict_of(self.out, self.p_waived)[2], "panic-nil-dereference")
        self.assertEqual(verdict_of(self.out, self.p_premin)[0], "pre-minimization-artifact")
        self.assertEqual(verdict_of(self.out, self.p_norepro)[0], "no-repro")
        self.assertEqual(verdict_of(self.out, self.p_flaky)[0], "flaky")
        self.assertIn("summary: new 1 | known-record 0 | known-waived 1 | pre-minimization-artifact 1 | "
                      "flaky 1 | no-repro 1 | unmapped 0", self.out)

    def test_no_bytes_and_no_writes(self):
        self.assertNotIn("qqq", self.out)
        self.assertNotIn("go test fuzz v1", self.out)
        self.assertEqual(self.fx.repo.records(), {})
        self.assertFalse(os.path.exists(os.path.join(self.fx.repo.reg, "index")))

    def test_known_record(self):
        sig = verdict_of(self.out, self.p_new)[1]
        fx = Wave1Fixture()
        try:
            p = fx.crasher("20261104T100000Z", 7)
            fx.repo.add_record({"id": "KFZ-2026-900", "title": "synthetic", "module": "synthw1/lib",
                                "scope": "upstream", "class": "panic", "severity": "unrated",
                                "disposition": "active", "dates": {"found": "2026-11-04"},
                                "signature": sig})
            rc, out = fx.fz("intake", "--wave1", "--private-root", fx.private)
            self.assertEqual(rc, 0, out)
            self.assertEqual(verdict_of(out, p)[0], "known-record")
            self.assertIn("KFZ-2026-900", out)
        finally:
            fx.repo.cleanup()


class IntakeWave1Pins(unittest.TestCase):
    def test_pin_mismatch_aborts(self):
        fx = Wave1Fixture(pins_ok=False)
        try:
            fx.crasher("20261104T100000Z", 7)
            rc, out = fx.fz("intake", "--wave1", "--private-root", fx.private)
            self.assertEqual(rc, 2, out)
            self.assertIn("REFUSED", out)
            self.assertNotIn("summary:", out)
        finally:
            fx.repo.cleanup()

    def test_apply_rejected(self):
        fx = Wave1Fixture()
        try:
            rc, out = fx.fz("intake", "--wave1", "--apply")
            self.assertNotEqual(rc, 0)
            self.assertIn("report only", out)
        finally:
            fx.repo.cleanup()


def ts_ago(hours):
    t = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=hours)
    return t.strftime("%Y%m%dT%H%M%SZ")


class Shapes(unittest.TestCase):
    def run_shapes(self, lengths, old=()):
        fx = Wave1Fixture()
        try:
            for i, n in enumerate(lengths):
                fx.crasher(ts_ago(1 + i), n)
            for i, n in enumerate(old):
                fx.crasher(ts_ago(48 + i), n)
            return fx.fz("shapes", "--since", "24h", "--private-root", fx.private)
        finally:
            fx.repo.cleanup()

    def test_three_new_of_one_class_is_park_candidate(self):
        rc, out = self.run_shapes([7, 8, 9, 5])
        self.assertEqual(rc, 0, out)
        self.assertRegex(out, r"synth\s+FuzzSynth\s+new signatures 3 \(panic-index-slice-out-of-range 3\) \| known-waived 1")
        self.assertIn("PARK-CANDIDATE synth FuzzSynth: 3 new signatures of class panic-index-slice-out-of-range", out)
        self.assertNotIn("qqq", out)

    def test_two_new_is_not(self):
        rc, out = self.run_shapes([7, 8], old=[9])
        self.assertEqual(rc, 0, out)
        self.assertIn("new signatures 2", out)
        self.assertNotIn("PARK-CANDIDATE", out)
        self.assertIn("summary: 2 crasher dirs in the window", out)

    def test_bad_since(self):
        fx = Wave1Fixture()
        try:
            rc, out = fx.fz("shapes", "--since", "yesterday", "--private-root", fx.private)
            self.assertEqual(rc, 2, out)
        finally:
            fx.repo.cleanup()


class WaiverChecklist(unittest.TestCase):
    def setUp(self):
        self.fx = Wave1Fixture()
        h = os.path.join(self.fx.repo.root, "harnesses", "upstream-wave1", "synth")
        write(os.path.join(h, "known_test.go"), GATES.replace("package synthgate", "package synthw1"))
        write(os.path.join(self.fx.repo.root, "crashers", "upstream-wave1", LIBDIR, "FuzzSynth",
                           "20261104T100000Z", "0123456789abcdef"), corpus(7))

    def tearDown(self):
        self.fx.repo.cleanup()

    def test_names_all_five_artifacts(self):
        rc, out = self.fx.fz("waiver-checklist", "synth", "FuzzSynth", "0123456789ab")
        self.assertEqual(rc, 0, out)
        for step in ("1. Narrow predicate in the harness", "2. Narrowness test",
                     "3. Canary reading the saved input", "4. Registry record and notes",
                     "5. Progression test"):
            self.assertIn(step, out)
        self.assertIn("harnesses/upstream-wave1/synth/synth_fuzz_test.go", out)
        self.assertIn("harnesses/upstream-wave1/synth/known_test.go", out)
        self.assertIn("crashers/upstream-wave1/%s/FuzzSynth/<UTC ts>/" % LIBDIR, out)
        self.assertIn("crashers/upstream-wave1/%s/progress/progress_test.go (new file)" % LIBDIR, out)
        self.assertIn("TestKnownFinding<Lib><N>Canary", out)
        self.assertIn("Test<ShapeName>Narrow", out)
        self.assertIn("existing canaries here: TestKnownFindingSynth1Canary, TestSynthInlineCanary", out)
        self.assertIn("python3 fz.py new --module", out)
        self.assertIn("signature='\"0123456789ab\"'", out)
        self.assertIn("progression=", out)
        # no bytes: neither the saved input's content nor its corpus header
        self.assertNotIn("qqq", out)
        self.assertNotIn("go test fuzz v1", out)
        self.assertNotRegex(out, r"\\x[0-9a-f]{2}")
        self.assertEqual(self.fx.repo.records(), {})

    def test_known_record_uses_set(self):
        self.fx.repo.add_record({"id": "KFZ-2026-901", "title": "synthetic", "module": "synthw1/lib",
                                 "scope": "upstream", "class": "panic", "severity": "unrated",
                                 "disposition": "active", "dates": {"found": "2026-11-04"},
                                 "signature": "0123456789ab"})
        rc, out = self.fx.fz("waiver-checklist", "synth", "FuzzSynth", "0123456789ab")
        self.assertEqual(rc, 0, out)
        self.assertIn("(record KFZ-2026-901)", out)
        self.assertIn("python3 fz.py set KFZ-2026-901", out)
        self.assertNotIn("fz.py new", out)

    def test_rejects_bad_input(self):
        rc, out = self.fx.fz("waiver-checklist", "synth", "FuzzSynth", "NOTHEX")
        self.assertEqual(rc, 2, out)
        rc, out = self.fx.fz("waiver-checklist", "synth", "FuzzNope", "0123456789ab")
        self.assertEqual(rc, 2, out)



TWO_GO_MOD = "module synthtwo\n\ngo 1.21\n"
TWO_GATES = """package synthtwo

import (
	"os"
	"path/filepath"
	"testing"
)

func loadAlpha(t *testing.T) string {
	t.Helper()
	dir := os.Getenv("WAVE1_KNOWN_FINDINGS_DIR")
	if dir == "" {
		dir = filepath.Join("..", "..", "..", "crashers", "upstream-wave1", "lib-a-v1")
	}
	b, err := os.ReadFile(filepath.Join(dir, "saved.txt"))
	if err != nil {
		t.Skip("saved input not present")
	}
	return string(b)
}

func loadBeta(t *testing.T) string {
	t.Helper()
	dir := os.Getenv("WAVE1_KNOWN_FINDINGS_DIR")
	if dir == "" {
		dir = filepath.Join("..", "..", "..", "crashers", "upstream-wave1", "lib-b-v2")
	}
	b, err := os.ReadFile(filepath.Join(dir, "saved.txt"))
	if err != nil {
		t.Skip("saved input not present")
	}
	return string(b)
}

// Each canary must be handed ITS lib's dir: the wrong one reads the other file's content.
func TestKnownFindingAlphaCanary(t *testing.T) {
	if loadAlpha(t) != "alpha\\n" {
		t.Fatal("alpha canary read the wrong dir")
	}
}

func TestKnownFindingBetaCanary(t *testing.T) {
	if loadBeta(t) != "beta\\n" {
		t.Fatal("beta canary read the wrong dir")
	}
}

func TestTwoInlineNarrow(t *testing.T) {}
"""
TWO_GAMMA = """package synthtwo

import (
	"os"
	"testing"
)

// Reads the variable with no helper that names a lib dir: cannot be resolved.
func TestKnownFindingGammaCanary(t *testing.T) {
	if os.Getenv("WAVE1_KNOWN_FINDINGS_DIR") == "" {
		t.Skip("none")
	}
}
"""


class TwoLibCanaries(unittest.TestCase):
    """One package holding two libraries (like groupd: terminfo and gotenv)."""

    def setUp(self):
        self.repo = TempRepo()
        h = os.path.join(self.repo.root, "harnesses", "upstream-wave1", "synthtwo")
        write(os.path.join(h, "go.mod"), TWO_GO_MOD)
        write(os.path.join(h, "gates_test.go"), TWO_GATES)
        self.h = h
        base = os.path.join(self.repo.root, "crashers", "upstream-wave1")
        write(os.path.join(base, "lib-a-v1", "saved.txt"), "alpha\n")
        write(os.path.join(base, "lib-b-v2", "saved.txt"), "beta\n")

    def tearDown(self):
        self.repo.cleanup()

    def test_tests_resolve_to_their_own_lib(self):
        tl = fz_wave1.test_libs(self.h)
        self.assertEqual(tl["TestKnownFindingAlphaCanary"], {"lib-a-v1"})
        self.assertEqual(tl["TestKnownFindingBetaCanary"], {"lib-b-v2"})
        self.assertEqual(tl["TestTwoInlineNarrow"], set())

    def test_each_canary_gets_its_own_dir_and_is_green(self):
        rc, out = self.repo.fz("canaries")
        self.assertEqual(rc, 0, out)
        self.assertRegex(out, r"TestKnownFindingAlphaCanary\s+input\s+PASS")
        self.assertRegex(out, r"TestKnownFindingBetaCanary\s+input\s+PASS")
        self.assertNotIn("more than one known-findings dir", out)

    def test_one_missing_lib_skips_only_its_canary(self):
        import shutil
        shutil.rmtree(os.path.join(self.repo.root, "crashers", "upstream-wave1", "lib-b-v2"))
        rc, out = self.repo.fz("canaries")
        self.assertEqual(rc, 1, out)
        self.assertRegex(out, r"TestKnownFindingAlphaCanary\s+input\s+PASS")
        self.assertRegex(out, r"TestKnownFindingBetaCanary\s+input\s+SKIP")
        self.assertIn("missing input: upstream-wave1/synthtwo", out)

    def test_unresolvable_canary_is_a_fail(self):
        write(os.path.join(self.h, "gamma_test.go"), TWO_GAMMA)
        rc, out = self.repo.fz("canaries")
        self.assertEqual(rc, 1, out)
        self.assertRegex(out, r"TestKnownFindingGammaCanary\s+input\s+FAIL \(cannot tell")


class IntakeWave1MultiInput(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fx = Wave1Fixture()
        fx = cls.fx
        ts = "20261104T120000Z"
        cls.d = fx.crasher(ts, 7, hexname="0123456789abcdef")
        fx.crasher(ts, 8, hexname="fedcba9876543210")          # second input, same dir
        write(os.path.join(cls.d, "notes.txt"), "not a corpus file\n")
        cls.rc, cls.out = fx.fz("intake", "--wave1", "--private-root", fx.private)

    @classmethod
    def tearDownClass(cls):
        cls.fx.repo.cleanup()

    def test_every_corpus_file_is_replayed(self):
        self.assertEqual(self.rc, 0, self.out)
        for name in ("0123456789abcdef", "fedcba9876543210"):
            v = verdict_of(self.out, os.path.join(self.d, name))
            self.assertIsNotNone(v, self.out)
            self.assertEqual(v[0], "new", self.out)
        self.assertIn("new 2", self.out)

    def test_non_corpus_files_are_ignored(self):
        self.assertNotIn("notes.txt", self.out)

if __name__ == "__main__":
    unittest.main()
