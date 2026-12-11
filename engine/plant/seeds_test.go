package plant

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestClassifyRun(t *testing.T) {
	pass := "=== RUN   TestX\n--- PASS: TestX (0.00s)\nPASS\n"
	for name, c := range map[string]struct {
		ok   bool
		log  string
		want string
	}{
		"pass":                        {true, pass, classPass},
		"fail":                        {false, "--- FAIL: TestX (0.00s)\nFAIL\n", classFail},
		"build failed beats the exit": {false, "FAIL\texample.com/x [build failed]\n", classError},
		"setup failed on green":       {true, pass + "x [setup failed]\n", classError},
		"no tests to run":             {true, "testing: warning: no tests to run\nPASS\n", classError},
		"no test files":               {true, "?   \texample.com/x\t[no test files]\n", classError},
		"top-level skip only":         {true, "--- SKIP: TestX (0.00s)\nPASS\n", classSkip},
		"skip with a pass is a pass":  {true, "--- SKIP: TestA (0.00s)\n--- PASS: TestB (0.00s)\n", classPass},
		"indented subtest pass":       {true, "--- SKIP: TestA\n    --- PASS: TestA/x (0.00s)\n", classPass},
		"green without any PASS":      {true, "ok  \texample.com/x\t0.1s\n", classError},
	} {
		if got := classifyRun(c.ok, c.log); got != c.want {
			t.Errorf("%s: %s, want %s", name, got, c.want)
		}
	}
}

// Seeds mode runs the tests and the seeds only. The deep defect needs fuzzing:
// in seeds mode it survives even with a fuzz time set (red: in fuzz mode the
// same run is killed-by-fuzz, see TestFuzzSmoke).
func TestSeedsMode(t *testing.T) {
	f := newFixture(t, fixtureHarness, []string{"D1", "D2", "D3", "D4"},
		map[string]string{"D1": patchSeeded, "D2": patchDeep, "D3": patchStale, "D4": patchBroken})
	t0 := time.Now()
	rep, err := Run(Options{Lib: f.lib, Defects: f.defects, Harness: f.harness, Out: f.out, Mode: ModeSeeds, FuzzTime: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if time.Since(t0) > 3*time.Minute {
		t.Error("seeds mode took long: it fuzzed")
	}
	if rep.ControlResult != ControlOK || rep.ControlDetail != "seeds only" || !rep.Seeds {
		t.Errorf("control %q %q seeds=%v", rep.ControlResult, rep.ControlDetail, rep.Seeds)
	}
	want := "defect\tgen\tlib\toutcome\tdetail\trerun\tfirst\n" +
		"D1\tgen1\ttiny\tkilled-by-seeds\t-\t-\t-\n" +
		"D2\tgen1\ttiny\tsurvived\tseeds only, planted run passed\t-\t-\n" +
		"D3\tgen1\ttiny\tharness-error\tpatch does not apply\t-\t-\n" +
		"D4\tgen1\ttiny\tharness-error\tseeds step did not build/run\t-\t-\n"
	if got := read(t, filepath.Join(f.out, "results.tsv")); got != want {
		t.Errorf("results.tsv:\n%q\nwant\n%q", got, want)
	}
}

// A harness with no Fuzz function is fine for seeds mode (fuzz mode calls it
// a harness-error, see TestHarnessThatCannotRun).
func TestSeedsModeNeedsNoFuzzFunction(t *testing.T) {
	src := strings.Replace(fixtureHarness, "func FuzzCount(f *testing.F) {\n\tf.Add(\"\")\n\tf.Add(\"aa\")\n\tf.Add(\""+marker+"\")\n\tf.Fuzz(func(t *testing.T, s string) {",
		"func TestCount(t *testing.T) {\n\tfor _, s := range []string{\"\", \"aa\", \""+marker+"\"} {\n\t\tfunc() {", 1)
	src = strings.Replace(src, "\t})\n}\n", "\t\t}()\n\t}\n}\n", 1)
	if strings.Contains(src, "Fuzz") {
		t.Fatal("the fixture still has a Fuzz function")
	}
	f := newFixture(t, src, []string{"D1"}, map[string]string{"D1": patchSeeded})
	rep, err := Run(Options{Lib: f.lib, Defects: f.defects, Harness: f.harness, Out: f.out, Mode: ModeSeeds})
	if err != nil {
		t.Fatal(err)
	}
	if rep.ControlResult != ControlOK || rep.Results[0].Outcome != KilledBySeeds {
		t.Errorf("control %q, D1 %q", rep.ControlResult, rep.Results[0].Outcome)
	}
}

func TestUnknownMode(t *testing.T) {
	f := newFixture(t, fixtureHarness, []string{"D1"}, map[string]string{"D1": patchSeeded})
	if _, err := Run(Options{Lib: f.lib, Defects: f.defects, Harness: f.harness, Out: f.out, Mode: "both"}); err == nil {
		t.Error("an unknown mode was accepted")
	}
}
