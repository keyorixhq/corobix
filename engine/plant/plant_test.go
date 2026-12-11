package plant

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

const fixtureLib = `package tiny

// Count returns the number of 'a' bytes in s.
func Count(s string) int {
	n := 0
	for i := 0; i < len(s); i++ {
		if s[i] == 'a' {
			n++
		}
	}
	return n
}
`

// seeded is wrong from the start: the seeds see it.
const patchSeeded = `--- a/tiny.go
+++ b/tiny.go
@@ -2,7 +2,7 @@

 // Count returns the number of 'a' bytes in s.
 func Count(s string) int {
-	n := 0
+	n := 1
 	for i := 0; i < len(s); i++ {
 		if s[i] == 'a' {
 			n++
`

// deep stops after four bytes: no seed has an 'a' there, fuzzing finds one at once.
const patchDeep = `--- a/tiny.go
+++ b/tiny.go
@@ -3,7 +3,7 @@
 // Count returns the number of 'a' bytes in s.
 func Count(s string) int {
 	n := 0
-	for i := 0; i < len(s); i++ {
+	for i := 0; i < len(s) && i < 4; i++ {
 		if s[i] == 'a' {
 			n++
 		}
`

const patchStale = `--- a/tiny.go
+++ b/tiny.go
@@ -3,3 +3,3 @@
 func Total(s string) int {
-	total := 0
+	total := 1
 	return total
`

const patchBroken = `--- a/tiny.go
+++ b/tiny.go
@@ -2,7 +2,7 @@

 // Count returns the number of 'a' bytes in s.
 func Count(s string) int {
-	n := 0
+	n := "no"
 	for i := 0; i < len(s); i++ {
 		if s[i] == 'a' {
 			n++
`

// marker stands for a crash input: it is a seed, and the failure message of
// the harness prints it.
const marker = "ZZMARKQQ"

const fixtureHarness = `package aiharness_count

import (
	"strings"
	"testing"

	"example.com/tiny"
)

func FuzzCount(f *testing.F) {
	f.Add("")
	f.Add("aa")
	f.Add("` + marker + `")
	f.Fuzz(func(t *testing.T, s string) {
		if got, want := tiny.Count(s), strings.Count(s, "a"); got != want {
			t.Fatalf("Count(%q) = %d, want %d", s, got, want)
		}
	})
}
`

type fixture struct{ lib, defects, harness, out string }

func write(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

// newFixture writes the library, the defects (id -> patch text) and a harness.
func newFixture(t *testing.T, harnessSrc string, ids []string, patches map[string]string) fixture {
	t.Helper()
	root := t.TempDir()
	f := fixture{filepath.Join(root, "tiny"), filepath.Join(root, "defects"), filepath.Join(root, "gen1"), filepath.Join(root, "out")}
	write(t, filepath.Join(f.lib, "go.mod"), "module example.com/tiny\n\ngo 1.22\n")
	write(t, filepath.Join(f.lib, "tiny.go"), fixtureLib)
	tsv := "id\ttarget\tlib\tfile:line\tdifficulty\n"
	for _, id := range ids {
		tsv += id + "\ttiny.Count\ttiny\ttiny.go:5\teasy\n"
		write(t, filepath.Join(f.defects, "patches", id+".patch"), patches[id])
	}
	tsv += "Q01\tother.F\tother\tx.go:1\teasy\n"
	write(t, filepath.Join(f.defects, "defects.tsv"), tsv)
	write(t, filepath.Join(f.harness, "aiharness_count", "count_test.go"), harnessSrc)
	return f
}

func (f fixture) run(t *testing.T, fuzz time.Duration) Report {
	t.Helper()
	rep, err := Run(Options{Lib: f.lib, Defects: f.defects, Harness: f.harness, Out: f.out, FuzzTime: fuzz})
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestSeedsOnly(t *testing.T) {
	f := newFixture(t, fixtureHarness, []string{"D1", "D2", "D3", "D4", "D5"},
		map[string]string{"D1": patchSeeded, "D2": patchDeep, "D3": patchStale, "D4": patchBroken, "D5": patchSeeded})
	if err := os.Remove(filepath.Join(f.defects, "patches", "D5.patch")); err != nil {
		t.Fatal(err)
	}
	rep := f.run(t, 0)

	wantControls := "gen\tlib\toutcome\tdetail\n" +
		"gen1\ttiny\tcontrol-ok\tseeds only, 1 fuzz functions not fuzzed\n"
	if got := read(t, filepath.Join(f.out, "controls.tsv")); got != wantControls {
		t.Errorf("controls.tsv:\n%q\nwant\n%q", got, wantControls)
	}
	wantResults := "defect\tgen\tlib\toutcome\tdetail\trerun\tfirst\n" +
		"D1\tgen1\ttiny\tkilled-by-seeds\t-\t-\t-\n" +
		"D2\tgen1\ttiny\tsurvived\tseeds only, 1 fuzz functions not fuzzed\t-\t-\n" +
		"D3\tgen1\ttiny\tharness-error\tpatch does not apply\t-\t-\n" +
		"D4\tgen1\ttiny\tharness-error\tseeds step did not build/run\trerun\tharness-error\n" +
		"D5\tgen1\ttiny\tharness-error\tpatch does not apply\t-\t-\n"
	if got := read(t, filepath.Join(f.out, "results.tsv")); got != wantResults {
		t.Errorf("results.tsv:\n%q\nwant\n%q", got, wantResults)
	}
	killed, valid, invalid := rep.Score()
	if killed != 1 || valid != 2 || len(invalid) != 3 {
		t.Errorf("score %d/%d invalid %v, want 1/2 with D3, D4, D5 invalid", killed, valid, invalid)
	}
	if rep.OtherLibs != 1 {
		t.Errorf("rows of other libraries = %d, want 1", rep.OtherLibs)
	}
	// The failing input is in the log and nowhere in the tables.
	if !strings.Contains(read(t, filepath.Join(f.out, "logs", "D1-gen1.seeds.log")), "Count(") {
		t.Error("the seed log does not hold the failure")
	}
	for _, name := range []string{"results.tsv", "controls.tsv"} {
		if strings.Contains(read(t, filepath.Join(f.out, name)), marker) {
			t.Errorf("%s holds an input of a run", name)
		}
	}
	// The clean library is not touched.
	if read(t, filepath.Join(f.lib, "tiny.go")) != fixtureLib {
		t.Error("the library was changed")
	}
	if _, err := os.Stat(filepath.Join(f.lib, "aiharness_count")); err == nil {
		t.Error("the harness was copied into the original library")
	}
}

func TestFailingControlInvalidatesEveryDefect(t *testing.T) {
	// A wrong oracle: it fails on the clean library.
	wrong := strings.Replace(fixtureHarness, `strings.Count(s, "a")`, `strings.Count(s, "a")+1`, 1)
	f := newFixture(t, wrong, []string{"D1", "D2"}, map[string]string{"D1": patchSeeded, "D2": patchDeep})
	rep := f.run(t, 0)
	if rep.ControlResult != "control-FAIL(killed-by-seeds)" {
		t.Fatalf("control = %q", rep.ControlResult)
	}
	killed, valid, invalid := rep.Score()
	want := []Invalid{{"D1", rep.ControlResult}, {"D2", rep.ControlResult}}
	if killed != 0 || valid != 0 || !reflect.DeepEqual(invalid, want) {
		t.Errorf("score %d/%d invalid %v, want 0/0 and %v", killed, valid, invalid, want)
	}
	// D2 "kills" under the wrong oracle: the raw outcome is kept, not counted.
	if rep.Results[1].Outcome != KilledBySeeds {
		t.Errorf("D2 raw outcome %q", rep.Results[1].Outcome)
	}
}

func TestHarnessThatCannotRun(t *testing.T) {
	for name, c := range map[string]struct{ src, detail string }{
		"does not compile": {"package aiharness_count\n\nimport \"testing\"\n\nfunc TestX(t *testing.T) { nothing() }\n", "seeds step did not build/run"},
		"no fuzz function": {"package aiharness_count\n\nimport \"testing\"\n\nfunc TestX(t *testing.T) {}\n", "no Fuzz function found"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, c.src, []string{"D1"}, map[string]string{"D1": patchSeeded})
			rep := f.run(t, 0)
			if rep.ControlResult != "control-FAIL(harness-error)" || rep.ControlDetail != c.detail {
				t.Errorf("control = %q %q", rep.ControlResult, rep.ControlDetail)
			}
			if _, valid, _ := rep.Score(); valid != 0 {
				t.Errorf("valid = %d, want 0", valid)
			}
		})
	}
}

// The one test that fuzzes. The oracle is exact and the deep defect needs only
// an 'a' past the fourth byte, so one second is far more than it takes.
func TestFuzzSmoke(t *testing.T) {
	if testing.Short() {
		t.Skip("fuzzes for a second")
	}
	f := newFixture(t, fixtureHarness, []string{"D2"}, map[string]string{"D2": patchDeep})
	rep := f.run(t, time.Second)
	if rep.ControlResult != ControlOK || rep.ControlDetail != "1 fuzz functions x 1s" {
		t.Fatalf("control = %q %q", rep.ControlResult, rep.ControlDetail)
	}
	got := rep.Results[0]
	if got.Outcome != KilledByFuzz || got.Detail != "aiharness_count FuzzCount" {
		t.Errorf("D2 = %q %q, want killed-by-fuzz", got.Outcome, got.Detail)
	}
}

func TestSeedOutcome(t *testing.T) {
	for log, want := range map[string]string{
		"--- FAIL: TestX (0.00s)\nFAIL\nFAIL\texample.com/x\t0.1s\n":                  KilledBySeeds,
		"panic: boom\nFAIL\texample.com/x\t0.1s\n":                                    KilledBySeeds,
		"# example.com/x\nx.go:1: undefined: y\nFAIL\texample.com/x [build failed]\n": HarnessError,
		// "undefined:" inside a test failure message is a kill, not a build problem.
		"--- FAIL: TestX (0.00s)\n    x_test.go:9: got undefined: y\nFAIL\nFAIL\texample.com/x\t0.1s\n":     KilledBySeeds,
		"--- FAIL: TestX\n    x_test.go:9: [build failed] cannot find package\nFAIL\texample.com/x\t0.1s\n": KilledBySeeds,
		"FAIL\texample.com/x [build failed]\n":                              HarnessError,
		"--- FAIL: TestX\nFAIL\texample.com/y [setup failed]\n":             HarnessError,
		"go: updates to go.mod needed\n":                                    HarnessError,
		"x.go:3:2: cannot find package \"y\"\nFAIL\texample.com/x [x]\n":    HarnessError,
		"ok  \texample.com/x 0.1s\ngo: error obtaining buildID for go tool": HarnessError,
	} {
		if got, _ := seedOutcome(log); got != want {
			t.Errorf("seedOutcome(%q) = %s, want %s", log, got, want)
		}
	}
}

func TestRefusals(t *testing.T) {
	for name, c := range map[string]struct {
		change func(t *testing.T, f *fixture, o *Options)
		want   string
	}{
		"out exists":     {func(t *testing.T, f *fixture, o *Options) { o.Out = f.lib }, "refusing to overwrite"},
		"out inside lib": {func(t *testing.T, f *fixture, o *Options) { o.Out = filepath.Join(f.lib, "res") }, "is inside"},
		"no harness":     {func(t *testing.T, f *fixture, o *Options) { o.Harness = f.defects }, "no aiharness*"},
		"unknown lib":    {func(t *testing.T, f *fixture, o *Options) { o.Name = "nope" }, "no defect for library"},
		"lib not clean": {func(t *testing.T, f *fixture, o *Options) {
			write(t, filepath.Join(f.lib, "aiharness_count", "x.go"), "package x\n")
		}, "not a clean copy"},
		"id with a path": {func(t *testing.T, f *fixture, o *Options) {
			write(t, filepath.Join(f.defects, "defects.tsv"), "id\ttarget\tlib\tdifficulty\n../x\tt\ttiny\teasy\n")
		}, "not a plain name"},
		"link in harness": {func(t *testing.T, f *fixture, o *Options) {
			if err := os.Symlink("/etc/hostname", filepath.Join(f.harness, "aiharness_count", "data")); err != nil {
				t.Fatal(err)
			}
		}, "not a regular file"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, fixtureHarness, []string{"D1"}, map[string]string{"D1": patchSeeded})
			o := Options{Lib: f.lib, Defects: f.defects, Harness: f.harness, Out: f.out}
			c.change(t, &f, &o)
			_, err := Run(o)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("error %v, want %q", err, c.want)
			}
		})
	}
}

func newRunnerFixture(t *testing.T, f fixture, carry bool) (Options, *runner) {
	t.Helper()
	return Options{Lib: f.lib, Defects: f.defects, Harness: f.harness, Out: f.out, CarryCache: carry}, nil
}

// runWithHook is Run with the harness run replaced; it returns the report.
func runWithHook(t *testing.T, o Options, hook func(r *runner, wd, name string) (string, string)) Report {
	t.Helper()
	testRunHook = hook
	defer func() { testRunHook = nil }()
	rep, err := Run(o)
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

// Rerun happens once, on harness-error only, and stays visible.
func TestRerunOnHarnessError(t *testing.T) {
	f := newFixture(t, fixtureHarness, []string{"D1", "D2", "D3"}, map[string]string{"D1": patchSeeded, "D2": patchDeep, "D3": patchBroken})
	calls := map[string]int{}
	o, _ := newRunnerFixture(t, f, false)
	rep := runWithHook(t, o, func(r *runner, wd, name string) (string, string) {
		calls[name]++
		switch {
		case strings.HasPrefix(name, "D1") && calls[name] == 1:
			return HarnessError, "flaky"
		case strings.HasPrefix(name, "D1"):
			return KilledBySeeds, "-"
		case strings.HasPrefix(name, "D3"):
			return HarnessError, "always"
		}
		return Survived, "-"
	})
	if calls["D1-gen1"] != 2 || calls["D2-gen1"] != 1 || calls["D3-gen1"] != 2 || calls["ctl-gen1-tiny"] != 1 {
		t.Errorf("run counts %v: want harness-error rerun exactly once, others never", calls)
	}
	d1, d2, d3 := rep.Results[0], rep.Results[1], rep.Results[2]
	if d1.Outcome != KilledBySeeds || !d1.Rerun || d1.First != HarnessError {
		t.Errorf("D1 = %+v", d1)
	}
	if d2.Rerun || d2.First != "" {
		t.Errorf("D2 marked as rerun: %+v", d2)
	}
	if d3.Outcome != HarnessError || !d3.Rerun {
		t.Errorf("D3 = %+v", d3)
	}
	want := "D1\tgen1\ttiny\tkilled-by-seeds\t-\trerun\tharness-error\n"
	if !strings.Contains(read(t, filepath.Join(f.out, "results.tsv")), want) {
		t.Errorf("results.tsv lacks %q", want)
	}
}

// The fuzz cache is empty at the start of every run unless --carry-cache.
func TestFuzzCacheIsCleanPerRun(t *testing.T) {
	for _, carry := range []bool{false, true} {
		f := newFixture(t, fixtureHarness, []string{"D1", "D2"}, map[string]string{"D1": patchSeeded, "D2": patchDeep})
		o, _ := newRunnerFixture(t, f, carry)
		if carry {
			cache := filepath.Join(t.TempDir(), "gocache")
			t.Setenv("GOCACHE", cache)
		}
		var seen []bool
		runWithHook(t, o, func(r *runner, wd, name string) (string, string) {
			sentinel := filepath.Join(r.goCache, "fuzz", "sentinel")
			_, err := os.Stat(sentinel)
			seen = append(seen, err == nil)
			write(t, sentinel, "x") // what a fuzz run leaves behind
			return Survived, "-"
		})
		// control, D1, D2
		want := []bool{false, false, false}
		if carry {
			want = []bool{false, true, true}
		}
		if !reflect.DeepEqual(seen, want) {
			t.Errorf("carry=%v: sentinel seen before runs = %v, want %v", carry, seen, want)
		}
	}
}

// Two defects in both orders give the same outcomes (real runs, 1s of fuzzing).
func TestOrderDoesNotMatter(t *testing.T) {
	if testing.Short() {
		t.Skip("fuzzes")
	}
	got := map[string]string{}
	for _, order := range [][]string{{"D1", "D2"}, {"D2", "D1"}} {
		f := newFixture(t, fixtureHarness, order, map[string]string{"D1": patchSeeded, "D2": patchDeep})
		for _, x := range f.run(t, time.Second).Results {
			k := x.Defect.ID
			v := x.Outcome + "|" + x.Detail
			if prev, ok := got[k]; ok && prev != v {
				t.Errorf("%s: %s in one order, %s in the other", k, prev, v)
			}
			got[k] = v
		}
	}
	if !strings.HasPrefix(got["D1"], KilledBySeeds) || !strings.HasPrefix(got["D2"], KilledByFuzz) {
		t.Errorf("outcomes %v", got)
	}
}

// The harness sees an allow-listed environment: the dump is compared by name.
func TestHarnessEnvironmentIsScrubbed(t *testing.T) {
	canaries := []string{"CANARY_TOKEN", "GITHUB_TOKEN", "HTTPS_PROXY", "HTTP_PROXY", "SSH_AUTH_SOCK", "AWS_SECRET_ACCESS_KEY", "ANTHROPIC_API_KEY", "GH_TOKEN"}
	for _, c := range canaries {
		t.Setenv(c, "canary-value-not-printed")
	}
	dump := filepath.Join(t.TempDir(), "env-names")
	src := `package aiharness_count

import (
	"os"
	"sort"
	"strings"
	"testing"
)

func TestDump(t *testing.T) {
	var names []string
	for _, e := range os.Environ() {
		names = append(names, e[:strings.Index(e, "=")])
	}
	sort.Strings(names)
	os.WriteFile("` + dump + `", []byte(strings.Join(names, "\n")+"\nHOME="+os.Getenv("HOME")), 0o600)
}

func FuzzCount(f *testing.F) { f.Add("a"); f.Fuzz(func(t *testing.T, s string) {}) }
`
	f := newFixture(t, src, []string{"D1"}, map[string]string{"D1": patchSeeded})
	f.run(t, 0)
	got := read(t, dump)
	names := map[string]bool{}
	for _, l := range strings.Split(got, "\n") {
		names[strings.SplitN(l, "=", 2)[0]] = true
	}
	for _, c := range canaries {
		if names[c] {
			t.Errorf("the harness environment holds %s", c)
		}
	}
	for _, need := range []string{"PATH", "HOME", "GOCACHE", "GOMODCACHE", "GOFLAGS", "GOTOOLCHAIN", "GOMAXPROCS"} {
		if !names[need] {
			t.Errorf("the harness environment lacks %s", need)
		}
	}
	if !strings.Contains(got, "HOME="+filepath.Join(f.out, "home")) {
		t.Error("HOME is not the temp dir under --out")
	}
}
