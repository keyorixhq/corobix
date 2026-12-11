package health

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/keyorixhq/corobix/engine/target"
)

// reachModule writes a tiny module: Grade with a callee in another file, and a harness
// in its own package whose body is harness. Nothing here fuzzes.
func reachModule(t *testing.T, harness string) (root, file string) {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"go.mod": "module example.com/rc\n\ngo 1.26.0\n",
		"lib/a.go": `package lib

func Grade(n int) int {
	if n > 100 {
		if n > 1000 {
			return 3
		}
		return 2
	}
	switch {
	case n < -5:
		return -1
	}
	return clamp(n)
}
`,
		"lib/b.go": `package lib

func clamp(n int) int {
	if n < 0 { if n < -3 { return -3 } }
	return n
}
`,
		"h/h_test.go": "package h\n\nimport (\n\t\"testing\"\n\n\t\"example.com/rc/lib\"\n)\n\n" + harness,
	} {
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root, filepath.Join(root, "lib", "a.go")
}

func reachTarget() target.Target {
	return target.Target{ID: "lib.Grade", Name: "Grade", FuzzFunc: "FuzzGrade", HarnessDir: "h", Status: "validated"}
}

// allSurvived is the report of a run in which no changed copy of Grade or clamp was caught.
func allSurvived(t *testing.T, file string) Report {
	t.Helper()
	src, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	own, err := Mutants(file, src, "Grade", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	cal, err := CalleeMutants(file, src, "Grade", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	var r Report
	for _, m := range append(own, cal...) {
		r.Results = append(r.Results, Outcome{Mutant: m, Verdict: Survived})
	}
	return r
}

const seeded = `func FuzzGrade(f *testing.F) {
	f.Add(101)
	f.Fuzz(func(t *testing.T, n int) { lib.Grade(n) })
}
`

func TestReachFromSeeds(t *testing.T) {
	root, file := reachModule(t, seeded)
	c := measureReach(root, reachTarget(), file, t.TempDir())
	if c.err != nil {
		t.Fatal(c.err)
	}
	r := allSurvived(t, file)
	r.Results = append(r.Results, Outcome{Mutant: r.Results[0].Mutant, Verdict: Killed})
	labelReach(&r, c, file)
	// 101 takes the outer if, not the inner one, and never gets to the switch or clamp.
	want := map[int]string{4: Reached, 5: Reached, 11: ReachUnknown}
	for _, o := range r.Results {
		if o.Verdict != Survived {
			if o.Reach != "" {
				t.Errorf("a caught copy has reach %q", o.Reach)
			}
			continue
		}
		w := want[o.Line]
		if o.Callee != "" {
			w = NotReached
		}
		if o.Reach != w {
			t.Errorf("%s: reach %q, want %q", o.Name(), o.Reach, w)
		}
	}
	if r.SurvivedReached != 4 || r.SurvivedNotReached != 4 || r.SurvivedReachUnknown != 1 || r.ReachError != "" {
		t.Errorf("counts reached=%d not=%d unknown=%d err=%q", r.SurvivedReached, r.SurvivedNotReached, r.SurvivedReachUnknown, r.ReachError)
	}
}

// A seed under testdata/fuzz counts too, and the column separates what ran from what
// did not on one line.
func TestReachCorpusAndColumns(t *testing.T) {
	root, file := reachModule(t, seeded)
	dir := filepath.Join(root, "h", "testdata", "fuzz", "FuzzGrade")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "plain"), []byte("go test fuzz v1\nint(7)\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	c := measureReach(root, reachTarget(), file, t.TempDir())
	if c.err != nil {
		t.Fatal(c.err)
	}
	r := allSurvived(t, file)
	labelReach(&r, c, file)
	var outer, inner int
	for _, o := range r.Results {
		if o.Callee == "" {
			continue
		}
		// Line 4 of b.go: `if n < 0 { if n < -3 { ... } }`, entered with 7.
		switch o.col < 10 {
		case true:
			outer++
			if o.Reach != Reached {
				t.Errorf("outer %s: %q", o.Name(), o.Reach)
			}
		default:
			inner++
			if o.Reach != NotReached {
				t.Errorf("inner %s: %q", o.Name(), o.Reach)
			}
		}
	}
	if outer != 2 || inner != 2 {
		t.Fatalf("callee copies: outer %d inner %d", outer, inner)
	}
}

func TestReachUnknownWhenNotMeasured(t *testing.T) {
	for name, harness := range map[string]string{
		"no seed": `func FuzzGrade(f *testing.F) {
	f.Fuzz(func(t *testing.T, n int) { lib.Grade(n) })
}
`,
		"seed fails": `func FuzzGrade(f *testing.F) {
	f.Add(101)
	f.Fuzz(func(t *testing.T, n int) { lib.Grade(n); t.Fatal("no") })
}
`,
		"does not build": "func FuzzGrade(f *testing.F) { lib.Missing() }\n",
	} {
		t.Run(name, func(t *testing.T) {
			root, file := reachModule(t, harness)
			c := measureReach(root, reachTarget(), file, t.TempDir())
			if c.err == nil {
				t.Fatal("expected a reason why coverage was not measured")
			}
			r := allSurvived(t, file)
			labelReach(&r, c, file)
			if r.SurvivedReachUnknown != len(r.Results) || r.SurvivedReached+r.SurvivedNotReached != 0 || r.ReachError == "" {
				t.Errorf("counts reached=%d not=%d unknown=%d of %d, err=%q", r.SurvivedReached, r.SurvivedNotReached, r.SurvivedReachUnknown, len(r.Results), r.ReachError)
			}
		})
	}
	// A file the profile does not name is unknown, never not-reached.
	if got := (coverage{err: errors.New("x")}).at("a.go", 1, 1); got != ReachUnknown {
		t.Errorf("no profile: %q", got)
	}
}
