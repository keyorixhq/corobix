package health

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/keyorixhq/corobix/engine/target"
)

// copyTree copies the invented module under testdata into a temp dir (coverage writes
// next to the module, and the testdata is not to be touched).
func classModule(t *testing.T) (root, file string) {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	src := filepath.Join("testdata", "survclass")
	for _, name := range []string{"go.mod", "lib/a.go", "h/h_test.go"} {
		b, err := os.ReadFile(filepath.Join(src, name))
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root, filepath.Join(root, "lib", "a.go")
}

type lineOp struct {
	line int
	op   string
}

// Every changed copy of Classify is taken as a survivor; the class is what is under test.
func TestSurvivorClasses(t *testing.T) {
	root, file := classModule(t)
	tg := target.Target{ID: "lib.Classify", Name: "Classify", FuzzFunc: "FuzzClassify", HarnessDir: "h", Status: "validated"}
	src, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	ms, err := Mutants(file, src, "Classify", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	var r Report
	for _, m := range ms {
		r.Results = append(r.Results, Outcome{Mutant: m, Verdict: Survived})
		r.Survived++
	}
	r.Results = append(r.Results, Outcome{Mutant: ms[0], Verdict: Killed})
	c := measureReach(root, tg, file, t.TempDir())
	if c.err != nil {
		t.Fatal(c.err)
	}
	labelReach(&r, c, file)
	labelClasses(&r, file)
	want := map[lineOp]string{
		{7, "cmp-boundary"}:  ClassReachableUnobserved,
		{7, "cond-negate"}:   ClassReachableUnobserved,
		{8, "cmp-boundary"}:  ClassNotReached,
		{8, "cond-negate"}:   ClassNotReached,
		{13, "cond-negate"}:  ClassReachableUnobserved, // negating a constant false is a real change
		{14, "cmp-boundary"}: ClassEquivalent,          // inside `if debug`, debug is the constant false
		{14, "cond-negate"}:  ClassEquivalent,
		{18, "cmp-boundary"}: ClassEquivalent, // 1 < 2 and 1 <= 2 are both true
		{18, "cond-negate"}:  ClassReachableUnobserved,
		{21, "cmp-boundary"}: ClassReachableUnobserved, // u >= 0 -> u > 0 differs at u == 0
		{21, "cond-negate"}:  ClassReachableUnobserved,
		{24, "cmp-boundary"}: ClassReachableUnobserved, // 3 < 3 is false, 3 <= 3 is true
		{24, "cond-negate"}:  ClassReachableUnobserved,
		{27, "cond-negate"}:  ClassReachableUnobserved, // negating a constant true is a real change
		{28, "cmp-boundary"}: ClassReachableUnobserved, // inside `if on`: the branch is live
		{28, "cond-negate"}:  ClassReachableUnobserved,
		{33, "cmp-boundary"}: ClassUnclassified, // no coverage block for a case expression
		{37, "cond-negate"}:  ClassEquivalent,   // after a return
	}
	got := map[lineOp]string{}
	counts := map[string]int{}
	for _, o := range r.Results {
		if o.Verdict != Survived {
			if o.Survivor != "" || o.EquivalentBy != "" {
				t.Errorf("a caught copy has class %q", o.Survivor)
			}
			continue
		}
		got[lineOp{o.Line, o.Operator}] = o.Survivor
		counts[o.Survivor]++
		if (o.Survivor == ClassEquivalent) != (o.EquivalentBy != "") {
			t.Errorf("%s: class %q but equivalent_by %q", o.Name(), o.Survivor, o.EquivalentBy)
		}
	}
	for k, w := range want {
		if got[k] != w {
			t.Errorf("line %d %s: class %q, want %q", k.line, k.op, got[k], w)
		}
	}
	for k, g := range got {
		if _, ok := want[k]; !ok {
			t.Errorf("unexpected copy line %d %s (%q): the fixture changed", k.line, k.op, g)
		}
	}
	if r.SurvivedEquivalent != counts[ClassEquivalent] || r.SurvivedReachableUnobserved != counts[ClassReachableUnobserved] ||
		r.SurvivedClassNotReached != counts[ClassNotReached] || r.SurvivedUnclassified != counts[ClassUnclassified] ||
		r.SurvivedEquivalent+r.SurvivedReachableUnobserved+r.SurvivedClassNotReached+r.SurvivedUnclassified != r.Survived {
		t.Errorf("counts %d/%d/%d/%d for %v, survived %d", r.SurvivedEquivalent, r.SurvivedReachableUnobserved, r.SurvivedClassNotReached, r.SurvivedUnclassified, counts, r.Survived)
	}
	// The old fields are unchanged by the class.
	if r.SurvivedReached == 0 || r.SurvivedNotReached == 0 {
		t.Errorf("reach counts lost: %d %d", r.SurvivedReached, r.SurvivedNotReached)
	}
}

// A copy whose token stream (comments and layout aside) equals the original's changes
// nothing; one that differs in a token is not claimed.
func TestEquivalentSameTokens(t *testing.T) {
	dir := t.TempDir()
	orig := "package p\n\nfunc F(n int) int {\n\treturn n // keep\n}\n"
	file := filepath.Join(dir, "p.go")
	if err := os.WriteFile(file, []byte(orig), 0o644); err != nil {
		t.Fatal(err)
	}
	cl := newClassifier()
	same := Mutant{Line: 4, Source: []byte("package p\n\nfunc F(n int) int {\n\treturn   n /* other */\n}\n")}
	if by, ok := cl.equivalent(file, same); !ok || by != ByTokens {
		t.Errorf("layout and comment only: %q %v", by, ok)
	}
	diff := Mutant{Line: 4, Source: []byte("package p\n\nfunc F(n int) int {\n\treturn n + 1\n}\n")}
	if by, ok := cl.equivalent(file, diff); ok {
		t.Errorf("a changed token was called equivalent (%s)", by)
	}
}
