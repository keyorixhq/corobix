package health

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/keyorixhq/corobix/engine/target"
)

// Select: the order does not depend on the depth followed, so a shallower selection is a
// prefix of a deeper one; a max at or above the pool keeps everything; the counts add up.
func TestSelectIsDepthStableAndCutAfterOrder(t *testing.T) {
	fixtureFuncs(t, func(rel, p string, src []byte, fn, recv string) {
		var prev []Mutant
		for d := 1; d <= MaxCalleeDepth; d++ {
			own, err := MutantsOps(p, src, fn, recv, AllOperators)
			if err != nil {
				t.Fatal(err)
			}
			cal, err := CalleeMutantsOps(p, src, fn, recv, d, AllOperators)
			if err != nil {
				t.Fatal(err)
			}
			pool := append(own, cal...)
			full, sel := Select(pool, 0, AllOperators)
			if sel.Pool != len(pool) || sel.Selected != len(pool) || sel.CutByMax != 0 {
				t.Errorf("%s %s d%d: %+v", rel, fn, d, sel)
			}
			if !strings.HasPrefix(lines(full), lines(prev)) {
				t.Errorf("%s %s: depth %d does not extend depth %d", rel, fn, d, d-1)
			}
			for _, max := range []int{1, 2, 5, len(pool), len(pool) + 3} {
				cut, s := Select(pool, max, AllOperators)
				n := max
				if n > len(pool) {
					n = len(pool)
				}
				if lines(cut) != lines(full[:n]) || s.Selected != n || s.CutByMax != len(pool)-n || s.Max != max {
					t.Errorf("%s %s d%d max %d: not the first %d of the order (%+v)", rel, fn, d, max, n, s)
				}
			}
			for i := 1; i < len(full); i++ {
				if full[i-1].level > full[i].level {
					t.Errorf("%s %s: level order broken at %d", rel, fn, i)
				}
			}
			prev = full
		}
	})
}

// Through RunWith: --operators gives a selection; a max above the pool changes nothing;
// without --operators and --callee-depth there is no selection (the golden test pins the rest).
func TestRunWithOperatorsSelection(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := copyTree(opsFix, root); err != nil {
		t.Fatal(err)
	}
	installCostStub(t) // nothing in the fixture starts a goroutine: every copy survives
	tg := target.Target{ID: "lib.Marshal", Name: "Marshal", File: filepath.Join(root, "lib", "shapes.go"), FuzzFunc: "FuzzMarshal", HarnessDir: "h", Status: "unchecked"}
	logf := func(string, ...interface{}) {}
	off, err := RunWith(root, tg, time.Second, 20, logf, Options{NoControl: true})
	if err != nil {
		t.Fatal(err)
	}
	if off.Selection != nil || off.Mutants != 0 || !strings.HasPrefix(off.NoMutantsReason, "no logic operators in the target") {
		t.Fatalf("default: %+v", off)
	}
	run := func(max int) Report {
		r, err := RunWith(root, tg, time.Second, max, logf, Options{NoControl: true, Operators: AllOperators})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	all, big, two := run(0), run(50), run(2)
	if all.Selection == nil || all.Selection.Pool != 3 || all.Selection.CutByMax != 0 || all.Mutants != 3 {
		t.Fatalf("max 0: %+v %+v", all, all.Selection)
	}
	if lines(resultsOf(big)) != lines(resultsOf(all)) || big.Selection.Selected != 3 {
		t.Errorf("max 50 changed the copies")
	}
	if two.Selection.Selected != 2 || two.Selection.CutByMax != 1 || lines(resultsOf(two)) != lines(resultsOf(all)[:2]) {
		t.Errorf("max 2: %+v", two.Selection)
	}
	none, err := RunWith(root, tg, time.Second, 20, logf, Options{NoControl: true, Operators: []string{OpStmtDelete}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(none.NoMutantsReason, "(operators: stmt-delete)") {
		t.Errorf("reason = %q", none.NoMutantsReason)
	}
}

func resultsOf(r Report) []Mutant {
	var ms []Mutant
	for _, o := range r.Results {
		ms = append(ms, o.Mutant)
	}
	return ms
}
