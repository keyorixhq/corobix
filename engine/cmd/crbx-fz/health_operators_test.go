package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/keyorixhq/corobix/engine/health"
)

// An unknown or empty operator is a usage error before anything is discovered or run.
func TestHealthOperatorsBadName(t *testing.T) {
	for _, bad := range []string{"nope", "arith,", "cond_negate"} {
		var out, errb bytes.Buffer
		if rc := cmdHealth([]string{"--operators", bad, "--target", "x"}, &out, &errb); rc != 2 || !strings.Contains(errb.String(), "--operators") {
			t.Errorf("--operators %s: rc=%d stderr=%q", bad, rc, errb.String())
		}
	}
}

// The selection line is printed only when the report has a selection (--operators or
// --callee-depth); a default run prints what it always did.
func TestHealthSelectionLine(t *testing.T) {
	r := health.Report{Target: "p.F", Control: health.ControlOK, Mutants: 2, Killed: 2}
	var b bytes.Buffer
	printSelection(&b, r)
	if b.Len() != 0 {
		t.Errorf("default run printed %q", b.String())
	}
	r.Selection = &health.Selection{Order: "target, callees by depth", Operators: []string{"arith"}, Pool: 5, Max: 2, Selected: 2, CutByMax: 3}
	printSelection(&b, r)
	if got := b.String(); !strings.Contains(got, "selection: 2 of 5 copies (cut by --max: 3), operators arith") {
		t.Errorf("selection line = %q", got)
	}
}
