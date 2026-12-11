package health

import (
	"strings"

	fzrun "github.com/keyorixhq/corobix/engine/run"
	"testing"

	"github.com/keyorixhq/corobix/engine/target"
)

func pairTarget() target.Target {
	return target.Target{ID: "p.Sibling(A,B)", Name: "Sibling_B", Status: "validated", Pair: &target.Pair{Shape: "sibling"}}
}

func TestNotBuilt(t *testing.T) {
	for out, want := range map[string]bool{
		"FAIL\texample.com/hl/.crbx-fz/harness/hl [build failed]": true,
		"FAIL\texample.com/hl [setup failed]":                     true,
		"--- FAIL: FuzzCrbx_Header (0.00s)":                       false,
		"ok  \texample.com/hl 1.2s":                               false,
	} {
		if got := notBuilt(out); got != want {
			t.Errorf("notBuilt(%q) = %v", out, got)
		}
	}
}

func TestKillRateNeedsRunCopies(t *testing.T) {
	if r := (Report{}); r.KillRate() != -1 {
		t.Errorf("empty report kill rate = %v", r.KillRate())
	}
	if r := (Report{Mutants: 4, Killed: 3}); r.KillRate() != 0.75 {
		t.Errorf("kill rate = %v", r.KillRate())
	}
}

func TestRunRefusesPairsAndUnusableHarnesses(t *testing.T) {
	// No go tool is started: both refusals happen before any copy is made.
	if _, err := Run(t.TempDir(), pairTarget(), 0, 0, func(string, ...interface{}) {}); err == nil {
		t.Error("a pair target must be refused")
	}
	tg := pairTarget()
	tg.Pair = nil
	tg.Status = "rejected"
	if _, err := Run(t.TempDir(), tg, 0, 0, func(string, ...interface{}) {}); err == nil {
		t.Error("a target without a usable harness must be refused")
	}
}

func TestControlVerdicts(t *testing.T) {
	cases := []struct {
		o    fzrun.Outcome
		want string
	}{
		{fzrun.Outcome{}, ControlOK},
		{fzrun.Outcome{Output: "FAIL\tx [build failed]"}, "not-built"},
		{fzrun.Outcome{Class: "panic"}, "failed"},
		{fzrun.Outcome{Note: "worker died"}, "inconclusive"},
	}
	for _, c := range cases {
		got := control(c.o)
		if !strings.HasPrefix(got, c.want) {
			t.Errorf("control(%+v) = %q, want prefix %q", c.o, got, c.want)
		}
	}
}
