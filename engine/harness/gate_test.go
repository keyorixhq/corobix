package harness

import (
	"errors"
	"strings"
	"testing"

	"github.com/keyorixhq/corobix/engine/gate"
	"github.com/keyorixhq/corobix/engine/target"
)

// stub is an injected runner: nothing is built or run.
type stub struct {
	replayErr error
	replayOut string
	gen       gate.Lines
}

func (s stub) Compile(gate.Target) (string, error) { return "", nil }
func (s stub) Replay(gate.Target) (string, error)  { return s.replayOut, s.replayErr }
func (s stub) Cover(string, string, string) (gate.Lines, error) {
	return s.gen, nil
}
func (s stub) Human(gate.Target) (*gate.Human, error) { return nil, nil }

func gated(status, note string, s stub) target.Target {
	t := target.Target{ID: "p.Parse", PkgName: "p", Name: "Parse", FuzzFunc: "FuzzCrbx_Parse", HarnessDir: ".crbx-fz/harness/p", Status: status, StatusNote: note}
	applied := []target.Target{t}
	applyGate(applied, s, nil)
	return applied[0]
}

func TestApplyGateKeepsPassingHarnessesAsTheyWere(t *testing.T) {
	for _, st := range []string{StatusValidated, StatusUnchecked} {
		got := gated(st, "a note", stub{gen: gate.Lines{"parse.go:1": true}})
		if got.Status != st || got.StatusNote != "a note" || got.Gate == nil || got.Gate.Verdict != gate.VerdictPass {
			t.Errorf("%s: %+v", st, got)
		}
	}
}

func TestApplyGateRejectsAndSaysWhy(t *testing.T) {
	got := gated(StatusValidated, "", stub{gen: gate.Lines{}})
	if got.Status != StatusRejected || got.Gate.Verdict != gate.VerdictNoReach || !strings.HasPrefix(got.StatusNote, "harness gate: no-reach: ") {
		t.Fatalf("%+v", got)
	}
	got = gated(StatusUnchecked, "", stub{replayErr: errors.New("x"), replayOut: "panic: boom\n\ngoroutine 1 [running]:\nm.F(...)\n\t/m/.crbx-fz/harness/p/FuzzCrbx_Parse_test.go:9 +0x1\n"})
	if got.Status != StatusRejected || got.Gate.Verdict != gate.VerdictHarnessFault {
		t.Fatalf("%+v", got)
	}
}

func TestApplyGateNeverTouchesTheStatusOfWhatValidateAlreadyDecided(t *testing.T) {
	got := gated(StatusSeedCrash, "seed crash note", stub{gen: gate.Lines{}})
	if got.Status != StatusSeedCrash || got.StatusNote != "seed crash note" || got.Gate == nil {
		t.Errorf("seed-crash: %+v", got)
	}
	got = gated(StatusRejected, "the harness never reached the function: a planted panic", stub{})
	if got.Gate != nil || got.StatusNote != "the harness never reached the function: a planted panic" {
		t.Errorf("planted rejection: %+v", got)
	}
	got = gated(StatusRejected, "generated harness does not compile: FuzzCrbx_Parse:9: undefined: x", stub{})
	if got.Gate == nil || got.Gate.Verdict != gate.VerdictCompileError || got.Status != StatusRejected || !strings.Contains(got.Gate.FirstError, "undefined: x") {
		t.Errorf("compile rejection: %+v", got)
	}
}
