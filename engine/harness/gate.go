package harness

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/keyorixhq/corobix/engine/gate"
	"github.com/keyorixhq/corobix/engine/target"
)

// GateTarget is the gate's view of a target.
func GateTarget(t target.Target) gate.Target {
	name, recv := t.Name, t.Recv
	if t.Pair != nil {
		name, recv = t.Pair.Dec, ""
	}
	gt := gate.Target{ID: t.ID, FuzzFunc: t.FuzzFunc, HarnessDir: t.HarnessDir, PkgDir: t.PkgDir, PkgPath: t.PkgPath,
		PkgName: t.PkgName, Name: name, Recv: recv, File: t.File, Line: t.Line}
	if t.File != "" {
		if s, e := gate.SpanOf(t.File, name, recv); s > 0 {
			gt.Line, gt.EndLine = s, e
		}
	}
	return gt
}

// ApplyGate runs the quality gate on every target whose harness Validate did not already
// reject for a reason of its own, stores the result in Target.Gate and, when the verdict
// is not pass, rejects a harness that would otherwise be fuzzed (status validated or
// unchecked) with the reason in the note. Existing statuses are never improved, and a
// target that is already seed-crash or rejected keeps its status and its note: the gate
// only adds the field. A target whose harness did not compile gets the compile-error
// verdict from the message Validate already has, without building again.
//
// It uses Validate's own results: the package compiled (compileLoop), and the seeds ran
// (smoke). It runs generated code in two more places: the seed replay and the coverage run.
func ApplyGate(root string, targets []target.Target, logf func(string, ...interface{})) {
	applyGate(targets, &ExecGateRunner{Root: root, Compiled: true}, logf)
}

func applyGate(targets []target.Target, r gate.Runner, logf func(string, ...interface{})) {
	if logf == nil {
		logf = func(string, ...interface{}) {}
	}
	for i := range targets {
		t := &targets[i]
		switch {
		case t.Status == StatusRejected && strings.Contains(t.StatusNote, "does not compile"):
			g := gate.CompileFailure(t.StatusNote)
			t.Gate = &g
		case t.Status == StatusValidated || t.Status == StatusUnchecked || t.Status == StatusSeedCrash:
			g := gate.Gate(GateTarget(*t), r)
			t.Gate = &g
			logf("%s", g.Line(t.DisplayName()))
			if g.Rejected() && t.Status != StatusSeedCrash {
				t.Status = StatusRejected
				t.StatusNote = "harness gate: " + g.Verdict + ": " + g.FirstError
			}
		}
	}
}

// ExecGateRunner is the production gate.Runner: go test in the module at Root.
// Compiled says the package is known to build (Validate did it), so Compile does not build again.
type ExecGateRunner struct {
	Root     string
	Compiled bool
}

func (r *ExecGateRunner) rel(dir string) string {
	if filepath.IsAbs(dir) {
		root := r.Root
		if x, err := filepath.EvalSymlinks(root); err == nil {
			root = x
		}
		if x, err := filepath.EvalSymlinks(dir); err == nil {
			dir = x
		}
		if rel, err := filepath.Rel(root, dir); err == nil {
			dir = rel
		}
	}
	return "./" + strings.TrimPrefix(filepath.ToSlash(dir), "./")
}

// Compile builds the test package without running it.
func (r *ExecGateRunner) Compile(t gate.Target) (string, error) {
	if r.Compiled {
		return "", nil
	}
	return RunGo(r.Root, 4*time.Minute, GoEnv(), "test", "-c", "-o", os.DevNull, r.rel(t.HarnessDir))
}

// Replay runs the seeds of the Fuzz function once, as smoke does.
func (r *ExecGateRunner) Replay(t gate.Target) (string, error) {
	return RunGo(r.Root, 3*time.Minute, GoEnv(), "test", "-count=1", "-timeout=120s", "-run", "^"+t.FuzzFunc+"$", r.rel(t.HarnessDir))
}

// Cover runs the seeds of fn in dir with the coverage of coverPkg.
func (r *ExecGateRunner) Cover(dir, fn, coverPkg string) (gate.Lines, error) {
	tmp, err := os.MkdirTemp("", "crbx-fz-gate")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	profile := filepath.Join(tmp, "seeds.cover")
	// The output can quote an input, so it is not part of the error.
	if _, err := RunGo(r.Root, 3*time.Minute, GoEnv(), "test", "-count=1", "-timeout=120s", "-run", "^"+fn+"$",
		"-coverpkg="+r.rel(coverPkg), "-coverprofile="+profile, r.rel(dir)); err != nil {
		return nil, fmt.Errorf("the coverage run of the seeds did not pass (%v)", err)
	}
	return gate.LinesFromProfile(profile)
}

// Human scans the test files of the module for a human-written Fuzz function that calls the target.
func (r *ExecGateRunner) Human(t gate.Target) (*gate.Human, error) { return gate.FindHuman(r.Root, t) }
