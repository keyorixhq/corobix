package health

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	fzrun "github.com/keyorixhq/corobix/engine/run"
	"github.com/keyorixhq/corobix/engine/target"
)

// Verdicts of one changed copy.
const (
	Killed       = "killed"       // the harness failed on it
	Survived     = "survived"     // the harness passed; Reach says whether its seeds get to the change
	NotBuilt     = "not-built"    // the changed copy does not compile (a type error): not counted
	Inconclusive = "inconclusive" // the fuzz worker died and the input could not be reproduced
)

// Outcome is what happened to one changed copy.
type Outcome struct {
	Mutant
	Verdict string `json:"verdict"`
	Class   string `json:"class,omitempty"` // how the harness reported it, when killed
	Reach   string `json:"reach,omitempty"` // survivors only: reached, not-reached or unknown
	Metrics
}

// Report sums up a health run for one target.
type Report struct {
	Target   string `json:"target"`
	Mutants  int    `json:"mutants"` // changed copies that were run (compiled)
	Killed   int    `json:"killed"`
	Survived int    `json:"survived"`
	NotBuilt int    `json:"not_built"`
	Unsure   int    `json:"inconclusive"`
	// Control is the verdict of the harness on the unchanged code, run before any
	// changed copy: "ok", or why it is not (a harness that fails or does not build
	// on the original says nothing about changed copies, so none are run).
	Control string    `json:"control"`
	Callees bool      `json:"callees,omitempty"` // functions the target calls were changed too
	Results []Outcome `json:"results"`
	// The survivors split by whether the seeds of the harness execute the changed line.
	SurvivedReached      int `json:"survived_reached"`
	SurvivedNotReached   int `json:"survived_not_reached"`
	SurvivedReachUnknown int `json:"survived_reach_unknown"`
	// ReachError says why coverage could not be measured at all.
	ReachError string `json:"reach_error,omitempty"`
	// Totals sums up the run; nil when no changed copy was run.
	Totals *Totals `json:"totals,omitempty"`
	// ResourceNote says why CPU time and memory are missing although they were asked for.
	ResourceNote string `json:"resource_note,omitempty"`
	// Note says what the numbers do not cover. It is always set.
	Note string `json:"note"`
}

// KillRate is killed over the copies that were run, or -1 when none were.
func (r Report) KillRate() float64 {
	if r.Mutants == 0 {
		return -1
	}
	return float64(r.Killed) / float64(r.Mutants)
}

// Options tunes Run.
type Options struct {
	// Callees also changes the functions of the same package that the target calls
	// directly (one level). For a thin wrapper with no condition of its own this is
	// what gives it any changed copy at all.
	Callees bool
	// NoControl skips the run on the unchanged code.
	NoControl bool
	// Resources also measures CPU time and peak memory of every run (Linux only).
	Resources bool
}

const noteCallees = "The target function and the functions of its package that it calls directly are changed; calls further down and other packages are not. " + noteReach

const note = "Only the target function itself is changed, not the code it calls. " + noteReach

const noteReach = "Reach is line coverage of the seeds (f.Add and testdata/fuzz) on the unchanged code; Go cannot record coverage while fuzzing, so a not-reached line may still have been run by the fuzzer. A reached survivor ran and nothing failed, but coverage does not show that the changed expression itself was evaluated (the right side of && or ||) or that any value differed."

// Run changes the function of t one small step at a time and fuzzes the target's harness
// against each changed copy for per. root is the module root the harness was written
// under. Targets that are not a single function or method are refused.
func Run(root string, t target.Target, per time.Duration, max int, logf func(string, ...interface{})) (Report, error) {
	return RunWith(root, t, per, max, logf, Options{})
}

// RunWith is Run with options. Unless NoControl is set, the harness is first run on the
// unchanged code; if that does not pass, the report says so in Control and has no changed
// copies, because a harness that already fails (or does not build) would "catch" every one.
func RunWith(root string, t target.Target, per time.Duration, max int, logf func(string, ...interface{}), opt Options) (Report, error) {
	start := time.Now()
	rep := Report{Target: t.ID, Note: note, Callees: opt.Callees}
	if opt.Resources && !fzrun.ResourcesSupported {
		rep.ResourceNote = noteNoResources
	}
	if opt.Callees {
		rep.Note = noteCallees
	}
	if t.Pair != nil {
		return rep, fmt.Errorf("%s is a pair of functions; health changes one function, pick a single-function target", t.ID)
	}
	if t.Status != "validated" && t.Status != "unchecked" {
		return rep, fmt.Errorf("%s has no usable harness (status %q)", t.ID, t.Status)
	}
	file, err := filepath.EvalSymlinks(t.File)
	if err != nil {
		return rep, err
	}
	src, err := os.ReadFile(file)
	if err != nil {
		return rep, err
	}
	var ms []Mutant
	if opt.Callees {
		own, err := Mutants(file, src, t.Name, t.Recv, 0)
		if err != nil {
			return rep, err
		}
		cal, err := CalleeMutants(file, src, t.Name, t.Recv, 0)
		if err != nil {
			return rep, err
		}
		ms = spread(append(own, cal...), max)
	} else {
		ms, err = Mutants(file, src, t.Name, t.Recv, max)
		if err != nil {
			return rep, err
		}
	}
	tmp, err := os.MkdirTemp("", "crbxfz-health")
	if err != nil {
		return rep, err
	}
	defer os.RemoveAll(tmp)
	if !opt.NoControl && len(ms) > 0 {
		logf("control: the harness on the unchanged code")
		rep.Control = control(fzrun.FuzzOneWith(root, t, per, fzrun.Options{NoMinimize: true, Sample: opt.Resources}))
		if rep.Control != ControlOK {
			logf("control failed: %s; no changed copy is run", rep.Control)
			return rep, nil
		}
	} else if opt.NoControl {
		rep.Control = "skipped"
	}
	// Measured before the first changed copy: a caught copy adds to testdata/fuzz.
	var cov coverage
	if len(ms) > 0 {
		logf("coverage: what the seeds of the harness execute")
		cov = measureReach(root, t, file, tmp)
		if cov.err != nil {
			logf("coverage not measured: %v", cov.err)
		}
	}
	for i, m := range ms {
		repl := file
		if m.File != "" {
			if r, err := filepath.EvalSymlinks(m.File); err == nil {
				repl = r
			} else {
				repl = m.File
			}
		}
		changed := filepath.Join(tmp, fmt.Sprintf("m%d.go", i))
		if err := os.WriteFile(changed, m.Source, 0o644); err != nil {
			return rep, err
		}
		ov := filepath.Join(tmp, fmt.Sprintf("overlay%d.json", i))
		b, _ := json.Marshal(map[string]map[string]string{"Replace": {repl: changed}})
		if err := os.WriteFile(ov, b, 0o644); err != nil {
			return rep, err
		}
		logf("changed copy %d of %d: %s", i+1, len(ms), m.Name())
		o := fzrun.FuzzOneWith(root, t, per, fzrun.Options{Overlay: ov, NoMinimize: true, Sample: opt.Resources})
		out := Outcome{Mutant: m}
		switch {
		case notBuilt(o.Output):
			out.Verdict = NotBuilt
			rep.NotBuilt++
		case o.Class != "":
			out.Verdict, out.Class = Killed, o.Class
			rep.Killed++
		case o.Note != "":
			out.Verdict = Inconclusive
			rep.Unsure++
		default:
			out.Verdict = Survived
			rep.Survived++
		}
		out.Metrics = metricsOf(o, out.Verdict)
		rep.Results = append(rep.Results, out)
	}
	rep.Mutants = rep.Killed + rep.Survived + rep.Unsure
	labelReach(&rep, cov, file)
	if len(rep.Results) > 0 {
		rep.Totals = totalsOf(rep.Results, time.Since(start))
	}
	return rep, nil
}

// ControlOK is the Control of a harness that passes on the unchanged code.
const ControlOK = "ok"

// control turns the run on the unchanged code into a Control string.
func control(o fzrun.Outcome) string {
	switch {
	case notBuilt(o.Output):
		return "not-built: the harness does not build on the unchanged code"
	case o.Class != "":
		return "failed: the harness fails on the unchanged code (" + o.Class + ")"
	case o.Note != "":
		return "inconclusive: " + o.Note
	}
	return ControlOK
}

// notBuilt reports a go test output of a copy that did not compile or set up.
func notBuilt(out string) bool {
	return strings.Contains(out, "[build failed]") || strings.Contains(out, "[setup failed]")
}
