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
	Survived     = "survived"     // the harness passed: equivalent change or a blind spot
	NotBuilt     = "not-built"    // the changed copy does not compile (a type error): not counted
	Inconclusive = "inconclusive" // the fuzz worker died and the input could not be reproduced
)

// Outcome is what happened to one changed copy.
type Outcome struct {
	Mutant
	Verdict string `json:"verdict"`
	Class   string `json:"class,omitempty"` // how the harness reported it, when killed
}

// Report sums up a health run for one target.
type Report struct {
	Target   string    `json:"target"`
	Mutants  int       `json:"mutants"` // changed copies that were run (compiled)
	Killed   int       `json:"killed"`
	Survived int       `json:"survived"`
	NotBuilt int       `json:"not_built"`
	Unsure   int       `json:"inconclusive"`
	Results  []Outcome `json:"results"`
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

const note = "Only the target function itself is changed, not the code it calls. A survivor is either a change that does not alter behaviour (an equivalent mutant) or a place the harness would not notice a real bug: read it before deciding which."

// Run changes the function of t one small step at a time and fuzzes the target's harness
// against each changed copy for per. root is the module root the harness was written
// under. Targets that are not a single function or method are refused.
func Run(root string, t target.Target, per time.Duration, max int, logf func(string, ...interface{})) (Report, error) {
	rep := Report{Target: t.ID, Note: note}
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
	ms, err := Mutants(file, src, t.Name, t.Recv, max)
	if err != nil {
		return rep, err
	}
	tmp, err := os.MkdirTemp("", "crbxfz-health")
	if err != nil {
		return rep, err
	}
	defer os.RemoveAll(tmp)
	for i, m := range ms {
		changed := filepath.Join(tmp, fmt.Sprintf("m%d.go", i))
		if err := os.WriteFile(changed, m.Source, 0o644); err != nil {
			return rep, err
		}
		ov := filepath.Join(tmp, fmt.Sprintf("overlay%d.json", i))
		b, _ := json.Marshal(map[string]map[string]string{"Replace": {file: changed}})
		if err := os.WriteFile(ov, b, 0o644); err != nil {
			return rep, err
		}
		logf("changed copy %d of %d: %s", i+1, len(ms), m.Name())
		o := fzrun.FuzzOneWith(root, t, per, fzrun.Options{Overlay: ov, NoMinimize: true})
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
		rep.Results = append(rep.Results, out)
	}
	rep.Mutants = rep.Killed + rep.Survived + rep.Unsure
	return rep, nil
}

// notBuilt reports a go test output of a copy that did not compile or set up.
func notBuilt(out string) bool {
	return strings.Contains(out, "[build failed]") || strings.Contains(out, "[setup failed]")
}
