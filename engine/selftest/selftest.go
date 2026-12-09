// Package selftest proves that the crbx-fz checks work, using a small embedded
// Go module with one planted defect per oracle and a correct control for each.
//
// The pipeline a user runs (discover, harness, validate, fuzz, classify) is run
// on that module. The result passes only if every planted defect is reported
// with the expected class and every control stays silent. It answers "how do I
// know the tool would have told me?". Nothing here keeps state: the module is
// extracted to a temporary directory and removed when everything passed.
package selftest

import (
	"embed"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/keyorixhq/corobix/engine/discover"
	"github.com/keyorixhq/corobix/engine/harness"
	"github.com/keyorixhq/corobix/engine/run"
	"github.com/keyorixhq/corobix/engine/target"
	"github.com/keyorixhq/corobix/engine/triage"
)

//go:embed all:module
var module embed.FS

// Expected maps a planted target to the class it must be reported with.
var Expected = []struct{ Target, Class string }{
	{"planted.ParseHeader", triage.ClassPanicIndex},
	{"planted.Lookup", triage.ClassPanicNil},
	{"planted.Unwrap", triage.ClassStack},
	{"planted.Reserve", triage.ClassAlloc},
	{"planted.Spin", triage.ClassTimeout},
	{"planted.Join", triage.ClassSuperlinear},
	{"planted.Pairs", triage.ClassSuperlinear},
	{"planted.RoundTrip(Decode,Encode)", triage.ClassMismatch},
	{"planted.Sibling(Scan,ScanString)", triage.ClassSibling},
}

// Check is one line of the report.
type Check struct {
	Name string `json:"name"`
	Want string `json:"want"`
	Got  string `json:"got"`
	Pass bool   `json:"pass"`
}

// Extract writes the embedded module into dir, dropping the .txt suffix that
// keeps its Go files out of this repository's own build.
func Extract(dir string) error {
	return fs.WalkDir(module, "module", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel := strings.TrimPrefix(strings.TrimPrefix(p, "module"), "/")
		if d.IsDir() {
			return os.MkdirAll(filepath.Join(dir, rel), 0o755)
		}
		b, err := module.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(dir, strings.TrimSuffix(rel, ".txt")), b, 0o644)
	})
}

// Run executes the self-test with perTarget fuzzing time for each target.
func Run(perTarget time.Duration, logf func(string, ...interface{})) ([]Check, error) {
	if logf == nil {
		logf = func(string, ...interface{}) {}
	}
	dir, err := os.MkdirTemp("", "crbxfz-selftest")
	if err != nil {
		return nil, err
	}
	// macOS temp dirs are symlinks; go and the overlay must agree on the path.
	if r, err := filepath.EvalSymlinks(dir); err == nil {
		dir = r
	}
	if err := Extract(dir); err != nil {
		return nil, err
	}
	res, err := discover.Scan(discover.Options{Root: dir, Max: 40})
	if err != nil {
		return nil, err
	}
	if err := harness.Generate(dir, res.Targets, harness.Options{}); err != nil {
		return nil, err
	}
	harness.Validate(dir, res.Targets, logf)

	outcomes := map[string]run.Outcome{}
	for _, t := range res.Targets {
		if t.Status != harness.StatusValidated && t.Status != harness.StatusUnchecked {
			continue
		}
		logf("fuzzing %s for %s", t.ID, perTarget)
		outcomes[t.ID] = run.FuzzOne(dir, t, perTarget)
	}
	// Fuzzing is random and the machine may be busy: a planted defect that was
	// not hit gets up to two more tries with a longer budget before the check
	// fails. The retry is shown in the output; controls are never retried.
	byID := map[string]target.Target{}
	for _, t := range res.Targets {
		byID[t.ID] = t
	}
	for attempt := 2; attempt <= 3; attempt++ {
		for _, e := range Expected {
			t, ok := byID[e.Target]
			if !ok || outcomes[e.Target].Class != "" || (t.Status != harness.StatusValidated && t.Status != harness.StatusUnchecked) {
				continue
			}
			logf("%s not found yet, trying again (attempt %d)", e.Target, attempt)
			outcomes[e.Target] = run.FuzzOne(dir, t, perTarget*time.Duration(attempt))
		}
	}
	checks := append([]Check{CheckFeedback(4 * time.Second)}, Evaluate(res.Targets, outcomes)...)
	ok := true
	for _, c := range checks {
		ok = ok && c.Pass
	}
	if ok {
		_ = os.RemoveAll(dir)
	} else {
		logf("kept %s for inspection", dir)
	}
	return checks, nil
}

// Evaluate compares the targets and what fuzzing them produced with Expected.
// It is pure so the pass/fail logic can be tested without fuzzing.
func Evaluate(targets []target.Target, outcomes map[string]run.Outcome) []Check {
	byID := map[string]target.Target{}
	for _, t := range targets {
		byID[t.ID] = t
	}
	var out []Check
	for _, e := range Expected {
		t, ok := byID[e.Target]
		c := Check{Name: "catches " + e.Target, Want: e.Class}
		switch {
		case !ok:
			c.Got = "target not found"
		case outcomes[e.Target].Class == "":
			c.Got = "nothing reported (status " + t.Status + ")"
		default:
			c.Got = outcomes[e.Target].Class
			c.Pass = c.Got == e.Class
		}
		out = append(out, c)
	}
	for _, t := range targets {
		if !strings.HasPrefix(t.ID, "fixed.") {
			continue
		}
		c := Check{Name: "stays quiet on " + t.ID, Want: "no finding"}
		if cl := outcomes[t.ID].Class; cl != "" {
			c.Got = "FALSE POSITIVE: " + cl
		} else if t.Status == harness.StatusRejected {
			c.Got = "harness rejected: " + t.StatusNote
		} else {
			c.Got, c.Pass = "no finding", true
		}
		out = append(out, c)
	}
	return out
}

// Print writes the report and returns whether everything passed.
func Print(w func(string, ...interface{}), checks []Check) bool {
	all := true
	for _, c := range checks {
		mark := "PASS"
		if !c.Pass {
			mark, all = "FAIL", false
		}
		w("  %s  %-36s expected %-22s got %s", mark, c.Name, c.Want, c.Got)
	}
	return all
}

var _ = fmt.Sprintf
