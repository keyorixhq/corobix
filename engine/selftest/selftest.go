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
	"context"
	"embed"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/keyorixhq/corobix/engine/discover"
	"github.com/keyorixhq/corobix/engine/harness"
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
	{"planted.RoundTrip(Decode,Encode)", triage.ClassMismatch},
}

// Check is one line of the report.
type Check struct {
	Name string `json:"name"`
	Want string `json:"want"`
	Got  string `json:"got"`
	Pass bool   `json:"pass"`
}

// Outcome is what fuzzing one target produced.
type Outcome struct {
	Target string
	Class  string // "" when nothing failed
	Output string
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

var failedRe = regexp.MustCompile(`(?m)^--- FAIL|Failing input written to|^panic: |^fatal error: `)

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

	outcomes := map[string]Outcome{}
	for _, t := range res.Targets {
		if t.Status != harness.StatusValidated && t.Status != harness.StatusUnchecked {
			continue
		}
		logf("fuzzing %s for %s", t.ID, perTarget)
		outcomes[t.ID] = fuzzOne(dir, t, perTarget)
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
			outcomes[e.Target] = fuzzOne(dir, t, perTarget*time.Duration(attempt))
		}
	}
	checks := Evaluate(res.Targets, outcomes)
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

// fuzzOne runs go test -fuzz on one harness and classifies the failure, if any.
func fuzzOne(root string, t target.Target, d time.Duration) Outcome {
	o := Outcome{Target: t.ID}
	ctx, cancel := context.WithTimeout(context.Background(), d+3*time.Minute)
	defer cancel()
	rel := "./" + filepath.ToSlash(t.HarnessDir)
	args := []string{"test", "-run", "^$", "-fuzz", "^" + t.FuzzFunc + "$", "-fuzztime", d.Round(time.Second).String(),
		"-fuzzminimizetime", "10s", "-parallel", strconv.Itoa(2), rel}
	cmd := exec.CommandContext(ctx, "go", args...)
	cmd.Dir = root
	// A short call limit keeps the planted hang quick.
	cmd.Env = append(harness.GoEnv(), "CRBXFZ_CALL_TIMEOUT=1s", "CRBXFZ_HEAP_MIB=1024")
	out, err := cmd.CombinedOutput()
	o.Output = string(out)
	if !failedRe.MatchString(o.Output) && err == nil {
		return o
	}
	// When the fuzz worker dies (stack overflow, out of memory, a hang) the fuzz
	// output only says "terminated unexpectedly": the cause is in the output of
	// replaying the saved failing input, so classify that.
	text := o.Output
	if m := failingRe.FindStringSubmatch(o.Output); m != nil {
		if rp := replay(root, t, m[1], m[2]); rp != "" {
			text = rp
		}
	}
	o.Class = triage.Classify(text)
	if o.Class == triage.ClassUnknown && !failedRe.MatchString(o.Output) {
		o.Class = "" // go test errored for another reason (build, setup): not a finding
	}
	return o
}

var failingRe = regexp.MustCompile(`(?s)Failing input written to (\S+).*?go test -run=(\S+)`)

// replay runs the saved failing input once through its harness and returns the output.
func replay(root string, t target.Target, savedPath, runExpr string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "go", "test", "-count=1", "-run", "^"+runExpr+"$", "./"+filepath.ToSlash(t.HarnessDir))
	cmd.Dir = root
	cmd.Env = append(harness.GoEnv(), "CRBXFZ_CALL_TIMEOUT=1s", "CRBXFZ_HEAP_MIB=1024")
	out, _ := cmd.CombinedOutput()
	return string(out)
}

// Evaluate compares the targets and what fuzzing them produced with Expected.
// It is pure so the pass/fail logic can be tested without fuzzing.
func Evaluate(targets []target.Target, outcomes map[string]Outcome) []Check {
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
