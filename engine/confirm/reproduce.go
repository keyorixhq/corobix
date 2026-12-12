package confirm

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"runtime"

	"github.com/keyorixhq/corobix/engine/harness"
	"github.com/keyorixhq/corobix/engine/repro"
	"github.com/keyorixhq/corobix/engine/target"
)

// Default matrix for every new finding (reproduction contract, section 4): cold-input three
// times and warm-function once. Starved mode is not here: it lives in ops/ (decision 2).
const (
	ColdRuns = 3
	WarmRuns = 1
)

// Runner runs the go tool in dir and returns its combined output. A non-nil error with no
// test failure in the output means the run itself did not work (build, timeout).
type Runner func(dir string, env []string, args ...string) (string, error)

// ReproOptions changes how Reproduce runs. The zero value is the default matrix.
type ReproOptions struct {
	Runner Runner           // nil: the go tool
	Now    func() time.Time // nil: time.Now
	Commit string           // tree commit; "" asks git in root
	Flags  []string         // extra go test flags, e.g. the sanitizer flags the fuzz run used
	Env    []string         // extra environment, e.g. CGO_ENABLED=1 with the sanitizer
}

var (
	failedRe  = regexp.MustCompile(`(?m)^--- FAIL|^\s*--- FAIL|^panic: |^fatal error: `)
	classSafe = regexp.MustCompile(`[^a-z0-9._-]+`)
)

func goRunner(dir string, env []string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "go", args...)
	cmd.Dir = dir
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// ColdArgs is the go test command line of the cold-input replay: one input in a fresh
// process, in the single-input form -run '^Fn$/^input$'. -v is there so the run can be
// checked to have found the input (see Reproduce).
func ColdArgs(t target.Target, name string, flags []string) []string {
	return replayLine(t, "^"+t.FuzzFunc+"$/^"+regexp.QuoteMeta(name)+"$", flags)
}

// WarmArgs is the command line of the warm-function replay: the whole fuzz function, its
// seeds and the saved inputs included.
func WarmArgs(t target.Target, flags []string) []string {
	return replayLine(t, "^"+t.FuzzFunc+"$", flags)
}

func replayLine(t target.Target, runExpr string, flags []string) []string {
	args := append([]string{"test", "-count=1", "-v"}, flags...)
	return append(args, "-run", runExpr, "./"+filepath.ToSlash(t.HarnessDir))
}

// Reproduce replays the kept input of a finding in the default matrix and returns one
// record per mode: cold-input x3 (a fresh process each, one input) and warm-function x1.
// The input is copied into the harness corpus under a name made of its hash, and removed
// again. Only the hash goes into the records, never the bytes.
//
// A cold run must show "=== RUN Fn/<name>": a -run expression that matches nothing exits 0
// and would count as a clean replay. A run that fails to build or is killed without a test
// failure in its output is not a replay: Reproduce returns an error and no records, so the
// failure of the tooling is never recorded as "did not reproduce".
//
// A warm-function replay does not measure an off-cadence reproducer of a budget probe
// (repro.Mode.MeasuresReproducer): for a budget finding the cold-input records are the evidence.
func Reproduce(root string, t target.Target, input, class string, o ReproOptions) ([]repro.Record, error) {
	b, err := os.ReadFile(input)
	if err != nil {
		return nil, err
	}
	run := o.Runner
	if run == nil {
		run = goRunner
	}
	now := time.Now
	if o.Now != nil {
		now = o.Now
	}
	commit := o.Commit
	if commit == "" {
		out, err := exec.Command("git", "-C", root, "rev-parse", "HEAD").Output()
		if err != nil {
			return nil, fmt.Errorf("no tree commit for the record: %w", err)
		}
		commit = strings.TrimSpace(string(out))
	}
	hash := repro.HashInput(b)
	name := "crbxfz_repro_" + hash[:16]
	dir := filepath.Join(root, t.HarnessDir, "testdata", "fuzz", t.FuzzFunc)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	dst := filepath.Join(dir, name)
	if err := os.WriteFile(dst, b, 0o644); err != nil {
		return nil, err
	}
	defer os.Remove(dst)

	env := append(harness.GoEnv(), "CRBXFZ_CALL_TIMEOUT=10s", "CRBXFZ_HEAP_MIB=2048")
	env = append(env, o.Env...)
	series := func(mode repro.Mode, n int, args []string, needRun string) (repro.Record, error) {
		r := repro.Record{
			Function: t.FuzzFunc, Class: classSafe.ReplaceAllString(strings.ToLower(class), "-"), InputHash: hash, Mode: mode,
			Commit: commit, Date: now().UTC().Format("2006-01-02"), Machine: runtime.GOOS, Arch: runtime.GOARCH,
		}
		for i := 0; i < n; i++ {
			out, err := run(root, env, args...)
			failed := failedRe.MatchString(out)
			if err != nil && !failed {
				return r, fmt.Errorf("%s run %d did not run: %v", mode, i+1, err)
			}
			if needRun != "" && !strings.Contains(out, needRun) {
				return r, fmt.Errorf("%s run %d did not find the input (%q is not in the output)", mode, i+1, needRun)
			}
			r.Runs++
			if failed {
				r.Fails++
			}
		}
		return r, nil
	}
	cold, err := series(repro.ColdInput, ColdRuns, ColdArgs(t, name, o.Flags), "=== RUN   "+t.FuzzFunc+"/"+name)
	if err != nil {
		return nil, err
	}
	warm, err := series(repro.WarmFunction, WarmRuns, WarmArgs(t, o.Flags), "")
	if err != nil {
		return nil, err
	}
	recs := []repro.Record{cold, warm}
	for _, r := range recs {
		if err := r.Validate(); err != nil {
			return nil, err
		}
	}
	return recs, nil
}
