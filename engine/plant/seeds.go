package plant

import (
	"regexp"
	"strings"
	"time"
)

// Mode says how a defect is run.
const (
	ModeFuzz  = "fuzz"  // the tests and seeds, then every fuzz function for FuzzTime (the default)
	ModeSeeds = "seeds" // the tests and seeds only, deterministic: what oracle-health.sh does
)

// Run classes of one `go test -v` run, as oh_classify_run of oracle-health/lib.sh.
const (
	classPass  = "PASS"
	classFail  = "FAIL"
	classSkip  = "SKIP"  // the harness skipped itself
	classError = "ERROR" // did not build, or the -run pattern matched nothing, so green would mean nothing
)

var (
	classErrorRe = regexp.MustCompile(`\[(build|setup) failed\]|no tests to run|no test files`)
	classSkipRe  = regexp.MustCompile(`(?m)^--- SKIP`)
	classPassRe  = regexp.MustCompile(`(?m)^[ \t]*--- PASS`)
)

// classifyRun ports oh_classify_run: the exit status (ok = 0) and the log of
// one `go test -v`. The order matters: a build failure beats the exit status,
// a green exit with only a top-level skip is a skip, and a green exit that
// printed no PASS line is an error.
func classifyRun(ok bool, log string) string {
	switch {
	case classErrorRe.MatchString(log):
		return classError
	case !ok:
		return classFail
	case classSkipRe.MatchString(log) && !classPassRe.MatchString(log):
		return classSkip
	case !classPassRe.MatchString(log):
		return classError
	}
	return classPass
}

// seedsRun runs `go test -v` of pkgs in dir (a directory of the working copy)
// and returns its class and its log text. The -timeout of go test is the
// limit; the backstop above it only guards against a hung go tool.
func (r *runner) seedsRun(dir, name string, pkgs []string, run string, timeout time.Duration) (class, log string) {
	r.cleanFuzzCache()
	args := append([]string{"test"}, pkgs...)
	args = append(args, "-count=1", "-v", "-timeout", timeout.String())
	if run != "" {
		args = append(args, "-run", run)
	}
	log, err := r.goRun(dir, name+".seeds", timeout+2*time.Minute, args...)
	if log == "" && err != nil {
		return classError, ""
	}
	return classifyRun(err == nil, log), log
}

// seedsOutcome maps a run class to a plant outcome word and a detail with
// fixed text only.
func seedsOutcome(class string) (outcome, detail string) {
	switch class {
	case classFail:
		return KilledBySeeds, "-"
	case classPass:
		return Survived, "seeds only, planted run passed"
	case classSkip:
		return Skip, "the harness skipped itself"
	}
	return HarnessError, "seeds step did not build/run"
}

// seedsDefect is the planted run of one defect in seeds mode, in a working
// copy that already holds the library and the harness.
func (r *runner) seedsDefect(wd, name string, d Defect) Result {
	class, _ := r.seedsRun(wd, name, r.packagesArg(), "", 15*time.Minute)
	o, det := seedsOutcome(class)
	return Result{Defect: d, Outcome: o, Detail: det}
}

func (r *runner) packagesArg() []string {
	var pkgs []string
	for _, p := range r.packages {
		pkgs = append(pkgs, "./"+p+"/...")
	}
	return pkgs
}

// cleanField makes text safe as a TSV field.
func cleanField(s string) string {
	return strings.NewReplacer("\t", " ", "\n", " ", "\r", " ").Replace(s)
}
