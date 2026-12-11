package plant

import (
	"os"
	"path/filepath"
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
	class, log := r.seedsRun(wd, name, r.packagesArg(), "", 15*time.Minute)
	o, det := seedsOutcome(class)
	if class == classFail {
		o, det = r.judgeMarker(d, log, r.controlLog)
	}
	return Result{Defect: d, Outcome: o, Detail: det}
}

// markersMatch ports oh_markers_match: every part of markers (separated by
// " || ", fixed strings) occurs in log. No marker never matches.
func markersMatch(log, markers string) bool {
	if markers == "" {
		return false
	}
	for rest := markers; rest != ""; {
		m := rest
		if i := strings.Index(rest, " || "); i >= 0 {
			m, rest = rest[:i], rest[i+len(" || "):]
		} else {
			rest = ""
		}
		if !strings.Contains(log, m) {
			return false
		}
	}
	return true
}

// judgeMarker is the rule for a failed planted run of a defect with a marker,
// in the order oracle-health.sh applies it (the planted run has already
// happened: a harness that stays green never gets here, so a blind harness is
// survived, not wrong-marker):
//  1. the failure must print every part of the marker, else wrong-marker;
//  2. if the unmodified, green control run already prints every part, the
//     marker cannot name the planted defect (it is generic): wrong-marker,
//     unless the defect is on the exemption list;
//  3. otherwise killed-by-seeds.
//
// A defect with no marker is not checked. The detail names the marker, which
// comes from the defects file, never text of a run.
func (r *runner) judgeMarker(d Defect, planted, control string) (string, string) {
	if d.Marker == "" {
		return KilledBySeeds, "-"
	}
	switch {
	case !markersMatch(planted, d.Marker):
		return WrongMarker, cleanField("failed without: " + d.Marker)
	case !r.o.GenericExempt[d.ID] && markersMatch(control, d.Marker):
		return WrongMarker, cleanField("every marker already in the passing control log: " + d.Marker)
	}
	return KilledBySeeds, "-"
}

// LoadExempt reads the generic-marker exemption list: one defect id per line,
// blank lines and lines starting with '#' ignored. A directory is read as its
// file generic-markers-exempt.
func LoadExempt(path string) (map[string]bool, error) {
	if st, err := os.Stat(path); err == nil && st.IsDir() {
		path = filepath.Join(path, "generic-markers-exempt")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for _, l := range strings.Split(string(b), "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
			out[l] = true
		}
	}
	return out, nil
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
