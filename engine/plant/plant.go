// Package plant answers "does this harness find real bugs": it applies planted
// defects to copies of a clean library, runs a harness against each copy and
// counts the defects the harness fails on.
//
// The harness is untrusted code and it is executed. The caller is responsible
// for running this only in an isolated zone (no secrets, no network). This
// package copies harness files and hands them to the go tool; it never parses
// or prints them.
//
// Crash inputs can end up under <out>/logs and <out>/w. Nothing else it writes
// (results.tsv, controls.tsv, the returned Report) holds output of a run: only
// defect ids, fixed outcome words, package directory names and fuzz function
// names.
package plant

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/keyorixhq/corobix/engine/outcome"
	"github.com/keyorixhq/corobix/engine/telemetry"
)

// Outcomes of one run of the harness against one copy of the library.
const (
	KilledBySeeds = string(outcome.KilledBySeeds) // the tests and seed inputs fail
	KilledByFuzz  = string(outcome.KilledByFuzz)  // the seeds pass, a fuzz function finds a failure
	Survived      = string(outcome.Survived)      // everything passes
	HarnessError  = string(outcome.HarnessError)  // did not build or did not run: says nothing about the defect
	ControlFailed = string(outcome.ControlFailed) // entries mode: the entry's control is red
	WrongMarker   = string(outcome.WrongMarker)   // seeds mode: failed without the entry's marker
	Skip          = string(outcome.Skip)          // not run; the detail says why
	KnownBlind    = string(outcome.KnownBlind)    // survived, and listed as a known blind spot
)

// ControlOK is the controls.tsv outcome of a harness that passes on the clean library.
const ControlOK = "control-ok"

// Options of one run.
type Options struct {
	Lib      string        // clean library copy: a module root; it is copied, never changed
	Name     string        // library name matched against the lib column ("" = base name of Lib)
	Defects  string        // directory with defects.tsv and patches/<id>.patch
	Harness  string        // directory holding the aiharness* package directories
	Gen      string        // label of the gen column ("" = base name of Harness)
	Out      string        // result directory; must not exist
	FuzzTime time.Duration // per fuzz function; 0 runs the seeds only
	// Mode is ModeFuzz (default) or ModeSeeds. Seeds mode never fuzzes and
	// ignores FuzzTime: each run is one `go test -v` of the harness packages,
	// judged as oracle-health.sh judges it (see seeds.go). Its runs are not
	// repeated on harness-error.
	Mode string
	// GenericExempt lists defect ids that are not held to the generic-marker
	// rule (seeds.go); see LoadExempt. Their marker must still be printed.
	GenericExempt map[string]bool
	// Entries are defects of keyorix entries (FromEntries). With entries, Lib
	// is the tree root, Defects and Harness are not used, and Mode must be
	// seeds. Name defaults to the base name of Lib and Gen to "entries".
	Entries []Defect
	// Heavy runs the defects marked heavy; without it they are skipped.
	Heavy bool
	// RequireEnv maps the requirement names of Defect.Requires to the name of
	// an environment variable that must be set (non-empty) in the caller's
	// environment. The engine knows no requirement names of its own. Only the
	// variable name is ever reported, never its value.
	RequireEnv map[string]string
	// Getenv reads the caller's environment (nil = os.Getenv); for tests.
	Getenv func(string) string
	// CarryCache keeps one Go cache (the caller's GOCACHE, fuzz corpus
	// included) for all runs: what one defect's fuzzing stored can then change
	// the next defect's outcome, so results depend on the order. Off by
	// default: every run starts from an empty fuzz cache.
	CarryCache bool
	Progress   io.Writer // one line per finished run (nil = none)
	// Telemetry gets a start and end event and a result per run (nil = none).
	Telemetry *telemetry.Writer
}

// Result is one line of results.tsv.
type Result struct {
	Defect  Defect
	Outcome string
	Detail  string
	// Rerun is set when the first run ended in harness-error and the run was
	// repeated once; Outcome and Detail are then those of the second run and
	// First is the outcome of the first.
	Rerun bool
	First string
	// BlindFixed: a known-blind defect that was killed. The outcome stays the
	// kill; the entry can leave the known-blind list.
	BlindFixed bool
}

// Report is what a run found.
type Report struct {
	Gen, Lib      string
	ControlResult string // ControlOK or control-FAIL(<outcome>)
	ControlDetail string
	Results       []Result
	OtherLibs     int  // rows of defects.tsv that belong to another library
	Seeds         bool // the run was in seeds mode
}

// Invalid is a defect that is not counted, with the reason.
type Invalid struct{ ID, Reason string }

// Score is the number of killed defects out of the valid ones. A defect is
// invalid when the clean-library control failed (then all are) or its own run
// ended in harness-error.
func (r Report) Score() (killed, valid int, invalid []Invalid) {
	for _, x := range r.Results {
		switch {
		case x.Outcome == Skip:
			invalid = append(invalid, Invalid{x.Defect.ID, Skip + ": " + x.Detail})
		case x.Outcome == ControlFailed:
			invalid = append(invalid, Invalid{x.Defect.ID, ControlFailed + ": " + x.Detail})
		case r.ControlResult != "" && r.ControlResult != ControlOK:
			invalid = append(invalid, Invalid{x.Defect.ID, r.ControlResult})
		case x.Outcome == HarnessError:
			invalid = append(invalid, Invalid{x.Defect.ID, HarnessError + ": " + x.Detail})
		default:
			valid++
			if x.Outcome == KilledBySeeds || x.Outcome == KilledByFuzz {
				killed++
			}
		}
	}
	return killed, valid, invalid
}

var harnessName = regexp.MustCompile(`^aiharness[A-Za-z0-9_.-]*$`)

type runner struct {
	o        Options
	lib      string
	patches  string
	packages []string // names of the aiharness* directories
	goCache  string   // GOCACHE of the harness runs
	modCache string   // GOMODCACHE of the harness runs
	home     string   // HOME of the harness runs: an empty temp dir
	// controlLog is the log of the control run (seeds mode): the marker rule
	// compares the planted run against it.
	controlLog string
}

// testRunHook replaces runOne in tests (nil in production).
var testRunHook func(r *runner, wd, name string) (string, string)

// Run runs the control and then every defect of the library. An error means the
// run could not be carried out; what the harness did is in the Report.
func Run(o Options) (Report, error) {
	r := &runner{o: o}
	rep := Report{}
	var err error
	switch o.Mode {
	case "", ModeFuzz:
		r.o.Mode = ModeFuzz
	case ModeSeeds:
	default:
		return rep, fmt.Errorf("--mode %q: want seeds or fuzz", o.Mode)
	}
	rep.Seeds = r.o.Mode == ModeSeeds
	entriesMode := len(o.Entries) > 0
	if entriesMode && !rep.Seeds {
		return rep, fmt.Errorf("--entries runs in seeds mode only")
	}
	if r.lib, err = resolveDir(o.Lib); err != nil {
		return rep, fmt.Errorf("--lib: %w", err)
	}
	if _, err := os.Stat(filepath.Join(r.lib, "go.mod")); err != nil {
		return rep, fmt.Errorf("--lib: %s has no go.mod", o.Lib)
	}
	var hdir, ddir string
	if !entriesMode {
		if hdir, err = resolveDir(o.Harness); err != nil {
			return rep, fmt.Errorf("--harness: %w", err)
		}
		if ddir, err = resolveDir(o.Defects); err != nil {
			return rep, fmt.Errorf("--defects: %w", err)
		}
		r.patches = filepath.Join(ddir, "patches")
	}
	rep.Lib = o.Name
	if rep.Lib == "" {
		rep.Lib = filepath.Base(r.lib)
	}
	rep.Gen = o.Gen
	if rep.Gen == "" && hdir != "" {
		rep.Gen = filepath.Base(hdir)
	} else if rep.Gen == "" {
		rep.Gen = "entries"
	}
	// Both are used in file names and as TSV fields.
	if !safeName.MatchString(rep.Lib) || !safeName.MatchString(rep.Gen) {
		return rep, fmt.Errorf("library name %q and gen label %q must be letters, digits, '.', '_' or '-' (set --name, --gen)", rep.Lib, rep.Gen)
	}
	var defects []Defect
	if entriesMode {
		defects = o.Entries
	} else if defects, err = r.loadDefects(&rep, ddir); err != nil {
		return rep, err
	}
	if !entriesMode {
		if err := r.findPackages(hdir); err != nil {
			return rep, err
		}
		r.o.Harness = hdir
	}
	if _, err := exec.LookPath("patch"); err != nil {
		return rep, fmt.Errorf("the patch tool is needed: %w", err)
	}
	sources := []string{r.lib}
	if hdir != "" {
		sources = append(sources, hdir)
	}
	if r.o.Out, err = makeOut(o.Out, sources...); err != nil {
		return rep, err
	}

	if err := r.setupEnv(); err != nil {
		return rep, err
	}
	results, err := newTSV(filepath.Join(r.o.Out, "results.tsv"), "defect", "gen", "lib", "outcome", "detail", "rerun", "first")
	if err != nil {
		return rep, err
	}
	defer results.Close()
	controls, err := newTSV(filepath.Join(r.o.Out, "controls.tsv"), "gen", "lib", "outcome", "detail")
	if err != nil {
		return rep, err
	}
	defer controls.Close()

	// The control first: the clean library and the harness. An entry has a
	// control of its own instead (entryRun).
	if !entriesMode {
		if err := r.sharedControl(&rep, controls); err != nil {
			return rep, err
		}
	}
	// Defects run even after a failed control, so their raw outcomes are on
	// record; Score does not count them.
	for _, d := range defects {
		var res Result
		reason := r.skipReason(d)
		switch {
		case reason != "":
			res = Result{Defect: d, Outcome: Skip, Detail: reason}
			r.record("plant-defect", d.ID)(Skip)
		case entriesMode:
			done := r.record("plant-defect", d.ID)
			if res, err = r.entryRun(rep, d, controls); err != nil {
				return rep, err
			}
			res = applyKnownBlind(res)
			done(res.Outcome)
		default:
			if res, err = r.defectRun(rep, d); err != nil {
				return rep, err
			}
		}
		rep.Results = append(rep.Results, res)
		rerun, first := "-", "-"
		if res.Rerun {
			rerun, first = "rerun", res.First
		}
		if err := r.line(results, d.ID, rep.Gen, rep.Lib, res.Outcome, res.Detail, rerun, first); err != nil {
			return rep, err
		}
	}
	return rep, nil
}

// loadDefects reads defects.tsv and returns the rows of this library.
func (r *runner) loadDefects(rep *Report, ddir string) ([]Defect, error) {
	all, err := readDefects(filepath.Join(ddir, "defects.tsv"))
	if err != nil {
		return nil, err
	}
	var defects []Defect
	var libs []string
	seen := map[string]bool{}
	for _, d := range all {
		if !seen[d.Lib] {
			seen[d.Lib] = true
			libs = append(libs, d.Lib)
		}
		if d.Lib == rep.Lib {
			defects = append(defects, d)
		}
	}
	rep.OtherLibs = len(all) - len(defects)
	if len(defects) == 0 {
		return nil, fmt.Errorf("no defect for library %q in defects.tsv (it lists: %s); set --name", rep.Lib, strings.Join(libs, ", "))
	}
	return defects, nil
}

// findPackages lists the aiharness* directories of the harness directory.
func (r *runner) findPackages(hdir string) error {
	entries, err := filepath.Glob(filepath.Join(hdir, "aiharness*"))
	if err != nil {
		return err
	}
	for _, p := range entries {
		if st, err := os.Stat(p); err != nil || !st.IsDir() {
			continue
		}
		name := filepath.Base(p)
		if !harnessName.MatchString(name) {
			return fmt.Errorf("--harness: directory name %q has characters outside letters, digits, '.', '_', '-'", name)
		}
		if _, err := os.Lstat(filepath.Join(r.lib, name)); err == nil {
			return fmt.Errorf("--lib already contains %s: it is not a clean copy", name)
		}
		r.packages = append(r.packages, name)
	}
	if len(r.packages) == 0 {
		return fmt.Errorf("--harness: no aiharness* directory in %s", r.o.Harness)
	}
	return nil
}

// sharedControl runs the harness on the clean library and records it.
func (r *runner) sharedControl(rep *Report, controls *os.File) error {
	name := "ctl-" + rep.Gen + "-" + rep.Lib
	wd, err := r.prepare(name)
	if err != nil {
		return err
	}
	done := r.record("plant-control", rep.Gen+"/"+rep.Lib)
	var outcome, detail string
	if r.o.Mode == ModeSeeds {
		var class string
		class, r.controlLog = r.seedsRun(wd, name, r.packagesArg(), "", 15*time.Minute)
		outcome, detail = seedsOutcome(class)
		if class == classPass {
			detail = "seeds only"
		}
	} else {
		outcome, detail = r.run(wd, name)
	}
	rep.ControlResult, rep.ControlDetail = ControlOK, detail
	if outcome != Survived {
		rep.ControlResult = "control-FAIL(" + outcome + ")"
		done("control-FAIL:" + outcome)
	} else {
		done(ControlOK)
	}
	return r.line(controls, rep.Gen, rep.Lib, rep.ControlResult, detail)
}

// defectRun is the run of one defect of a defects.tsv, in either mode.
func (r *runner) defectRun(rep Report, d Defect) (Result, error) {
	name := d.ID + "-" + rep.Gen
	wd, err := r.prepare(name)
	if err != nil {
		return Result{}, err
	}
	done := r.record("plant-defect", d.ID)
	res := Result{Defect: d, Outcome: HarnessError, Detail: "patch does not apply"}
	if r.applyPatch(wd, name, d.ID) {
		if r.o.Mode == ModeSeeds {
			res = r.seedsDefect(wd, name, d)
		} else {
			res.Outcome, res.Detail = r.run(wd, name)
		}
		if res.Outcome == HarnessError && r.o.Mode != ModeSeeds {
			// Rerun once, on a fresh copy; only this outcome is repeated.
			res.First, res.Rerun = HarnessError, true
			if wd, err = r.prepare(name); err != nil {
				return res, err
			}
			if r.applyPatch(wd, name, d.ID) {
				res.Outcome, res.Detail = r.run(wd, name)
			}
		}
	}
	res = applyKnownBlind(res)
	done(res.Outcome)
	return res, nil
}

// record marks the start of one run in the telemetry; the returned function
// records its end and outcome. Only ids and fixed outcome words go there.
func (r *runner) record(kind, id string) func(outcome string) {
	id = telemetry.CleanID(id)
	start := time.Now()
	r.o.Telemetry.Event(kind, telemetry.Start, id, nil)
	return func(outcome string) {
		r.o.Telemetry.Event(kind, telemetry.End, id, map[string]string{"outcome": outcome})
		r.o.Telemetry.Result(telemetry.Result{Kind: kind, ID: id, Outcome: outcome, WallS: time.Since(start).Seconds()})
	}
}

func (r *runner) line(f *os.File, fields ...string) error {
	s := strings.Join(fields, "\t") + "\n"
	if r.o.Progress != nil {
		fmt.Fprint(r.o.Progress, s)
	}
	_, err := f.WriteString(s)
	return err
}

func newTSV(path string, header ...string) (*os.File, error) {
	f, err := os.Create(path)
	if err != nil {
		return nil, err
	}
	if _, err := f.WriteString(strings.Join(header, "\t") + "\n"); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// prepare makes a fresh working copy: the clean library with the harness
// packages at its root, so they can import it by its module path.
func (r *runner) prepare(name string) (string, error) {
	wd := filepath.Join(r.o.Out, "w", name)
	if err := os.RemoveAll(wd); err != nil { // a rerun starts from a fresh copy
		return "", err
	}
	if err := copyTree(r.lib, wd, true); err != nil {
		return "", fmt.Errorf("copying the library: %w", err)
	}
	for _, p := range r.packages {
		src, err := filepath.EvalSymlinks(filepath.Join(r.o.Harness, p))
		if err != nil {
			return "", err
		}
		if err := copyTree(src, filepath.Join(wd, p), false); err != nil {
			return "", fmt.Errorf("copying %s: %w", p, err)
		}
	}
	return wd, nil
}

func (r *runner) log(name string) string { return filepath.Join(r.o.Out, "logs", name+".log") }

func (r *runner) applyPatch(wd, name, id string) bool {
	return r.applyPatchFile(wd, name, filepath.Join(r.patches, id+".patch"))
}

// applyPatchFile applies one patch file to the working copy with patch -p1.
func (r *runner) applyPatchFile(wd, name, path string) bool {
	log, err := os.OpenFile(r.log(name+".patch"), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return false
	}
	defer log.Close()
	if err := ApplyPatch(wd, path, log); err != nil {
		_, _ = log.WriteString(err.Error() + "\n")
		return false
	}
	return true
}

// ApplyPatch applies one patch file to the tree at wd with patch -p1. It is the
// one place the patch command is run for planted defects (plant and vdiff plant).
// Output of patch goes to log (may be nil).
func ApplyPatch(wd, path string, log io.Writer) error {
	in, err := os.Open(path)
	if err != nil {
		return err
	}
	defer in.Close()
	// --forward: an already applied patch fails instead of asking a question.
	cmd := exec.Command("patch", "-p1", "--silent", "--forward")
	cmd.Dir, cmd.Stdin, cmd.Stdout, cmd.Stderr = wd, in, log, log
	return cmd.Run()
}

// goRun runs the go tool in wd with all output going to the log file, and
// returns the log text. A file, not a pipe: a test process that outlives its
// parent cannot keep us waiting.
func (r *runner) goRun(wd, logName string, limit time.Duration, args ...string) (string, error) {
	path := r.log(logName)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return "", err
	}
	defer f.Close()
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	cmd := exec.CommandContext(ctx, "go", args...)
	cmd.Dir, cmd.Env = wd, r.goEnv(wd)
	cmd.Stdout, cmd.Stderr = f, f
	runErr := cmd.Run()
	if ctx.Err() != nil {
		return "", fmt.Errorf("timed out after %s", limit)
	}
	out, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return string(out), runErr
}

// setupEnv fixes the Go caches and HOME of the harness runs. The harness is
// untrusted code: it gets an allow-listed environment (see goEnv), a HOME that
// is an empty directory under --out, and by default a private GOCACHE.
func (r *runner) setupEnv() error {
	r.home = filepath.Join(r.o.Out, "home")
	if err := os.MkdirAll(r.home, 0o700); err != nil {
		return err
	}
	r.goCache = filepath.Join(r.o.Out, "gocache")
	if r.o.CarryCache {
		r.goCache = callerGo("GOCACHE")
	}
	if err := os.MkdirAll(r.goCache, 0o700); err != nil {
		return err
	}
	r.modCache = callerGo("GOMODCACHE")
	return nil
}

// callerGo returns a Go setting as the caller sees it (environment, then the
// go env file). It is read here because HOME is replaced for the harness.
func callerGo(name string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	out, err := exec.Command("go", "env", name).Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// cleanFuzzCache gives a run an empty fuzz cache (it is a subdirectory of the
// private GOCACHE) unless the caller asked to carry it over.
func (r *runner) cleanFuzzCache() {
	if !r.o.CarryCache {
		_ = os.RemoveAll(filepath.Join(r.goCache, "fuzz"))
	}
}

// run is one run of the harness against wd, from a clean fuzz cache.
func (r *runner) run(wd, name string) (string, string) {
	r.cleanFuzzCache()
	if testRunHook != nil {
		return testRunHook(r, wd, name)
	}
	return r.runOne(wd, name)
}

// goEnv is the whole environment of a harness subprocess: an allow-list. Tokens,
// proxy credentials and SSH_AUTH_SOCK of the caller never reach it.
func (r *runner) goEnv(wd string) []string {
	env := []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + r.home,
		"GOCACHE=" + r.goCache,
		"GOFLAGS=-p=2",
		"GOTOOLCHAIN=local",
		"GOMAXPROCS=2",
		"GOWORK=off",
		"GOPROXY=off",
		"PWD=" + wd,
	}
	if r.modCache != "" {
		env = append(env, "GOMODCACHE="+r.modCache)
	}
	for _, k := range []string{"LANG", "TMPDIR"} {
		if v := os.Getenv(k); v != "" {
			env = append(env, k+"="+v)
		}
	}
	return env
}

// goLines runs a go query and returns the lines of its standard output.
func (r *runner) goLines(wd string, args ...string) ([]string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "go", args...)
	cmd.Dir, cmd.Env = wd, r.goEnv(wd)
	cmd.WaitDelay = 10 * time.Second
	out, err := cmd.Output()
	return strings.Fields(string(out)), err
}

var (
	testFailed = regexp.MustCompile(`(?m)--- FAIL|^FAIL\s`)
	// notRun matches what the go tool itself prints when nothing ran: the
	// summary line of a package that did not build or set up, or a missing
	// package, always at the start of a line. Compiler text such as
	// "undefined: x" is not looked at: a failing test's message is indented
	// and may say anything, and a real build failure has the summary line.
	notRun     = regexp.MustCompile(`(?m)^FAIL\s+\S+\s+\[(build|setup) failed\]|^(\S+:\d+(:\d+)?: )?cannot find package`)
	fuzzFailed = regexp.MustCompile(`Failing input written|--- FAIL: Fuzz`)
	fuzzName   = regexp.MustCompile(`^Fuzz[\p{L}\p{N}_]{0,100}$`)
)

// seedOutcome judges a failed run of the tests: a test failure kills the
// defect, anything that looks like a build or setup problem does not.
func seedOutcome(log string) (outcome, detail string) {
	if testFailed.MatchString(log) && !notRun.MatchString(log) {
		return KilledBySeeds, "-"
	}
	return HarnessError, "seeds step did not build/run"
}

// runOne runs the harness in wd: first its tests and seeds, then each fuzz
// function in turn until one fails.
func (r *runner) runOne(wd, name string) (outcome, detail string) {
	var pkgs []string
	for _, p := range r.packages {
		pkgs = append(pkgs, "./"+p+"/...")
	}
	// go test stops itself after 10 minutes; the longer limit is a backstop.
	log, err := r.goRun(wd, name+".seeds", 15*time.Minute, append([]string{"test", "-count=1"}, pkgs...)...)
	if err != nil {
		if log == "" {
			return HarnessError, "seeds step did not build/run"
		}
		return seedOutcome(log)
	}
	paths, err := r.goLines(wd, append([]string{"list", "-f", "{{.ImportPath}}"}, pkgs...)...)
	if err != nil {
		return HarnessError, "go list failed"
	}
	ran := 0
	for _, pk := range paths {
		base := pk[strings.LastIndex(pk, "/")+1:]
		names, err := r.goLines(wd, "test", "-list", "^Fuzz", pk)
		if err != nil {
			return HarnessError, "listing fuzz functions failed"
		}
		for _, fz := range names {
			if !fuzzName.MatchString(fz) {
				continue
			}
			ran++
			if r.o.FuzzTime <= 0 {
				continue
			}
			log, err := r.goRun(wd, fmt.Sprintf("%s.fuzz.%d", name, ran), r.o.FuzzTime+10*time.Minute,
				"test", "-run", "^$", "-fuzz", "^"+fz+"$", "-fuzztime", r.o.FuzzTime.String(),
				"-fuzzminimizetime", "0s", "-parallel", "2", pk)
			if err == nil {
				continue
			}
			if fuzzFailed.MatchString(log) {
				return KilledByFuzz, safeDetail(base) + " " + fz
			}
			return HarnessError, "fuzz " + safeDetail(base) + " " + fz + " did not run"
		}
	}
	switch {
	case ran == 0:
		return HarnessError, "no Fuzz function found"
	case r.o.FuzzTime <= 0:
		return Survived, fmt.Sprintf("seeds only, %d fuzz functions not fuzzed", ran)
	}
	return Survived, fmt.Sprintf("%d fuzz functions x %s", ran, r.o.FuzzTime)
}

// safeDetail keeps a package directory name only if it is a plain one.
func safeDetail(s string) string {
	if safeName.MatchString(s) {
		return s
	}
	return "?"
}
