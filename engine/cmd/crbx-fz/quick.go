package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/keyorixhq/corobix/engine/changed"
	"github.com/keyorixhq/corobix/engine/discover"
	"github.com/keyorixhq/corobix/engine/finding"
	"github.com/keyorixhq/corobix/engine/fuzzconf"
	"github.com/keyorixhq/corobix/engine/gate"
	"github.com/keyorixhq/corobix/engine/harness"
	"github.com/keyorixhq/corobix/engine/health"
	"github.com/keyorixhq/corobix/engine/jobs"
	"github.com/keyorixhq/corobix/engine/known"
	fzrun "github.com/keyorixhq/corobix/engine/run"
	"github.com/keyorixhq/corobix/engine/sarif"
	"github.com/keyorixhq/corobix/engine/target"
	"github.com/keyorixhq/corobix/engine/telemetry"
	"github.com/keyorixhq/corobix/engine/triage"
)

const defaultQuickTime = 20 * time.Second

// Under --total a target gets at least minShare of fuzzing time or none: a shorter
// run would only say "nothing found" about code it barely touched. A tenth of the
// budget is kept for confirming findings and the checks after them.
const (
	minShare       = 3 * time.Second
	totalReserveDv = 10
)

// share is the fuzzing time the next target gets under a total budget: its equal
// part of what is left (after the reserve), capped by the per-target time. ok is
// false when that part is below minShare, which means stop.
func share(total, elapsed time.Duration, left int, per time.Duration) (time.Duration, bool) {
	if total <= 0 {
		return per, true
	}
	if left < 1 {
		left = 1
	}
	rest := total - total/totalReserveDv - elapsed
	d := rest / time.Duration(left)
	if d > per {
		d = per
	}
	return d, d >= minShare
}

type quickOut struct {
	Module string   `json:"module"`
	Fuzzed int      `json:"fuzzed"`
	NotRun []string `json:"not_run,omitempty"`
	// SeedHits lists targets whose starting input already fails inside the target (a panic, a
	// loop that does not end, a check that fired): candidate findings on documented input. They
	// are not found by fuzzing. The failing input is left out and the target is fuzzed; when that
	// was not possible (every input fails) the target is also in not_run.
	SeedHits []string `json:"seed_hits,omitempty"`
	// NoTime lists targets that were never fuzzed because the --total budget ran out.
	// "0 findings" next to a non-empty list means "not all checked", not "all clear".
	NoTime []string `json:"no_time,omitempty"`
	// HarnessShape is the form of the generated harnesses (harness.Shape): two runs
	// with different shapes are not like for like where a harness changed.
	HarnessShape int `json:"harness_shape"`
	// Cgo lists fuzzed targets of packages that use cgo. Go's fuzzer sees only the Go side of
	// them: a memory error in C is invisible unless ASan is true (they were built with
	// AddressSanitizer, quick --asan).
	Cgo  []string `json:"cgo,omitempty"`
	ASan bool     `json:"asan,omitempty"`
	// SeedCost lists targets whose starting inputs show more than linear cost. The
	// targets are still fuzzed; the starting inputs are not judged while fuzzing.
	SeedCost []string `json:"seed_cost,omitempty"`
	// Gate is the quality verdict of every generated harness (package gate). GateRejected lists
	// the harnesses it rejected: they were not fuzzed, which says nothing about the code.
	Gate         []quickGate   `json:"gate,omitempty"`
	GateRejected []string      `json:"gate_rejected,omitempty"`
	Findings     []quickFinder `json:"findings"`
	// ResourceFlaky lists timeout and out-of-memory failures that did not fail every quiet replay
	// (--confirm-runs). They are not findings: not in "findings", not in the count, not in SARIF or
	// the finding records, and they do not change the exit code. A person may look.
	ResourceFlaky []quickFlaky `json:"resource_flaky,omitempty"`
}

// quickFlaky is one target whose timeout or out-of-memory failure is class resource-flaky.
type quickFlaky struct {
	Target    string `json:"target"`
	Class     string `json:"class"`     // always "resource-flaky"
	WasClass  string `json:"was_class"` // the class the failure had before the replays: timeout or out-of-memory
	File      string `json:"file"`
	Line      int    `json:"line"`
	Confirmed string `json:"confirmed"` // failed/runs, for example "2/5"
	Runs      int    `json:"runs"`
	Failed    int    `json:"failed"`
	// LongLimit is "hang" or "slow" for a timeout (one more replay with the call limit raised
	// to 5 times the standard one), absent otherwise.
	LongLimit string `json:"long_limit,omitempty"`
	Verdict   string `json:"verdict"` // plain-language reason
}

// quickGate is one target's gate result in the JSON report.
type quickGate struct {
	Target string `json:"target"`
	gate.GateResult
}

// quickRes is what one target of the run came to; the results are merged in target order.
type quickRes struct {
	done    bool
	notRun  []string
	seedHit string
	noTime  string
	fuzzed  bool
	found   *fzrun.Finding
	flaky   *fzrun.Finding // class is the class that was confirmed; Resource holds the counts
}

type quickFinder struct {
	Target    string `json:"target"`
	Class     string `json:"class"`
	Rating    string `json:"rating"`
	File      string `json:"file"`
	Line      int    `json:"line"`
	Signature string `json:"signature"`
	// Internal: the target is in an internal/ package; check that a public entry point reaches it
	// before taking the finding as a defect.
	Internal bool `json:"internal,omitempty"`
	// Checks after the finding. Absent when not asked for or not applicable.
	ReplayedAlone   bool                   `json:"replayed_alone,omitempty"`   // the kept input fails again when replayed alone
	Confirmation    *fzrun.Confirmation    `json:"confirmation,omitempty"`     // cost findings: measured again in a quiet process
	ResourceConfirm *fzrun.ResourceConfirm `json:"resource_confirm,omitempty"` // timeout and out-of-memory: replayed in a quiet process, all runs failed
	Against         *againstOut            `json:"against,omitempty"`          // --against: the same input on another tree
	Newer           *newerOut              `json:"newer,omitempty"`            // --newer: the same input on the newest version in the module cache
	Known           *knownOut              `json:"known,omitempty"`            // --known: advisories that name this package
	// --reproduce: runs and fails per mode of the kept input (reproduction contract); the verdict is derived from them.
	Reproduction *reproOut `json:"reproduction,omitempty"`
}

// cmdQuick is the one-command path for a project that has nothing set up:
// discover, write and check the harnesses, fuzz each target for a short time,
// classify what failed and report it (text, and SARIF for code scanning).
func cmdQuick(args []string, stdout, stderr io.Writer) int {
	started := time.Now()
	fs := flag.NewFlagSet("quick", flag.ContinueOnError)
	fs.SetOutput(stderr)
	per := fs.Duration("time", 0, "fuzzing time per target (default: DEFAULT_FUZZTIME of --conf, else 20s)")
	total := fs.Duration("total", 0, "wall-clock budget for the whole run (discovery, harnesses, fuzzing); each target gets an equal part of what is left, at most --time; targets that get no time are listed. A tenth is kept for checking findings. 0 = no limit")
	max := fs.Int("max", 10, "fuzz at most this many targets (0 = all)")
	exclude := fs.String("exclude", "", "comma-separated substrings of package paths to skip")
	since := fs.String("since", "", "fuzz only functions in packages with Go files changed since this git ref (for a pull request: the base branch)")
	only := fs.String("target", "", "fuzz only the target with this id (as shown by discover)")
	conf := fs.String("conf", "", "a corobix fuzz.conf: MODULE_DIR and DEFAULT_FUZZTIME are read from it (never executed)")
	sarifPath := fs.String("sarif", "", "write SARIF 2.1.0 results to this file (- for stdout)")
	libraryVersion := fs.String("library-version", "", "version of the fuzzed library recorded in each finding (library_version); default: the git tag that points at HEAD of the checkout, else none")
	findingsDir := fs.String("findings", "", "write one registry record (finding.json, schema "+finding.Schema+") per finding into this directory")
	asJSON := fs.Bool("json", false, "machine-readable summary on stdout")
	keep := fs.Bool("keep", false, "keep DIR/.crbx-fz when nothing was found (it is kept when something was)")
	against := fs.String("against", "", "check each finding's kept input on this other tree of the same module (for example the fixed version): same problem there = not tied to the difference between the trees")
	newer := fs.Bool("newer", false, "check each finding's kept input on the newest version of the module in the local module cache (no network)")
	latest := fs.Bool("latest", false, "with --newer: ask the Go module proxy for the latest release and check that when the cache is behind; USES THE NETWORK and sends the module path only")
	proxy := fs.String("proxy", defaultProxy, "Go module proxy used by --latest")
	knownFlag := fs.Bool("known", false, "look each finding up in the OSV advisory database; USES THE NETWORK and sends the module path only")
	osvURL := fs.String("osv-url", known.DefaultURL, "OSV query endpoint used by --known")
	jf := addJobsFlags(fs)
	telemetryDir := fs.String("telemetry", "", telemetryHelp)
	reproduce := fs.Bool("reproduce", false, "replay each finding's kept input in the default matrix of the reproduction contract (cold-input x3, warm-function x1) and report runs and fails per mode with the derived verdict")
	noGate := fs.Bool("no-gate", false, "debugging: skip the harness quality gate (compiles, does not crash by itself, reaches the target); without it a harness the gate rejects is not fuzzed")
	confirmRuns := fs.Int("confirm-runs", fzrun.DefaultConfirmRuns, "replay the saved input of a timeout or out-of-memory failure this many times in a quiet process (allowed "+strconv.Itoa(fzrun.MinConfirmRuns)+" to "+strconv.Itoa(fzrun.MaxConfirmRuns)+"); a failure that does not fail every time is reported as resource-flaky, not as a finding. Other classes are not replayed this way")
	asan := fs.Bool("asan", false, "build targets of packages that use cgo with AddressSanitizer (go test -asan) so memory errors in C code are found; Linux amd64/arm64/loong64 with gcc or clang, otherwise it refuses to run")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	nJobs, parallel, jok := jf.resolve("quick", stderr)
	if !jok {
		return 2
	}
	if err := fzrun.ValidConfirmRuns(*confirmRuns); err != nil {
		fmt.Fprintln(stderr, "crbx-fz quick:", err)
		return 2
	}
	if fs.NArg() > 1 {
		fmt.Fprintln(stderr, "crbx-fz quick: at most one DIR")
		return 2
	}
	dir := ""
	if fs.NArg() == 1 {
		dir = fs.Arg(0)
	}
	budget := *per
	if *conf != "" {
		c, err := fuzzconf.Read(*conf)
		if err != nil {
			fmt.Fprintln(stderr, "crbx-fz quick:", err)
			return 2
		}
		for _, k := range c.Ignored {
			fmt.Fprintf(stderr, "crbx-fz quick: %s in %s needs shell expansion; ignored (write a plain value)\n", k, *conf)
		}
		if c.BadFuzzTime != "" {
			fmt.Fprintf(stderr, "crbx-fz quick: DEFAULT_FUZZTIME %q is not a duration; ignored\n", c.BadFuzzTime)
		}
		if dir == "" && c.ModuleDir != "" {
			dir = c.ModuleDir
			if !filepath.IsAbs(dir) {
				dir = filepath.Join(filepath.Dir(*conf), dir)
			}
		}
		if budget == 0 {
			budget = c.FuzzTime
		}
	}
	if dir == "" {
		dir = "."
	}
	if budget == 0 {
		budget = defaultQuickTime
	}
	root, err := filepath.Abs(dir)
	if err != nil {
		fmt.Fprintln(stderr, "crbx-fz quick:", err)
		return 2
	}
	if r, err := filepath.EvalSymlinks(root); err == nil {
		root = r
	}
	var ex []string
	if *exclude != "" {
		ex = strings.Split(*exclude, ",")
	}
	limit := *max
	if *only != "" || *since != "" {
		limit = 0 // choose from every target, cap afterwards
	}
	res, err := discover.Scan(discover.Options{Root: root, Exclude: ex, Max: limit})
	if err != nil {
		fmt.Fprintln(stderr, "crbx-fz quick:", err)
		return 2
	}
	targets := res.Targets
	if *only != "" {
		targets = nil
		for _, t := range res.Targets {
			if t.ID == *only {
				targets = append(targets, t)
			}
		}
		if len(targets) == 0 {
			fmt.Fprintf(stderr, "crbx-fz quick: no target %q in %s\n", *only, res.Module)
			return 2
		}
	}
	if *since != "" {
		files, err := changed.Files(root, *since)
		if err != nil {
			fmt.Fprintln(stderr, "crbx-fz quick:", err)
			return 2
		}
		targets = changed.Filter(targets, files)
		if *max > 0 && len(targets) > *max {
			targets = targets[:*max]
		}
		if len(targets) == 0 {
			fmt.Fprintf(stderr, "crbx-fz quick: no fuzz target in code changed since %s\n", *since)
			return emptyQuick(*sarifPath, *asJSON, res.Module, stdout, stderr)
		}
	}
	logf := func(f string, a ...interface{}) { fmt.Fprintf(stderr, f+"\n", a...) }
	fzOpts := fzrun.Options{ASan: *asan}
	if *asan {
		for _, t := range targets {
			if !t.Cgo {
				continue
			}
			if ok, why := fzrun.ASanSupported(runtime.GOOS, runtime.GOARCH); !ok {
				fmt.Fprintln(stderr, "crbx-fz quick: --asan:", why)
				return 2
			}
			break
		}
	}
	if err := harness.Generate(root, targets, harness.Options{}); err != nil {
		fmt.Fprintln(stderr, "crbx-fz quick:", err)
		return 2
	}
	harness.Validate(root, targets, logf)
	if !*noGate {
		harness.ApplyGate(root, targets, logf)
	}

	out := quickOut{Module: res.Module, HarnessShape: harness.Shape, Findings: []quickFinder{}}
	for _, t := range targets {
		if t.Gate != nil {
			out.Gate = append(out.Gate, quickGate{Target: t.DisplayName(), GateResult: *t.Gate})
			if t.Gate.Rejected() {
				out.GateRejected = append(out.GateRejected, t.DisplayName()+": "+t.Gate.Verdict+": "+t.Gate.FirstError)
			}
		}
		if t.SeedCost != "" {
			out.SeedCost = append(out.SeedCost, t.DisplayName()+": "+t.SeedCost)
		}
		if t.SeedHit != "" {
			out.SeedHits = append(out.SeedHits, t.DisplayName()+": "+t.SeedHit)
		}
	}
	var found, flaky []fzrun.Finding
	left := 0
	for _, t := range targets {
		if t.Status == harness.StatusValidated || t.Status == harness.StatusUnchecked {
			left++
		}
	}
	fzOpts.Parallel = parallel
	fzOpts.ConfirmRuns = *confirmRuns
	ctx := context.Background()
	if nJobs > 1 {
		// Concurrent targets: a signal stops new targets, the running ones are waited for.
		var stop context.CancelFunc
		ctx, stop = signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
		defer stop()
		context.AfterFunc(ctx, stop) // the next signal ends the process the usual way
	}
	// Each target has its own harness directory, so concurrent targets share no testdata and
	// no fuzz cache. The results are gathered per target and merged in target order.
	tel, terr := openTelemetry(*telemetryDir)
	if terr != nil {
		fmt.Fprintln(stderr, "crbx-fz quick: --telemetry:", terr)
		return 2
	}
	results := fuzzTargets(ctx, root, targets, nJobs, *total, started, budget, left, logf, fzrun.FuzzOneWith, res.Module, fzOpts, tel, *jf.privateCache)
	warnTelemetry(stderr, "quick", tel)
	for i, t := range targets {
		r := results[i]
		if !r.done {
			continue
		}
		out.NotRun = append(out.NotRun, r.notRun...)
		if r.seedHit != "" {
			out.SeedHits = append(out.SeedHits, r.seedHit)
		}
		if r.noTime != "" {
			out.NoTime = append(out.NoTime, r.noTime)
		}
		if r.fuzzed {
			out.Fuzzed++
			if t.Cgo {
				out.Cgo = append(out.Cgo, t.DisplayName())
				if fzOpts.UsesASan(t) {
					out.ASan = true
				}
			}
		}
		if r.found != nil {
			found = append(found, *r.found)
		}
		if r.flaky != nil {
			flaky = append(flaky, *r.flaky)
		}
	}
	if ctx.Err() != nil {
		fmt.Fprintln(stderr, "crbx-fz quick: interrupted; the running targets were finished, the rest was not fuzzed")
		return 2
	}
	found = fzrun.Dedupe(found)
	for _, f := range fzrun.Dedupe(flaky) {
		file, line := f.Location(root)
		out.ResourceFlaky = append(out.ResourceFlaky, newQuickFlaky(f, file, line))
	}
	otherRoot := ""
	if *against != "" {
		o, err := filepath.Abs(*against)
		if err != nil {
			fmt.Fprintln(stderr, "crbx-fz quick:", err)
			return 2
		}
		if r, err := filepath.EvalSymlinks(o); err == nil {
			o = r
		}
		otherRoot = o
	}
	for _, f := range found {
		file, line := f.Location(root)
		q := quickFinder{Target: f.Target.ID, Class: f.Class, Rating: f.Rating.Label, File: file, Line: line, Signature: f.Signature, Internal: f.Target.Internal,
			ReplayedAlone: f.Replayed, Confirmation: f.Confirm, ResourceConfirm: f.Resource}
		if otherRoot != "" {
			logf("checking %s on %s", f.Target.ID, otherRoot)
			a := compare(f, otherRoot)
			q.Against = &a
		}
		if *newer {
			logf("checking %s on the newest %s in the module cache", f.Target.ID, res.Module)
			n := checkNewer(root, res.Module, f, latestFor(*latest, *proxy))
			q.Newer = &n
		}
		if *reproduce {
			logf("replaying %s (cold-input x3, warm-function x1)", f.Target.ID)
			q.Reproduction = reproduceFinding(root, f, fzOpts)
		}
		if *knownFlag {
			logf("looking up %s in %s", f.Target.ID, *osvURL)
			k := lookupKnown(*osvURL, res.Module, f)
			q.Known = &k
		}
		out.Findings = append(out.Findings, q)
	}

	if *sarifPath != "" {
		if err := writeSarif(*sarifPath, stdout, sarif.Build(version, found, root)); err != nil {
			fmt.Fprintln(stderr, "crbx-fz quick:", err)
			return 2
		}
	}
	if *findingsDir != "" {
		recs := make([]finding.Record, 0, len(found))
		for _, f := range found {
			recs = append(recs, finding.New(f, finding.Options{
				Module: res.Module, Version: version, Root: root, Commit: headCommit(root), Now: time.Now(),
				LibraryVersion: libVersion(*libraryVersion, root),
			}))
		}
		paths, err := finding.WriteDir(*findingsDir, recs)
		if err != nil {
			fmt.Fprintln(stderr, "crbx-fz quick:", err)
			return 2
		}
		for _, p := range paths {
			fmt.Fprintln(stderr, "wrote", p)
		}
	}
	switch {
	case *asJSON:
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(out)
	case *sarifPath == "-":
		// stdout carries the SARIF document; the summary goes to stderr
		printQuick(stderr, out, found)
	default:
		printQuick(stdout, out, found)
	}
	if len(found) == 0 && !*keep {
		_ = os.RemoveAll(harness.WorkDir(root))
	} else {
		fmt.Fprintf(stderr, "kept %s (reproduce with: crbx-fz quick --target <id> %s)\n", harness.WorkDir(root), dir)
	}
	if len(found) > 0 {
		return 1
	}
	return 0
}

// emptyQuick reports a run with nothing to fuzz as a clean result: a pull
// request that touches no fuzzable code must not fail, and its SARIF is valid.
func emptyQuick(sarifPath string, asJSON bool, module string, stdout, stderr io.Writer) int {
	if sarifPath != "" {
		if err := writeSarif(sarifPath, stdout, sarif.Build(version, nil, "")); err != nil {
			fmt.Fprintln(stderr, "crbx-fz quick:", err)
			return 2
		}
	}
	if asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(quickOut{Module: module, Findings: []quickFinder{}})
	}
	return 0
}

// headCommit is the revision of the code under test, "" when root is not a git
// checkout or git is missing: a record without a commit is still valid.
func headCommit(root string) string {
	out, err := exec.Command("git", "-C", root, "rev-parse", "HEAD").Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// libVersion is the version of the fuzzed library for a record: the flag when
// given, else the tag that points exactly at HEAD, else "" (the field is then
// left out; it is never guessed from a branch name or a commit).
func libVersion(flagVal, root string) string {
	if flagVal != "" {
		return flagVal
	}
	out, err := exec.Command("git", "-C", root, "describe", "--tags", "--exact-match", "HEAD").Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func writeSarif(path string, stdout io.Writer, l sarif.Log) error {
	if path == "-" {
		return sarif.Write(stdout, l)
	}
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	if err := sarif.Write(f, l); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func printQuick(w io.Writer, out quickOut, found []fzrun.Finding) {
	fmt.Fprintf(w, "%s: fuzzed %d target(s), %d finding(s)\n", out.Module, out.Fuzzed, len(found))
	fmt.Fprintf(w, "harness shape %d\n", out.HarnessShape)
	if len(out.Cgo) > 0 {
		if out.ASan {
			fmt.Fprintf(w, "cgo: %d target(s) call C code and were built with AddressSanitizer: %s\n", len(out.Cgo), strings.Join(out.Cgo, ", "))
		} else {
			fmt.Fprintf(w, "cgo: %d target(s) call C code; Go's fuzzer does not see memory errors in C (add --asan on Linux): %s\n", len(out.Cgo), strings.Join(out.Cgo, ", "))
		}
	}
	for _, g := range out.Gate {
		fmt.Fprintln(w, g.Line(g.Target))
	}
	if len(out.GateRejected) > 0 {
		fmt.Fprintf(w, "REJECTED by the harness gate, NOT fuzzed (%d target(s)); this is not \"no bugs found\", nothing was checked there:\n", len(out.GateRejected))
		for _, s := range out.GateRejected {
			fmt.Fprintf(w, "  %s\n", s)
		}
	}
	for _, s := range out.SeedHits {
		fmt.Fprintf(w, "SEED HIT (a starting input fails inside the target; not found by fuzzing): %s\n", s)
	}
	for _, s := range out.SeedCost {
		fmt.Fprintf(w, "starting input costs more than linear (target still fuzzed): %s\n", s)
	}
	if len(out.NoTime) > 0 {
		fmt.Fprintf(w, "NOT FUZZED, the --total budget ran out (%d target(s)): %s\n", len(out.NoTime), strings.Join(out.NoTime, ", "))
	}
	for i, q := range out.Findings {
		fmt.Fprintf(w, "%3d. [%s] %s  %s  %s:%d\n", i+1, q.Rating, q.Target, q.Class, q.File, q.Line)
		fmt.Fprintf(w, "       %s\n", found[i].Rating.Rule)
		if q.Internal {
			fmt.Fprintf(w, "       internal package: check that a public entry point reaches it\n")
		}
		if c := q.ResourceConfirm; c != nil {
			fmt.Fprintf(w, "       %s\n", c.Summary())
		}
		if c := q.Confirmation; c != nil {
			fmt.Fprintf(w, "       measured again: %s: %s\n", c.Verdict, c.Reason)
			if c.Error != "" {
				fmt.Fprintf(w, "       (measurement error: %s)\n", c.Error)
			}
		}
		if a := q.Against; a != nil {
			fmt.Fprintf(w, "       on %s: %s", a.Dir, a.Relation)
			switch a.Relation {
			case relBoth:
				fmt.Fprint(w, " (the same input shows it there too: not tied to the difference between the trees)")
			case relOnlyHere:
				fmt.Fprint(w, " (not shown there: may be tied to the difference between the trees)")
			}
			if a.Note != "" {
				fmt.Fprintf(w, " [%s]", a.Note)
			}
			fmt.Fprintln(w)
		}
		if n := q.Newer; n != nil {
			if n.Version == "" || n.Verdict == "" {
				fmt.Fprintf(w, "       newer version: not checked (%s)\n", n.Note)
			} else if n.Source != "proxy" && n.Latest == "" && n.Note != "" {
				fmt.Fprintf(w, "       newest in module cache %s: %s: %s [%s]\n", n.Version, n.Verdict, n.Reason, n.Note)
			} else {
				where := "newest in module cache"
				if n.Source == "proxy" {
					where = "latest release from the proxy"
					if n.CacheOld != "" {
						where += " (module cache is behind: " + n.CacheOld + ")"
					}
				} else if n.Latest != "" {
					where = "latest release (also the newest in the module cache)"
				}
				tail := ""
				if n.Source != "proxy" && n.Latest == "" {
					tail = " (the cache may be behind the latest release: add --latest to check)"
				}
				fmt.Fprintf(w, "       %s %s: %s: %s%s\n", where, n.Version, n.Verdict, n.Reason, tail)
			}
		}
		if k := q.Known; k != nil {
			if len(k.Advisories) == 0 {
				fmt.Fprintf(w, "       known: %s\n", k.Note)
			}
			for _, a := range k.Advisories {
				fmt.Fprintf(w, "       known: %s\n", a.Short())
			}
		}
	}
	if len(out.ResourceFlaky) > 0 {
		fmt.Fprintf(w, "RESOURCE-FLAKY, %s (%d target(s)): not findings, not in SARIF, not in the exit code; a person may look\n",
			triage.Describe(triage.ClassResourceFlaky), len(out.ResourceFlaky))
		for _, q := range out.ResourceFlaky {
			fmt.Fprintf(w, "  - %s  was %s  %s:%d  confirmed %s\n", q.Target, q.WasClass, q.File, q.Line, q.Confirmed)
			fmt.Fprintf(w, "       %s\n", q.Verdict)
		}
	}
	for _, n := range out.NotRun {
		fmt.Fprintf(w, "not fuzzed: %s\n", n)
	}
}

func newQuickFlaky(f fzrun.Finding, file string, line int) quickFlaky {
	c := f.Resource
	return quickFlaky{Target: f.Target.ID, Class: triage.ClassResourceFlaky, WasClass: f.Class, File: file, Line: line,
		Confirmed: c.Counts(), Runs: c.Runs, Failed: c.Failed, LongLimit: c.LongLimit(), Verdict: c.Summary()}
}

// fuzzTargets fuzzes the targets, up to nJobs at a time, and returns one result per target in
// target order. When ctx is done no further target is started and the running ones are
// finished; the targets never started have done == false.
func fuzzTargets(ctx context.Context, root string, targets []target.Target, nJobs int, total time.Duration, started time.Time, budget time.Duration, left int,
	logf func(string, ...interface{}), fuzz func(string, target.Target, time.Duration, fzrun.Options) fzrun.Outcome, module string, fzOpts fzrun.Options, tel *telemetry.Writer, privateCache bool) []quickRes {
	var mu sync.Mutex
	results := make([]quickRes, len(targets))
	jobs.Pool(ctx, nJobs, len(targets), func(i, _ int) {
		t := targets[i]
		r := &results[i]
		if t.Status != harness.StatusValidated && t.Status != harness.StatusUnchecked {
			r.notRun = append(r.notRun, t.DisplayName()+": "+t.Status+" "+t.StatusNote)
			if t.Status == harness.StatusSeedCrash && (t.SeedCause == harness.CauseTarget || t.SeedCause == harness.CauseTargetSpin || t.SeedCause == harness.CauseOracle) {
				r.seedHit = t.DisplayName() + ": " + t.StatusNote
			}
			r.done = true
			return
		}
		mu.Lock()
		// With several jobs a target starts about every (left / jobs) rounds of the budget.
		d, ok := share(total, time.Since(started), (left+nJobs-1)/nJobs, budget)
		left--
		mu.Unlock()
		if !ok {
			r.noTime = t.DisplayName()
			r.done = true
			return
		}
		logf("fuzzing %s for %s", t.DisplayName(), d)
		r.fuzzed = true
		// Concurrent targets each get their own TMPDIR (and GOCACHE with --private-cache).
		opts := fzOpts
		if nJobs > 1 {
			dir, env, err := health.PrivateEnv(privateCache)
			if err != nil {
				r.notRun = append(r.notRun, t.DisplayName()+": not fuzzed: "+err.Error())
				r.done = true
				return
			}
			defer os.RemoveAll(dir)
			opts.Env = append(append([]string(nil), opts.Env...), env...)
		}
		id := telemetry.CleanID(t.ID)
		tel.Event("quick-target", telemetry.Start, id, nil)
		began := time.Now()
		o := fuzz(root, t, d, opts)
		outcome := "clean"
		switch {
		case o.Class == triage.ClassResourceFlaky:
			outcome = "resource-flaky"
		case o.Class != "":
			outcome = "found"
		case o.Note != "":
			outcome = "not-reproduced"
		}
		tel.Event("quick-target", telemetry.End, id, map[string]string{"outcome": outcome})
		tel.Result(telemetry.Result{Kind: "quick-target", ID: id, Outcome: outcome, WallS: time.Since(began).Seconds()})
		if o.Class == triage.ClassResourceFlaky && o.Resource != nil {
			// not a finding: kept apart, with the class it had before the replays
			o.Class = o.Resource.Class
			f := fzrun.Analyze(t, o, module)
			r.flaky = &f
		} else if o.Class != "" {
			f := fzrun.Analyze(t, o, module)
			r.found = &f
		} else if o.Note != "" {
			r.notRun = append(r.notRun, t.DisplayName()+": not reproduced: "+o.Note)
		}
		r.done = true
	})
	return results
}
