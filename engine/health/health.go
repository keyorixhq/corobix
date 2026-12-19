package health

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/keyorixhq/corobix/engine/jobs"
	fzrun "github.com/keyorixhq/corobix/engine/run"
	"github.com/keyorixhq/corobix/engine/target"
	"github.com/keyorixhq/corobix/engine/telemetry"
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
	// Survivor is the class of a survivor (see class.go): equivalent, reachable-unobserved,
	// not-reached or unclassified. EquivalentBy says which proof made it equivalent.
	Survivor     string `json:"survivor_class,omitempty"`
	EquivalentBy string `json:"equivalent_by,omitempty"`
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
	Control string `json:"control"`
	Callees bool   `json:"callees,omitempty"` // functions the target calls were changed too
	// CalleeDepth is how many call levels were followed; set only above 1.
	CalleeDepth int `json:"callee_depth,omitempty"`
	// NoMutantsReason says why no changed copy was made, when none was.
	NoMutantsReason string    `json:"no_mutants_reason,omitempty"`
	Results         []Outcome `json:"results"`
	// The survivors split by whether the seeds of the harness execute the changed line.
	SurvivedReached      int `json:"survived_reached"`
	SurvivedNotReached   int `json:"survived_not_reached"`
	SurvivedReachUnknown int `json:"survived_reach_unknown"`
	// The survivors by class; they sum to Survived.
	SurvivedEquivalent          int `json:"survived_equivalent"`
	SurvivedReachableUnobserved int `json:"survived_reachable_unobserved"`
	SurvivedClassNotReached     int `json:"survived_class_not_reached"`
	SurvivedUnclassified        int `json:"survived_unclassified"`
	// ReachError says why coverage could not be measured at all.
	ReachError string `json:"reach_error,omitempty"`
	// Totals sums up the run; nil when no changed copy was run.
	Totals *Totals `json:"totals,omitempty"`
	// ResourceNote says why CPU time and memory are missing although they were asked for.
	ResourceNote string `json:"resource_note,omitempty"`
	// Cost is the cost class (--cost-mutants): its own counts, never added to the logic
	// ones above. Nil when the option is off or no cost copy was run.
	Cost *CostReport `json:"cost,omitempty"`
	// Selection says how the logic copies were picked; set only with Options.Operators or
	// Options.CalleeDepth (--operators, --callee-depth), so a run without both is unchanged.
	Selection *Selection `json:"selection,omitempty"`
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
	// CalleeDepth is how many call levels Callees follows (0 or 1: the direct calls
	// only; at most MaxCalleeDepth). A value above 1 implies Callees.
	CalleeDepth int
	// NoControl skips the run on the unchanged code.
	NoControl bool
	// Resources also measures CPU time and peak memory of every run (Linux only).
	Resources bool
	// Telemetry gets a start and end event and a result for the control and for
	// every changed copy (nil = none).
	Telemetry *telemetry.Writer
	// Jobs is how many changed copies run at once (0 or 1: one at a time, in the harness
	// directory of the target). More than one gives each running copy a private copy of the
	// harness directory, removed at the end.
	Jobs int
	// Parallel is the -parallel of every fuzz process (0 = the default of the run package).
	Parallel int
	// PrivateCache gives every running copy its own GOCACHE (so its own build and fuzz cache;
	// cold at the start, so slower) when Jobs > 1. Every concurrent copy has its own TMPDIR
	// either way.
	PrivateCache bool
	// CostMutants also plants the cost operators of cost.go (extra work that does not
	// change the result). Off by default; off, the set of copies and the report are
	// exactly what they were before the option existed. A run with it writes temp files,
	// dials localhost and leaks goroutines: only in an isolated zone.
	CostMutants bool
	// Operators are the logic operators to use (see AllOperators); nil = DefaultOperators.
	// Set, or with CalleeDepth set, the copies are ordered and cut by Select (target first,
	// then callees by depth, position, operator; max keeps the first N) and the report has
	// a Selection. With neither, the copies are spread over the list as they always were.
	Operators []string
}

const noteCallees = "The target function and the functions of its package that it calls directly are changed; calls further down and other packages are not. " + noteReach

// noteCalleesDepth is the note for a run that follows calls to depth (>1) levels. Reach
// is the coverage of the whole package, so it is labelled for a callee at any depth.
func noteCalleesDepth(depth int) string {
	return fmt.Sprintf("The target function and the functions of its package that it calls, followed to depth %d, are changed; calls further down and other packages are not. ", depth) + noteReach
}

const note = "Only the target function itself is changed, not the code it calls. " + noteReach

const noteReach = "Reach is line coverage of the seeds (f.Add and testdata/fuzz) on the unchanged code; Go cannot record coverage while fuzzing, so a not-reached line may still have been run by the fuzzer. A reached survivor ran and nothing failed, but coverage does not show that the changed expression itself was evaluated (the right side of && or ||) or that any value differed."

// Run changes the function of t one small step at a time and fuzzes the target's harness
// against each changed copy for per. root is the module root the harness was written
// under. Targets that are not a single function or method are refused.
func Run(root string, t target.Target, per time.Duration, max int, logf func(string, ...interface{})) (Report, error) {
	return RunWith(root, t, per, max, logf, Options{})
}

// ErrInterrupted is returned when SIGINT or SIGTERM arrives during a run.
var ErrInterrupted = errors.New("interrupted; the failing inputs written by changed copies were removed")

// fuzzOne runs one harness. Tests replace it.
var fuzzOne = fzrun.FuzzOneWith

// RunWith is Run with options. Unless NoControl is set, the harness is first run on the
// unchanged code; if that does not pass, the report says so in Control and has no changed
// copies, because a harness that already fails (or does not build) would "catch" every one.
//
// The failing input go saves for a caught copy is removed when that copy is finished, so
// every copy starts from the same seed files. While it runs, SIGINT and SIGTERM do not end
// the process at once: the current copy is waited for, its files are removed and
// ErrInterrupted is returned. A second signal ends the process the usual way.
func RunWith(root string, t target.Target, per time.Duration, max int, logf func(string, ...interface{}), opt Options) (_ Report, retErr error) {
	start := time.Now()
	if opt.CalleeDepth != 0 {
		if err := CheckCalleeDepth(opt.CalleeDepth); err != nil {
			return Report{Target: t.ID, Note: note}, err
		}
		if opt.CalleeDepth > 1 {
			opt.Callees = true
		}
	}
	depth := 1
	if opt.CalleeDepth > 1 {
		depth = opt.CalleeDepth
	}
	rep := Report{Target: t.ID, Note: note, Callees: opt.Callees}
	if opt.Resources && !fzrun.ResourcesSupported {
		rep.ResourceNote = noteNoResources
	}
	if opt.Callees {
		rep.Note = noteCallees
		if depth > 1 {
			rep.Note = noteCalleesDepth(depth)
			rep.CalleeDepth = depth
		}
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
	var ms, costMs []Mutant
	ordered := opt.Operators != nil || opt.CalleeDepth != 0
	if ordered {
		ops := opt.Operators
		if ops == nil {
			ops = DefaultOperators
		}
		pool, err := MutantsOps(file, src, t.Name, t.Recv, ops)
		if err != nil {
			return rep, err
		}
		if opt.Callees {
			cal, err := CalleeMutantsOps(file, src, t.Name, t.Recv, depth, ops)
			if err != nil {
				return rep, err
			}
			pool = append(pool, cal...)
		}
		ms, rep.Selection = Select(pool, max, ops)
	} else if opt.Callees {
		own, err := Mutants(file, src, t.Name, t.Recv, 0)
		if err != nil {
			return rep, err
		}
		cal, err := CalleeMutantsDepth(file, src, t.Name, t.Recv, depth, 0)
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
	nLogic := len(ms)
	if opt.CostMutants {
		cdepth := 0
		if opt.Callees {
			cdepth = depth
		}
		costMs, err = CostMutantsDepth(file, src, t.Name, t.Recv, cdepth, max)
		if err != nil {
			return rep, err
		}
		ms = append(ms, costMs...)
	}
	if len(ms) == 0 {
		rep.NoMutantsReason = noMutantsReason(opt.Callees, depth, opt.CostMutants)
		if opt.Operators != nil {
			rep.NoMutantsReason += " (operators: " + strings.Join(opt.Operators, ",") + ")"
		}
	}
	tmp, err := os.MkdirTemp("", "crbxfz-health")
	if err != nil {
		return rep, err
	}
	defer os.RemoveAll(tmp)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	context.AfterFunc(ctx, stop) // after the first signal, the next one is not caught
	if !opt.NoControl && len(ms) > 0 {
		logf("control: the harness on the unchanged code")
		done := record(opt.Telemetry, "health-control", t.ID)
		co := fuzzOne(root, t, per, fzrun.Options{NoMinimize: true, Sample: opt.Resources})
		rep.Control = control(co)
		if ctx.Err() != nil {
			return rep, ErrInterrupted
		}
		verdict, _, _ := strings.Cut(rep.Control, ":") // the first word; the rest is prose
		done(verdict, metricsOf(co, ""))
		if rep.Control != ControlOK {
			logf("control failed: %s; no changed copy is run", rep.Control)
			return rep, nil
		}
	} else if opt.NoControl {
		rep.Control = "skipped"
	}
	// Taken after the control, before the first changed copy. The deferred restore covers
	// every way out of the loop below, a panic included.
	seeds, err := snapshotCorpus(root, t)
	if err != nil {
		return rep, err
	}
	defer func() {
		if err := seeds.restore(); err != nil {
			retErr = errors.Join(retErr, err)
		}
	}()
	var cov coverage
	if nLogic > 0 {
		logf("coverage: what the seeds of the harness execute")
		cov = measureReach(root, t, file, tmp)
		if cov.err != nil {
			logf("coverage not measured: %v", cov.err)
		}
	}
	n := opt.Jobs
	if n < 1 {
		n = 1
	}
	outs := make([]Outcome, len(ms))
	have := make([]bool, len(ms))
	slots := make([]*slot, n)
	defer func() {
		for _, s := range slots {
			if s != nil {
				retErr = errors.Join(retErr, s.close())
			}
		}
	}()
	var mu sync.Mutex
	var firstErr error
	wctx, cancel := context.WithCancel(ctx)
	defer cancel()
	fail := func(err error) {
		mu.Lock()
		if firstErr == nil {
			firstErr = err
		}
		mu.Unlock()
		cancel() // no further copy is started; the running ones finish and clean up
	}
	jobs.Pool(wctx, n, len(ms), func(i, si int) {
		m := ms[i]
		// One copy at a time uses the harness directory of the target itself. Concurrent
		// copies each get a private copy of it: the failing input go saves lands in the
		// testdata of the directory it ran in, and the fuzz cache is keyed by package path.
		s := slots[si]
		if s == nil {
			var err error
			if s, err = newSlot(root, t, seeds, n > 1, si, opt.PrivateCache); err != nil {
				fail(err)
				return
			}
			slots[si] = s
		}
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
			fail(err)
			return
		}
		ov := filepath.Join(tmp, fmt.Sprintf("overlay%d.json", i))
		b, _ := json.Marshal(map[string]map[string]string{"Replace": {repl: changed}})
		if err := os.WriteFile(ov, b, 0o644); err != nil {
			fail(err)
			return
		}
		logf("changed copy %d of %d: %s", i+1, len(ms), m.Name())
		// The id is the number of the copy: its description quotes the source.
		done := record(opt.Telemetry, "health-mutant", fmt.Sprintf("%s#%d", t.ID, i+1))
		o := fuzzOne(root, s.t, per, fzrun.Options{Overlay: ov, NoMinimize: true, Sample: opt.Resources, Parallel: opt.Parallel, Env: s.env})
		// The copy is finished, its replay included, so what it saved can go. A file that
		// cannot be removed would be a seed of the next copy: stop instead.
		if err := s.seeds.restore(); err != nil {
			fail(err)
			return
		}
		if ctx.Err() != nil {
			return
		}
		out := Outcome{Mutant: m}
		switch {
		case notBuilt(o.Output):
			out.Verdict = NotBuilt
		case o.Class != "":
			out.Verdict, out.Class = Killed, o.Class
		case o.Note != "":
			out.Verdict = Inconclusive
		default:
			out.Verdict = Survived
		}
		out.Metrics = metricsOf(o, out.Verdict)
		done(out.Verdict, out.Metrics)
		outs[i], have[i] = out, true // each index is written by one call only
	})
	if firstErr != nil {
		return rep, firstErr
	}
	if ctx.Err() != nil {
		return rep, ErrInterrupted
	}
	// The report is in the order of the copies, not of their end.
	for i := range outs {
		if !have[i] {
			continue
		}
		if outs[i].Family == FamilyCost {
			rep.Results = append(rep.Results, outs[i]) // counted in rep.Cost, not here
			continue
		}
		switch outs[i].Verdict {
		case NotBuilt:
			rep.NotBuilt++
		case Killed:
			rep.Killed++
		case Inconclusive:
			rep.Unsure++
		default:
			rep.Survived++
		}
		rep.Results = append(rep.Results, outs[i])
	}
	rep.Mutants = rep.Killed + rep.Survived + rep.Unsure
	rep.Cost = costReportOf(rep.Results)
	labelReach(&rep, cov, file)
	labelClasses(&rep, file)
	if len(rep.Results) > 0 {
		rep.Totals = totalsOf(rep.Results, time.Since(start))
	}
	return rep, nil
}

// record marks the start of one run in the telemetry; the returned function
// records its end and what came out. A run cut off by a signal has no end.
func record(w *telemetry.Writer, kind, id string) func(string, Metrics) {
	id = telemetry.CleanID(id)
	start := time.Now()
	w.Event(kind, telemetry.Start, id, nil)
	return func(outcome string, m Metrics) {
		w.Event(kind, telemetry.End, id, map[string]string{"outcome": outcome})
		w.Result(telemetry.Result{Kind: kind, ID: id, Outcome: outcome, WallS: time.Since(start).Seconds(),
			Execs: m.Execs, ExecsPerSec: m.ExecsPerSec, NewInteresting: m.NewInteresting})
	}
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

// noMutantsReason is the text for Report.NoMutantsReason.
func noMutantsReason(callees bool, depth int, cost bool) string {
	what := "logic operators"
	if cost {
		what = "logic operators or cost insertion points"
	}
	switch {
	case !callees:
		return "no " + what + " in the target (try --callees or --callee-depth N to include the functions it calls)"
	case depth == 1:
		return "no " + what + " in the target and in the functions it calls directly (try --callee-depth N, up to 4)"
	default:
		return fmt.Sprintf("no %s in the target and in callees to depth %d", what, depth)
	}
}
