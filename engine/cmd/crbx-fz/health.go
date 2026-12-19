package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"time"

	"github.com/keyorixhq/corobix/engine/discover"
	"github.com/keyorixhq/corobix/engine/harness"
	"github.com/keyorixhq/corobix/engine/health"
	"github.com/keyorixhq/corobix/engine/target"
)

// cmdHealth asks whether the harness of one target would notice a bug in the target:
// it changes the function a little, copy by copy, and counts the copies the harness catches.
func cmdHealth(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("health", flag.ContinueOnError)
	fs.SetOutput(stderr)
	only := fs.String("target", "", "the target to check, as shown by discover (required)")
	per := fs.Duration("time", 5*time.Second, "fuzzing time against each changed copy")
	max := fs.Int("max", 20, "at most this many changed copies (0 = all), spread over the function")
	exclude := fs.String("exclude", "", "comma-separated substrings of package paths to skip")
	asJSON := fs.Bool("json", false, "machine-readable report on stdout")
	hdir := fs.String("harness", "", "use the hand-written harness in this package directory (under DIR) instead of a generated one")
	hfunc := fs.String("fuzz-func", "", "with --harness: the FuzzXxx function to run (default: the only one in the package)")
	callees := fs.Bool("callees", false, "also change the functions of the same package that the target calls directly (for thin wrappers with no condition of their own)")
	calleeDepth := fs.Int("callee-depth", 1, "follow the calls of --callees transitively to this many levels (1..4; implies --callees)")
	costMutants := fs.Bool("cost-mutants", false, "also plant COST mutants (extra work that does not change the result: time, memory, goroutines, disk, network) and report them as a separate class; they write temp files and dial 127.0.0.1:9, so run only in an isolated zone")
	operators := fs.String("operators", "", "logic operators to use, comma-separated: "+strings.Join(health.AllOperators, ", ")+"; 'default' = "+strings.Join(health.DefaultOperators, ",")+", 'all' = every one. Given (or with --callee-depth), copies are ordered target first, then callees by depth, position, operator, --max keeps the first N, and --json has a 'selection' object")
	noControl := fs.Bool("no-control", false, "do not run the harness on the unchanged code first")
	metrics := fs.Bool("metrics", false, "print executions, speed and time to kill per changed copy, and measure CPU time and peak memory (Linux)")
	telemetryDir := fs.String("telemetry", "", telemetryHelp)
	jf := addJobsFlags(fs)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if err := health.CheckCalleeDepth(*calleeDepth); err != nil {
		fmt.Fprintln(stderr, "crbx-fz health: --callee-depth:", err)
		return 2
	}
	var ops []string
	if *operators != "" {
		var err error
		if ops, err = health.ParseOperators(*operators); err != nil {
			fmt.Fprintln(stderr, "crbx-fz health: --operators:", err)
			return 2
		}
	}
	// Only an explicit --callee-depth switches to the ordered selection; without it the
	// copies are picked as they always were.
	depthSet := 0
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "callee-depth" {
			depthSet = *calleeDepth
		}
	})
	nJobs, parallel, jok := jf.resolve("health", stderr)
	if !jok {
		return 2
	}
	if fs.NArg() > 1 || *only == "" {
		fmt.Fprintln(stderr, "usage: crbx-fz health --target ID [--time 5s] [--max 20] [--callees] [--callee-depth N] [--operators LIST] [--cost-mutants] [--no-control] [--metrics] [--harness PKGDIR [--fuzz-func NAME]] [--telemetry DIR] [--jobs N] [--parallel N] [--private-cache] [--json] [DIR]")
		return 2
	}
	dir := "."
	if fs.NArg() == 1 {
		dir = fs.Arg(0)
	}
	root, err := filepath.Abs(dir)
	if err != nil {
		fmt.Fprintln(stderr, "crbx-fz health:", err)
		return 2
	}
	if r, err := filepath.EvalSymlinks(root); err == nil {
		root = r
	}
	var ex []string
	if *exclude != "" {
		ex = strings.Split(*exclude, ",")
	}
	res, err := discover.Scan(discover.Options{Root: root, Exclude: ex})
	if err != nil {
		fmt.Fprintln(stderr, "crbx-fz health:", err)
		return 2
	}
	var pick int = -1
	for i, t := range res.Targets {
		if t.ID == *only {
			pick = i
		}
	}
	var targets []target.Target
	switch {
	case pick >= 0:
		targets = res.Targets[pick : pick+1]
	case *hdir != "":
		// A hand-written harness may drive a function the engine cannot.
		t, ok := findForHarness(res, *only)
		if !ok {
			fmt.Fprintf(stderr, "crbx-fz health: no function %q in %s\n", *only, res.Module)
			return 2
		}
		targets = []target.Target{t}
	default:
		fmt.Fprintf(stderr, "crbx-fz health: no target %q in %s\n", *only, res.Module)
		return 2
	}
	logf := func(f string, a ...interface{}) { fmt.Fprintf(stderr, f+"\n", a...) }
	if *hdir != "" {
		// A hand-written harness: nothing is generated or validated; the changed
		// copies of the target function are fuzzed with the harness as given.
		if err := attachHarness(root, &targets[0], *hdir, *hfunc); err != nil {
			fmt.Fprintln(stderr, "crbx-fz health:", err)
			return 2
		}
	} else {
		if err := harness.Generate(root, targets, harness.Options{}); err != nil {
			fmt.Fprintln(stderr, "crbx-fz health:", err)
			return 2
		}
		harness.Validate(root, targets, logf)
	}
	tel, err := openTelemetry(*telemetryDir)
	if err != nil {
		fmt.Fprintln(stderr, "crbx-fz health: --telemetry:", err)
		return 2
	}
	rep, err := health.RunWith(root, targets[0], *per, *max, logf, health.Options{Callees: *callees || *calleeDepth > 1, CalleeDepth: depthSet, Operators: ops, NoControl: *noControl, Resources: *metrics, Telemetry: tel, Jobs: nJobs, Parallel: parallel, PrivateCache: *jf.privateCache, CostMutants: *costMutants})
	warnTelemetry(stderr, "health", tel)
	if err != nil {
		fmt.Fprintln(stderr, "crbx-fz health:", err)
		return 2
	}
	// A harness that fails on the unchanged code is reported, and the exit status says so.
	rc := 0
	if rep.Control != "" && rep.Control != health.ControlOK && rep.Control != "skipped" {
		rc = 1
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
			fmt.Fprintln(stderr, "crbx-fz health:", err)
			return 2
		}
		return rc
	}
	printHealth(stdout, rep)
	printSelection(stdout, rep)
	if *metrics {
		printMetrics(stdout, rep)
	}
	return rc
}

func printHealth(w io.Writer, r health.Report) {
	if r.Control != "" && r.Control != health.ControlOK && r.Control != "skipped" {
		fmt.Fprintf(w, "%s: CONTROL FAILED, %s; no changed copy was run, the numbers below do not exist\n", r.Target, r.Control)
		return
	}
	if r.Mutants == 0 && r.NotBuilt == 0 && r.Cost == nil {
		if r.Selection != nil && r.NoMutantsReason != "" {
			fmt.Fprintf(w, "%s: no change to make: %s\n", r.Target, r.NoMutantsReason)
			fmt.Fprintln(w, r.Note)
			return
		}
		fmt.Fprintf(w, "%s: no change to make in the function itself (no comparison or condition in it)\n", r.Target)
		fmt.Fprintln(w, r.Note)
		return
	}
	if r.Mutants == 0 && r.NotBuilt == 0 {
		fmt.Fprintf(w, "%s: no logic change to make in the function itself (no comparison or condition in it)\n", r.Target)
		printCost(w, r)
		return
	}
	fmt.Fprintf(w, "%s: the harness caught %d of %d changed copies", r.Target, r.Killed, r.Mutants)
	if r.NotBuilt > 0 {
		fmt.Fprintf(w, " (%d did not compile and are not counted)", r.NotBuilt)
	}
	if r.Unsure > 0 {
		fmt.Fprintf(w, " (%d inconclusive)", r.Unsure)
	}
	fmt.Fprintln(w)
	for _, o := range r.Results {
		switch o.Verdict {
		case health.Survived:
			fmt.Fprintf(w, "  SURVIVED     %s [%s]", o.Name(), o.Reach)
			if o.Survivor != "" {
				fmt.Fprintf(w, " {%s}", o.Survivor)
				if o.EquivalentBy != "" {
					fmt.Fprintf(w, " (%s)", o.EquivalentBy)
				}
			}
			fmt.Fprintln(w)
		case health.Inconclusive:
			fmt.Fprintf(w, "  INCONCLUSIVE %s\n", o.Name())
		}
	}
	if r.SurvivedReached > 0 {
		fmt.Fprintf(w, "survivors reached: %d (the seeds run the line and nothing failed: look at the oracle)\n", r.SurvivedReached)
	}
	if r.SurvivedNotReached > 0 {
		fmt.Fprintf(w, "survivors not-reached: %d (no seed runs the line: look at the harness's inputs)\n", r.SurvivedNotReached)
	}
	if r.SurvivedReachUnknown > 0 {
		why := r.ReachError
		if why == "" {
			why = "no coverage block holds the changed place"
		}
		fmt.Fprintf(w, "survivors unknown: %d (%s)\n", r.SurvivedReachUnknown, why)
	}
	if r.Survived > 0 && r.SurvivedEquivalent+r.SurvivedReachableUnobserved+r.SurvivedClassNotReached+r.SurvivedUnclassified > 0 {
		fmt.Fprintf(w, "survivor classes: equivalent %d, reachable-unobserved %d, not-reached %d, unclassified %d\n",
			r.SurvivedEquivalent, r.SurvivedReachableUnobserved, r.SurvivedClassNotReached, r.SurvivedUnclassified)
	}
	fmt.Fprintln(w, r.Note)
	printCost(w, r)
}

// printCost is the cost class of a run with --cost-mutants. Its counts are never part
// of the logic kill rate printed above.
func printCost(w io.Writer, r health.Report) {
	c := r.Cost
	if c == nil {
		return
	}
	fmt.Fprintf(w, "COST class (separate from the logic kill rate): killed %d, survived %d of %d cost copies", c.Killed, c.Survived, c.Mutants)
	if c.NotBuilt > 0 {
		fmt.Fprintf(w, " (%d did not compile and are not counted)", c.NotBuilt)
	}
	if c.Unsure > 0 {
		fmt.Fprintf(w, " (%d inconclusive)", c.Unsure)
	}
	fmt.Fprintln(w)
	for _, op := range health.CostOperators {
		if oc, ok := c.ByOperator[op]; ok {
			fmt.Fprintf(w, "  %-16s killed %d, survived %d\n", op, oc.Killed, oc.Survived)
		}
	}
	for _, o := range r.Results {
		if o.Family == health.FamilyCost && o.Verdict == health.Survived {
			fmt.Fprintf(w, "  SURVIVED     %s\n", o.Name())
		}
	}
	fmt.Fprintln(w, c.Note)
}

// printSelection says how the copies were picked, for a run with --operators or
// --callee-depth (the only runs that have a selection).
func printSelection(w io.Writer, r health.Report) {
	if s := r.Selection; s != nil {
		fmt.Fprintf(w, "selection: %d of %d copies (cut by --max: %d), operators %s; order: %s\n",
			s.Selected, s.Pool, s.CutByMax, strings.Join(s.Operators, ","), s.Order)
	}
}
