// Command crbx-fz is the stage tool of the corobix fuzzing engine. Each
// subcommand does one stage and writes plain output (text, or JSON with
// --json) so the corobix shell runner and a human can both use it. It keeps
// no state of its own: nothing is written into the module being looked at.
//
//	crbx-fz discover [--max N] [--exclude S] [--json] [DIR]
//	    list the exported functions worth fuzzing, ranked, each with its reasons
//	    and the near misses crbx-fz cannot drive (with the reason)
//	crbx-fz selftest [--time-per-target 15s] [--json]
//	    run the checks on an embedded module with planted bugs and correct controls;
//	    exit 1 if a planted bug is missed or a control is flagged
//	crbx-fz quick [--time 20s] [--total 10m] [--max N] [--target ID] [--since REF] [--conf fuzz.conf] [--sarif FILE] [--telemetry DIR] [--jobs N] [--parallel N] [--private-cache] [--json] [DIR]
//	    discover, harness, fuzz each target briefly and report what failed, one
//	    entry per root cause; --sarif writes SARIF 2.1.0 for GitHub code scanning;
//	    exit 1 when something was found. A superlinear-cost finding is measured
//	    again outside fuzzing (package confirm); --against DIR repeats the check
//	    on another tree, --newer on the newest module version in the local cache,
//	    --known looks the finding up in OSV (network, module path only)
//	crbx-fz vdiff --target ID --input FILE|DIR (--newer [--latest] | --against DIR) [--proxy URL] [--json] [DIR]
//	    replay kept inputs on the pinned tree and on another version of the module
//	    and report the inputs on which the two behave differently (leads, not
//	    findings); offline unless --latest; exit 1 when an input differs
//	crbx-fz vdiff-plan --conf targets.conf (--newer-list FILE | --newer | --live) [--trees DIR [--ids FILE]] [--json]
//	    list the targets pinned behind a newer version, each with the id vdiff runs
//	crbx-fz vdiff-sweep --plan FILE --trees DIR --inputs DIR --out DIR [--row-budget 15m] [--dry-run]
//	    run vdiff per plan row with a time budget, one result record per row
//	    (features only); resumable; a real run needs GATE=ALLOW
//	crbx-fz bump-check (--old-gomod FILE --new-gomod FILE | --git-diff REF) --conf targets.conf --inputs DIR --trees DIR [--out DIR] [--json | --md] [--fail-on-diff]
//	    after a go.mod change: replay the kept inputs of the targets whose library changed version, old vs new tree
//	crbx-fz vdiff plant --target ID --input FILE|DIR --against DIR --entries FILE [--allow FILE] [--json] --isolated [DIR]
//	    recall of vdiff on planted differences: patch a copy of the other tree per
//	    entry, replay, report detected / missed / wrong-class / missed-by-design
//	    and a recall with its entry count; exit 1 on a miss not on the allowlist
//	crbx-fz export-features [--format tsv|json] [--defect-id ID] [--manifest FILE] PATH...
//	    one row per kept crashing input (sha256, length, class, oracle, target,
//	    found_at, defect_id), never the bytes; exit 1 if the guard refuses
//	crbx-fz targets --conf PATH [--budget PATH] [--json]
//	    list the [target:<id>] sections of a fuzz.conf; read only, nothing in
//	    the file is run; unknown keys are warnings; exit 2 on a malformed section
//	crbx-fz entries --dir DIR [--json]
//	    count and list keyorix oracle-health entries; read only, nothing an entry
//	    names is run; exit 2 with every broken entry
//	crbx-fz check [--seeds] [--json] [DIR]
//	    hand-written harnesses: every FuzzXxx needs a positive control in its
//	    package; exit 1 if one is missing
//	crbx-fz harness [--max N] [--seeds N] [--seed-dir DIR] [--no-validate] [--json] [DIR]
//	    discover, write fuzz harnesses under DIR/.crbx-fz/harness (run it on a
//	    throwaway checkout) and check each one: it compiles, its seeds run clean,
//	    and a planted panic in the target function is seen (red proof)
//	crbx-fz record --out DIR [--interval 5s] [--price-per-hour EUR] -- CMD ARGS...
//	crbx-fz record report DIR
//	    run a command and record the host, its events and results into DIR; the
//	    second form prints a Markdown report of such a directory
//	crbx-fz cost summarize [--findings DIR --map FILE.tsv] RECORDS_DIR
//	crbx-fz note-triage [--records DIR] RUN_ID MINUTES
//	    cost per campaign, target, step and credited defect; a person's triage time
//	crbx-fz plant --lib DIR --defects DIR --harness DIR [--fuzztime 60s] [--out DIR] --isolated
//	    apply planted defects to copies of a clean library and report how many a
//	    hand- or AI-written harness kills; runs untrusted code, isolated zone only
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/keyorixhq/corobix/engine/bumpcheck"
	"github.com/keyorixhq/corobix/engine/discover"
	"github.com/keyorixhq/corobix/engine/harness"
	"github.com/keyorixhq/corobix/engine/oracle"
	"github.com/keyorixhq/corobix/engine/selftest"
	"github.com/keyorixhq/corobix/engine/target"
	"github.com/keyorixhq/corobix/engine/vdiffnight"
	"github.com/keyorixhq/corobix/engine/vdiffplan"
	"github.com/keyorixhq/corobix/engine/vdiffsweep"
)

const version = "0.1.0-dev"

const usage = `crbx-fz %s: stage tools of the corobix fuzzing engine

usage:
  crbx-fz discover [--max N] [--exclude S] [--json] [DIR]
                    list functions worth fuzzing, ranked, with reasons
  crbx-fz discover --inventory [DIR]
                    api-inventory/1: every exported function and method, fuzzable / not_fuzzable / excluded, each with a reason; totals checked
  crbx-fz selftest [--time-per-target 15s] [--json]
                    prove the checks work: planted bugs must be found, correct code stay quiet
  crbx-fz harness [--max N] [--seeds N] [--seed-dir DIR] [--no-validate] [--json] [DIR]
                    write fuzz harnesses under DIR/.crbx-fz/harness and check them
  crbx-fz quick [--time 20s] [--total 10m] [--max N] [--target ID] [--since REF] [--conf fuzz.conf] [--sarif FILE] [--json] [DIR]
                    discover, harness, fuzz briefly, report findings (exit 1 if any); SARIF for code scanning
                    cost findings are measured again in a quiet process; add [--against OTHER_DIR]
                    (same input on another tree), [--newer [--latest]] (newest version in the local module
                    cache, no network), [--known] (OSV lookup, USES THE NETWORK, sends the module path only);
                    [--asan] builds targets of cgo packages with AddressSanitizer (Linux only)
  crbx-fz confirm --target ID --input FILE|DIR [--class C] [--against DIR] [--newer [--latest]] [--known] [--json] [DIR]
                    measure kept inputs again without fuzzing (same checks as quick)
  crbx-fz vdiff plant --target ID --input FILE|DIR --against DIR --entries FILE [--allow FILE] [--json] --isolated [DIR]
                    recall of vdiff on planted differences (see docs/runbooks/vdiff-recall-run.md)
  crbx-fz vdiff --target ID --input FILE|DIR (--newer [--latest [--proxy URL]] | --against DIR) [--json] [DIR]
                    replay kept inputs on the pinned tree and on another version of the module (--newer: newest in
                    the local module cache, no network; --latest: ask the module proxy, USES THE NETWORK) and list
                    the inputs on which the two behave differently; leads for a person, not findings; exit 1 if any
                    --focus: also list the functions that differ, which of them the inputs reach, and the differences
                    on inputs that reach changed functions first (additive; same differences, same exit code)
  crbx-fz vdiff-feed --target ID --corpus LABEL=DIR --corpus LABEL=DIR (--newer | --against DIR) [--out DIR] [--json] [DIR]
                    shared corpus for vdiff: inputs of both versions, kept when they reach changed code
  crbx-fz vdiff-night --plan plan.json --trees DIR --corpora DIR [--ids FILE] [--out DIR] [--max-targets N] [--run] [--json]
                    nightly driver over a vdiff-plan: dry run by default (prints the steps), --run needs GATE=ALLOW
  crbx-fz vdiff-plan --conf targets.conf (--newer-list FILE | --newer | --live) [--module DIR] [--budget FILE] [--libs FILE] [--inputs DIR] [--trees DIR [--ids FILE]] [--json]
                    list the targets whose library is pinned behind a newer version (target, library, pinned, newer,
                    kept inputs yes/no/unknown) as TSV or JSON; reads files only, --live asks go list -m -u all
                    (USES THE NETWORK); selects replays worth a look, nothing is replayed
  crbx-fz vdiff-sweep --plan FILE --trees DIR --inputs DIR --out DIR [--row-budget 15m] [--newer] [--focus=false] [--focus-max N] [--dry-run]
                    run vdiff per row of a resolved plan, one at a time, each with a time budget; one result record
                    per row (counts, classes, input digests; never inputs or crash text); a row with a record is
                    skipped; a real run needs GATE=ALLOW, --dry-run prints what would run and runs nothing
  crbx-fz bump-check (--old-gomod FILE --new-gomod FILE | --git-diff REF) --conf targets.conf --inputs DIR --trees DIR [--out DIR] [--json | --md] [--fail-on-diff]
                    for a change of go.mod: replay the kept inputs of every target whose library changed version on
                    the old and the new tree (vdiff --focus); a table per library (no-diff, differs, tree-missing,
                    no-inputs, error); nothing is fetched; leads for a person, not findings; exit 0 unless the tool
                    fails (--fail-on-diff: 1 on a difference); a replay needs GATE=ALLOW
  crbx-fz export-features [--format tsv|json] [--defect-id ID] [--manifest FILE] PATH...
                    one row per kept crashing input under PATH (sha256, length, class, oracle, target, found_at,
                    defect_id), never the bytes; nothing is run; exit 1 if the guard refuses the output
  crbx-fz targets --conf PATH [--budget PATH] [--json]
                    list the [target:<id>] sections of a fuzz.conf (id, pkg, func, run, timeout, tags); the file is
                    only read, nothing in it is run; unknown keys are warnings; exit 2 on a malformed section
  crbx-fz entries --dir DIR [--json]
                    count and list keyorix oracle-health entries (entries.d: ID.conf and patches) by kind, needs,
                    heavy and known-blind; the files are only read, nothing in them is run; exit 2 with every
                    broken entry, and then nothing is listed
  crbx-fz parity --bash-results DIR --entries FILE [--allow FILE]
                    compare the bash oracle-health result (DIR/results.tsv) with the engine's plant results for the
                    same entries in the unified vocabulary; table of the differences; reads two files, runs nothing;
                    exit 1 on any difference not in the allowlist (id<TAB>reason), 2 on a bad input
  crbx-fz parity convert --from oracle-health-bash|oracle-health-json --in FILE [--out DIR]
                    turn oracle-health output into the id<TAB>word file of the gate (DIR/results.tsv or stdout);
                    unknown word, duplicate id, empty input, partial last line: exit 2, nothing written
  crbx-fz finding check FILE...
                    validate finding records; exit 1 if any is invalid
  crbx-fz finding confirm --by NAME --verdict V FILE
  crbx-fz finding review --by NAME --reach R --oracle O [--reach-note S] [--contract-checked --contract-note S] FILE
                    a person's pre-report checks: who reaches the code by default, documented options consulted,
                    oracle fired for the intended reason; optional, the gate does not depend on it
                    a person confirms the verdict (library_defect, harness_defect, expected_rejection, known_class)
  crbx-fz finding gate FILE...
                    exit 0 only if every record is a library_defect confirmed by a person (the step before any report)
  crbx-fz check [--seeds] [--json] [DIR]
                    hand-written harnesses: every FuzzXxx needs TestPositiveControl_Xxx or TestXxx_PoC_* in
                    its package (proof the oracle catches a planted or known bug); exit 1 if one is missing;
                    --seeds also runs each target's starting inputs once and reports those that already fail,
                    saying whether the harness or the code under test is at fault
  crbx-fz health --target ID [--time 5s] [--max 20] [--callees] [--callee-depth N] [--operators LIST] [--cost-mutants] [--no-control] [--harness PKGDIR [--fuzz-func NAME]] [--telemetry DIR] [--jobs N] [--parallel N] [--private-cache] [--json] [DIR]
                    does the harness of one target notice a bug in it? changes the function a little (a comparison
                    shifted, a condition negated), copy by copy, and counts the copies the harness catches;
                    survivors are listed for a person to read; --harness measures a hand-written harness
                    (a package under DIR) instead of the generated one; --operators adds opt-in operators
                    (return-zero, return-error, stmt-delete, arith; 'all'), see docs/runbooks/health-operators.md
  crbx-fz plant --lib DIR --defects DIR --harness DIR [--fuzztime 60s] [--out DIR] [--name LIB] [--gen LABEL] [--telemetry DIR] --isolated
                    does a harness find planted defects? applies each patch of --defects to a copy of the
                    clean library and runs the harness (tests and seeds, then fuzzing); a harness that fails on
                    the clean library counts for nothing (exit 1). RUNS UNTRUSTED CODE: isolated zone only
                    (no secrets, no network); logs may contain crash inputs
  crbx-fz sast ingest --sarif FILE --module DIR [--candidates FILE] [--json] [--run --tool gosec|semgrep]
  crbx-fz sast compare --sarif FILE --defects DIR [--module DIR] [--window N] [--json]
  crbx-fz sast-import [--module DIR] [--findings DIR] [--json|--tsv] FILE.sarif
                    SAST findings (SARIF from gosec, Semgrep, CodeQL) as triage candidates, and which planted
                    defects they see (SEEN / NOT-SEEN, "seen N of M"); the files are only read; a scanner runs
                    only with --run (never by default)
  crbx-fz record --out DIR [--interval 5s] [--price-per-hour EUR] -- CMD ARGS...
                    run CMD and write run telemetry into DIR (must not exist): manifest, host samples, events
                    (CMD may append "CRBX-EVENT phase start|end|note id [k=v ...]" lines to $CRBX_EVENTS);
                    exit status is that of CMD; the environment and argument values are not recorded
  crbx-fz record report DIR
                    Markdown report of a telemetry directory: wall time, cost, phases, load, memory, results
  crbx-fz cost summarize [--findings DIR --map FILE.tsv] RECORDS_DIR
                    cost per campaign, target and step of the runs below RECORDS_DIR (cost.json, manifest.json);
                    with the registry findings dir and a "run id<TAB>KFZ id" mapping, also cost per credited defect;
                    a number nobody recorded is "unrecorded", never zero
  crbx-fz note-triage [--records DIR] RUN_ID MINUTES
                    add minutes of a person's triage time to the cost.json of one run (DIR defaults to $CRBX_RECORDS)
  crbx-fz version
`

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintf(stderr, usage, version)
		return 2
	}
	switch args[0] {
	case "discover":
		return cmdDiscover(args[1:], stdout, stderr)
	case "selftest":
		return cmdSelftest(args[1:], stdout, stderr)
	case "harness":
		return cmdHarness(args[1:], stdout, stderr)
	case "quick":
		return cmdQuick(args[1:], stdout, stderr)
	case "confirm":
		return cmdConfirm(args[1:], stdout, stderr)
	case "vdiff":
		return cmdVdiff(args[1:], stdout, stderr)
	case "vdiff-plan":
		return vdiffplan.Main(args[1:], stdout, stderr)
	case "vdiff-feed":
		return cmdVdiffFeed(args[1:], stdout, stderr)
	case "vdiff-night":
		return vdiffnight.Main(args[1:], stdout, stderr)
	case "vdiff-sweep":
		return vdiffsweep.Main(args[1:], stdout, stderr, vdiffsweep.ExecRunner)
	case "bump-check":
		return bumpcheck.Main(args[1:], stdout, stderr, vdiffsweep.ExecRunner)
	case "export-features":
		return cmdExportFeatures(args[1:], stdout, stderr)
	case "targets":
		return cmdTargets(args[1:], stdout, stderr)
	case "entries":
		return cmdEntries(args[1:], stdout, stderr)
	case "parity":
		return cmdParity(args[1:], stdout, stderr)
	case "finding":
		return cmdFinding(args[1:], stdout, stderr)
	case "check":
		return cmdCheck(args[1:], stdout, stderr)
	case "health":
		return cmdHealth(args[1:], stdout, stderr)
	case "plant":
		return cmdPlant(args[1:], stdout, stderr)
	case "record":
		return cmdRecord(args[1:], stdout, stderr)
	case "cost":
		return cmdCost(args[1:], stdout, stderr)
	case "note-triage":
		return cmdNoteTriage(args[1:], stdout, stderr)
	case "sast":
		return cmdSast(args[1:], stdout, stderr)
	case "sast-import":
		return cmdSastImport(args[1:], stdout, stderr)
	case "version", "--version":
		fmt.Fprintln(stdout, "crbx-fz", version)
		return 0
	case "-h", "--help", "help":
		fmt.Fprintf(stdout, usage, version)
		return 0
	}
	fmt.Fprintf(stderr, "crbx-fz: unknown command %q\n\n", args[0])
	fmt.Fprintf(stderr, usage, version)
	return 2
}

type discoverOut struct {
	Module   string           `json:"module"`
	Packages int              `json:"packages"`
	Funcs    int              `json:"funcs"`
	Targets  []discoverTarget `json:"targets"`
	Overflow []discoverTarget `json:"overflow,omitempty"`
	Near     []target.Target  `json:"near,omitempty"`
}

// discoverTarget is a target as discover prints it: its own fields, plus the
// checks that apply to it and those an option would add (package oracle). Near
// misses are not driven, so they carry neither.
type discoverTarget struct {
	target.Target
	Oracles   []string           `json:"oracles"`
	Available []oracle.Available `json:"available"`
}

func withOracles(ts []target.Target) []discoverTarget {
	out := make([]discoverTarget, 0, len(ts))
	for _, t := range ts {
		applied, available := oracle.For(t)
		out = append(out, discoverTarget{t, applied, available})
	}
	return out
}

// oracleLine is the text form of the same: one line per target.
func oracleLine(t target.Target) string {
	applied, available := oracle.For(t)
	s := "oracles: " + strings.Join(applied, ", ")
	for i, a := range available {
		sep := ", "
		if i == 0 {
			sep = "; available: "
		}
		s += sep + a.ID + " (" + a.Option + ")"
	}
	return s
}

func cmdDiscover(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("discover", flag.ContinueOnError)
	fs.SetOutput(stderr)
	max := fs.Int("max", 20, "keep at most this many targets (0 = all)")
	exclude := fs.String("exclude", "", "comma-separated substrings of package paths to skip")
	asJSON := fs.Bool("json", false, "machine-readable output")
	inventory := fs.Bool("inventory", false, "print the api-inventory/1 document instead: every exported function and method with its status and reason; exit 1 if the totals do not add up")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	dir := "."
	if fs.NArg() > 1 {
		fmt.Fprintln(stderr, "crbx-fz discover: at most one DIR")
		return 2
	}
	if fs.NArg() == 1 {
		dir = fs.Arg(0)
	}
	root, err := filepath.Abs(dir)
	if err != nil {
		fmt.Fprintln(stderr, "crbx-fz discover:", err)
		return 2
	}
	var ex []string
	if *exclude != "" {
		ex = strings.Split(*exclude, ",")
	}
	res, err := discover.Scan(discover.Options{Root: root, Exclude: ex, Max: *max})
	if err != nil {
		fmt.Fprintln(stderr, "crbx-fz discover:", err)
		return 2
	}
	if *inventory {
		inv, err := discover.BuildInventory(res, headCommit(root), "crbx-fz "+version)
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if eerr := enc.Encode(inv); eerr != nil {
			fmt.Fprintln(stderr, "crbx-fz discover:", eerr)
			return 2
		}
		if err != nil {
			fmt.Fprintln(stderr, "crbx-fz discover:", err)
			return 1
		}
		return 0
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(discoverOut{res.Module, res.Packages, res.Funcs, withOracles(res.Targets), withOracles(res.Overflow), res.Near}); err != nil {
			fmt.Fprintln(stderr, "crbx-fz discover:", err)
			return 2
		}
		return 0
	}
	fmt.Fprintf(stdout, "%s: %d packages, %d exported funcs, %d targets", res.Module, res.Packages, res.Funcs, len(res.Targets))
	if n := len(res.Overflow); n > 0 {
		fmt.Fprintf(stdout, " (+%d below the cap)", n)
	}
	fmt.Fprintln(stdout)
	for i, t := range res.Targets {
		fmt.Fprintf(stdout, "%3d. %-40s score %-3d %s\n", i+1, t.DisplayName(), t.Score, t.Class)
		for _, r := range t.Reasons {
			fmt.Fprintf(stdout, "       + %s\n", r)
		}
		fmt.Fprintf(stdout, "       %s\n", oracleLine(t))
	}
	if len(res.Near) > 0 {
		fmt.Fprintf(stdout, "\nnot driven (%d):\n", len(res.Near))
		for _, t := range res.Near {
			fmt.Fprintf(stdout, "  %-40s %s\n", t.DisplayName(), t.Skipped)
		}
	}
	return 0
}

func cmdHarness(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("harness", flag.ContinueOnError)
	fs.SetOutput(stderr)
	max := fs.Int("max", 20, "harness at most this many targets (0 = all)")
	seeds := fs.Int("seeds", 0, "starting inputs to collect from the package tests (0 = default)")
	seedDir := fs.String("seed-dir", "", "a directory of your own starting inputs (files up to 4096 bytes), used before the ones from the tests")
	noValidate := fs.Bool("no-validate", false, "only write the harnesses, do not compile or run them")
	noGate := fs.Bool("no-gate", false, "debugging: skip the harness quality gate that follows validation")
	exclude := fs.String("exclude", "", "comma-separated substrings of package paths to skip")
	asJSON := fs.Bool("json", false, "machine-readable output")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	dir := "."
	if fs.NArg() > 1 {
		fmt.Fprintln(stderr, "crbx-fz harness: at most one DIR")
		return 2
	}
	if fs.NArg() == 1 {
		dir = fs.Arg(0)
	}
	root, err := filepath.Abs(dir)
	if err != nil {
		fmt.Fprintln(stderr, "crbx-fz harness:", err)
		return 2
	}
	var ex []string
	if *exclude != "" {
		ex = strings.Split(*exclude, ",")
	}
	res, err := discover.Scan(discover.Options{Root: root, Exclude: ex, Max: *max})
	if err != nil {
		fmt.Fprintln(stderr, "crbx-fz harness:", err)
		return 2
	}
	if err := harness.Generate(root, res.Targets, harness.Options{Seeds: *seeds, SeedDir: *seedDir}); err != nil {
		fmt.Fprintln(stderr, "crbx-fz harness:", err)
		return 2
	}
	if !*noValidate {
		logf := func(f string, a ...interface{}) { fmt.Fprintf(stderr, f+"\n", a...) }
		harness.Validate(root, res.Targets, logf)
		if !*noGate {
			harness.ApplyGate(root, res.Targets, logf)
		}
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(res.Targets); err != nil {
			fmt.Fprintln(stderr, "crbx-fz harness:", err)
			return 2
		}
	} else {
		for _, t := range res.Targets {
			fmt.Fprintln(stdout, harnessLine(t))
		}
	}
	// exit 1 when a harness was rejected: a silent skip would hide a target that cannot be fuzzed
	for _, t := range res.Targets {
		if t.Status == harness.StatusRejected {
			return 1
		}
	}
	return 0
}

func cmdSelftest(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("selftest", flag.ContinueOnError)
	fs.SetOutput(stderr)
	per := fs.Duration("time-per-target", 15*time.Second, "fuzzing time per target")
	asJSON := fs.Bool("json", false, "machine-readable output")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	fmt.Fprintln(stderr, "Checking the checks: planted bugs must be found, correct code must stay quiet.")
	checks, err := selftest.Run(*per, func(f string, a ...interface{}) { fmt.Fprintf(stderr, "  "+f+"\n", a...) })
	if err != nil {
		fmt.Fprintln(stderr, "crbx-fz selftest:", err)
		return 2
	}
	ok := selftest.Print(func(f string, a ...interface{}) { fmt.Fprintf(stderr, f+"\n", a...) }, checks)
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(checks)
	}
	if !ok {
		fmt.Fprintln(stderr, "\nselftest FAILED: do not trust a clean result from this build.")
		return 1
	}
	fmt.Fprintln(stderr, "\nselftest passed.")
	return 0
}

// harnessLine is the report line of one target of `crbx-fz harness`: status, name, note, and
// the gate verdict when the gate ran.
func harnessLine(t target.Target) string {
	l := fmt.Sprintf("%-12s %-40s %s", t.Status, t.DisplayName(), t.StatusNote)
	if t.Gate != nil {
		l += fmt.Sprintf(" [gate %s: compile=%s self-crash=%s reach=%s diff=%s]", t.Gate.Verdict, t.Gate.Compile, t.Gate.SelfCrash, t.Gate.Reach, t.Gate.Diff)
	}
	return l
}
