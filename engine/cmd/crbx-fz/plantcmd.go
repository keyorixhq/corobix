package main

import (
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"time"

	"github.com/keyorixhq/corobix/engine/entries"
	"github.com/keyorixhq/corobix/engine/outcome"
	"github.com/keyorixhq/corobix/engine/plant"
)

const plantUsage = "usage: crbx-fz plant --lib DIR (--defects DIR --harness DIR | --entries DIR) [--mode seeds|fuzz] [--fuzztime 60s] [--out DIR] [--name LIB] [--gen LABEL] [--telemetry DIR] [--carry-cache] [--heavy] [--require-env NAME=VAR]... [--generic-markers-exempt FILE] [--strict] --isolated"

// envMap is a repeatable NAME=VAR flag.
type envMap map[string]string

func (m envMap) String() string { return fmt.Sprint(map[string]string(m)) }
func (m envMap) Set(v string) error {
	name, env, ok := strings.Cut(v, "=")
	if !ok || name == "" || env == "" {
		return fmt.Errorf("want NAME=VAR, got %q", v)
	}
	m[name] = env
	return nil
}

const plantIsolation = "crbx-fz plant runs the harness code, which is untrusted. Run it only in an isolated zone: no secrets, no network."

// cmdPlant applies planted defects to a clean library and reports how many of
// them a harness kills. Exit 0 when the run completed, 1 when the harness failed
// on the clean library (nothing can be counted), 2 when it could not run. In
// seeds mode (and with --entries) the exit codes are those of oracle-health.sh:
// 0 all healthy, 1 a control is red or a defect is missed, has the wrong marker
// or is broken, 2 usage, 3 only skips (with --strict).
func cmdPlant(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("plant", flag.ContinueOnError)
	fs.SetOutput(stderr)
	lib := fs.String("lib", "", "a clean copy of the library (module root); it is copied, not changed (required)")
	defects := fs.String("defects", "", "directory with defects.tsv (id, target, lib, difficulty) and patches/<id>.patch (required)")
	hdir := fs.String("harness", "", "directory with the aiharness* package directories (required)")
	fuzztime := fs.Duration("fuzztime", 60*time.Second, "fuzzing time per fuzz function; 0 runs the seeds only")
	out := fs.String("out", "", "result directory, must not exist (default plant-DATE-TIME)")
	name := fs.String("name", "", "which rows of the lib column to run (default: base name of --lib)")
	gen := fs.String("gen", "", "label in the gen column (default: base name of --harness)")
	telemetryDir := fs.String("telemetry", "", telemetryHelp)
	carry := fs.Bool("carry-cache", false, "keep one Go cache, fuzz corpus included, across all runs: a defect can then be killed by an input an earlier one stored, so results depend on the order (default: every run starts from an empty fuzz cache)")
	mode := fs.String("mode", "", "seeds (the tests and seeds only, deterministic, no fuzzing) or fuzz (default; seeds with --entries)")
	entriesDir := fs.String("entries", "", "run the plant entries of this keyorix oracle-health entries.d (seeds mode; no --defects, --harness)")
	heavy := fs.Bool("heavy", false, "also run the defects marked heavy (default: skipped)")
	requireEnv := envMap{}
	fs.Var(requireEnv, "require-env", "NAME=VAR: a defect that requires NAME runs only if the environment variable VAR is set (repeatable; the value is never printed)")
	exempt := fs.String("generic-markers-exempt", "", "file of defect ids (one per line) that are not held to the generic-marker rule; a directory is read as its file generic-markers-exempt")
	strict := fs.Bool("strict", false, "exit 3 when nothing failed but a defect was skipped (seeds mode)")
	isolated := fs.Bool("isolated", false, "confirm that this machine is an isolated zone (required)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if !*isolated {
		fmt.Fprintln(stderr, "crbx-fz plant: refusing to run without --isolated.")
		fmt.Fprintln(stderr, plantIsolation)
		return 2
	}
	if *mode == "" {
		*mode = plant.ModeFuzz
		if *entriesDir != "" {
			*mode = plant.ModeSeeds
		}
	}
	bad := *lib == "" || *fuzztime < 0 || fs.NArg() != 0
	if *entriesDir != "" {
		bad = bad || *defects != "" || *hdir != "" || *mode != plant.ModeSeeds
	} else {
		bad = bad || *defects == "" || *hdir == ""
	}
	if bad {
		fmt.Fprintln(stderr, plantUsage)
		return 2
	}
	if *out == "" {
		*out = "plant-" + time.Now().Format("20060102-150405")
	}
	fmt.Fprintln(stderr, plantIsolation)
	fmt.Fprintf(stderr, "WARNING: files under %s and %s may contain crash inputs. Keep them out of reports and pull requests.\n",
		filepath.Join(*out, "logs"), filepath.Join(*out, "w"))
	tel, err := openTelemetry(*telemetryDir)
	if err != nil {
		fmt.Fprintln(stderr, "crbx-fz plant: --telemetry:", err)
		return 2
	}
	opt := plant.Options{Lib: *lib, Name: *name, Defects: *defects, Harness: *hdir, Gen: *gen,
		Out: *out, FuzzTime: *fuzztime, CarryCache: *carry, Progress: stdout, Telemetry: tel,
		Mode: *mode, Heavy: *heavy, RequireEnv: requireEnv}
	if *exempt != "" {
		if opt.GenericExempt, err = plant.LoadExempt(*exempt); err != nil {
			fmt.Fprintln(stderr, "crbx-fz plant: --generic-markers-exempt:", err)
			return 2
		}
	}
	if *entriesDir != "" {
		es, warns, err := entries.LoadDir(*entriesDir)
		for _, w := range warns {
			fmt.Fprintln(stderr, "warning:", w)
		}
		if err != nil {
			fmt.Fprintln(stderr, "crbx-fz plant: --entries:", err)
			return 2
		}
		opt.Entries = plant.FromEntries(es, *name)
	}
	rep, err := plant.Run(opt)
	warnTelemetry(stderr, "plant", tel)
	if err != nil {
		fmt.Fprintln(stderr, "crbx-fz plant:", err)
		return 2
	}
	printPlant(stdout, rep, *fuzztime, *out)
	if rep.Seeds {
		switch {
		case rep.Bad() > 0:
			return 1
		case *strict && rep.Counts()[plant.Skip] > 0:
			return 3
		}
		return 0
	}
	if rep.ControlResult != plant.ControlOK {
		return 1
	}
	return 0
}

// printTable prints the number of results per outcome of the vocabulary, the
// known-blind entries that were killed (they can leave the list) and what
// failed the run.
func printTable(w io.Writer, rep plant.Report) {
	counts := rep.Counts()
	fmt.Fprintf(w, "%-16s %s\n", "OUTCOME", "COUNT")
	for _, o := range outcome.All {
		fmt.Fprintf(w, "%-16s %d\n", o, counts[o.String()])
	}
	var fixed []string
	for _, x := range rep.Results {
		if x.BlindFixed {
			fixed = append(fixed, x.Defect.ID)
		}
	}
	if len(fixed) > 0 {
		fmt.Fprintf(w, "known-blind but killed (remove from the list): %s\n", strings.Join(fixed, ", "))
	}
	fmt.Fprintf(w, "failing: %d (a red control, a survivor that is not known-blind, a wrong marker, a harness-error, a fixed known-blind entry)\n", rep.Bad())
}

func printPlant(w io.Writer, rep plant.Report, fuzztime time.Duration, out string) {
	killed, valid, invalid := rep.Score()
	fmt.Fprintf(w, "plant: killed %d/%d (gen %s, lib %s)", killed, valid, rep.Gen, rep.Lib)
	if fuzztime == 0 || rep.Seeds {
		fmt.Fprint(w, ", seeds only")
	}
	if len(invalid) > 0 {
		var s []string
		for _, x := range invalid {
			s = append(s, x.ID+" ("+x.Reason+")")
		}
		fmt.Fprintf(w, "; invalid, not counted: %s", strings.Join(s, ", "))
	}
	fmt.Fprintln(w)
	if rep.ControlResult != "" && rep.ControlResult != plant.ControlOK {
		fmt.Fprintf(w, "the harness fails on the clean library: %s %s\n", rep.ControlResult, rep.ControlDetail)
	}
	if rep.OtherLibs > 0 {
		fmt.Fprintf(w, "%d rows of defects.tsv are for other libraries and were not run\n", rep.OtherLibs)
	}
	if rep.Seeds {
		printTable(w, rep)
	}
	fmt.Fprintf(w, "results: %s controls: %s\n", filepath.Join(out, "results.tsv"), filepath.Join(out, "controls.tsv"))
}
