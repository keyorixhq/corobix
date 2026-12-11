package main

import (
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"time"

	"github.com/keyorixhq/corobix/engine/plant"
)

const plantUsage = "usage: crbx-fz plant --lib DIR --defects DIR --harness DIR [--fuzztime 60s] [--out DIR] [--name LIB] [--gen LABEL] [--telemetry DIR] [--carry-cache] --isolated"

const plantIsolation = "crbx-fz plant runs the harness code, which is untrusted. Run it only in an isolated zone: no secrets, no network."

// cmdPlant applies planted defects to a clean library and reports how many of
// them a harness kills. Exit 0 when the run completed, 1 when the harness failed
// on the clean library (nothing can be counted), 2 when it could not run.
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
	isolated := fs.Bool("isolated", false, "confirm that this machine is an isolated zone (required)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if !*isolated {
		fmt.Fprintln(stderr, "crbx-fz plant: refusing to run without --isolated.")
		fmt.Fprintln(stderr, plantIsolation)
		return 2
	}
	if fs.NArg() != 0 || *lib == "" || *defects == "" || *hdir == "" || *fuzztime < 0 {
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
	rep, err := plant.Run(plant.Options{Lib: *lib, Name: *name, Defects: *defects, Harness: *hdir, Gen: *gen,
		Out: *out, FuzzTime: *fuzztime, CarryCache: *carry, Progress: stdout, Telemetry: tel})
	warnTelemetry(stderr, "plant", tel)
	if err != nil {
		fmt.Fprintln(stderr, "crbx-fz plant:", err)
		return 2
	}
	printPlant(stdout, rep, *fuzztime, *out)
	if rep.ControlResult != plant.ControlOK {
		return 1
	}
	return 0
}

func printPlant(w io.Writer, rep plant.Report, fuzztime time.Duration, out string) {
	killed, valid, invalid := rep.Score()
	fmt.Fprintf(w, "plant: killed %d/%d (gen %s, lib %s)", killed, valid, rep.Gen, rep.Lib)
	if fuzztime == 0 {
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
	if rep.ControlResult != plant.ControlOK {
		fmt.Fprintf(w, "the harness fails on the clean library: %s %s\n", rep.ControlResult, rep.ControlDetail)
	}
	if rep.OtherLibs > 0 {
		fmt.Fprintf(w, "%d rows of defects.tsv are for other libraries and were not run\n", rep.OtherLibs)
	}
	fmt.Fprintf(w, "results: %s controls: %s\n", filepath.Join(out, "results.tsv"), filepath.Join(out, "controls.tsv"))
}
