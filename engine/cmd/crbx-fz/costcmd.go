package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"

	"github.com/keyorixhq/corobix/engine/telemetry"
)

const costUsage = `usage: crbx-fz cost summarize [--findings DIR --map FILE.tsv] RECORDS_DIR`

const noteTriageUsage = `usage: crbx-fz note-triage [--records DIR] RUN_ID MINUTES
       RUN_ID is the name of a run directory (or its path below DIR); DIR defaults to $CRBX_RECORDS`

// cmdCost is `crbx-fz cost summarize`. Exit 0 when the summary was written, 2 when
// an input could not be used.
func cmdCost(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "summarize" {
		fmt.Fprintln(stderr, costUsage)
		return 2
	}
	fs := flag.NewFlagSet("cost summarize", flag.ContinueOnError)
	fs.SetOutput(stderr)
	findings := fs.String("findings", "", "registry findings directory (KFZ-*.json); needs --map")
	mapping := fs.String("map", "", "TSV of `run id<TAB>KFZ id`; needs --findings")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if fs.NArg() != 1 || (*findings == "") != (*mapping == "") {
		fmt.Fprintln(stderr, costUsage)
		return 2
	}
	var reg telemetry.Registry
	var rows []telemetry.MapRow
	if *findings != "" {
		r, skipped, err := telemetry.ReadRegistry(*findings)
		if err != nil {
			fmt.Fprintln(stderr, "crbx-fz cost summarize:", err)
			return 2
		}
		for _, s := range skipped {
			fmt.Fprintln(stderr, "crbx-fz cost summarize:", s)
		}
		reg = r
		if rows, err = telemetry.ReadMapping(*mapping); err != nil {
			fmt.Fprintln(stderr, "crbx-fz cost summarize:", err)
			return 2
		}
	}
	if err := telemetry.Summarize(stdout, fs.Arg(0), reg, rows); err != nil {
		fmt.Fprintln(stderr, "crbx-fz cost summarize:", err)
		return 2
	}
	return 0
}

// cmdNoteTriage adds a person's minutes to the cost.json of one run.
func cmdNoteTriage(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("note-triage", flag.ContinueOnError)
	fs.SetOutput(stderr)
	records := fs.String("records", os.Getenv("CRBX_RECORDS"), "directory with the runs")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 2 || *records == "" {
		fmt.Fprintln(stderr, noteTriageUsage)
		return 2
	}
	minutes, err := strconv.ParseFloat(fs.Arg(1), 64)
	if err != nil {
		fmt.Fprintf(stderr, "crbx-fz note-triage: MINUTES %q is not a number\n", fs.Arg(1))
		return 2
	}
	runs, _, err := telemetry.FindRuns(*records)
	if err != nil {
		fmt.Fprintln(stderr, "crbx-fz note-triage:", err)
		return 2
	}
	i, err := telemetry.ResolveRun(runs, fs.Arg(0))
	if err != nil {
		fmt.Fprintln(stderr, "crbx-fz note-triage:", err)
		return 2
	}
	abs, err := filepath.Abs(*records)
	if err != nil {
		fmt.Fprintln(stderr, "crbx-fz note-triage:", err)
		return 2
	}
	total, err := telemetry.AddTriage(filepath.Join(abs, filepath.FromSlash(runs[i].ID)), minutes)
	if err != nil {
		fmt.Fprintln(stderr, "crbx-fz note-triage:", err)
		return 2
	}
	fmt.Fprintf(stdout, "note-triage: %s: +%g min, %g min in total\n", runs[i].ID, minutes, total)
	return 0
}
