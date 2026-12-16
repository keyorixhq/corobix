package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"

	"github.com/keyorixhq/corobix/engine/finding"
	"github.com/keyorixhq/corobix/engine/sast"
)

const sastImportUsage = `usage: crbx-fz sast-import [--module DIR] [--findings DIR] [--json | --tsv] FILE.sarif

Parses a SARIF 2.1.0 file (gosec, Semgrep, CodeQL) and prints the normalised candidates and counts.
Every candidate is marked sast:<tool>:<rule> and is a lead, never a confirmed finding. Read only:
nothing is written, run or sent anywhere. --module resolves absolute locations and the enclosing
function (the module's .go files are parsed, not built). --findings DIR holds finding records
(crbx-fz.finding/v1, *.json): a candidate at the same place as one is flagged duplicate_of_fuzz.`

func cmdSastImport(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("sast-import", flag.ContinueOnError)
	fs.SetOutput(stderr)
	module := fs.String("module", "", "module root (optional)")
	findings := fs.String("findings", "", "directory of finding records to dedupe against (optional)")
	asJSON := fs.Bool("json", false, "JSON output")
	asTSV := fs.Bool("tsv", false, "features as TSV")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 || (*asJSON && *asTSV) {
		fmt.Fprintln(stderr, sastImportUsage)
		return 2
	}
	root := ""
	if *module != "" {
		var err error
		if root, err = filepath.Abs(*module); err != nil {
			fmt.Fprintln(stderr, "crbx-fz sast-import:", err)
			return 2
		}
	}
	found, err := sast.Read(fs.Arg(0), root)
	if err != nil {
		fmt.Fprintln(stderr, "crbx-fz sast-import:", err)
		return 2
	}
	found, dups := sast.Dedupe(found)
	found = sast.ResolveFuncs(found, root)
	var sites []sast.Site
	if *findings != "" {
		if sites, err = fuzzSites(*findings, root); err != nil {
			fmt.Fprintln(stderr, "crbx-fz sast-import: --findings:", err)
			return 2
		}
	}
	rows := sast.Features(found, sites)
	nDup := 0
	for _, r := range rows {
		if r.DuplicateOfFuzz {
			nDup++
		}
	}
	counts := sast.Counts(found)
	switch {
	case *asTSV:
		fmt.Fprint(stdout, sast.TSV(rows))
	case *asJSON:
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		enc.Encode(struct {
			Candidates      int            `json:"candidates"`
			RepeatedResults int            `json:"repeated_results_dropped"`
			DuplicateOfFuzz int            `json:"duplicate_of_fuzz"`
			Counts          []sast.Count   `json:"counts"`
			Rows            []sast.Feature `json:"candidate_rows"`
		}{len(rows), dups, nDup, counts, rows})
	default:
		fmt.Fprintf(stdout, "sast-import: %d candidates (%d repeated results dropped, %d at the place of a fuzz finding)\n", len(rows), dups, nDup)
		for _, c := range counts {
			fmt.Fprintf(stdout, "  %-10s %-28s %-8s %d\n", c.Tool, c.Rule, c.Level, c.N)
		}
		for _, r := range rows {
			fn := r.Func
			if fn == "" {
				fn = "-"
			}
			d := ""
			if r.DuplicateOfFuzz {
				d = " duplicate_of_fuzz"
			}
			fmt.Fprintf(stdout, "%s %s %s:%d-%d func=%s%s\n", r.Mark, r.Level, r.File, r.StartLine, r.EndLine, fn, d)
		}
	}
	return 0
}

// fuzzSites reads the finding records (*.json) of dir. A file that is not a
// valid record is an error: a silent skip would hide a duplicate.
func fuzzSites(dir, root string) ([]sast.Site, error) {
	names, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil {
		return nil, err
	}
	sort.Strings(names)
	var fs []sast.Finding
	for _, n := range names {
		if fi, err := os.Lstat(n); err != nil || !fi.Mode().IsRegular() {
			return nil, fmt.Errorf("%s is not a regular file", filepath.Base(n))
		}
		r, err := finding.ReadFile(n)
		if err != nil {
			return nil, fmt.Errorf("%s: %v", filepath.Base(n), err)
		}
		if r.Location.File == "" || r.Location.Line < 1 {
			continue // no place recorded: nothing to match
		}
		fs = append(fs, sast.Finding{File: filepath.ToSlash(r.Location.File), Start: r.Location.Line, End: r.Location.Line})
	}
	fs = sast.ResolveFuncs(fs, root)
	out := make([]sast.Site, 0, len(fs))
	for _, f := range fs {
		out = append(out, sast.Site{File: f.File, Func: f.Func, Start: f.Start, End: f.End})
	}
	return out, nil
}
