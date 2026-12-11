package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/keyorixhq/corobix/engine/sast"
)

const sastUsage = `usage: crbx-fz sast ingest --sarif FILE --module DIR [--candidates FILE] [--json]
                          [--run --tool gosec|semgrep [--semgrep-config PATH] [--timeout 10m]]
       crbx-fz sast compare --sarif FILE --defects DIR [--module DIR] [--window N] [--json]`

func cmdSast(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, sastUsage)
		return 2
	}
	switch args[0] {
	case "ingest":
		return cmdSastIngest(args[1:], stdout, stderr)
	case "compare":
		return cmdSastCompare(args[1:], stdout, stderr)
	}
	fmt.Fprintln(stderr, sastUsage)
	return 2
}

// writeNew creates path (it must not exist) and fills it from fn.
func writeNew(path string, fn func(io.Writer) error) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	if err := fn(f); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// cmdSastIngest reads SARIF and prints counts. Besides the file given with
// --candidates (and, with --run, the scanner output at --sarif) it writes nothing.
func cmdSastIngest(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("sast ingest", flag.ContinueOnError)
	fs.SetOutput(stderr)
	sarifPath := fs.String("sarif", "", "SARIF 2.1.0 file from gosec, Semgrep or CodeQL (required)")
	module := fs.String("module", "", "module root: locations are made relative to it (required)")
	cand := fs.String("candidates", "", "write triage candidates (JSON) to this new file")
	asJSON := fs.Bool("json", false, "machine-readable counts")
	runIt := fs.Bool("run", false, "run the scanner first and write its SARIF to --sarif (a new file); off by default")
	tool := fs.String("tool", "", "scanner for --run: gosec or semgrep")
	semConf := fs.String("semgrep-config", "", "local Semgrep rules for --run --tool semgrep")
	timeout := fs.Duration("timeout", 0, "scanner time limit for --run (default 10m)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 || *sarifPath == "" || *module == "" {
		fmt.Fprintln(stderr, sastUsage)
		return 2
	}
	if *runIt {
		if err := sast.RunWith(*tool, *module, *sarifPath, sast.Options{Timeout: *timeout, SemgrepConfig: *semConf}); err != nil {
			fmt.Fprintln(stderr, "crbx-fz sast ingest: --run:", err)
			return 2
		}
	} else if *tool != "" || *semConf != "" || *timeout != 0 {
		fmt.Fprintln(stderr, "crbx-fz sast ingest: --tool, --semgrep-config and --timeout need --run")
		return 2
	}
	root, err := filepath.Abs(*module)
	if err != nil {
		fmt.Fprintln(stderr, "crbx-fz sast ingest:", err)
		return 2
	}
	fs2, err := sast.Read(*sarifPath, root)
	if err != nil {
		fmt.Fprintln(stderr, "crbx-fz sast ingest:", err)
		return 2
	}
	counts := sast.Counts(fs2)
	if *cand != "" {
		err := writeNew(*cand, func(w io.Writer) error {
			enc := json.NewEncoder(w)
			enc.SetIndent("", "  ")
			return enc.Encode(sast.Candidates(fs2, root))
		})
		if err != nil {
			fmt.Fprintln(stderr, "crbx-fz sast ingest: --candidates:", err)
			return 2
		}
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		enc.Encode(struct {
			Findings int          `json:"findings"`
			Counts   []sast.Count `json:"counts"`
		}{len(fs2), counts})
		return 0
	}
	fmt.Fprintf(stdout, "sast: %d findings\n", len(fs2))
	for _, c := range counts {
		fmt.Fprintf(stdout, "  %-10s %-28s %-8s %d\n", c.Tool, c.Rule, c.Level, c.N)
	}
	return 0
}

// cmdSastCompare is read only: it prints, it writes nothing.
func cmdSastCompare(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("sast compare", flag.ContinueOnError)
	fs.SetOutput(stderr)
	sarifPath := fs.String("sarif", "", "SARIF file (required)")
	defects := fs.String("defects", "", "plant defects directory with patches/<id>.patch (required)")
	module := fs.String("module", "", "module root, to read absolute locations in the SARIF (optional)")
	window := fs.Int("window", 0, "count a finding this many lines away from a changed range as seeing it")
	asJSON := fs.Bool("json", false, "machine-readable output")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 || *sarifPath == "" || *defects == "" || *window < 0 {
		fmt.Fprintln(stderr, sastUsage)
		return 2
	}
	root := ""
	if *module != "" {
		var err error
		if root, err = filepath.Abs(*module); err != nil {
			fmt.Fprintln(stderr, "crbx-fz sast compare:", err)
			return 2
		}
	}
	found, err := sast.Read(*sarifPath, root)
	if err != nil {
		fmt.Fprintln(stderr, "crbx-fz sast compare:", err)
		return 2
	}
	res, err := sast.Compare(found, *defects, *window)
	if err != nil {
		fmt.Fprintln(stderr, "crbx-fz sast compare:", err)
		return 2
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		enc.Encode(struct {
			Summary string        `json:"summary"`
			Window  int           `json:"window"`
			Results []sast.Result `json:"results"`
		}{sast.Summary(res), *window, res})
		return 0
	}
	for _, r := range res {
		fmt.Fprintf(stdout, "%-12s %s", r.ID, r.Verdict)
		for _, h := range r.Hits {
			fmt.Fprintf(stdout, " %s:%s@%s:%d", h.Tool, h.Rule, h.File, h.Line)
		}
		fmt.Fprintln(stdout)
	}
	fmt.Fprintln(stdout, sast.Summary(res))
	return 0
}
