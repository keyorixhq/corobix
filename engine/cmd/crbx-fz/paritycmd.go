package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"text/tabwriter"

	"github.com/keyorixhq/corobix/engine/parity"
)

// cmdParity is the parity gate of ENG-RIG-3: it compares two result files and
// runs nothing. Exit 0 when every entry is the same or covered by the
// allowlist, 1 on any other difference, 2 on a bad input.
func cmdParity(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 && args[0] == "convert" {
		return cmdParityConvert(args[1:], stdout, stderr)
	}
	fs := flag.NewFlagSet("parity", flag.ContinueOnError)
	fs.SetOutput(stderr)
	bashDir := fs.String("bash-results", "", "directory with results.tsv of the bash oracle-health run (id<TAB>word)")
	engine := fs.String("entries", "", "results.tsv of `crbx-fz plant --mode seeds --entries` for the same entries")
	allow := fs.String("allow", "", "allowlist file: id<TAB>reason per accepted difference (optional)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *bashDir == "" || *engine == "" || fs.NArg() > 0 {
		fmt.Fprintln(stderr, "usage: crbx-fz parity --bash-results DIR --entries FILE [--allow FILE]")
		return 2
	}
	b, err := parity.LoadBash(*bashDir)
	if err != nil {
		fmt.Fprintln(stderr, "crbx-fz parity:", err)
		return 2
	}
	e, err := parity.LoadEngine(*engine)
	if err != nil {
		fmt.Fprintln(stderr, "crbx-fz parity:", err)
		return 2
	}
	var al map[string]string
	if *allow != "" {
		if al, err = parity.LoadAllow(*allow); err != nil {
			fmt.Fprintln(stderr, "crbx-fz parity:", err)
			return 2
		}
	}
	rep := parity.Compare(b, e, al)
	c := rep.Counts()
	fmt.Fprintf(stdout, "%d entries: same %d, different %d, only-in-bash %d, only-in-engine %d\n\n",
		len(rep.Rows), c[parity.Same], c[parity.Different], c[parity.OnlyBash], c[parity.OnlyEngine])
	tw := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tSTATUS\tBASH\tENGINE\tALLOWED")
	for _, r := range rep.Rows {
		if r.Status == parity.Same {
			continue
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", printable(r.ID), r.Status, dash(string(r.Bash)), dash(string(r.Engine)), dash(r.Allowed))
	}
	if err := tw.Flush(); err != nil {
		fmt.Fprintln(stderr, "crbx-fz parity:", err)
		return 2
	}
	for _, id := range rep.StaleAllow {
		fmt.Fprintf(stdout, "stale allowlist row (covers no difference): %s\n", printable(id))
	}
	if n := rep.Failing(); n > 0 {
		fmt.Fprintf(stdout, "\nparity: FAIL, %d difference(s) not allowed\n", n)
		return 1
	}
	fmt.Fprintln(stdout, "\nparity: clean")
	return 0
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// cmdParityConvert turns real oracle-health output into the `id<TAB>word` file
// the gate reads. It only reads the input and writes DIR/results.tsv (or stdout).
func cmdParityConvert(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("parity convert", flag.ContinueOnError)
	fs.SetOutput(stderr)
	from := fs.String("from", "", "source format: "+parity.SourceBash+" or "+parity.SourceJSON)
	in := fs.String("in", "", "input file (required)")
	out := fs.String("out", "", "directory to write results.tsv into (default: standard output); an existing results.tsv is not overwritten")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *from == "" || *in == "" || fs.NArg() > 0 {
		fmt.Fprintln(stderr, "usage: crbx-fz parity convert --from oracle-health-bash|oracle-health-json --in FILE [--out DIR]")
		return 2
	}
	f, err := os.Open(*in)
	if err != nil {
		fmt.Fprintln(stderr, "crbx-fz parity convert: cannot open", filepath.Base(*in))
		return 2
	}
	defer f.Close()
	rows, err := parity.Convert(*from, f)
	if err != nil {
		fmt.Fprintf(stderr, "crbx-fz parity convert: %s: %v\n", filepath.Base(*in), err)
		return 2
	}
	if *out == "" {
		if err := parity.WriteResults(stdout, rows); err != nil {
			fmt.Fprintln(stderr, "crbx-fz parity convert:", err)
			return 2
		}
		return 0
	}
	if err := os.MkdirAll(*out, 0o755); err != nil {
		fmt.Fprintln(stderr, "crbx-fz parity convert: cannot create the output directory")
		return 2
	}
	o, err := os.OpenFile(filepath.Join(*out, "results.tsv"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		fmt.Fprintln(stderr, "crbx-fz parity convert: cannot create results.tsv (it must not exist yet)")
		return 2
	}
	werr := parity.WriteResults(o, rows)
	if cerr := o.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		os.Remove(filepath.Join(*out, "results.tsv"))
		fmt.Fprintln(stderr, "crbx-fz parity convert:", werr)
		return 2
	}
	fmt.Fprintf(stdout, "converted %d entries\n", len(rows))
	return 0
}
