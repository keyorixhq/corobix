package main

import (
	"flag"
	"fmt"
	"io"
	"text/tabwriter"

	"github.com/keyorixhq/corobix/engine/parity"
)

// cmdParity is the parity gate of ENG-RIG-3: it compares two result files and
// runs nothing. Exit 0 when every entry is the same or covered by the
// allowlist, 1 on any other difference, 2 on a bad input.
func cmdParity(args []string, stdout, stderr io.Writer) int {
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
