package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/keyorixhq/corobix/engine/fuzzconf"
)

type targetsOut struct {
	Targets  []fuzzconf.Target  `json:"targets"`
	Warnings []fuzzconf.Warning `json:"warnings"`
}

// cmdTargets lists the targets of a keyorix targets.conf (pkg|FuzzFunc|fuzztime
// lines), with the priority from a BUDGET.tsv if one is given. It reads the files
// and nothing else: nothing in them is run.
func cmdTargets(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("targets", flag.ContinueOnError)
	fs.SetOutput(stderr)
	conf := fs.String("conf", "", "a targets.conf: <package>|<FuzzFunc>|<fuzztime> per line (read only, never executed)")
	budget := fs.String("budget", "", "optional targets.d/BUDGET.tsv with per-target priority")
	asJSON := fs.Bool("json", false, "machine-readable output")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *conf == "" || fs.NArg() > 0 {
		fmt.Fprintln(stderr, "usage: crbx-fz targets --conf PATH [--budget PATH] [--json]")
		return 2
	}
	ts, warns, err := fuzzconf.ReadTargets(*conf, *budget)
	for _, w := range warns {
		fmt.Fprintf(stderr, "crbx-fz targets: warning: %s: %s\n", *conf, w)
	}
	if err != nil {
		for _, l := range strings.Split(err.Error(), "\n") {
			fmt.Fprintf(stderr, "crbx-fz targets: %s: %s\n", *conf, l)
		}
		return 2
	}
	if *asJSON {
		out := targetsOut{Targets: ts, Warnings: warns}
		if out.Targets == nil {
			out.Targets = []fuzzconf.Target{}
		}
		if out.Warnings == nil {
			out.Warnings = []fuzzconf.Warning{}
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(out); err != nil {
			fmt.Fprintln(stderr, "crbx-fz targets:", err)
			return 2
		}
		return 0
	}
	fmt.Fprintf(stdout, "%d targets\n", len(ts))
	for _, t := range ts {
		fmt.Fprintln(stdout, printable(t.ID))
		for _, f := range [][2]string{
			{"pkg", t.Pkg}, {"func", t.FuzzFunc},
			{"fuzztime", t.Timeout}, {"priority", t.Priority},
		} {
			fmt.Fprintf(stdout, "  %-8s %s\n", f[0], printable(f[1]))
		}
	}
	return 0
}

// printable shows an absent value as "-" and quotes one that holds control
// characters, so a file cannot send escape sequences to the terminal.
func printable(s string) string {
	if s == "" {
		return "-"
	}
	if q := strconv.Quote(s); strings.IndexFunc(s, func(r rune) bool { return !strconv.IsPrint(r) }) >= 0 {
		return q
	}
	return s
}
