package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"

	"github.com/keyorixhq/corobix/engine/check"
)

// cmdCheck is `crbx-fz check [--json] [DIR]`: the positive-control rule for
// hand-written harnesses. Exit 0 when every fuzz target has a control, 1 when
// one lacks it, 2 on usage or parse errors.
func cmdCheck(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	asJSON := fs.Bool("json", false, "machine-readable output")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	dir := "."
	if fs.NArg() > 1 {
		fmt.Fprintln(stderr, "crbx-fz check: at most one DIR")
		return 2
	}
	if fs.NArg() == 1 {
		dir = fs.Arg(0)
	}
	res, err := check.Tree(dir)
	if err != nil {
		fmt.Fprintln(stderr, "crbx-fz check:", err)
		return 2
	}
	if *asJSON {
		if res.Violations == nil {
			res.Violations = []check.Violation{}
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
	} else {
		for _, v := range res.Violations {
			fmt.Fprintln(stdout, v)
		}
		fmt.Fprintf(stdout, "%d fuzz target(s), %d without a positive control\n", res.Targets, len(res.Violations))
	}
	if len(res.Violations) > 0 {
		return 1
	}
	return 0
}
