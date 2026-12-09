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
	seeds := fs.Bool("seeds", false, "also run each target's starting inputs once (runs the code) and report those that already fail")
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
	var failing []check.SeedFailure
	if *seeds {
		if failing, err = check.Seeds(dir); err != nil {
			fmt.Fprintln(stderr, "crbx-fz check:", err)
			return 2
		}
	}
	if *asJSON {
		if res.Violations == nil {
			res.Violations = []check.Violation{}
		}
		if failing == nil {
			failing = []check.SeedFailure{}
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(struct {
			check.Result
			SeedFailures []check.SeedFailure `json:"seed_failures,omitempty"`
		}{res, failing})
	} else {
		for _, v := range res.Violations {
			fmt.Fprintln(stdout, v)
		}
		for _, f := range failing {
			fmt.Fprintln(stdout, f)
		}
		fmt.Fprintf(stdout, "%d fuzz target(s), %d without a positive control", res.Targets, len(res.Violations))
		if *seeds {
			fmt.Fprintf(stdout, ", %d with a starting input that already fails", len(failing))
		}
		fmt.Fprintln(stdout)
	}
	if len(res.Violations) > 0 || len(failing) > 0 {
		return 1
	}
	return 0
}
