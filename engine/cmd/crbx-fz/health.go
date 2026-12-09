package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"time"

	"github.com/keyorixhq/corobix/engine/discover"
	"github.com/keyorixhq/corobix/engine/harness"
	"github.com/keyorixhq/corobix/engine/health"
)

// cmdHealth asks whether the harness of one target would notice a bug in the target:
// it changes the function a little, copy by copy, and counts the copies the harness catches.
func cmdHealth(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("health", flag.ContinueOnError)
	fs.SetOutput(stderr)
	only := fs.String("target", "", "the target to check, as shown by discover (required)")
	per := fs.Duration("time", 5*time.Second, "fuzzing time against each changed copy")
	max := fs.Int("max", 20, "at most this many changed copies (0 = all), spread over the function")
	exclude := fs.String("exclude", "", "comma-separated substrings of package paths to skip")
	asJSON := fs.Bool("json", false, "machine-readable report on stdout")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 1 || *only == "" {
		fmt.Fprintln(stderr, "usage: crbx-fz health --target ID [--time 5s] [--max 20] [--json] [DIR]")
		return 2
	}
	dir := "."
	if fs.NArg() == 1 {
		dir = fs.Arg(0)
	}
	root, err := filepath.Abs(dir)
	if err != nil {
		fmt.Fprintln(stderr, "crbx-fz health:", err)
		return 2
	}
	if r, err := filepath.EvalSymlinks(root); err == nil {
		root = r
	}
	var ex []string
	if *exclude != "" {
		ex = strings.Split(*exclude, ",")
	}
	res, err := discover.Scan(discover.Options{Root: root, Exclude: ex})
	if err != nil {
		fmt.Fprintln(stderr, "crbx-fz health:", err)
		return 2
	}
	var pick int = -1
	for i, t := range res.Targets {
		if t.ID == *only {
			pick = i
		}
	}
	if pick < 0 {
		fmt.Fprintf(stderr, "crbx-fz health: no target %q in %s\n", *only, res.Module)
		return 2
	}
	targets := res.Targets[pick : pick+1]
	logf := func(f string, a ...interface{}) { fmt.Fprintf(stderr, f+"\n", a...) }
	if err := harness.Generate(root, targets, harness.Options{}); err != nil {
		fmt.Fprintln(stderr, "crbx-fz health:", err)
		return 2
	}
	harness.Validate(root, targets, logf)
	rep, err := health.Run(root, targets[0], *per, *max, logf)
	if err != nil {
		fmt.Fprintln(stderr, "crbx-fz health:", err)
		return 2
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
			fmt.Fprintln(stderr, "crbx-fz health:", err)
			return 2
		}
		return 0
	}
	printHealth(stdout, rep)
	return 0
}

func printHealth(w io.Writer, r health.Report) {
	if r.Mutants == 0 && r.NotBuilt == 0 {
		fmt.Fprintf(w, "%s: no change to make in the function itself (no comparison or condition in it)\n", r.Target)
		fmt.Fprintln(w, r.Note)
		return
	}
	fmt.Fprintf(w, "%s: the harness caught %d of %d changed copies", r.Target, r.Killed, r.Mutants)
	if r.NotBuilt > 0 {
		fmt.Fprintf(w, " (%d did not compile and are not counted)", r.NotBuilt)
	}
	if r.Unsure > 0 {
		fmt.Fprintf(w, " (%d inconclusive)", r.Unsure)
	}
	fmt.Fprintln(w)
	for _, o := range r.Results {
		switch o.Verdict {
		case health.Survived:
			fmt.Fprintf(w, "  SURVIVED     %s\n", o.Name())
		case health.Inconclusive:
			fmt.Fprintf(w, "  INCONCLUSIVE %s\n", o.Name())
		}
	}
	fmt.Fprintln(w, r.Note)
}
