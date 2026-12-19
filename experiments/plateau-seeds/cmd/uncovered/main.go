// Command uncovered lists the uncovered blocks of a Go coverage profile with
// the conditions that guard them, as JSON for one target.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"regexp"
	"strings"

	"github.com/keyorixhq/corobix-private/experiments/plateau-seeds/internal/profile"
	"github.com/keyorixhq/corobix-private/experiments/plateau-seeds/internal/uncovered"
)

type list []string

func (l *list) String() string     { return strings.Join(*l, ",") }
func (l *list) Set(v string) error { *l = append(*l, v); return nil }

func main() { os.Exit(run(os.Args[1:])) }

func run(args []string) int {
	fs := flag.NewFlagSet("uncovered", flag.ContinueOnError)
	var maps list
	prof := fs.String("profile", "", "coverage profile (go test -coverprofile)")
	target := fs.String("target", "", "target name recorded in the JSON (e.g. the Fuzz function)")
	inc := fs.String("include", "", "regexp: only profile files matching")
	exc := fs.String("exclude", `_test\.go$`, "regexp: drop profile files matching")
	rank := fs.Bool("rank", false, "rank by frontier, distance from covered code, size")
	top := fs.Int("top", 0, "keep only the first N blocks (0 = all)")
	out := fs.String("o", "", "output file (default stdout)")
	fs.Var(&maps, "map", "importPrefix=dir mapping profile files to source (repeatable)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *prof == "" || len(maps) == 0 {
		fmt.Fprintln(os.Stderr, "uncovered: --profile and at least one --map are required")
		return 2
	}
	o := uncovered.Options{Target: *target, Rank: *rank, Top: *top}
	var err error
	if *inc != "" {
		if o.Include, err = regexp.Compile(*inc); err != nil {
			return fail(err)
		}
	}
	if *exc != "" {
		if o.Exclude, err = regexp.Compile(*exc); err != nil {
			return fail(err)
		}
	}
	if o.Resolve, err = uncovered.MapResolver(maps); err != nil {
		return fail(err)
	}
	f, err := os.Open(*prof)
	if err != nil {
		return fail(err)
	}
	defer f.Close()
	bl, err := profile.Parse(f)
	if err != nil {
		return fail(err)
	}
	fmt.Fprintf(os.Stderr, "uncovered: %d profile blocks read from %s\n", len(bl), *prof)
	rep, err := uncovered.Analyze(bl, o)
	if err != nil {
		return fail(err)
	}
	js, _ := json.MarshalIndent(rep, "", "  ")
	js = append(js, '\n')
	if *out == "" {
		os.Stdout.Write(js)
	} else if err := os.WriteFile(*out, js, 0o644); err != nil {
		return fail(err)
	}
	fmt.Fprintf(os.Stderr, "uncovered: %d of %d blocks uncovered (%d of %d statements), %d listed\n",
		rep.Totals.Uncovered, rep.Totals.Blocks, rep.Totals.UncoveredStmts, rep.Totals.Stmts, len(rep.Blocks))
	return 0
}

func fail(err error) int {
	fmt.Fprintln(os.Stderr, "uncovered:", err)
	return 1
}
