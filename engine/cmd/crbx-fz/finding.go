package main

import (
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/keyorixhq/corobix/engine/finding"
)

// cmdFinding works on records written by `quick --findings`. It never sends
// anything anywhere: confirm and review are the only places a person's name enters a record,
// and gate is the check any later reporting step must pass first.
func cmdFinding(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "crbx-fz finding: need check, confirm, review or gate")
		return 2
	}
	switch args[0] {
	case "check":
		if len(args) < 2 {
			fmt.Fprintln(stderr, "crbx-fz finding check: need at least one FILE")
			return 2
		}
		rc := 0
		for _, p := range args[1:] {
			if _, err := finding.ReadFile(p); err != nil {
				fmt.Fprintln(stderr, "invalid:", err)
				rc = 1
				continue
			}
			fmt.Fprintln(stdout, "ok", p)
		}
		return rc
	case "gate":
		if len(args) < 2 {
			fmt.Fprintln(stderr, "crbx-fz finding gate: need at least one FILE")
			return 2
		}
		rc := 0
		for _, p := range args[1:] {
			r, err := finding.ReadFile(p)
			if err != nil {
				fmt.Fprintln(stderr, "invalid:", err)
				rc = 1
				continue
			}
			if err := finding.Reportable(r); err != nil {
				fmt.Fprintf(stderr, "blocked %s: %v (verdict %s, proposed by %s)\n", p, err, r.Attribution.Verdict, r.Attribution.ProposedBy)
				rc = 1
				continue
			}
			fmt.Fprintln(stdout, "reportable", p)
		}
		return rc
	case "review":
		fs := flag.NewFlagSet("finding review", flag.ContinueOnError)
		fs.SetOutput(stderr)
		by := fs.String("by", "", "name of the person who reviewed (required)")
		reach := fs.String("reach", "", "default_path, non_default_path, not_reachable or unknown (required)")
		reachNote := fs.String("reach-note", "", "one line: how the faulty code is reached, or why not")
		contract := fs.Bool("contract-checked", false, "documented options and the current release were consulted")
		contractNote := fs.String("contract-note", "", "one line: what was consulted")
		oracle := fs.String("oracle", "", "oracle fired for the intended reason: yes, no or unchecked (required)")
		if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 1 {
			return 2
		}
		path := fs.Arg(0)
		r, err := finding.ReadFile(path)
		if err != nil {
			fmt.Fprintln(stderr, "crbx-fz finding review:", err)
			return 1
		}
		rv := finding.Review{Reach: *reach, ReachNote: *reachNote, ContractChecked: *contract,
			ContractNote: *contractNote, OracleFiredForIntendedReason: *oracle}
		if err := finding.SetReview(&r, *by, rv, time.Now()); err != nil {
			fmt.Fprintln(stderr, "crbx-fz finding review:", err)
			return 2
		}
		if err := finding.WriteFile(path, r); err != nil {
			fmt.Fprintln(stderr, "crbx-fz finding review:", err)
			return 1
		}
		fmt.Fprintf(stdout, "%s: reviewed by %s (reach %s)\n", path, r.Review.ReviewedBy, r.Review.Reach)
		return 0
	case "confirm":
		fs := flag.NewFlagSet("finding confirm", flag.ContinueOnError)
		fs.SetOutput(stderr)
		by := fs.String("by", "", "name of the person who confirms (required)")
		verdict := fs.String("verdict", "", "library_defect, harness_defect, expected_rejection or known_class (required)")
		if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 1 {
			return 2
		}
		path := fs.Arg(0)
		r, err := finding.ReadFile(path)
		if err != nil {
			fmt.Fprintln(stderr, "crbx-fz finding confirm:", err)
			return 1
		}
		if err := finding.Confirm(&r, *by, *verdict, time.Now()); err != nil {
			fmt.Fprintln(stderr, "crbx-fz finding confirm:", err)
			return 2
		}
		if err := finding.WriteFile(path, r); err != nil {
			fmt.Fprintln(stderr, "crbx-fz finding confirm:", err)
			return 1
		}
		fmt.Fprintf(stdout, "%s: %s confirmed by %s\n", path, r.Attribution.Verdict, r.Attribution.ConfirmedBy)
		return 0
	}
	fmt.Fprintf(stderr, "crbx-fz finding: unknown subcommand %q\n", args[0])
	return 2
}
