// Package vdiffsweep is the driver of the dependency sweep (VDIFF-SWEEP-1): it
// reads a resolved plan from `crbx-fz vdiff-plan` and runs `crbx-fz vdiff` for
// one row at a time, each with its own time budget, and keeps one result record
// per row. The record holds features only: outcome class, counts, 12-digit input
// digests and a hash of the report. It never holds an input, an input name, a
// crash, a panic text or any stderr of the replay.
//
// A difference is a lead for a person to read, not a finding.
//
// The real run replays third-party code on a rig: it needs the owner's yes and
// GATE=ALLOW in the environment (the dry run needs neither and runs nothing).
package vdiffsweep

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/keyorixhq/corobix/engine/vdiff"
	"github.com/keyorixhq/corobix/engine/vdiffplan"
)

// Lead is printed with every summary and stored in every record.
const Lead = "A difference is a lead for a person to read, not a finding."

// Outcomes of a row.
const (
	OutNoDifference = "no-difference"
	OutDifferences  = "differences"
	OutNothing      = "nothing-to-compare" // the pinned tree already is the newest version
	OutError        = "error"              // vdiff exit 2, or output that could not be read
	OutTimeout      = "timeout"            // the per-row budget ran out
	OutNoInputs     = "no-inputs"
	OutNoTree       = "no-tree"
)

// DefaultRowBudget is the default time budget of one row.
const DefaultRowBudget = 15 * time.Minute

// Record is what is kept per row. Nothing in it comes from an input or from the
// text of the replay.
type Record struct {
	Target      string         `json:"target"`
	RunID       string         `json:"run_id"`
	Library     string         `json:"library"`
	Pinned      string         `json:"pinned"`
	Newer       string         `json:"newer"`
	Outcome     string         `json:"outcome"`
	Exit        int            `json:"exit"`
	DurationMS  int64          `json:"duration_ms"`
	Inputs      int            `json:"inputs,omitempty"`
	Differences int            `json:"differences,omitempty"`
	Classes     map[string]int `json:"classes,omitempty"`
	Digests     []string       `json:"input_digests,omitempty"` // 12 hex digits of SHA-256 of the input, of the differing inputs
	Reaching    int            `json:"differences_reaching_changed,omitempty"`
	Focus       *FocusFeatures `json:"focus,omitempty"`
	OutputHash  string         `json:"output_sha256,omitempty"` // of the JSON report vdiff wrote, not stored
	Lead        string         `json:"lead"`
}

// FocusFeatures are the counts of the focus part of a report.
type FocusFeatures struct {
	Changed    int `json:"changed"`
	Reached    int `json:"reached"`
	Sampled    int `json:"sampled_inputs,omitempty"`
	Capped     int `json:"capped_inputs,omitempty"`
	Unmeasured int `json:"unmeasured_inputs,omitempty"`
}

// Runner runs one `crbx-fz vdiff` (args without the program name) under ctx and
// returns its exit code and standard output. Its standard error is dropped.
type Runner func(ctx context.Context, args []string) (exit int, stdout []byte, err error)

var safeID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

// Features reduces the JSON report of vdiff to a Record's counts. It keeps no
// input name, no note and no function name.
func Features(out []byte, exit int) (Record, error) {
	var rep struct {
		Compared bool `json:"compared"`
		vdiff.Report
	}
	if err := json.Unmarshal(out, &rep); err != nil {
		return Record{}, fmt.Errorf("vdiff output is not a JSON report")
	}
	r := Record{Exit: exit, Inputs: rep.Inputs, Differences: len(rep.Differences), Lead: Lead}
	sum := sha256.Sum256(out)
	r.OutputHash = hex.EncodeToString(sum[:])
	for _, d := range rep.Differences {
		if r.Classes == nil {
			r.Classes = map[string]int{}
		}
		r.Classes[d.Class]++
		r.Digests = append(r.Digests, d.InputDigest)
		if len(d.Reaches) > 0 {
			r.Reaching++
		}
	}
	sort.Strings(r.Digests)
	if f := rep.Focus; f != nil {
		r.Focus = &FocusFeatures{f.Changed, f.Reached, f.Sampled, f.Capped, f.Unmeasured}
	}
	switch {
	case exit == 1 && len(rep.Differences) > 0:
		r.Outcome = OutDifferences
	case exit == 0 && rep.Compared:
		r.Outcome = OutNoDifference
	case exit == 0:
		r.Outcome = OutNothing
	default:
		return Record{}, fmt.Errorf("vdiff exit %d", exit)
	}
	return r, nil
}

// writeRecord writes the record atomically (temp file, then rename).
func writeRecord(dir string, r Record) error {
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".rec-")
	if err != nil {
		return err
	}
	_, werr := tmp.Write(append(b, '\n'))
	cerr := tmp.Close()
	if werr != nil || cerr != nil {
		os.Remove(tmp.Name())
		return fmt.Errorf("writing a record failed")
	}
	if err := os.Rename(tmp.Name(), filepath.Join(dir, r.Target+".json")); err != nil {
		os.Remove(tmp.Name())
		return err
	}
	return nil
}

const usage = "usage: crbx-fz vdiff-sweep --plan FILE --trees DIR --inputs DIR --out DIR [--row-budget 15m] [--newer] [--focus=false] [--focus-max N] [--dry-run]"

// Main is `crbx-fz vdiff-sweep`. Exit 0 when every row has a record, 1 when a row
// ended in error or timeout, 2 on a usage error or a refused real run.
func Main(args []string, stdout, stderr io.Writer, run Runner) int {
	fs := flag.NewFlagSet("vdiff-sweep", flag.ContinueOnError)
	fs.SetOutput(stderr)
	planF := fs.String("plan", "", "plan from `crbx-fz vdiff-plan --trees ...` (JSON or TSV with the run_id column), required")
	trees := fs.String("trees", "", "module cache layout directory with path@version trees: the pinned tree of a row and, unless --newer, the newer one, required")
	inputs := fs.String("inputs", "", "directory with one subdirectory of kept inputs per target id, required")
	out := fs.String("out", "", "directory of result records (one <target id>.json per row; a row with a record is skipped), required")
	budget := fs.Duration("row-budget", DefaultRowBudget, "time budget of one row; a row that runs out is recorded as a timeout and the sweep goes on")
	newer := fs.Bool("newer", false, "compare with the newest version in the module cache (vdiff --newer) instead of the plan's newer version tree")
	focus := fs.Bool("focus", true, "pass --focus to vdiff (reading order by reach of changed functions)")
	focusMax := fs.Int("focus-max", vdiff.DefaultFocusMax, "cap on the inputs one row runs for coverage (vdiff --focus-max)")
	dry := fs.Bool("dry-run", false, "print what would run and run nothing; write nothing; needs no GATE")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	fail := func(msg string) int {
		fmt.Fprintln(stderr, "crbx-fz vdiff-sweep:", msg)
		return 2
	}
	if *planF == "" || *trees == "" || *inputs == "" || *out == "" || fs.NArg() > 0 {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	if *budget <= 0 || *focusMax < 0 {
		return fail("--row-budget must be positive and --focus-max not negative")
	}
	pf, err := os.Open(*planF)
	if err != nil {
		return fail(err.Error())
	}
	plan, err := vdiffplan.ReadPlan(pf)
	pf.Close()
	if err != nil {
		return fail(err.Error())
	}
	if !plan.Resolved {
		return fail("the plan is not resolved: make it with `vdiff-plan --trees DIR` so that every row names a runnable target")
	}
	for _, r := range plan.Rows {
		if !safeID.MatchString(r.Target) || r.RunID == "" {
			return fail("a plan row has an unusable target id or no run_id")
		}
	}
	if !*dry && os.Getenv("GATE") != "ALLOW" {
		return fail("a real sweep replays third-party code on a rig: it needs the owner's yes and GATE=ALLOW (use --dry-run to see what would run)")
	}
	if !*dry {
		if err := os.MkdirAll(*out, 0o755); err != nil {
			return fail(err.Error())
		}
	}

	counts := map[string]int{}
	failed := false
	for _, r := range plan.Rows {
		rec := Record{Target: r.Target, RunID: r.RunID, Library: r.Library, Pinned: r.Pinned, Newer: r.Newer, Lead: Lead}
		if _, err := os.Stat(filepath.Join(*out, r.Target+".json")); err == nil {
			counts["already-done"]++
			fmt.Fprintf(stdout, "skip   %s: has a result record\n", r.Target)
			continue
		}
		pinnedTree := vdiffplan.TreeDir(*trees, r.Library, r.Pinned)
		otherTree := vdiffplan.TreeDir(*trees, r.Library, r.Newer)
		inDir := filepath.Join(*inputs, r.Target)
		argv := []string{"vdiff", "--target", r.RunID, "--input", inDir, "--json"}
		if *newer {
			argv = append(argv, "--newer")
		} else {
			argv = append(argv, "--against", otherTree)
		}
		if *focus {
			argv = append(argv, "--focus", "--focus-max", fmt.Sprint(*focusMax))
		}
		argv = append(argv, pinnedTree)

		skip := ""
		switch {
		case r.KeptInputs != vdiffplan.KeptYes:
			skip = OutNoInputs
		case !isDir(pinnedTree) || (!*newer && !isDir(otherTree)):
			skip = OutNoTree
		}
		if *dry {
			if skip != "" {
				fmt.Fprintf(stdout, "would record %s for %s (%s)\n", skip, r.Target, r.Library)
			} else {
				fmt.Fprintf(stdout, "would run %s (%s %s -> %s, budget %s): crbx-fz %s\n", r.Target, r.Library, r.Pinned, r.Newer, *budget, strings.Join(argv, " "))
			}
			counts["would-run"]++
			continue
		}
		if skip != "" {
			rec.Outcome = skip
		} else {
			start := time.Now()
			ctx, cancel := context.WithTimeout(context.Background(), *budget)
			exit, so, rerr := run(ctx, argv)
			timedOut := ctx.Err() != nil
			cancel()
			switch {
			case timedOut:
				rec.Outcome, rec.Exit = OutTimeout, exit
			default:
				if rerr == nil {
					if f, ferr := Features(so, exit); ferr == nil {
						f.Target, f.RunID, f.Library, f.Pinned, f.Newer = rec.Target, rec.RunID, rec.Library, rec.Pinned, rec.Newer
						rec = f
					} else {
						rec.Outcome, rec.Exit = OutError, exit
					}
				} else {
					rec.Outcome, rec.Exit = OutError, exit
				}
			}
			rec.DurationMS = time.Since(start).Milliseconds()
		}
		if err := writeRecord(*out, rec); err != nil {
			return fail("cannot write the record of " + r.Target)
		}
		counts[rec.Outcome]++
		if rec.Outcome == OutError || rec.Outcome == OutTimeout {
			failed = true
		}
		fmt.Fprintf(stdout, "done   %s: %s\n", r.Target, rec.Outcome)
	}
	var keys []string
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var sb bytes.Buffer
	for _, k := range keys {
		fmt.Fprintf(&sb, " %s=%d", k, counts[k])
	}
	fmt.Fprintf(stdout, "rows %d:%s\n%s\n", len(plan.Rows), sb.String(), Lead)
	if failed {
		return 1
	}
	return 0
}

func isDir(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.IsDir()
}
