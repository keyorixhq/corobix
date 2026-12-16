package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/keyorixhq/corobix/engine/discover"
	"github.com/keyorixhq/corobix/engine/plant"
	"github.com/keyorixhq/corobix/engine/vdiff"
)

const vdiffPlantUsage = "usage: crbx-fz vdiff plant --target ID --input FILE|DIR --against DIR --entries FILE [--allow FILE] [--json] --isolated [DIR]"

type vdiffPlantOut struct {
	Target  string              `json:"target"`
	Summary vdiff.PlantSummary  `json:"summary"`
	Recall  string              `json:"recall"`
	Results []vdiff.PlantResult `json:"results"`
	Control []string            `json:"control_differences,omitempty"` // input digests that differ without any patch
	Stale   []string            `json:"stale_allowlist,omitempty"`
	Lead    string              `json:"lead"`
}

// cmdVdiffPlant measures the recall of vdiff on planted differences: each entry
// patches a copy of the other-version tree, the kept inputs are replayed on the
// pinned tree and on the patched copy, and the entry is judged by what vdiff
// lists for the input the entry names by digest. Exit 0 when every counted entry
// is detected (or its miss is on the allowlist with a reason), 1 on a miss, a
// wrong class or a by-design premise that does not hold, 2 on usage or a harness
// error. It runs patches and builds code: only in an isolated zone.
func cmdVdiffPlant(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("vdiff plant", flag.ContinueOnError)
	fs.SetOutput(stderr)
	id := fs.String("target", "", "id of the target (as shown by discover), required")
	input := fs.String("input", "", "a kept input file or a directory of them, required")
	against := fs.String("against", "", "the other-version tree of the same module; it is copied, never changed (required)")
	entries := fs.String("entries", "", "file of planted differences: id, patch, expect, input digest[, note] (required)")
	allow := fs.String("allow", "", "file of entry ids (id TAB reason) whose miss is accepted")
	asJSON := fs.Bool("json", false, "machine-readable output")
	isolated := fs.Bool("isolated", false, "confirm that this machine is an isolated zone (required)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if !*isolated {
		fmt.Fprintln(stderr, "crbx-fz vdiff plant: refusing to run without --isolated.")
		fmt.Fprintln(stderr, plantIsolation)
		return 2
	}
	fail := func(msg string) int {
		fmt.Fprintln(stderr, "crbx-fz vdiff plant:", msg)
		return 2
	}
	if *id == "" || *input == "" || *against == "" || *entries == "" || fs.NArg() > 1 {
		fmt.Fprintln(stderr, vdiffPlantUsage)
		return 2
	}
	ef, err := os.Open(*entries)
	if err != nil {
		return fail(err.Error())
	}
	es, err := vdiff.ParsePlantEntries(ef)
	ef.Close()
	if err != nil {
		return fail("entries: " + err.Error())
	}
	allowed := map[string]string{}
	if *allow != "" {
		af, err := os.Open(*allow)
		if err != nil {
			return fail(err.Error())
		}
		allowed, err = vdiff.ParsePlantAllow(af)
		af.Close()
		if err != nil {
			return fail(err.Error())
		}
	}
	entDir := filepath.Dir(*entries)
	dir := "."
	if fs.NArg() == 1 {
		dir = fs.Arg(0)
	}
	root, err := filepath.Abs(dir)
	if err != nil {
		return fail(err.Error())
	}
	if r, err := filepath.EvalSymlinks(root); err == nil {
		root = r
	}
	other, err := filepath.Abs(*against)
	if err != nil {
		return fail(err.Error())
	}
	if st, err := os.Stat(other); err != nil || !st.IsDir() {
		return fail("--against is not a directory")
	}
	if _, err := discover.Scan(discover.Options{Root: root, Max: 0}); err != nil {
		return fail(err.Error())
	}
	staged, names, digests, err := vdiff.Stage(*input)
	if err != nil {
		return fail(err.Error())
	}
	defer os.RemoveAll(staged)

	proot, pclean, err := writableTree(root, stderr)
	if err != nil {
		return fail("pinned tree: " + err.Error())
	}
	defer pclean()
	t, clean, note := prepareTarget(proot, *id)
	defer clean()
	if note != "" {
		return fail("pinned tree: " + note)
	}
	env := vdiff.Env(true, "")
	fmt.Fprintf(stderr, "crbx-fz vdiff plant: replaying %d input(s) on the pinned tree\n", len(names))
	pd, err := vdiff.Run(proot, t, staged, names, env)
	if err != nil {
		return fail("pinned tree: " + err.Error())
	}

	// replay runs the other tree as it is after mutate, on a fresh copy.
	replay := func(label string, mutate func(tree string) error) (vdiff.Report, error) {
		tmp, err := os.MkdirTemp("", "crbxfz-vdiffplant-")
		if err != nil {
			return vdiff.Report{}, err
		}
		defer os.RemoveAll(tmp)
		if err := copyTree(other, tmp); err != nil {
			return vdiff.Report{}, fmt.Errorf("copy of the other tree failed: %w", err)
		}
		if err := mutate(tmp); err != nil {
			return vdiff.Report{}, err
		}
		ot, oclean, onote := prepareTarget(tmp, *id)
		defer oclean()
		if onote != "" {
			return vdiff.Report{}, fmt.Errorf("%s", onote)
		}
		fmt.Fprintf(stderr, "crbx-fz vdiff plant: replaying on %s\n", label)
		od, err := vdiff.Run(tmp, ot, staged, names, env)
		if err != nil {
			return vdiff.Report{}, err
		}
		return vdiff.Compare(pd, od, digests), nil
	}

	out := vdiffPlantOut{Target: *id, Lead: vdiff.Lead}
	ctlRep, err := replay("the unpatched copy (control)", func(string) error { return nil })
	if err != nil {
		return fail("control: " + err.Error())
	}
	control := map[string]bool{}
	for _, d := range ctlRep.Differences {
		control[d.InputDigest] = true
		out.Control = append(out.Control, d.InputDigest)
	}
	known := map[string]bool{}
	for _, d := range digests {
		known[d] = true
	}
	for _, e := range es {
		herr := func(msg string) {
			out.Results = append(out.Results, vdiff.PlantResult{ID: e.ID, Expect: e.Expect, Input: e.Input, Outcome: vdiff.HarnessError, Detail: msg})
		}
		if !known[e.Input] {
			herr("no input with this digest in --input")
			continue
		}
		patch := filepath.Join(entDir, filepath.FromSlash(e.Patch))
		rep, err := replay("a copy with the patch of "+e.ID, func(tree string) error {
			if err := plant.ApplyPatch(tree, patch, io.Discard); err != nil {
				return fmt.Errorf("patch does not apply")
			}
			return nil
		})
		if err != nil {
			herr(err.Error())
			continue
		}
		out.Results = append(out.Results, vdiff.JudgePlant(e, rep, control))
	}
	out.Summary = vdiff.SummarisePlant(out.Results, allowed)
	out.Recall = out.Summary.RecallLine()
	out.Stale = vdiff.StaleAllow(out.Results, allowed)
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(out); err != nil {
			return fail(err.Error())
		}
	} else {
		vdiff.WritePlantText(stdout, *id, out.Results, out.Summary)
		for _, s := range out.Stale {
			fmt.Fprintf(stdout, "allowlist names no entry: %s\n", s)
		}
	}
	switch {
	case len(out.Stale) > 0 || out.Summary.Errors > 0:
		return 2
	case out.Summary.Failing > 0:
		return 1
	}
	return 0
}
