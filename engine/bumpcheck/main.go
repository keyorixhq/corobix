package bumpcheck

import (
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/keyorixhq/corobix/engine/fuzzconf"
	"github.com/keyorixhq/corobix/engine/vdiffplan"
	"github.com/keyorixhq/corobix/engine/vdiffsweep"
)

const usage = "usage: crbx-fz bump-check (--old-gomod FILE --new-gomod FILE | --git-diff REF[..REF2] [--repo DIR] [--gomod-path P]) --conf targets.conf --inputs DIR --trees DIR [--out DIR] [--json | --md] [--fail-on-diff] [--budget FILE] [--libs FILE] [--ids FILE] [--row-budget 15m] [--focus-max N]"

// Main is `crbx-fz bump-check`. Exit 0 whatever the replay found; 1 only with
// --fail-on-diff and a module in the state differs; 2 when the tool itself
// fails (usage, unreadable input, refused replay).
func Main(args []string, stdout, stderr io.Writer, run vdiffsweep.Runner) int {
	fs := flag.NewFlagSet("bump-check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	oldF := fs.String("old-gomod", "", "go.mod before the bump")
	newF := fs.String("new-gomod", "", "go.mod after the bump")
	gitRef := fs.String("git-diff", "", "REF (old go.mod at REF, new go.mod at HEAD) or REF..REF2; read with `git show`, local only")
	repo := fs.String("repo", ".", "with --git-diff: the repository")
	gomodPath := fs.String("gomod-path", "go.mod", "with --git-diff: path of the go.mod in the repository")
	conf := fs.String("conf", "", "targets.conf (read only), required")
	budget := fs.String("budget", "", "optional targets.d/BUDGET.tsv")
	libs := fs.String("libs", "", "optional target id<TAB>library module path rows (as vdiff-plan --libs)")
	ids := fs.String("ids", "", "optional target id<TAB>discover id rows (as vdiff-plan --ids)")
	inputs := fs.String("inputs", "", "directory with one subdirectory of kept inputs per target id, required")
	trees := fs.String("trees", "", "module cache layout directory (path@version); a missing tree is reported, never fetched, required")
	out := fs.String("out", "", "new or empty directory for bump-check.json, bump-check.md and one record per target")
	asJSON := fs.Bool("json", false, "print the JSON report on standard output")
	asMD := fs.Bool("md", false, "print the Markdown table on standard output (the default)")
	failOnDiff := fs.Bool("fail-on-diff", false, "exit 1 when a module is in the state differs (a gate for callers that want one)")
	rowBudget := fs.String("row-budget", "", "time budget of one target's replay (default of vdiff-sweep, 15m)")
	focusMax := fs.String("focus-max", "", "cap on the inputs one target runs for coverage (vdiff --focus-max)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	fail := func(msg string) int {
		fmt.Fprintln(stderr, "crbx-fz bump-check:", msg)
		return 2
	}
	files := *oldF != "" || *newF != ""
	if fs.NArg() > 0 || *conf == "" || *inputs == "" || *trees == "" || (*asJSON && *asMD) ||
		(files == (*gitRef != "")) || (files && (*oldF == "" || *newF == "")) {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	var oldB, newB []byte
	var err error
	if files {
		if oldB, err = os.ReadFile(*oldF); err != nil {
			return fail(err.Error())
		}
		if newB, err = os.ReadFile(*newF); err != nil {
			return fail(err.Error())
		}
	} else {
		r1, r2 := *gitRef, "HEAD"
		if a, b, ok := strings.Cut(*gitRef, ".."); ok && a != "" && b != "" {
			r1, r2 = a, b
		}
		if oldB, err = GitShow(*repo, r1, *gomodPath); err != nil {
			return fail(err.Error())
		}
		if newB, err = GitShow(*repo, r2, *gomodPath); err != nil {
			return fail(err.Error())
		}
	}
	oldG, err := ParseGoMod(oldB)
	if err != nil {
		return fail("old go.mod: " + err.Error())
	}
	newG, err := ParseGoMod(newB)
	if err != nil {
		return fail("new go.mod: " + err.Error())
	}
	ts, warns, err := fuzzconf.ReadTargets(*conf, *budget)
	for _, w := range warns {
		fmt.Fprintf(stderr, "crbx-fz bump-check: warning: %s: %s\n", *conf, w)
	}
	if err != nil {
		return fail(*conf + ": " + strings.ReplaceAll(err.Error(), "\n", "; "))
	}
	readMap := func(p string) (map[string]string, error) {
		m := map[string]string{}
		if p == "" {
			return m, nil
		}
		f, err := os.Open(p)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		return vdiffplan.ParseLibs(f)
	}
	lm, err := readMap(*libs)
	if err != nil {
		return fail(*libs + ": " + err.Error())
	}
	im, err := readMap(*ids)
	if err != nil {
		return fail(*ids + ": " + err.Error())
	}
	if *out != "" {
		if es, err := os.ReadDir(*out); err == nil && len(es) > 0 {
			return fail("--out must be a new or empty directory")
		}
	}
	rep, err := Check(Inputs{Old: oldG, New: newG, Targets: ts, Libs: lm, IDs: im, InputsDir: *inputs, Trees: *trees,
		RowBudget: *rowBudget, FocusMax: *focusMax, Scan: vdiffplan.ScanTree, SweepRunner: run, Stderr: stderr,
		GateOK: os.Getenv("GATE") == "ALLOW"})
	if err != nil {
		return fail(err.Error())
	}
	js, md := WriteJSON(rep), Markdown(rep)
	if *out != "" {
		if err := writeOut(*out, rep, js, md); err != nil {
			return fail(err.Error())
		}
	}
	if *asJSON {
		stdout.Write(js)
	} else {
		stdout.Write(md)
	}
	if *failOnDiff && rep.AnyDiffers() {
		return 1
	}
	return 0
}

func writeOut(dir string, rep Report, js, md []byte) error {
	if err := os.MkdirAll(filepath.Join(dir, "targets"), 0o755); err != nil {
		return err
	}
	for _, t := range rep.Targets {
		one := Report{Modules: []Module{}, Targets: []Target{t}, Lead: Lead}
		if err := os.WriteFile(filepath.Join(dir, "targets", t.Target+".json"), WriteJSON(one), 0o644); err != nil {
			return err
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "bump-check.json"), js, 0o644); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "bump-check.md"), md, 0o644)
}
