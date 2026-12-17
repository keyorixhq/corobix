package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/keyorixhq/corobix/engine/discover"
	"github.com/keyorixhq/corobix/engine/harness"
	"github.com/keyorixhq/corobix/engine/vdiff"
)

type corpusFlags []string

func (c *corpusFlags) String() string     { return strings.Join(*c, ",") }
func (c *corpusFlags) Set(v string) error { *c = append(*c, v); return nil }

// cmdVdiffFeed pools the kept inputs of both versions of a library and keeps
// those that reach changed code (measured by statement coverage in the pinned
// build against the old function ranges and in the other build against its own).
// It runs the harness test once per input and per build and fuzzes nothing; it
// writes the kept corpus only with --out.
func cmdVdiffFeed(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("vdiff-feed", flag.ContinueOnError)
	fs.SetOutput(stderr)
	id := fs.String("target", "", "id of the target (as shown by discover), required")
	var corpora corpusFlags
	fs.Var(&corpora, "corpus", "LABEL=DIR: kept inputs of one version (repeat; give the pinned and the newer corpus)")
	against := fs.String("against", "", "the other tree of the same module")
	newer := fs.Bool("newer", false, "the other tree is the newest version of the module in the local module cache (no network)")
	out := fs.String("out", "", "write the kept inputs (named by digest) into this new or empty directory; without it nothing is written")
	asJSON := fs.Bool("json", false, "machine-readable output")
	usage := func(msg string) int {
		fmt.Fprintln(stderr, "crbx-fz vdiff-feed:", msg)
		fmt.Fprintln(stderr, "usage: crbx-fz vdiff-feed --target ID --corpus LABEL=DIR --corpus LABEL=DIR (--newer | --against DIR) [--out DIR] [--json] [DIR]")
		return 2
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *id == "" || len(corpora) < 2 || fs.NArg() > 1 {
		return usage("--target, at least two --corpus and at most one DIR are required")
	}
	if *newer == (*against != "") {
		return usage("give exactly one of --newer and --against DIR")
	}
	var srcs []vdiff.Source
	seen := map[string]bool{}
	for _, c := range corpora {
		l, d, ok := strings.Cut(c, "=")
		if !ok || l == "" || d == "" || seen[l] {
			return usage("--corpus wants LABEL=DIR with distinct labels")
		}
		seen[l] = true
		srcs = append(srcs, vdiff.Source{Label: l, Dir: d})
	}
	dir := "."
	if fs.NArg() == 1 {
		dir = fs.Arg(0)
	}
	root, err := filepath.Abs(dir)
	if err != nil {
		fmt.Fprintln(stderr, "crbx-fz vdiff-feed:", err)
		return 2
	}
	if r, err := filepath.EvalSymlinks(root); err == nil {
		root = r
	}
	coll, err := vdiff.Collect(srcs, 0)
	if err != nil {
		fmt.Fprintln(stderr, "crbx-fz vdiff-feed:", err)
		return 2
	}
	if len(coll.Cands) == 0 {
		fmt.Fprintln(stderr, "crbx-fz vdiff-feed: no input files in the corpora")
		return 2
	}
	res, err := discover.Scan(discover.Options{Root: root, Max: 0})
	if err != nil {
		fmt.Fprintln(stderr, "crbx-fz vdiff-feed:", err)
		return 2
	}
	other, err := resolveOther(root, res.Module, *against, *newer, nil)
	if err != nil {
		fmt.Fprintln(stderr, "crbx-fz vdiff-feed:", err)
		return 2
	}
	defer other.clean()
	if other.Tree == "" {
		fmt.Fprintln(stderr, "crbx-fz vdiff-feed: the tree under test already is the newest version in the module cache: no changed code to reach")
		return 2
	}
	proot, pclean, err := writableTree(root, stderr)
	if err != nil {
		fmt.Fprintln(stderr, "crbx-fz vdiff-feed: pinned tree:", err)
		return 2
	}
	defer pclean()
	t, clean, note := prepareTarget(proot, *id)
	defer clean()
	if note != "" {
		fmt.Fprintln(stderr, "crbx-fz vdiff-feed: pinned tree:", note)
		return 2
	}
	ot, oclean, onote := prepareTarget(other.Tree, *id)
	defer oclean()
	if onote != "" {
		fmt.Fprintln(stderr, "crbx-fz vdiff-feed: other version:", onote)
		return 2
	}
	staged, names, err := coll.Stage()
	if err != nil {
		fmt.Fprintln(stderr, "crbx-fz vdiff-feed:", err)
		return 2
	}
	defer os.RemoveAll(staged)
	env := vdiff.Env(true, "")

	// The pinned build is measured against the old ranges of the changed and
	// removed functions; the other build against the ranges in its own tree, so
	// that an input that reaches only newly added code is not lost.
	pfuncs, err := vdiff.ChangedFuncs(proot, other.Tree)
	if err != nil {
		fmt.Fprintln(stderr, "crbx-fz vdiff-feed: changed functions:", err)
		return 2
	}
	ofuncs, err := vdiff.ChangedFuncs(other.Tree, proot)
	if err != nil {
		fmt.Fprintln(stderr, "crbx-fz vdiff-feed: changed functions:", err)
		return 2
	}
	fmt.Fprintf(stderr, "crbx-fz vdiff-feed: measuring reach of %d distinct input(s) in both builds (coverage builds; nothing is fuzzed)\n", len(names))
	preach, punm, err := vdiff.RunCover(proot, t.HarnessDir, harness.VdiffName(t), res.Module, staged, names, env, pfuncs)
	if err != nil {
		fmt.Fprintln(stderr, "crbx-fz vdiff-feed: pinned build:", err)
		return 2
	}
	oreach, ounm, err := vdiff.RunCover(other.Tree, ot.HarnessDir, harness.VdiffName(ot), res.Module, staged, names, env, ofuncs)
	if err != nil {
		fmt.Fprintln(stderr, "crbx-fz vdiff-feed: other build:", err)
		return 2
	}
	rep := vdiff.Decide(coll, []vdiff.ReachSet{
		{Label: "pinned", Reach: preach, Unmeasured: punm},
		{Label: "other", Reach: oreach, Unmeasured: ounm},
	})
	rep.Target = *id
	rep.Funcs["pinned"], rep.Funcs["other"] = countOld(pfuncs), countOld(ofuncs)
	if *out != "" {
		if err := vdiff.WriteKept(*out, srcs, coll, rep); err != nil {
			fmt.Fprintln(stderr, "crbx-fz vdiff-feed:", err)
			return 2
		}
		rep.Written = *out
	}
	return writeFeedReport(stdout, stderr, rep, *asJSON)
}

func countOld(fs []vdiff.FuncDiff) int {
	n := 0
	for _, f := range fs {
		if f.Old != nil {
			n++
		}
	}
	return n
}

func writeFeedReport(stdout, stderr io.Writer, rep vdiff.FeedReport, asJSON bool) int {
	if asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
			fmt.Fprintln(stderr, "crbx-fz vdiff-feed:", err)
			return 2
		}
		return 0
	}
	fmt.Fprintf(stdout, "vdiff-feed %s: %d distinct input(s) (%d duplicate, %d skipped file(s)); kept %d that reach changed code, dropped %d\n",
		rep.Target, rep.Candidates, rep.Duplicates, rep.Skipped, len(rep.Kept), rep.Dropped)
	for _, k := range rep.Kept {
		fmt.Fprintf(stdout, "  %s  from %s  reaches %d changed function(s) in %s\n", k.Digest, strings.Join(k.From, "+"), len(k.Reaches), strings.Join(k.ReachIn, "+"))
	}
	if rep.Unmeasured > 0 {
		fmt.Fprintf(stdout, "  %d dropped input(s) had no coverage profile in a build (the process ended on them)\n", rep.Unmeasured)
	}
	if rep.Written != "" {
		fmt.Fprintf(stdout, "wrote %d input(s) to %s\n", len(rep.Kept), rep.Written)
	}
	fmt.Fprintln(stdout, rep.Lead)
	return 0
}
