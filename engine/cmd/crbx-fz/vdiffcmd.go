package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/keyorixhq/corobix/engine/discover"
	"github.com/keyorixhq/corobix/engine/harness"
	"github.com/keyorixhq/corobix/engine/vdiff"
)

// vdiffSide describes one of the two trees of a comparison.
type vdiffSide struct {
	Dir         string `json:"dir,omitempty"` // a tree given by the user (the pinned one, or --against)
	Version     string `json:"version,omitempty"`
	Source      string `json:"source,omitempty"` // "tree", "module cache" or "proxy"
	Latest      string `json:"latest,omitempty"`
	CacheNewest string `json:"cache_newest,omitempty"`
	Note        string `json:"note,omitempty"`
}

func (s vdiffSide) label(fallback string) string {
	switch {
	case s.Version != "" && s.Source != "":
		return s.Version + " (" + s.Source + ")"
	case s.Version != "":
		return s.Version
	}
	return fallback
}

type vdiffOut struct {
	Module   string    `json:"module"`
	Target   string    `json:"target"`
	Compared bool      `json:"compared"` // false when there was no other version to run
	Network  bool      `json:"network"`  // true only with --latest
	Pinned   vdiffSide `json:"pinned"`
	Other    vdiffSide `json:"other"`
	vdiff.Report
	Lead string `json:"lead"`
}

// otherTree is the second tree of a comparison. Tree is "" when there is none.
type otherTree struct {
	vdiffSide
	Tree  string
	clean func()
}

// resolveOther finds the tree to compare with: --against DIR, or the newest
// version of the module in the local module cache (no network), or, with
// --latest, the latest release from the proxy when the cache is behind. It
// follows checkNewer's rules for the cache and the proxy; the only network use
// is fetchLatest and downloadModule, both reached only when lo is not nil.
func resolveOther(root, module, against string, newer bool, lo *latestOpts) (otherTree, error) {
	ot := otherTree{clean: func() {}}
	if !newer {
		o, err := filepath.Abs(against)
		if err != nil {
			return ot, err
		}
		if r, err := filepath.EvalSymlinks(o); err == nil {
			o = r
		}
		if st, err := os.Stat(o); err != nil || !st.IsDir() {
			return ot, fmt.Errorf("--against %s is not a directory", against)
		}
		ot.Tree, ot.Source, ot.Dir = o, "tree", o
		return ot, nil
	}
	dir, v, cerr := newestInCache(module)
	notes := ""
	if lo != nil {
		l, err := fetchLatest(lo.Proxy, module)
		switch {
		case err != nil:
			notes = "latest release not checked: " + err.Error()
		case cerr != nil || v != l && newerVer(l, v):
			tmp, err := os.MkdirTemp("", "crbxfz-latest-")
			if err != nil {
				return ot, err
			}
			ot.clean = func() { os.RemoveAll(tmp) }
			if err := downloadModule(lo.Proxy, module, l, tmp); err != nil {
				ot.clean()
				return ot, fmt.Errorf("download of %s@%s failed: %w", module, l, err)
			}
			ot.Tree, ot.Version, ot.Source, ot.Latest = tmp, l, "proxy", l
			if cerr == nil {
				ot.CacheNewest = v
			}
			return ot, nil
		default:
			ot.Latest = l
		}
	}
	if cerr != nil {
		return ot, fmt.Errorf("%s (add --latest to ask the module proxy)", joinNote(cerr.Error(), notes))
	}
	ot.Version, ot.Source, ot.Note = v, "module cache", notes
	if r, e := filepath.EvalSymlinks(dir); e == nil && r == root {
		return ot, nil // the tree under test already is this version: Tree stays empty
	}
	tmp, err := os.MkdirTemp("", "crbxfz-newer-")
	if err != nil {
		return ot, err
	}
	ot.clean = func() { os.RemoveAll(tmp) }
	if err := copyTree(dir, tmp); err != nil {
		ot.clean()
		return ot, fmt.Errorf("copy of %s failed: %w", dir, err)
	}
	ot.Tree = tmp
	return ot, nil
}

// writableTree returns root when the harness can be written into it. A tree in
// the module cache is read-only: then it returns a temporary copy (clean removes
// it), the way resolveOther already copies the other version. Any other failure
// to write is left for prepareTarget to report.
func writableTree(root string, stderr io.Writer) (tree string, clean func(), err error) {
	probe, perr := os.MkdirTemp(root, ".crbxfz-probe-")
	if perr == nil {
		os.Remove(probe)
		return root, func() {}, nil
	}
	if !errors.Is(perr, fs.ErrPermission) {
		return root, func() {}, nil
	}
	tmp, err := os.MkdirTemp("", "crbxfz-pinned-")
	if err != nil {
		return root, func() {}, err
	}
	clean = func() { os.RemoveAll(tmp) }
	fmt.Fprintf(stderr, "crbx-fz vdiff: %s is read-only (module cache?): replaying on a temporary copy\n", root)
	if err := copyTree(root, tmp); err != nil {
		clean()
		return root, func() {}, fmt.Errorf("copy of %s failed: %w", root, err)
	}
	return tmp, clean, nil
}

// cmdVdiff replays kept inputs of one target on the pinned tree and on another
// version of the module and reports the inputs on which the two behave
// differently. Offline unless --latest is given.
func cmdVdiff(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 && args[0] == "plant" {
		return cmdVdiffPlant(args[1:], stdout, stderr)
	}
	fs := flag.NewFlagSet("vdiff", flag.ContinueOnError)
	fs.SetOutput(stderr)
	id := fs.String("target", "", "id of the target (as shown by discover), required")
	input := fs.String("input", "", "a kept input file or a directory of them (go test fuzz v1 files or raw bytes), required")
	against := fs.String("against", "", "compare with this other tree of the same module")
	newer := fs.Bool("newer", false, "compare with the newest version of the module in the local module cache (no network)")
	latest := fs.Bool("latest", false, "with --newer: ask the Go module proxy for the latest release and compare with that when the cache is behind; USES THE NETWORK and sends the module path and version only")
	proxy := fs.String("proxy", defaultProxy, "Go module proxy used by --latest")
	asJSON := fs.Bool("json", false, "machine-readable output")
	focus := fs.Bool("focus", false, "list the functions that differ between the two trees, report which of them the inputs reach in the pinned build, and list the differences on inputs that reach changed functions first (additive: the set of differences and the exit code do not change)")
	focusMax := fs.Int("focus-max", vdiff.DefaultFocusMax, "with --focus: run at most this many inputs for coverage (the differing inputs first, then the others by name); 0 = no cap; a cut is reported in the focus part")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	usage := func(msg string) int {
		fmt.Fprintln(stderr, "crbx-fz vdiff:", msg)
		fmt.Fprintln(stderr, "usage: crbx-fz vdiff --target ID --input FILE|DIR (--newer [--latest [--proxy URL]] | --against DIR) [--focus [--focus-max N]] [--json] [DIR]")
		return 2
	}
	switch {
	case *id == "" || *input == "" || fs.NArg() > 1:
		return usage("--target and --input are required, and at most one DIR")
	case *newer == (*against != ""):
		return usage("give exactly one of --newer and --against DIR: there must be a second version to compare with")
	case *focusMax < 0:
		return usage("--focus-max must be 0 (no cap) or more")
	case *latest && !*newer:
		return usage("--latest is an addition to --newer")
	}
	dir := "."
	if fs.NArg() == 1 {
		dir = fs.Arg(0)
	}
	root, err := filepath.Abs(dir)
	if err != nil {
		fmt.Fprintln(stderr, "crbx-fz vdiff:", err)
		return 2
	}
	if r, err := filepath.EvalSymlinks(root); err == nil {
		root = r
	}
	res, err := discover.Scan(discover.Options{Root: root, Max: 0})
	if err != nil {
		fmt.Fprintln(stderr, "crbx-fz vdiff:", err)
		return 2
	}
	staged, names, digests, err := vdiff.Stage(*input)
	if err != nil {
		fmt.Fprintln(stderr, "crbx-fz vdiff:", err)
		return 2
	}
	defer os.RemoveAll(staged)

	lo := latestFor(*latest, *proxy)
	out := vdiffOut{Module: res.Module, Target: *id, Network: lo != nil, Pinned: vdiffSide{Dir: root, Source: "tree"}, Lead: vdiff.Lead}
	if *latest {
		fmt.Fprintf(stderr, "crbx-fz vdiff: asking %s for the latest release of %s (network; sends the module path and version only)\n", *proxy, res.Module)
	}
	other, err := resolveOther(root, res.Module, *against, *newer, lo)
	if err != nil {
		fmt.Fprintln(stderr, "crbx-fz vdiff:", err)
		return 2
	}
	defer other.clean()
	out.Other = other.vdiffSide
	if other.Tree == "" {
		out.Report = vdiff.Report{Differences: []vdiff.Difference{}, Normalised: true}
		out.Other.Note = joinNote("the tree under test already is the newest version in the module cache: nothing to compare with", out.Other.Note)
		return finishVdiff(stdout, stderr, out, *asJSON)
	}

	proot, pcleanTree, err := writableTree(root, stderr)
	if err != nil {
		fmt.Fprintln(stderr, "crbx-fz vdiff: pinned tree:", err)
		return 2
	}
	defer pcleanTree()
	t, clean, note := prepareTarget(proot, *id)
	defer clean()
	if note != "" {
		fmt.Fprintln(stderr, "crbx-fz vdiff: pinned tree:", note)
		return 2
	}
	ot, oclean, onote := prepareTarget(other.Tree, *id)
	defer oclean()
	if onote != "" {
		fmt.Fprintf(stderr, "crbx-fz vdiff: other version (%s): %s\n", out.Other.label("tree"), onote)
		return 2
	}
	env := vdiff.Env(lo == nil, *proxy)
	fmt.Fprintf(stderr, "crbx-fz vdiff: replaying %d input(s) on the pinned tree (builds the harness)\n", len(names))
	pd, err := vdiff.Run(proot, t, staged, names, env)
	if err != nil {
		fmt.Fprintln(stderr, "crbx-fz vdiff: pinned tree:", err)
		return 2
	}
	fmt.Fprintf(stderr, "crbx-fz vdiff: replaying the same input(s) on %s\n", out.Other.label("the other tree"))
	od, err := vdiff.Run(other.Tree, ot, staged, names, env)
	if err != nil {
		fmt.Fprintln(stderr, "crbx-fz vdiff: other version:", err)
		return 2
	}
	out.Compared = true
	out.Report = vdiff.Compare(pd, od, digests)
	if *focus {
		// Focus only adds fields and reorders the differences. When it cannot be
		// measured the plain report stands and stderr says why.
		funcs, ferr := vdiff.ChangedFuncs(proot, other.Tree)
		if ferr != nil {
			fmt.Fprintln(stderr, "crbx-fz vdiff: focus: changed functions:", ferr)
		} else {
			fmt.Fprintf(stderr, "crbx-fz vdiff: focus: measuring which of %d changed function(s) each input reaches (builds the pinned harness with coverage)\n", len(funcs))
			sample, cut := vdiff.PickSamples(names, out.Differences, *focusMax)
			if cut > 0 {
				fmt.Fprintf(stderr, "crbx-fz vdiff: focus: cap: running %d of %d input(s) for coverage (--focus-max)\n", len(sample), len(names))
			}
			reach, unmeasured, rerr := vdiff.RunCover(proot, t.HarnessDir, harness.VdiffName(t), res.Module, staged, sample, env, funcs)
			if rerr != nil {
				fmt.Fprintln(stderr, "crbx-fz vdiff: focus:", rerr)
			} else {
				vdiff.ApplyFocus(&out.Report, funcs, reach, unmeasured)
				vdiff.NoteCap(&out.Report, len(sample), cut)
			}
		}
	}
	return finishVdiff(stdout, stderr, out, *asJSON)
}

func finishVdiff(stdout, stderr io.Writer, out vdiffOut, asJSON bool) int {
	if asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(out); err != nil {
			fmt.Fprintln(stderr, "crbx-fz vdiff:", err)
			return 2
		}
	} else if !out.Compared {
		fmt.Fprintf(stdout, "vdiff %s: %s\n", out.Target, out.Other.Note)
	} else {
		vdiff.WriteText(stdout, out.Target, "the pinned tree", out.Other.label("the other tree"), out.Report)
	}
	if len(out.Differences) > 0 {
		return 1
	}
	return 0
}
