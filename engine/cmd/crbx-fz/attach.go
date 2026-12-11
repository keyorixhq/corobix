package main

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/keyorixhq/corobix/engine/discover"
	"github.com/keyorixhq/corobix/engine/harness"
	"github.com/keyorixhq/corobix/engine/target"
)

// attachHarness points a target at a hand-written harness instead of one the
// engine generated: dir is a package directory under root (relative to it or
// absolute), fuzzFunc the FuzzXxx function in it, or "" when the package has
// exactly one. The target then counts as having a usable harness (status
// "unchecked": the engine did not plant a defect in it, so nothing is claimed
// about it beyond what the caller measures, for example with health).
func attachHarness(root string, t *target.Target, dir, fuzzFunc string) error {
	abs := dir
	if !filepath.IsAbs(abs) {
		abs = filepath.Join(root, dir)
	}
	if r, err := filepath.EvalSymlinks(abs); err == nil {
		abs = r
	}
	rel, err := filepath.Rel(root, abs)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return fmt.Errorf("harness directory %s is not inside %s", dir, root)
	}
	if st, err := os.Stat(abs); err != nil || !st.IsDir() {
		return fmt.Errorf("harness directory %s does not exist", dir)
	}
	names, err := fuzzFuncs(abs)
	if err != nil {
		return err
	}
	switch {
	case fuzzFunc != "":
		found := false
		for _, n := range names {
			found = found || n == fuzzFunc
		}
		if !found {
			return fmt.Errorf("no func %s(*testing.F) in %s (found: %s)", fuzzFunc, dir, strings.Join(names, ", "))
		}
	case len(names) == 1:
		fuzzFunc = names[0]
	case len(names) == 0:
		return fmt.Errorf("no FuzzXxx function in %s", dir)
	default:
		return fmt.Errorf("%s has several fuzz functions (%s): pick one with --fuzz-func", dir, strings.Join(names, ", "))
	}
	t.HarnessDir = filepath.ToSlash(rel)
	t.FuzzFunc = fuzzFunc
	t.Status = harness.StatusUnchecked
	t.StatusNote = "hand-written harness attached with --harness"
	return nil
}

// findForHarness resolves --target ID for a hand-written harness. The generated-harness path needs a
// target the engine can drive, but a hand-written harness can call functions the engine cannot
// (a time argument, an options struct), so the function is also looked up among the near misses and
// in the inventory of every exported function; health only needs its file, name and receiver.
func findForHarness(res *discover.Result, id string) (target.Target, bool) {
	for _, list := range [][]target.Target{res.Targets, res.Overflow, res.Near} {
		for _, t := range list {
			if t.ID == id {
				return t, true
			}
		}
	}
	for _, e := range res.Inv {
		if e.ID != id || e.File == "" {
			continue
		}
		// IDs are pkg.Func or pkg.Type.Method; the package name has no dot.
		rest := id[strings.Index(id, ".")+1:]
		t := target.Target{ID: id, File: e.File, Line: e.Line, Name: rest}
		if i := strings.Index(rest, "."); i >= 0 {
			t.Recv, t.Name = rest[:i], rest[i+1:]
		}
		return t, true
	}
	return target.Target{}, false
}

// fuzzFuncs lists the FuzzXxx(*testing.F) functions in the _test.go files of a directory.
func fuzzFuncs(dir string) ([]string, error) {
	fset := token.NewFileSet()
	pkgs, err := parser.ParseDir(fset, dir, func(fi os.FileInfo) bool { return strings.HasSuffix(fi.Name(), "_test.go") }, 0)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, p := range pkgs {
		for _, f := range p.Files {
			for _, d := range f.Decls {
				fn, ok := d.(*ast.FuncDecl)
				if !ok || fn.Recv != nil || !strings.HasPrefix(fn.Name.Name, "Fuzz") || fn.Type.Params == nil || len(fn.Type.Params.List) != 1 {
					continue
				}
				if star, ok := fn.Type.Params.List[0].Type.(*ast.StarExpr); ok {
					if sel, ok := star.X.(*ast.SelectorExpr); ok && sel.Sel.Name == "F" {
						out = append(out, fn.Name.Name)
					}
				}
			}
		}
	}
	sort.Strings(out)
	return out, nil
}
