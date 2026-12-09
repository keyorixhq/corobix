// Package check enforces one structural rule on hand-written fuzz harnesses:
// every func FuzzXxx(f *testing.F) must have a positive control in the same
// package, either TestPositiveControl_Xxx or TestXxx_PoC_<anything>. A positive
// control is the proof that the harness's own oracle catches a planted or
// already-known bug; without it a clean run says nothing.
//
// The rule is checked on the syntax tree (go/ast), not with text patterns, so
// comments, string literals and build-tag excluded files do not confuse it.
// Generated harnesses are not covered here: the engine proves those with its
// own planted-defect check (package harness).
//
// Origin: the pairing check of the earlier fuzzaudit tool, re-written for this
// engine. The rule is per directory (one Go package per directory); nested
// directories are checked one by one.
package check

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"sort"
	"strings"
)

// Violation is one fuzz target with no positive control.
type Violation struct {
	Target string `json:"target"` // full name, e.g. FuzzParse
	File   string `json:"file"`
	Line   int    `json:"line"`
}

func (v Violation) String() string {
	bare := strings.TrimPrefix(v.Target, "Fuzz")
	return fmt.Sprintf("%s:%d: %s has no TestPositiveControl_%s or Test%s_PoC_*: prove the oracle catches a planted or known bug before trusting a clean run",
		v.File, v.Line, v.Target, bare, bare)
}

// Result is the outcome of checking a tree.
type Result struct {
	Targets    int         `json:"targets"` // fuzz targets seen
	Violations []Violation `json:"violations"`
}

// Tree checks every directory under root that holds *_test.go files. Hidden
// directories (name starting with ".") and testdata/vendor are skipped.
func Tree(root string) (Result, error) {
	var res Result
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() {
			return nil
		}
		name := d.Name()
		if p != root && (strings.HasPrefix(name, ".") || name == "testdata" || name == "vendor") {
			return filepath.SkipDir
		}
		n, vs, err := Dir(p)
		if err != nil {
			return err
		}
		res.Targets += n
		res.Violations = append(res.Violations, vs...)
		return nil
	})
	if err != nil {
		return Result{}, err
	}
	sort.Slice(res.Violations, func(i, j int) bool {
		a, b := res.Violations[i], res.Violations[j]
		if a.File != b.File {
			return a.File < b.File
		}
		return a.Line < b.Line
	})
	return res, nil
}

// Dir checks the *_test.go files directly in dir (no subdirectories). It
// returns the number of fuzz targets found and the ones lacking a control.
func Dir(dir string) (int, []Violation, error) {
	files, err := filepath.Glob(filepath.Join(dir, "*_test.go"))
	if err != nil {
		return 0, nil, err
	}
	fset := token.NewFileSet()
	type where struct {
		file string
		line int
	}
	fuzz := map[string]where{} // bare name -> declaration
	var names []string         // every top-level func name, for the PoC suffix match
	mirror := map[string]bool{}

	for _, path := range files {
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return 0, nil, fmt.Errorf("parsing %s: %w", path, err)
		}
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Recv != nil {
				continue
			}
			name := fn.Name.Name
			names = append(names, name)
			switch {
			case strings.HasPrefix(name, "TestPositiveControl_"):
				mirror[strings.TrimPrefix(name, "TestPositiveControl_")] = true
			case strings.HasPrefix(name, "Fuzz") && len(name) > len("Fuzz") && isFuzzSignature(fn):
				pos := fset.Position(fn.Pos())
				fuzz[strings.TrimPrefix(name, "Fuzz")] = where{pos.Filename, pos.Line}
			}
		}
	}

	var out []Violation
	for bare, w := range fuzz {
		if mirror[bare] {
			continue
		}
		poc := false
		prefix := "Test" + bare + "_PoC_"
		for _, n := range names {
			if strings.HasPrefix(n, prefix) {
				poc = true
				break
			}
		}
		if !poc {
			out = append(out, Violation{Target: "Fuzz" + bare, File: w.file, Line: w.line})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Line < out[j].Line })
	return len(fuzz), out, nil
}

// isFuzzSignature reports whether fn is func(x *testing.F), so a helper that
// merely starts with "Fuzz" is not taken for a target.
func isFuzzSignature(fn *ast.FuncDecl) bool {
	if fn.Type.Params == nil || len(fn.Type.Params.List) != 1 {
		return false
	}
	star, ok := fn.Type.Params.List[0].Type.(*ast.StarExpr)
	if !ok {
		return false
	}
	sel, ok := star.X.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	return ok && pkg.Name == "testing" && sel.Sel.Name == "F"
}
