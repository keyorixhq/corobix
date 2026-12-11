package main

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Function is one function found in the module source.
type Function struct {
	ID      string // pkg.Func or pkg.Type.Method, as in functions.tsv
	Pkg     string // package name
	Recv    string // receiver type name, "" for a function
	Name    string
	Dir     string // directory of the package, relative to the module root
	ImpPath string // import path of the package
	decl    *ast.FuncDecl
	fset    *token.FileSet
	pkgDecl map[string]*ast.GenDecl // package-level type declarations of the package, by name
}

// walkGo calls fn for every .go file of the module except hidden directories,
// testdata and vendor. Symlinks are not followed.
func walkGo(root string, fn func(rel string, test bool)) error {
	return filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		n := d.Name()
		if d.IsDir() {
			if p != root && (strings.HasPrefix(n, ".") || n == "testdata" || n == "vendor") {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 || !strings.HasSuffix(n, ".go") {
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		fn(rel, strings.HasSuffix(n, "_test.go"))
		return nil
	})
}

func modulePath(root string) (string, error) {
	b, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		return "", err
	}
	for _, l := range strings.Split(string(b), "\n") {
		if f := strings.Fields(l); len(f) == 2 && f[0] == "module" {
			return strings.Trim(f[1], `"`), nil
		}
	}
	return "", fmt.Errorf("no module line in go.mod")
}

// recvName is the receiver type name of a method, without pointer or type arguments.
func recvName(e ast.Expr) string {
	for {
		switch t := e.(type) {
		case *ast.StarExpr:
			e = t.X
		case *ast.IndexExpr:
			e = t.X
		case *ast.IndexListExpr:
			e = t.X
		case *ast.ParenExpr:
			e = t.X
		case *ast.Ident:
			return t.Name
		default:
			return ""
		}
	}
}

// FindFunction locates the declaration of id (pkg.Func or pkg.Type.Method) in the
// non-test files of the module. Two packages of the same name, or two matches,
// are an error: the id must not be guessed.
func FindFunction(root, id string) (*Function, error) {
	parts := strings.Split(id, ".")
	if len(parts) < 2 || len(parts) > 3 {
		return nil, fmt.Errorf("function id %q is not pkg.Func or pkg.Type.Method", id)
	}
	pkg, recv, name := parts[0], "", parts[len(parts)-1]
	if len(parts) == 3 {
		recv = parts[1]
	}
	mod, err := modulePath(root)
	if err != nil {
		return nil, err
	}
	byDir := map[string][]string{}
	if err := walkGo(root, func(rel string, test bool) {
		if !test {
			byDir[filepath.Dir(rel)] = append(byDir[filepath.Dir(rel)], rel)
		}
	}); err != nil {
		return nil, err
	}
	var found []*Function
	dirs := make([]string, 0, len(byDir))
	for d := range byDir {
		dirs = append(dirs, d)
	}
	sort.Strings(dirs)
	for _, d := range dirs {
		fset := token.NewFileSet()
		types := map[string]*ast.GenDecl{}
		var cands []*Function
		for _, rel := range byDir[d] {
			f, err := parser.ParseFile(fset, filepath.Join(root, rel), nil, parser.ParseComments)
			if err != nil || f.Name.Name != pkg {
				continue
			}
			for _, decl := range f.Decls {
				switch x := decl.(type) {
				case *ast.GenDecl:
					for _, s := range x.Specs {
						if ts, ok := s.(*ast.TypeSpec); ok {
							types[ts.Name.Name] = x
						}
					}
				case *ast.FuncDecl:
					r := ""
					if x.Recv != nil && len(x.Recv.List) == 1 {
						r = recvName(x.Recv.List[0].Type)
					}
					if x.Name.Name == name && r == recv {
						ip := mod
						if d != "." {
							ip += "/" + filepath.ToSlash(d)
						}
						cands = append(cands, &Function{ID: id, Pkg: pkg, Recv: recv, Name: name, Dir: d, ImpPath: ip, decl: x, fset: fset})
					}
				}
			}
		}
		for _, c := range cands {
			c.pkgDecl = types
		}
		found = append(found, cands...)
	}
	switch len(found) {
	case 0:
		return nil, fmt.Errorf("function %s not found in %s", id, root)
	case 1:
		return found[0], nil
	}
	return nil, fmt.Errorf("function %s is ambiguous: %d declarations", id, len(found))
}

func printNode(fset *token.FileSet, n any) string {
	var b bytes.Buffer
	cfg := printer.Config{Mode: printer.UseSpaces | printer.TabIndent, Tabwidth: 8}
	if err := cfg.Fprint(&b, fset, n); err != nil {
		return "// unprintable: " + err.Error()
	}
	return b.String()
}

// Signature is the declaration with the body and the comments removed.
func (f *Function) Signature() string {
	d := *f.decl
	d.Body, d.Doc = nil, nil
	return printNode(f.fset, &d)
}

// Doc is the doc comment of the function (outside the body).
func (f *Function) Doc() string {
	if f.decl.Doc == nil {
		return ""
	}
	return strings.TrimRight(f.decl.Doc.Text(), "\n")
}

// MentionedTypes prints the package-level type declarations the signature
// mentions (receiver, type parameters, parameters, results), one level deep, in
// name order. A declaration is printed as written: no method is included.
func (f *Function) MentionedTypes() []string {
	names := map[string]bool{}
	d := *f.decl
	d.Body, d.Doc = nil, nil
	ast.Inspect(&d, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok && f.pkgDecl[id.Name] != nil {
			names[id.Name] = true
		}
		return true
	})
	var keys []string
	for k := range names {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	seen := map[*ast.GenDecl]bool{}
	var out []string
	for _, k := range keys {
		gd := f.pkgDecl[k]
		if seen[gd] {
			continue
		}
		seen[gd] = true
		// A grouped declaration is cut down to the spec asked for.
		g := *gd
		g.Doc = nil
		for _, s := range gd.Specs {
			if ts := s.(*ast.TypeSpec); ts.Name.Name == k {
				c := *ts
				c.Doc, c.Comment = nil, nil
				g.Specs = []ast.Spec{&c}
				g.Lparen = token.NoPos
				g.Rparen = token.NoPos
			}
		}
		out = append(out, printNode(f.fset, &g))
	}
	return out
}

// maxCallerLines caps one caller excerpt; maxCallers caps their number.
const (
	maxCallerLines = 60
	maxCallers     = 5
)

// TestCallers returns the source of the test functions of the module that call
// the function, found by name: Name(...) in the same package, pkg.Name(...) from
// outside, and x.Name(...) for a method (a name match, no type check, so another
// method of the same name can be shown). Test files only: the declaration of
// the function itself is never in them.
func TestCallers(root string, f *Function) ([]string, error) {
	var rels []string
	if err := walkGo(root, func(rel string, test bool) {
		if test {
			rels = append(rels, rel)
		}
	}); err != nil {
		return nil, err
	}
	sort.Strings(rels)
	var out []string
	for _, rel := range rels {
		if len(out) >= maxCallers {
			break
		}
		src, err := os.ReadFile(filepath.Join(root, rel))
		if err != nil {
			continue
		}
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, rel, src, 0)
		if err != nil {
			continue
		}
		for _, decl := range file.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Body == nil || !callsName(fd.Body, f) || len(out) >= maxCallers {
				continue
			}
			text := string(src[fset.Position(fd.Pos()).Offset:fset.Position(fd.End()).Offset])
			lines := strings.Split(text, "\n")
			if len(lines) > maxCallerLines {
				lines = append(lines[:maxCallerLines], "// ... (cut)")
			}
			out = append(out, "// "+filepath.ToSlash(rel)+"\n"+strings.Join(lines, "\n"))
		}
	}
	return out, nil
}

func callsName(body ast.Node, f *Function) bool {
	hit := false
	ast.Inspect(body, func(n ast.Node) bool {
		c, ok := n.(*ast.CallExpr)
		if !ok {
			return !hit
		}
		switch fn := c.Fun.(type) {
		case *ast.Ident:
			hit = hit || (f.Recv == "" && fn.Name == f.Name)
		case *ast.SelectorExpr:
			if fn.Sel.Name == f.Name {
				if f.Recv != "" {
					hit = true
				} else if x, ok := fn.X.(*ast.Ident); ok && x.Name == f.Pkg {
					hit = true
				}
			}
		}
		return !hit
	})
	return hit
}
