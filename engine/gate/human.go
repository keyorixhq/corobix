package gate

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/tools/cover"
)

// FindHuman is the static scan for check D: the first human-written Fuzz function in a
// test file of the module under root whose body calls the function of t. Generated
// harnesses (the .crbx-fz directory, FuzzCrbx_ functions), vendor and testdata are not
// looked at. Files are visited in lexical order, functions in source order, so the answer
// is the same on every run. Nothing is run.
//
// A function is matched by name: pkg.Name through an import of the target package, a bare
// Name from a test in the target package itself, and for a method any x.Name in a file of
// the target package or one that imports it (the type of x is not resolved).
func FindHuman(root string, t Target) (*Human, error) {
	var found *Human
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || found != nil {
			return nil
		}
		if d.IsDir() {
			switch d.Name() {
			case ".crbx-fz", ".git", "vendor", "testdata", "node_modules":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, "_test.go") {
			return nil
		}
		if fn := humanIn(path, t); fn != "" {
			found = &Human{Dir: filepath.Dir(path), File: path, Func: fn}
		}
		return nil
	})
	return found, err
}

func humanIn(path string, t Target) string {
	src, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	fset := token.NewFileSet()
	af, err := parser.ParseFile(fset, path, src, 0)
	if err != nil {
		return ""
	}
	inPkg := sameDir(filepath.Dir(path), t.PkgDir) && af.Name.Name == t.PkgName
	alias := map[string]bool{} // names the file gives the target package
	for _, im := range af.Imports {
		p, _ := strconv.Unquote(im.Path.Value)
		if p != t.PkgPath {
			continue
		}
		switch {
		case im.Name != nil:
			alias[im.Name.Name] = true
		default:
			alias[t.PkgName] = true
		}
	}
	for _, d := range af.Decls {
		fd, ok := d.(*ast.FuncDecl)
		if !ok || fd.Recv != nil || fd.Body == nil || !strings.HasPrefix(fd.Name.Name, "Fuzz") || strings.HasPrefix(fd.Name.Name, "FuzzCrbx_") || !takesTestingF(fd) {
			continue
		}
		hit := false
		ast.Inspect(fd.Body, func(n ast.Node) bool {
			c, ok := n.(*ast.CallExpr)
			if !ok || hit {
				return !hit
			}
			switch f := c.Fun.(type) {
			case *ast.Ident:
				hit = t.Recv == "" && inPkg && f.Name == t.Name
			case *ast.SelectorExpr:
				if f.Sel.Name != t.Name {
					break
				}
				if t.Recv != "" {
					hit = inPkg || len(alias) > 0
				} else if x, ok := f.X.(*ast.Ident); ok {
					hit = alias[x.Name]
				}
			}
			return !hit
		})
		if hit {
			return fd.Name.Name
		}
	}
	return ""
}

func takesTestingF(fd *ast.FuncDecl) bool {
	ps := fd.Type.Params.List
	if len(ps) != 1 {
		return false
	}
	st, ok := ps[0].Type.(*ast.StarExpr)
	if !ok {
		return false
	}
	sel, ok := st.X.(*ast.SelectorExpr)
	return ok && sel.Sel.Name == "F"
}

func sameDir(a, b string) bool {
	if ra, err := filepath.EvalSymlinks(a); err == nil {
		a = ra
	}
	if rb, err := filepath.EvalSymlinks(b); err == nil {
		b = rb
	}
	return filepath.Clean(a) == filepath.Clean(b)
}

// SpanOf is the first and last line of the declaration of name (with receiver type recv, ""
// for a function) in file; 0, 0 when it is not found.
func SpanOf(file, name, recv string) (start, end int) {
	fset := token.NewFileSet()
	af, err := parser.ParseFile(fset, file, nil, 0)
	if err != nil {
		return 0, 0
	}
	for _, d := range af.Decls {
		fd, ok := d.(*ast.FuncDecl)
		if !ok || fd.Name.Name != name || recvName(fd) != recv {
			continue
		}
		return fset.Position(fd.Pos()).Line, fset.Position(fd.End()).Line
	}
	return 0, 0
}

func recvName(fd *ast.FuncDecl) string {
	if fd.Recv == nil || len(fd.Recv.List) == 0 {
		return ""
	}
	e := fd.Recv.List[0].Type
	if s, ok := e.(*ast.StarExpr); ok {
		e = s.X
	}
	if ix, ok := e.(*ast.IndexExpr); ok {
		e = ix.X
	}
	if id, ok := e.(*ast.Ident); ok {
		return id.Name
	}
	return ""
}

// LinesFromProfile reads a go coverage profile and returns the lines of every block that was
// executed at least once, keyed "file.go:LINE" with the base file name. A line is covered
// when any executed block spans it.
func LinesFromProfile(path string) (Lines, error) {
	ps, err := cover.ParseProfiles(path)
	if err != nil {
		return nil, err
	}
	l := Lines{}
	for _, p := range ps {
		base := p.FileName
		if i := strings.LastIndexByte(base, '/'); i >= 0 {
			base = base[i+1:]
		}
		for _, b := range p.Blocks {
			if b.Count == 0 {
				continue
			}
			for n := b.StartLine; n <= b.EndLine; n++ {
				l[base+":"+strconv.Itoa(n)] = true
			}
		}
	}
	return l, nil
}
