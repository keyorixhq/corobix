// Command apimap walks a Go module's source (go/parser, go/ast only; nothing is
// built or run) and prints every exported function and method of every
// importable package as a TSV:
//
//	package, file, line, receiver, name, signature, consumes, doc
//
// "consumes" is derived from the parameter types (bytes, string, reader, URL,
// HTTP request, schema value, ...); "doc" is the first sentence of the doc
// comment. Packages under internal/, testdata/, vendor/ and _test.go files are
// skipped (not importable or not library API).
//
// Usage: apimap -dir <module root> -module <module path> > api.tsv
package main

import (
	"bytes"
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

type row struct {
	pkg, file string
	line      int
	recv      string
	name      string
	sig       string
	consumes  string
	doc       string
}

func main() {
	dir := flag.String("dir", "", "module root directory")
	module := flag.String("module", "", "module path (prefix of the package import paths)")
	flag.Parse()
	if *dir == "" || *module == "" {
		fmt.Fprintln(os.Stderr, "usage: apimap -dir <module root> -module <module path>")
		os.Exit(2)
	}

	var rows []row
	fset := token.NewFileSet()
	err := filepath.WalkDir(*dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(*dir, p)
		if d.IsDir() {
			switch d.Name() {
			case "internal", "testdata", "vendor", ".git":
				return filepath.SkipDir
			}
			if rel != "." {
				if _, err := os.Stat(filepath.Join(p, "go.mod")); err == nil {
					return filepath.SkipDir // nested module, not part of this one
				}
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(fset, p, nil, parser.ParseComments|parser.SkipObjectResolution)
		if err != nil {
			fmt.Fprintf(os.Stderr, "apimap: skip %s: %v\n", rel, err)
			return nil
		}
		pkgPath := *module
		if d := filepath.ToSlash(filepath.Dir(rel)); d != "." {
			pkgPath += "/" + d
		}
		for _, decl := range f.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || !fd.Name.IsExported() {
				continue
			}
			recv := ""
			if fd.Recv != nil && len(fd.Recv.List) > 0 {
				rt := fd.Recv.List[0].Type
				base := rt
				if s, ok := base.(*ast.StarExpr); ok {
					base = s.X
				}
				if ix, ok := base.(*ast.IndexExpr); ok {
					base = ix.X
				}
				if ix, ok := base.(*ast.IndexListExpr); ok {
					base = ix.X
				}
				id, ok := base.(*ast.Ident)
				if !ok || !id.IsExported() {
					continue // method on an unexported type: not API
				}
				recv = render(fset, rt)
			}
			cp := *fd
			cp.Body, cp.Doc = nil, nil
			rows = append(rows, row{
				pkg:      pkgPath,
				file:     filepath.ToSlash(rel),
				line:     fset.Position(fd.Pos()).Line,
				recv:     recv,
				name:     fd.Name.Name,
				sig:      oneLine(render(fset, &cp)),
				consumes: consumes(fset, fd),
				doc:      firstSentence(fd.Doc),
			})
		}
		return nil
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "apimap:", err)
		os.Exit(1)
	}

	sort.Slice(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		if a.pkg != b.pkg {
			return a.pkg < b.pkg
		}
		if a.recv != b.recv {
			return a.recv < b.recv
		}
		return a.name < b.name
	})
	fmt.Println("package\tfile\tline\treceiver\tname\tsignature\tconsumes\tdoc")
	for _, r := range rows {
		fmt.Printf("%s\t%s\t%d\t%s\t%s\t%s\t%s\t%s\n", r.pkg, r.file, r.line, r.recv, r.name, tsv(r.sig), tsv(r.consumes), tsv(r.doc))
	}
	fmt.Fprintf(os.Stderr, "apimap: %d exported functions and methods\n", len(rows))
}

func render(fset *token.FileSet, n any) string {
	var b bytes.Buffer
	_ = printer.Fprint(&b, fset, n)
	return b.String()
}

func oneLine(s string) string { return strings.Join(strings.Fields(s), " ") }

func tsv(s string) string {
	return strings.NewReplacer("\t", " ", "\n", " ", "\r", " ").Replace(s)
}

func firstSentence(cg *ast.CommentGroup) string {
	if cg == nil {
		return ""
	}
	t := oneLine(cg.Text())
	if i := strings.Index(t, ". "); i >= 0 {
		t = t[:i+1]
	}
	if len(t) > 140 {
		t = t[:137] + "..."
	}
	return t
}

// consumes describes the input classes of the parameters ("name:class").
func consumes(fset *token.FileSet, fd *ast.FuncDecl) string {
	var parts []string
	if fd.Type.Params != nil {
		for _, fld := range fd.Type.Params.List {
			cls := class(oneLine(render(fset, fld.Type)))
			if cls == "" {
				continue
			}
			if len(fld.Names) == 0 {
				parts = append(parts, cls)
			}
			for _, n := range fld.Names {
				parts = append(parts, n.Name+":"+cls)
			}
		}
	}
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, "; ")
}

func class(t string) string {
	switch {
	case t == "context.Context":
		return "" // not an input
	case t == "[]byte":
		return "bytes"
	case t == "string":
		return "string"
	case t == "[]string":
		return "strings"
	case t == "io.Reader" || t == "io.ReadCloser" || t == "*os.File":
		return "stream"
	case t == "*url.URL" || t == "url.URL":
		return "URL"
	case t == "*http.Request":
		return "HTTP request"
	case t == "http.ResponseWriter" || t == "*http.Response":
		return "HTTP response"
	case t == "any" || t == "interface{}":
		return "any value"
	case t == "...any" || t == "...interface{}":
		return "any values"
	case strings.HasPrefix(t, "func("):
		return "callback"
	case strings.HasPrefix(t, "map[string]"):
		return "map"
	case strings.HasPrefix(t, "..."):
		return "variadic " + strings.TrimPrefix(t, "...")
	case t == "int" || t == "int64" || t == "uint" || t == "bool" || t == "float64":
		return t
	}
	return t
}
