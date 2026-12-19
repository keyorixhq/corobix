// Command reach lists the uses of a library's exported symbols in a code base
// (go/parser, go/ast only; nothing is built or run). Go file paths are read
// from stdin, one per line, relative to -root.
//
// Output TSV: file, line, kind, symbol, resolution
//
//	kind        prod (non-_test.go file) | test (_test.go file)
//	symbol      <pkg>.<Name> or <pkg>.<Type>.<Method>
//	resolution  exact     the identifier is qualified by the import name
//	            inferred  method call on a variable whose type was derived from
//	                      a declaration, composite literal, constructor or a
//	                      method result listed in the API map
//	            candidate method name that exists in the API map on at most 3
//	                      receiver types, receiver not derivable (name-based
//	                      match only; common names such as Error are omitted)
//
// A file is considered only if it imports a package of the module.
//
// Usage: git -C <root> ls-files '*.go' | reach -root <root> -module <path> -api <api.tsv>
package main

import (
	"bufio"
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

type apiInfo struct {
	pkgOf       map[string]string   // import path -> short name
	methodRecv  map[string][]string // method name -> receiver type names ("Loader")
	resultType  map[string]string   // "pkgshort.Recv.Method" or "pkgshort.Func" -> result type name in the same package
	funcsByName map[string]bool
}

var resRe = regexp.MustCompile(`\)\s*\(?\*?([A-Za-z_][A-Za-z0-9_]*)[,)\s]|\)\s*\*?([A-Za-z_][A-Za-z0-9_]*)$`)

func loadAPI(file, module string) apiInfo {
	a := apiInfo{pkgOf: map[string]string{}, methodRecv: map[string][]string{}, resultType: map[string]string{}, funcsByName: map[string]bool{}}
	f, err := os.Open(file)
	if err != nil {
		fmt.Fprintln(os.Stderr, "reach:", err)
		os.Exit(1)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	first := true
	for sc.Scan() {
		if first {
			first = false
			continue
		}
		c := strings.Split(sc.Text(), "\t")
		if len(c) < 6 {
			continue
		}
		pkg, recv, name, sig := c[0], strings.TrimPrefix(c[3], "*"), c[4], c[5]
		short := path.Base(pkg)
		a.pkgOf[pkg] = short
		key := short + "." + name
		if recv != "" {
			if i := strings.Index(recv, "["); i >= 0 {
				recv = recv[:i]
			}
			a.methodRecv[name] = append(a.methodRecv[name], recv)
			key = short + "." + recv + "." + name
		} else {
			a.funcsByName[short+"."+name] = true
		}
		// result type: text after the parameter list's closing paren
		if i := strings.LastIndex(sig, ") "); i >= 0 {
			if m := resRe.FindStringSubmatch(sig[i:]); m != nil {
				t := m[1]
				if t == "" {
					t = m[2]
				}
				a.resultType[key] = t
			}
		}
	}
	return a
}

func main() {
	root := flag.String("root", "", "root directory the stdin paths are relative to")
	module := flag.String("module", "", "module path of the library")
	apiFile := flag.String("api", "", "API map TSV (from apimap)")
	flag.Parse()
	if *root == "" || *module == "" || *apiFile == "" {
		fmt.Fprintln(os.Stderr, "usage: reach -root <dir> -module <path> -api <api.tsv> < go-file-list")
		os.Exit(2)
	}
	api := loadAPI(*apiFile, *module)

	type hit struct {
		file string
		line int
		kind string
		sym  string
		res  string
	}
	var hits []hit
	scanned, importing := 0, 0
	fset := token.NewFileSet()
	in := bufio.NewScanner(os.Stdin)
	for in.Scan() {
		rel := strings.TrimSpace(in.Text())
		if rel == "" || !strings.HasSuffix(rel, ".go") {
			continue
		}
		scanned++
		f, err := parser.ParseFile(fset, filepath.Join(*root, rel), nil, parser.SkipObjectResolution)
		if err != nil {
			fmt.Fprintf(os.Stderr, "reach: skip %s: %v\n", rel, err)
			continue
		}
		// local import name -> short package name of the library
		names := map[string]string{}
		for _, im := range f.Imports {
			p, _ := strconv.Unquote(im.Path.Value)
			if p != *module && !strings.HasPrefix(p, *module+"/") {
				continue
			}
			short := path.Base(p)
			local := short
			if im.Name != nil {
				local = im.Name.Name
			}
			names[local] = short
		}
		if len(names) == 0 {
			continue
		}
		importing++
		kind := "prod"
		if strings.HasSuffix(rel, "_test.go") {
			kind = "test"
		}
		add := func(pos token.Pos, sym, res string) {
			hits = append(hits, hit{rel, fset.Position(pos).Line, kind, sym, res})
		}

		// qualified identifier -> short.Name
		qual := func(e ast.Expr) (string, bool) {
			s, ok := e.(*ast.SelectorExpr)
			if !ok {
				return "", false
			}
			id, ok := s.X.(*ast.Ident)
			if !ok {
				return "", false
			}
			if short, ok := names[id.Name]; ok {
				return short + "." + s.Sel.Name, true
			}
			return "", false
		}
		// type expression -> "short.Type"
		typeOf := func(e ast.Expr) string {
			for {
				switch t := e.(type) {
				case *ast.StarExpr:
					e = t.X
					continue
				case *ast.ArrayType:
					e = t.Elt
					continue
				case *ast.UnaryExpr:
					e = t.X
					continue
				}
				break
			}
			q, _ := qual(e)
			return q
		}
		vars := map[string]string{} // variable name -> "short.Type"
		// result type of an expression, if derivable
		var exprType func(e ast.Expr) string
		exprType = func(e ast.Expr) string {
			switch x := e.(type) {
			case *ast.UnaryExpr:
				return exprType(x.X)
			case *ast.CompositeLit:
				return typeOf(x.Type)
			case *ast.CallExpr:
				if q, ok := qual(x.Fun); ok {
					if rt, ok := api.resultType[q]; ok {
						return strings.SplitN(q, ".", 2)[0] + "." + rt
					}
					return ""
				}
				if s, ok := x.Fun.(*ast.SelectorExpr); ok {
					if t := exprType(s.X); t != "" {
						if rt, ok := api.resultType[t+"."+s.Sel.Name]; ok {
							return strings.SplitN(t, ".", 2)[0] + "." + rt
						}
					}
					if id, ok := s.X.(*ast.Ident); ok {
						if t := vars[id.Name]; t != "" {
							if rt, ok := api.resultType[t+"."+s.Sel.Name]; ok {
								return strings.SplitN(t, ".", 2)[0] + "." + rt
							}
						}
					}
				}
			case *ast.Ident:
				return vars[x.Name]
			}
			return ""
		}

		// pass 1: typed variables (params, var decls, := from known producers)
		ast.Inspect(f, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.FuncDecl:
				if x.Type.Params != nil {
					for _, p := range x.Type.Params.List {
						if t := typeOf(p.Type); t != "" {
							for _, nm := range p.Names {
								vars[nm.Name] = t
							}
						}
					}
				}
				if x.Recv != nil {
					for _, p := range x.Recv.List {
						if t := typeOf(p.Type); t != "" {
							for _, nm := range p.Names {
								vars[nm.Name] = t
							}
						}
					}
				}
			case *ast.FuncLit:
				if x.Type.Params != nil {
					for _, p := range x.Type.Params.List {
						if t := typeOf(p.Type); t != "" {
							for _, nm := range p.Names {
								vars[nm.Name] = t
							}
						}
					}
				}
			case *ast.ValueSpec:
				if x.Type != nil {
					if t := typeOf(x.Type); t != "" {
						for _, nm := range x.Names {
							vars[nm.Name] = t
						}
					}
				}
				for i, v := range x.Values {
					if i < len(x.Names) {
						if t := exprType(v); t != "" {
							vars[x.Names[i].Name] = t
						}
					}
				}
			case *ast.AssignStmt:
				if len(x.Rhs) == 1 && len(x.Lhs) >= 1 {
					if t := exprType(x.Rhs[0]); t != "" {
						if id, ok := x.Lhs[0].(*ast.Ident); ok {
							vars[id.Name] = t
						}
					}
				} else {
					for i := range x.Lhs {
						if i < len(x.Rhs) {
							if t := exprType(x.Rhs[i]); t != "" {
								if id, ok := x.Lhs[i].(*ast.Ident); ok {
									vars[id.Name] = t
								}
							}
						}
					}
				}
			}
			return true
		})

		// pass 2: report
		ast.Inspect(f, func(n ast.Node) bool {
			s, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			if q, ok := qual(s); ok {
				add(s.Pos(), q, "exact")
				return true
			}
			t := ""
			if id, ok := s.X.(*ast.Ident); ok {
				t = vars[id.Name]
			} else {
				t = exprType(s.X)
			}
			if t != "" {
				for _, r := range api.methodRecv[s.Sel.Name] {
					if strings.HasSuffix(t, "."+r) {
						add(s.Pos(), t+"."+s.Sel.Name, "inferred")
						return true
					}
				}
				return true
			}
			if recvs, ok := api.methodRecv[s.Sel.Name]; ok && s.Sel.IsExported() {
				// Only distinctive names (at most 3 receiver types) are reported;
				// names such as Error, Code, Validate or UnmarshalJSON exist on
				// dozens of types and would only add noise.
				if _, isIdent := s.X.(*ast.Ident); isIdent {
					sort.Strings(recvs)
					if u := uniq(recvs); len(u) <= 3 {
						add(s.Pos(), "?."+s.Sel.Name+" ("+strings.Join(u, "|")+")", "candidate")
					}
				}
			}
			return true
		})
	}
	sort.Slice(hits, func(i, j int) bool {
		a, b := hits[i], hits[j]
		if a.kind != b.kind {
			return a.kind > b.kind // prod first
		}
		if a.sym != b.sym {
			return a.sym < b.sym
		}
		if a.file != b.file {
			return a.file < b.file
		}
		return a.line < b.line
	})
	fmt.Println("file\tline\tkind\tsymbol\tresolution")
	for _, h := range hits {
		fmt.Printf("%s\t%d\t%s\t%s\t%s\n", h.file, h.line, h.kind, h.sym, h.res)
	}
	fmt.Fprintf(os.Stderr, "reach: scanned %d Go files, %d import the library, %d symbol uses\n", scanned, importing, len(hits))
}

func uniq(s []string) []string {
	var out []string
	for i, v := range s {
		if i == 0 || v != s[i-1] {
			out = append(out, v)
		}
	}
	return out
}
