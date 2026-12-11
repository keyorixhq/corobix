// prepare-inputs writes one model input file per function for the AI-HARNESS-3
// experiment. The file holds only what the brief allows: the signature (no
// body), the declarations of the types the signature mentions, the doc
// comment, the calls to the function from _test.go files of the same module,
// and the template attempt with its refusal code from the AI-HARNESS-2 data.
// Nothing here prints a function body or any other library source: function
// bodies are cut from the syntax tree before printing, and the only other
// library text is type declarations and statements taken from _test.go files.
//
// Deterministic: same module directories and same data give the same bytes.
// No library code is run; files are parsed, never compiled or executed.
//
// Usage: prepare-inputs -data DIR -out DIR [-mod NAME=DIR ...]
//
//	-data  directory with functions.tsv and templates.tsv (ops/harness-gap/data)
//	-list  the 20 named functions (functions.tsv of this directory)
//	-out   output directory: inputs/NN-id.txt, inputs.tsv, MANIFEST.sha256, prepare.log
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
)

const (
	maxCallers   = 8
	maxStmtLines = 30
	typeDepth    = 2
	negCount     = 5
	negSalt      = "ai-harness-3:negative:"
)

type fn struct {
	N     int
	Group string
	ID    string
	Lib   string
}

type module struct {
	Name string // lib name used in the data files
	Dir  string
	Path string // module path from go.mod
}

type pkgInfo struct {
	Dir     string
	Rel     string // directory relative to the module root
	Name    string
	Import  string
	Files   []*parsed
	Types   map[string]typeSrc
	Funcs   map[string][]*funcSrc // key: name or Recv.name
	TestFns []*parsed
}

type parsed struct {
	Path string
	Rel  string
	File *ast.File
}

type typeSrc struct {
	Spec *ast.TypeSpec
	Decl *ast.GenDecl
	File *parsed
}

type funcSrc struct {
	Decl *ast.FuncDecl
	File *parsed
}

var logw *os.File
var fset = token.NewFileSet()

// modNames maps the import path of every parsed package to its package clause
// name, so an import such as ".../go-toml/v2" is known as toml, not go-toml.
var modNames = map[string]string{}

func logf(format string, a ...any) {
	line := fmt.Sprintf(format, a...)
	fmt.Fprintln(os.Stderr, "prepare-inputs: "+line)
	if logw != nil {
		fmt.Fprintln(logw, line)
	}
}

func die(format string, a ...any) {
	logf("ERROR "+format, a...)
	os.Exit(1)
}

type modFlags []string

func (m *modFlags) String() string     { return strings.Join(*m, ",") }
func (m *modFlags) Set(s string) error { *m = append(*m, s); return nil }

func main() {
	data := flag.String("data", "", "directory with functions.tsv and templates.tsv")
	list := flag.String("list", "", "tsv with the 20 named functions (n, group, id)")
	out := flag.String("out", "", "output directory")
	var mods modFlags
	flag.Var(&mods, "mod", "NAME=DIR of a library module (repeatable)")
	flag.Parse()
	if *data == "" || *out == "" || *list == "" || len(mods) == 0 {
		fmt.Fprintln(os.Stderr, "usage: prepare-inputs -data DIR -list FILE -out DIR -mod NAME=DIR ...")
		os.Exit(2)
	}
	if err := os.MkdirAll(filepath.Join(*out, "inputs"), 0o755); err != nil {
		die("%v", err)
	}
	var err error
	logw, err = os.Create(filepath.Join(*out, "prepare.log"))
	if err != nil {
		die("%v", err)
	}
	defer logw.Close()

	libs := map[string]*module{}
	for _, m := range mods {
		name, dir, ok := strings.Cut(m, "=")
		if !ok {
			die("bad -mod %q", m)
		}
		mp, err := modulePath(dir)
		if err != nil {
			die("%s: %v", name, err)
		}
		libs[name] = &module{Name: name, Dir: dir, Path: mp}
		logf("module %s: %s (%s)", name, dir, mp)
	}

	funcRows := readTSV(filepath.Join(*data, "functions.tsv"))
	tmplRows := readTSV(filepath.Join(*data, "templates.tsv"))
	tmplByID := map[string]map[string]string{}
	for _, r := range tmplRows {
		tmplByID[r["id"]] = r
	}
	funcByID := map[string]map[string]string{}
	for _, r := range funcRows {
		funcByID[r["id"]] = r
	}

	var fns []fn
	for _, r := range readTSV(*list) {
		n, _ := strconv.Atoi(r["n"])
		t := tmplByID[r["id"]]
		if t == nil {
			die("%s: not in templates.tsv", r["id"])
		}
		fns = append(fns, fn{N: n, Group: r["group"], ID: r["id"], Lib: t["lib"]})
	}
	// Negative controls: public accessor-no-input functions of functions.tsv,
	// ranked by sha256(salt + id), the first negCount taken. No judgement by
	// hand: the rule is fixed before any input is read.
	type ranked struct {
		id, lib, key string
	}
	var cand []ranked
	for _, r := range funcRows {
		if r["scope"] == "public" && r["detail"] == "accessor-no-input" {
			h := sha256.Sum256([]byte(negSalt + r["id"]))
			cand = append(cand, ranked{r["id"], r["lib"], hex.EncodeToString(h[:])})
		}
	}
	sort.Slice(cand, func(i, j int) bool { return cand[i].key < cand[j].key })
	if len(cand) < negCount {
		die("only %d accessor candidates", len(cand))
	}
	logf("negative-control candidates: %d public accessor-no-input functions", len(cand))
	n := len(fns)
	for i := 0; i < negCount; i++ {
		n++
		fns = append(fns, fn{N: n, Group: "control-negative", ID: cand[i].id, Lib: cand[i].lib})
		logf("negative control %d: %s (rank key %s)", n, cand[i].id, cand[i].key[:12])
	}

	pkgs := map[string]map[string]*pkgInfo{} // lib -> dir -> pkg
	for name, m := range libs {
		p, err := loadModule(m)
		if err != nil {
			die("%s: %v", name, err)
		}
		pkgs[name] = p
		for _, pi := range p {
			if pi.Name != "" {
				modNames[pi.Import] = pi.Name
			}
		}
		logf("module %s: %d packages parsed", name, len(p))
	}

	var tsv bytes.Buffer
	tsv.WriteString("n\tgroup\tlib\tid\tfile\tbytes\tsha256\n")
	var manifest []string
	for _, f := range fns {
		m := libs[f.Lib]
		if m == nil {
			die("%s: library %q not given with -mod", f.ID, f.Lib)
		}
		body, err := buildInput(f, m, pkgs[f.Lib], tmplByID[f.ID], funcByID[f.ID])
		if err != nil {
			die("%s: %v", f.ID, err)
		}
		name := fmt.Sprintf("%02d-%s.txt", f.N, f.ID)
		if err := os.WriteFile(filepath.Join(*out, "inputs", name), body, 0o644); err != nil {
			die("%v", err)
		}
		sum := sha256.Sum256(body)
		hexsum := hex.EncodeToString(sum[:])
		fmt.Fprintf(&tsv, "%d\t%s\t%s\t%s\tinputs/%s\t%d\t%s\n", f.N, f.Group, f.Lib, f.ID, name, len(body), hexsum)
		manifest = append(manifest, hexsum+"  inputs/"+name)
		logf("input %02d %s: %d bytes sha256 %s", f.N, f.ID, len(body), hexsum[:12])
	}
	if err := os.WriteFile(filepath.Join(*out, "inputs.tsv"), tsv.Bytes(), 0o644); err != nil {
		die("%v", err)
	}
	sort.Strings(manifest)
	if err := os.WriteFile(filepath.Join(*out, "MANIFEST.sha256"), []byte(strings.Join(manifest, "\n")+"\n"), 0o644); err != nil {
		die("%v", err)
	}
	logf("done: %d inputs, go %s", len(fns), runtime.Version())
}

// ---- data files -----------------------------------------------------------

func readTSV(path string) []map[string]string {
	b, err := os.ReadFile(path)
	if err != nil {
		die("%v", err)
	}
	lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	head := strings.Split(lines[0], "\t")
	var rows []map[string]string
	for _, l := range lines[1:] {
		cols := strings.Split(l, "\t")
		r := map[string]string{}
		for i, h := range head {
			if i < len(cols) {
				r[h] = cols[i]
			}
		}
		rows = append(rows, r)
	}
	return rows
}

func modulePath(dir string) (string, error) {
	b, err := os.ReadFile(filepath.Join(dir, "go.mod"))
	if err != nil {
		return "", err
	}
	for _, l := range strings.Split(string(b), "\n") {
		if rest, ok := strings.CutPrefix(strings.TrimSpace(l), "module "); ok {
			return strings.Trim(strings.TrimSpace(rest), `"`), nil
		}
	}
	return "", fmt.Errorf("no module line in go.mod")
}

// ---- parsing --------------------------------------------------------------

func skipDir(name string) bool {
	return name == "testdata" || name == "vendor" || strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_")
}

func loadModule(m *module) (map[string]*pkgInfo, error) {
	out := map[string]*pkgInfo{}
	err := filepath.WalkDir(m.Dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if p != m.Dir && skipDir(d.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") {
			return nil
		}
		f, err := parser.ParseFile(fset, p, nil, parser.ParseComments)
		if err != nil {
			logf("skip %s: %v", p, err)
			return nil
		}
		dir := filepath.Dir(p)
		pk := out[dir]
		if pk == nil {
			rel, _ := filepath.Rel(m.Dir, dir)
			imp := m.Path
			if rel != "." {
				imp += "/" + filepath.ToSlash(rel)
			}
			pk = &pkgInfo{Dir: dir, Rel: rel, Import: imp, Types: map[string]typeSrc{}, Funcs: map[string][]*funcSrc{}}
			out[dir] = pk
		}
		rel, _ := filepath.Rel(m.Dir, p)
		pf := &parsed{Path: p, Rel: filepath.ToSlash(rel), File: f}
		if strings.HasSuffix(p, "_test.go") {
			pk.TestFns = append(pk.TestFns, pf)
			return nil
		}
		pk.Files = append(pk.Files, pf)
		if pk.Name == "" {
			pk.Name = f.Name.Name
		}
		indexFile(pk, pf)
		return nil
	})
	return out, err
}

func indexFile(pk *pkgInfo, pf *parsed) {
	for _, d := range pf.File.Decls {
		switch d := d.(type) {
		case *ast.GenDecl:
			if d.Tok != token.TYPE {
				continue
			}
			for _, s := range d.Specs {
				ts := s.(*ast.TypeSpec)
				pk.Types[ts.Name.Name] = typeSrc{Spec: ts, Decl: d, File: pf}
			}
		case *ast.FuncDecl:
			key := d.Name.Name
			if d.Recv != nil && len(d.Recv.List) > 0 {
				key = recvName(d.Recv.List[0].Type) + "." + key
			}
			pk.Funcs[key] = append(pk.Funcs[key], &funcSrc{Decl: d, File: pf})
		}
	}
}

func recvName(e ast.Expr) string {
	switch e := e.(type) {
	case *ast.StarExpr:
		return recvName(e.X)
	case *ast.IndexExpr:
		return recvName(e.X)
	case *ast.IndexListExpr:
		return recvName(e.X)
	case *ast.ParenExpr:
		return recvName(e.X)
	case *ast.Ident:
		return e.Name
	}
	return ""
}

// ---- one input file -------------------------------------------------------

func buildInput(f fn, m *module, pk map[string]*pkgInfo, tmpl, fnrow map[string]string) ([]byte, error) {
	parts := strings.Split(f.ID, ".")
	pkgName, key := parts[0], strings.Join(parts[1:], ".")
	var found []*funcSrc
	var foundPkg *pkgInfo
	var dirs []string
	for d := range pk {
		dirs = append(dirs, d)
	}
	sort.Strings(dirs)
	for _, d := range dirs {
		p := pk[d]
		if p.Name != pkgName {
			continue
		}
		if fs := p.Funcs[key]; len(fs) > 0 {
			found = append(found, fs...)
			foundPkg = p
		}
	}
	if len(found) != 1 {
		return nil, fmt.Errorf("%d declarations found for %s (want 1)", len(found), f.ID)
	}
	fd := found[0].Decl

	var b bytes.Buffer
	fmt.Fprintf(&b, "# MODEL INPUT: %s\n", f.ID)
	fmt.Fprintf(&b, "# experiment AI-HARNESS-3, item %d, group %s\n", f.N, f.Group)
	fmt.Fprintf(&b, "# library module: %s (%s), package directory %s, import path %s\n", m.Name, m.Path, relOrDot(foundPkg.Rel), foundPkg.Import)
	b.WriteString("# This file is everything you are given about the function. It holds no function body.\n\n")

	b.WriteString("## 1. Signature\n\n")
	sig := *fd
	sig.Body = nil
	sig.Doc = nil
	b.WriteString(printNode(&sig, found[0].File))
	b.WriteString("\n\n")

	b.WriteString("## 2. Doc comment\n\n")
	if fd.Doc != nil {
		for _, l := range strings.Split(strings.TrimRight(fd.Doc.Text(), "\n"), "\n") {
			b.WriteString("// " + strings.TrimRight(l, " ") + "\n")
		}
	} else {
		b.WriteString("(none)\n")
	}
	b.WriteString("\n")

	b.WriteString("## 3. Declarations of the types the signature mentions\n\n")
	b.WriteString(typeSection(m, pk, foundPkg, found[0].File, fd))

	b.WriteString("## 4. Calls from _test.go files of the same module\n\n")
	b.WriteString(callersSection(f, m, pk, foundPkg, fd))

	b.WriteString("## 5. Template attempt (AI-HARNESS-2, deterministic catalogue, no model)\n\n")
	if tmpl != nil {
		for _, k := range []string{"verdict", "template", "all_templates", "own_params", "flags", "fail_code", "why_not", "recipe"} {
			v := tmpl[k]
			if v == "" {
				v = "-"
			}
			fmt.Fprintf(&b, "%s: %s\n", k, v)
		}
	}
	if f.Group == "control-negative" {
		b.WriteString("No template attempt exists for this function: it was not in the set the catalogue was run on.\n")
	}
	return b.Bytes(), nil
}

func relOrDot(r string) string {
	if r == "." {
		return "module root"
	}
	return filepath.ToSlash(r)
}

func printNode(n ast.Node, pf *parsed) string {
	var buf bytes.Buffer
	cfg := printer.Config{Mode: printer.UseSpaces | printer.TabIndent, Tabwidth: 8}
	if err := cfg.Fprint(&buf, fset, &printer.CommentedNode{Node: n, Comments: pf.File.Comments}); err != nil {
		return "(print error: " + err.Error() + ")"
	}
	return strings.TrimRight(buf.String(), "\n")
}

// ---- types ----------------------------------------------------------------

var universe = map[string]bool{}

func init() {
	for _, s := range strings.Fields("any bool byte comparable complex64 complex128 error float32 float64 int int8 int16 int32 int64 rune string uint uint8 uint16 uint32 uint64 uintptr nil true false iota") {
		universe[s] = true
	}
}

type typeRef struct {
	pkg  *pkgInfo // nil for a foreign type
	name string
	// for a foreign type
	importPath string
	qual       string
}

func typeSection(m *module, pk map[string]*pkgInfo, own *pkgInfo, pf *parsed, fd *ast.FuncDecl) string {
	var out strings.Builder
	seen := map[string]bool{}
	type item struct {
		ref   typeRef
		depth int
	}
	var queue []item
	tparams := map[string]bool{}
	collectTypeParams(fd, tparams)
	add := func(refs []typeRef, depth int) {
		for _, r := range refs {
			k := refKey(r)
			if seen[k] {
				continue
			}
			seen[k] = true
			queue = append(queue, item{r, depth})
		}
	}
	add(collectRefs(sigNodes(fd), pf, own, tparams, m, pk), 1)
	for len(queue) > 0 {
		it := queue[0]
		queue = queue[1:]
		r := it.ref
		switch {
		case r.pkg != nil:
			ts, ok := r.pkg.Types[r.name]
			if !ok {
				fmt.Fprintf(&out, "// %s.%s: not found among the package's type declarations\n\n", r.pkg.Name, r.name)
				continue
			}
			out.WriteString(declText(ts, r.pkg, "") + "\n\n")
			if it.depth < typeDepth {
				add(collectRefs([]ast.Node{ts.Spec}, ts.File, r.pkg, specTypeParams(ts.Spec), m, pk), it.depth+1)
			}
		default:
			// A type of the standard library or of another module. Standard
			// library types are shown as declarations (type declaration only,
			// never methods or bodies); third-party types are only named.
			if d, ok := stdDecl(r); ok {
				out.WriteString(d + "\n\n")
			} else {
				fmt.Fprintf(&out, "// %s.%s from %q: declaration not provided (other module)\n\n", r.qual, r.name, r.importPath)
			}
		}
	}
	if out.Len() == 0 {
		return "(the signature mentions only predeclared types)\n\n"
	}
	return out.String()
}

func refKey(r typeRef) string {
	if r.pkg != nil {
		return r.pkg.Dir + "|" + r.name
	}
	return r.importPath + "|" + r.name
}

func sigNodes(fd *ast.FuncDecl) []ast.Node {
	var ns []ast.Node
	if fd.Recv != nil {
		ns = append(ns, fd.Recv)
	}
	ns = append(ns, fd.Type)
	return ns
}

func collectTypeParams(fd *ast.FuncDecl, into map[string]bool) {
	if fd.Recv != nil {
		for _, f := range fd.Recv.List {
			var idx []ast.Expr
			switch t := unstar(f.Type).(type) {
			case *ast.IndexExpr:
				idx = []ast.Expr{t.Index}
			case *ast.IndexListExpr:
				idx = t.Indices
			}
			for _, e := range idx {
				if id, ok := e.(*ast.Ident); ok {
					into[id.Name] = true
				}
			}
		}
	}
	if fd.Type.TypeParams != nil {
		for _, f := range fd.Type.TypeParams.List {
			for _, n := range f.Names {
				into[n.Name] = true
			}
		}
	}
}

func specTypeParams(ts *ast.TypeSpec) map[string]bool {
	m := map[string]bool{}
	if ts.TypeParams != nil {
		for _, f := range ts.TypeParams.List {
			for _, n := range f.Names {
				m[n.Name] = true
			}
		}
	}
	return m
}

func unstar(e ast.Expr) ast.Expr {
	for {
		switch t := e.(type) {
		case *ast.StarExpr:
			e = t.X
		case *ast.ParenExpr:
			e = t.X
		default:
			return e
		}
	}
}

// collectRefs returns the named types mentioned in the nodes, resolved to the
// same-module package, or to a foreign import path.
func collectRefs(nodes []ast.Node, pf *parsed, own *pkgInfo, skip map[string]bool, m *module, pk map[string]*pkgInfo) []typeRef {
	imports := importMap(pf.File)
	var refs []typeRef
	for _, n := range nodes {
		ast.Inspect(n, func(x ast.Node) bool {
			switch x := x.(type) {
			case *ast.SelectorExpr:
				id, ok := x.X.(*ast.Ident)
				if !ok {
					return true
				}
				path, ok := imports[id.Name]
				if !ok {
					return true
				}
				refs = append(refs, resolveForeign(path, id.Name, x.Sel.Name, m, pk))
				return false
			case *ast.Ident:
				if universe[x.Name] || skip[x.Name] {
					return true
				}
				if _, ok := own.Types[x.Name]; ok {
					refs = append(refs, typeRef{pkg: own, name: x.Name})
				}
			case *ast.Field:
				// field names are not type references: inspect the type only
				if x.Type != nil {
					refs = append(refs, collectRefs([]ast.Node{x.Type}, pf, own, skip, m, pk)...)
				}
				return false
			}
			return true
		})
	}
	return refs
}

func resolveForeign(path, qual, name string, m *module, pk map[string]*pkgInfo) typeRef {
	if rest, ok := strings.CutPrefix(path, m.Path); ok && (rest == "" || strings.HasPrefix(rest, "/")) {
		for _, p := range pk {
			if p.Import == path {
				return typeRef{pkg: p, name: name}
			}
		}
	}
	return typeRef{importPath: path, qual: qual, name: name}
}

func importMap(f *ast.File) map[string]string {
	m := map[string]string{}
	for _, im := range f.Imports {
		p, _ := strconv.Unquote(im.Path.Value)
		name := ""
		if im.Name != nil {
			name = im.Name.Name
		} else {
			if n, ok := modNames[p]; ok {
				name = n
			} else {
				parts := strings.Split(p, "/")
				name = parts[len(parts)-1]
				if len(parts) > 1 && isMajor(name) {
					name = parts[len(parts)-2]
				}
			}
		}
		if name == "_" || name == "." {
			continue
		}
		m[name] = p
	}
	return m
}

func isMajor(s string) bool {
	if len(s) < 2 || s[0] != 'v' {
		return false
	}
	_, err := strconv.Atoi(s[1:])
	return err == nil
}

func declText(ts typeSrc, p *pkgInfo, prefix string) string {
	d := &ast.GenDecl{Tok: token.TYPE, Specs: []ast.Spec{ts.Spec}, Lparen: token.NoPos}
	if len(ts.Decl.Specs) == 1 {
		d.Doc = ts.Decl.Doc
		d.TokPos = ts.Decl.TokPos
	}
	label := fmt.Sprintf("// package %s, %s\n", p.Name, relOrDot(p.Rel))
	return label + printNode(d, ts.File)
}

var gorootCache string

// goroot asks the go tool, because runtime.GOROOT() is empty in a -trimpath build.
func goroot() string {
	if gorootCache == "" {
		out, err := exec.Command("go", "env", "GOROOT").Output()
		if err != nil {
			die("go env GOROOT: %v", err)
		}
		gorootCache = strings.TrimSpace(string(out))
	}
	return gorootCache
}

// stdDecl finds a standard library type declaration in GOROOT/src.
func stdDecl(r typeRef) (string, bool) {
	if strings.Contains(strings.SplitN(r.importPath, "/", 2)[0], ".") {
		return "", false
	}
	dir := filepath.Join(goroot(), "src", filepath.FromSlash(r.importPath))
	ents, err := os.ReadDir(dir)
	if err != nil {
		return "", false
	}
	var names []string
	for _, e := range ents {
		n := e.Name()
		if strings.HasSuffix(n, ".go") && !strings.HasSuffix(n, "_test.go") {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	for _, n := range names {
		f, err := parser.ParseFile(fset, filepath.Join(dir, n), nil, parser.ParseComments)
		if err != nil {
			continue
		}
		for _, d := range f.Decls {
			gd, ok := d.(*ast.GenDecl)
			if !ok || gd.Tok != token.TYPE {
				continue
			}
			for _, s := range gd.Specs {
				ts := s.(*ast.TypeSpec)
				if ts.Name.Name != r.name || !ts.Name.IsExported() {
					continue
				}
				nd := &ast.GenDecl{Tok: token.TYPE, Specs: []ast.Spec{ts}}
				if len(gd.Specs) == 1 {
					nd.Doc = gd.Doc
					nd.TokPos = gd.TokPos
				}
				pf := &parsed{File: f}
				return fmt.Sprintf("// standard library %q\n%s", r.importPath, printNode(nd, pf)), true
			}
		}
	}
	return "", false
}

// ---- callers --------------------------------------------------------------

type caller struct {
	rel    string
	line   int
	inFunc string
	text   string
	same   bool
}

func callersSection(f fn, m *module, pk map[string]*pkgInfo, target *pkgInfo, fd *ast.FuncDecl) string {
	isMethod := fd.Recv != nil
	name := fd.Name.Name
	var all []caller
	var dirs []string
	for d := range pk {
		dirs = append(dirs, d)
	}
	sort.Strings(dirs)
	for _, d := range dirs {
		for _, tf := range pk[d].TestFns {
			imports := importMap(tf.File)
			sameDir := d == target.Dir
			var stack []ast.Node
			ast.Inspect(tf.File, func(n ast.Node) bool {
				if n == nil {
					stack = stack[:len(stack)-1]
					return true
				}
				stack = append(stack, n)
				ce, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				if !matches(ce, isMethod, name, target, tf, imports, sameDir) {
					return true
				}
				var stmt ast.Node
				enc := "(file level)"
				for i := len(stack) - 1; i >= 0; i-- {
					if _, isStmt := stack[i].(ast.Stmt); isStmt && stmt == nil {
						if _, blk := stack[i].(*ast.BlockStmt); !blk {
							stmt = stack[i]
						}
					}
					if fdc, ok := stack[i].(*ast.FuncDecl); ok {
						enc = fdc.Name.Name
						break
					}
				}
				if stmt == nil {
					stmt = ce
				}
				txt := printNode(stmt, tf)
				lines := strings.Split(txt, "\n")
				if len(lines) > maxStmtLines {
					lines = append(lines[:maxStmtLines], fmt.Sprintf("\t// ... %d more lines cut", len(strings.Split(txt, "\n"))-maxStmtLines))
				}
				all = append(all, caller{rel: tf.Rel, line: fset.Position(ce.Pos()).Line, inFunc: enc, text: strings.Join(lines, "\n"), same: sameDir})
				return true
			})
		}
	}
	sort.SliceStable(all, func(i, j int) bool {
		if all[i].same != all[j].same {
			return all[i].same
		}
		if all[i].rel != all[j].rel {
			return all[i].rel < all[j].rel
		}
		return all[i].line < all[j].line
	})
	var b strings.Builder
	if isMethod {
		b.WriteString("Matching is by method name only (no type information): a hit can be a call of another type's method of the same name.\n")
	} else {
		b.WriteString("Matching is by package-qualified or unqualified name resolved through the file's imports.\n")
	}
	fmt.Fprintf(&b, "Found %d call(s) in _test.go files of this module; first %d shown (same directory first, then by path and line).\n\n", len(all), min(len(all), maxCallers))
	if len(all) == 0 {
		b.WriteString("(no calls)\n\n")
		return b.String()
	}
	for i, c := range all {
		if i >= maxCallers {
			break
		}
		fmt.Fprintf(&b, "--- %s:%d in %s\n%s\n\n", c.rel, c.line, c.inFunc, c.text)
	}
	return b.String()
}

func matches(ce *ast.CallExpr, isMethod bool, name string, target *pkgInfo, tf *parsed, imports map[string]string, sameDir bool) bool {
	switch fun := ce.Fun.(type) {
	case *ast.SelectorExpr:
		if fun.Sel.Name != name {
			return false
		}
		if isMethod {
			return true
		}
		id, ok := fun.X.(*ast.Ident)
		return ok && imports[id.Name] == target.Import
	case *ast.Ident:
		return !isMethod && sameDir && fun.Name == name && tf.File.Name.Name == target.Name
	case *ast.IndexExpr:
		return matches(&ast.CallExpr{Fun: fun.X}, isMethod, name, target, tf, imports, sameDir)
	}
	return false
}
