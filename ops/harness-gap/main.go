// harness-gap counts the exported functions that `crbx-fz discover` cannot
// cover and says why, with a closed list of reason codes.
//
// The engine's verdict (fuzzable / not_fuzzable / excluded) is taken as given
// from `crbx-fz discover --inventory`. The reason code is derived here from the
// declared signature (go/types), because the engine's own reason names only the
// first parameter that stopped it. Nothing is fuzzed and no code of the library
// is run; the engine is not changed and calls no model.
//
//	harness-gap -out DIR NAME=MODULE_DIR=INVENTORY.json ...
//
// writes DIR/functions.tsv (names only) and prints a markdown summary.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"go/ast"
	"go/types"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"golang.org/x/tools/go/packages"
)

type invEntry struct {
	ID     string `json:"id"`
	Pkg    string `json:"pkg"`
	Kind   string `json:"kind"`
	File   string `json:"file"`
	Line   int    `json:"line"`
	Status string `json:"status"`
	Reason string `json:"reason"`
}

type inventory struct {
	Module  string     `json:"module"`
	Symbols []invEntry `json:"symbols"`
}

// Closed list of reason codes, in priority order: the first code that applies
// is the primary one; every code that applies is kept in the flags column.
const (
	cCgo     = "cgo"
	cGeneric = "generic-type-param"
	cFunc    = "func-valued-param"
	cCtxTime = "context-or-time"
	cIface   = "interface-param"
	cIO      = "io-reader-writer-state"
	cOpaque  = "unexported-or-opaque-struct"
	cSetup   = "needs-constructor-or-setup"
	cOther   = "other"
)

var order = []string{cCgo, cGeneric, cFunc, cCtxTime, cIface, cIO, cOpaque, cSetup, cOther}

type row struct {
	lib, id, kind, status, scope, primary, flags, sub string
	fd                                                *ast.FuncDecl // set for not_fuzzable rows; used by -templates
	pkg                                               *packages.Package
}

// loaded keeps the type-checked packages of each library for -templates.
var loaded = map[string][]*packages.Package{}

func main() {
	out := flag.String("out", "", "directory for functions.tsv")
	tpl := flag.Bool("templates", false, "also decide, for the non-trivial uncovered functions, which template of the catalog applies (templates.tsv, templates-summary.md)")
	hand := flag.String("hand", "", "with -templates: TSV of hand verdicts to compare with (id, T|R)")
	flag.Parse()
	if *out == "" || flag.NArg() == 0 {
		fmt.Fprintln(os.Stderr, "usage: harness-gap -out DIR NAME=MODULE_DIR=INVENTORY.json ...")
		os.Exit(2)
	}
	var rows []row
	var libs []string
	for _, a := range flag.Args() {
		p := strings.SplitN(a, "=", 3)
		if len(p) != 3 {
			fmt.Fprintf(os.Stderr, "harness-gap: bad argument %q (want NAME=MODULE_DIR=INVENTORY.json)\n", a)
			os.Exit(2)
		}
		fmt.Fprintf(os.Stderr, "harness-gap: %s: loading %s\n", p[0], p[1])
		r, err := analyse(p[0], p[1], p[2])
		if err != nil {
			fmt.Fprintf(os.Stderr, "harness-gap: %s: %v\n", p[0], err)
			os.Exit(1)
		}
		libs = append(libs, p[0])
		rows = append(rows, r...)
	}
	if err := os.MkdirAll(*out, 0o755); err != nil {
		fmt.Fprintln(os.Stderr, "harness-gap:", err)
		os.Exit(1)
	}
	f, err := os.Create(filepath.Join(*out, "functions.tsv"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "harness-gap:", err)
		os.Exit(1)
	}
	fmt.Fprintln(f, "lib\tid\tkind\tstatus\tscope\tprimary_code\tall_codes\tdetail")
	for _, r := range rows {
		fmt.Fprintf(f, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", r.lib, r.id, r.kind, r.status, r.scope, r.primary, r.flags, r.sub)
	}
	if err := f.Close(); err != nil {
		fmt.Fprintln(os.Stderr, "harness-gap:", err)
		os.Exit(1)
	}
	fmt.Fprintf(os.Stderr, "harness-gap: wrote %d rows to %s\n", len(rows), f.Name())
	summary(libs, rows)
	if *tpl {
		if err := runTemplates(*out, libs, rows, *hand); err != nil {
			fmt.Fprintln(os.Stderr, "harness-gap: templates:", err)
			os.Exit(1)
		}
	}
}

func analyse(lib, dir, invPath string) ([]row, error) {
	b, err := os.ReadFile(invPath)
	if err != nil {
		return nil, err
	}
	var inv inventory
	if err := json.Unmarshal(b, &inv); err != nil {
		return nil, err
	}
	cfg := &packages.Config{
		Mode: packages.NeedName | packages.NeedFiles | packages.NeedCompiledGoFiles | packages.NeedImports |
			packages.NeedDeps | packages.NeedTypes | packages.NeedSyntax | packages.NeedTypesInfo,
		Dir: dir, Env: append(os.Environ(), "GOPROXY=off", "GOFLAGS=-mod=mod"), Tests: false,
	}
	pkgs, err := packages.Load(cfg, "./...")
	if err != nil {
		return nil, err
	}
	loaded[lib] = pkgs
	type key struct {
		file string
		line int
	}
	decls := map[key]*ast.FuncDecl{}
	pkgOf := map[key]*packages.Package{}
	for _, pkg := range pkgs {
		for _, f := range pkg.Syntax {
			for _, d := range f.Decls {
				if fd, ok := d.(*ast.FuncDecl); ok {
					p := pkg.Fset.Position(fd.Pos())
					decls[key{p.Filename, p.Line}] = fd
					pkgOf[key{p.Filename, p.Line}] = pkg
				}
			}
		}
	}
	var rows []row
	for _, e := range inv.Symbols {
		r := row{lib: lib, id: e.ID, kind: e.Kind, status: e.Status, scope: scopeOf(e.Pkg)}
		if e.Status == "not_fuzzable" {
			k := key{e.File, e.Line}
			fd, pkg := decls[k], pkgOf[k]
			if fd == nil {
				return nil, fmt.Errorf("%s: declaration not found at %s:%d", e.ID, e.File, e.Line)
			}
			r.primary, r.flags, r.sub = classify(fd, pkg, e.Reason)
			r.fd, r.pkg = fd, pkg
		}
		rows = append(rows, r)
	}
	return rows, nil
}

func classify(fd *ast.FuncDecl, pkg *packages.Package, reason string) (primary, flags, sub string) {
	set := map[string]bool{}
	obj, _ := pkg.TypesInfo.Defs[fd.Name].(*types.Func)
	sig := obj.Type().(*types.Signature)

	for _, f := range pkg.CompiledGoFiles {
		if strings.HasSuffix(f, ".cgo1.go") || strings.HasPrefix(filepath.Base(f), "_cgo_") {
			set[cCgo] = true
		}
	}
	if sig.TypeParams().Len() > 0 {
		set[cGeneric] = true
	}
	if sig.Recv() != nil {
		rt := sig.Recv().Type()
		if p, ok := rt.(*types.Pointer); ok {
			rt = p.Elem()
		}
		if n, ok := types.Unalias(rt).(*types.Named); ok && n.TypeParams().Len() > 0 {
			set[cGeneric] = true
		}
	}
	for i := 0; i < sig.Params().Len(); i++ {
		typeCodes(sig.Params().At(i).Type(), pkg.Types, 0, set)
	}
	if strings.Contains(reason, "needs a constructor") || strings.Contains(reason, "receiver type") {
		set[cSetup] = true
	}
	if len(set) == 0 {
		switch {
		case strings.Contains(reason, "safety"):
			sub = "safety-skip"
		case strings.HasPrefix(fd.Name.Name, "Must"):
			sub = "must-wrapper"
		case sig.Recv() != nil && sig.Params().Len() == 0 && allBasicNoError(sig.Results()) && mutatesReceiver(fd):
			set[cSetup] = true // a step of a state machine (NextExpression, Next), not a getter
		case sig.Recv() != nil && sig.Params().Len() == 0 && allBasicNoError(sig.Results()):
			sub = "accessor-no-input"
		case sig.Recv() != nil && strings.Contains(reason, "receiver's state"):
			set[cSetup] = true
		case sig.Recv() == nil && strings.Contains(reason, "no parameter that carries input"):
			sub = "scalar-only-or-no-input"
		case strings.Contains(reason, "no parameter that carries input"):
			sub = "scalar-only-method"
		case strings.Contains(reason, "from another package"):
			sub = "foreign-named-scalar"
		case strings.Contains(reason, "slice of non-byte"):
			sub = "slice-of-non-byte"
		case strings.Contains(reason, "unsupported type"):
			sub = "unsupported-type"
		default:
			sub = "unclassified"
		}
		if len(set) == 0 {
			set[cOther] = true
		}
	}
	var fl []string
	for _, c := range order {
		if set[c] {
			fl = append(fl, c)
		}
	}
	return fl[0], strings.Join(fl, ","), sub
}

// scopeOf: internal/ packages and test-support packages are not public API of
// the library; they stay in the table because the engine counts them.
func scopeOf(pkgPath string) string {
	if strings.Contains(pkgPath, "/internal/") || strings.HasSuffix(pkgPath, "/internal") {
		return "internal"
	}
	switch pkgPath[strings.LastIndex(pkgPath, "/")+1:] {
	case "assert", "require", "test", "testsuite", "testutil", "mock":
		return "test-support"
	}
	return "public"
}

// mutatesReceiver is a syntactic test: the body assigns to, or increments, a
// field reached through the receiver name.
func mutatesReceiver(fd *ast.FuncDecl) bool {
	if fd.Recv == nil || len(fd.Recv.List) == 0 || len(fd.Recv.List[0].Names) == 0 {
		return false
	}
	recv := fd.Recv.List[0].Names[0].Name
	rooted := func(e ast.Expr) bool {
		for {
			switch x := e.(type) {
			case *ast.SelectorExpr:
				e = x.X
			case *ast.IndexExpr:
				e = x.X
			case *ast.StarExpr:
				e = x.X
			case *ast.ParenExpr:
				e = x.X
			case *ast.Ident:
				return x.Name == recv
			default:
				return false
			}
		}
	}
	found := false
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.AssignStmt:
			for _, l := range x.Lhs {
				if _, sel := l.(*ast.SelectorExpr); sel && rooted(l) {
					found = true
				}
			}
		case *ast.IncDecStmt:
			if rooted(x.X) {
				found = true
			}
		}
		return !found
	})
	return found
}

func allBasicNoError(t *types.Tuple) bool {
	for i := 0; i < t.Len(); i++ {
		if _, ok := t.At(i).Type().Underlying().(*types.Basic); !ok {
			return false
		}
	}
	return true
}

// typeCodes adds every reason code that a parameter type contributes.
func typeCodes(t types.Type, self *types.Package, depth int, set map[string]bool) {
	if depth > 3 {
		return
	}
	t = types.Unalias(t)
	switch tt := t.(type) {
	case *types.Pointer:
		typeCodes(tt.Elem(), self, depth+1, set)
	case *types.Slice:
		typeCodes(tt.Elem(), self, depth+1, set)
	case *types.Array:
		typeCodes(tt.Elem(), self, depth+1, set)
	case *types.Map:
		typeCodes(tt.Key(), self, depth+1, set)
		typeCodes(tt.Elem(), self, depth+1, set)
	case *types.Signature:
		set[cFunc] = true
	case *types.TypeParam:
		set[cGeneric] = true
	case *types.Chan:
		set[cOpaque] = true
	case *types.Interface:
		ifaceCode(tt, false, set)
	case *types.Named:
		o := tt.Obj()
		path := ""
		if o.Pkg() != nil {
			path = o.Pkg().Path()
		}
		full := path + "." + o.Name()
		switch full {
		case "context.Context", "time.Time", "time.Duration", "time.Location", "time.Month", "time.Weekday":
			set[cCtxTime] = true
			return
		case "bufio.Reader", "bufio.Writer", "bufio.ReadWriter", "bufio.Scanner", "os.File", "bytes.Buffer", "strings.Builder", "strings.Reader", "bytes.Reader":
			set[cIO] = true
			return
		}
		if tt.TypeArgs().Len() > 0 || tt.TypeParams().Len() > 0 {
			set[cGeneric] = true
			return
		}
		switch u := tt.Underlying().(type) {
		case *types.Interface:
			ifaceCode(u, path != "" && path != self.Path() && u.NumMethods() == 0, set)
		case *types.Signature:
			set[cFunc] = true
		case *types.Struct:
			if path != self.Path() {
				set[cOpaque] = true // a struct of another package: built only by its own code or by hand
				return
			}
			for i := 0; i < u.NumFields(); i++ {
				f := u.Field(i)
				if !f.Exported() {
					set[cOpaque] = true
					continue
				}
				typeCodes(f.Type(), self, depth+1, set)
			}
		case *types.Slice, *types.Array, *types.Map:
			typeCodes(u, self, depth+1, set)
		}
	}
}

// ifaceCode: io.Reader/Writer-like interfaces are a state problem, other
// other interfaces, including a plain any, are an interface problem (the
// harness must pick a dynamic type), a named empty interface of another package
// (crypto.PrivateKey) is opaque.
func ifaceCode(it *types.Interface, namedEmptyForeign bool, set map[string]bool) {
	if it.NumMethods() == 0 {
		if namedEmptyForeign {
			set[cOpaque] = true
		} else {
			// a plain any/interface{} parameter: the engine cannot choose a dynamic
			// type for it (Marshal(v any), SignedString(key any)); the function is
			// uncovered anyway, so the harness must build a value
			set[cIface] = true
		}
		return
	}
	for i := 0; i < it.NumMethods(); i++ {
		switch it.Method(i).Name() {
		case "Read", "Write", "ReadByte", "WriteByte", "ReadRune", "WriteString", "ReadAt", "WriteAt", "Seek":
			set[cIO] = true
			return
		}
	}
	set[cIface] = true
}

func summary(libs []string, rows []row) {
	type agg struct {
		exported, excluded, covered, uncovered int
		primary, any, sub                      map[string]int
	}
	by := map[string]*agg{}
	for _, l := range libs {
		by[l] = &agg{primary: map[string]int{}, any: map[string]int{}, sub: map[string]int{}}
	}
	for _, r := range rows {
		a := by[r.lib]
		a.exported++
		switch r.status {
		case "excluded":
			a.excluded++
		case "fuzzable":
			a.covered++
		case "not_fuzzable":
			a.uncovered++
			a.primary[r.primary]++
			for _, c := range strings.Split(r.flags, ",") {
				a.any[c]++
			}
			if r.sub != "" {
				a.sub[r.sub]++
			}
		}
	}
	fmt.Println("## Counts")
	fmt.Println()
	fmt.Println("| library | exported | excluded (unexported receiver type) | in scope | covered by discover | not covered | covered of in scope |")
	fmt.Println("|---|---|---|---|---|---|---|")
	var te, tx, tc, tu int
	for _, l := range libs {
		a := by[l]
		in := a.exported - a.excluded
		fmt.Printf("| %s | %d | %d | %d | %d | %d | %.0f%% |\n", l, a.exported, a.excluded, in, a.covered, a.uncovered, pct(a.covered, in))
		te, tx, tc, tu = te+a.exported, tx+a.excluded, tc+a.covered, tu+a.uncovered
	}
	fmt.Printf("| **all** | %d | %d | %d | %d | %d | %.0f%% |\n\n", te, tx, te-tx, tc, tu, pct(tc, te-tx))

	fmt.Println("## Counts, public packages only (internal/ and test-support packages left out)")
	fmt.Println()
	fmt.Println("| library | exported | excluded (unexported receiver type) | in scope | covered by discover | not covered | covered of in scope |")
	fmt.Println("|---|---|---|---|---|---|---|")
	var pe, px, pc, pu int
	for _, l := range libs {
		var e, x, c, u int
		for _, r := range rows {
			if r.lib != l || r.scope != "public" {
				continue
			}
			e++
			switch r.status {
			case "excluded":
				x++
			case "fuzzable":
				c++
			case "not_fuzzable":
				u++
			}
		}
		fmt.Printf("| %s | %d | %d | %d | %d | %d | %.0f%% |\n", l, e, x, e-x, c, u, pct(c, e-x))
		pe, px, pc, pu = pe+e, px+x, pc+c, pu+u
	}
	fmt.Printf("| **all** | %d | %d | %d | %d | %d | %.0f%% |\n\n", pe, px, pe-px, pc, pu, pct(pc, pe-px))

	hdr := "| library |"
	sep := "|---|"
	for _, c := range order {
		hdr += " " + c + " |"
		sep += "---|"
	}
	fmt.Println("## Primary reason (one code per function, first that applies in the order of the columns)")
	fmt.Println()
	fmt.Println(hdr + " total |")
	fmt.Println(sep + "---|")
	tot := map[string]int{}
	for _, l := range libs {
		line := "| " + l + " |"
		n := 0
		for _, c := range order {
			line += fmt.Sprintf(" %d |", by[l].primary[c])
			tot[c] += by[l].primary[c]
			n += by[l].primary[c]
		}
		fmt.Println(line + fmt.Sprintf(" %d |", n))
	}
	line := "| **all** |"
	n := 0
	for _, c := range order {
		line += fmt.Sprintf(" %d |", tot[c])
		n += tot[c]
	}
	fmt.Println(line + fmt.Sprintf(" %d |", n))

	fmt.Println()
	fmt.Println("## Any reason (a function can have several; columns do not add up to the total)")
	fmt.Println()
	fmt.Println(hdr)
	fmt.Println(sep)
	tot = map[string]int{}
	for _, l := range libs {
		line := "| " + l + " |"
		for _, c := range order {
			line += fmt.Sprintf(" %d |", by[l].any[c])
			tot[c] += by[l].any[c]
		}
		fmt.Println(line)
	}
	line = "| **all** |"
	for _, c := range order {
		line += fmt.Sprintf(" %d |", tot[c])
	}
	fmt.Println(line)

	fmt.Println()
	fmt.Println("## What `other` consists of")
	fmt.Println()
	var subs []string
	seen := map[string]bool{}
	for _, l := range libs {
		for s := range by[l].sub {
			if !seen[s] {
				seen[s] = true
				subs = append(subs, s)
			}
		}
	}
	sort.Strings(subs)
	fmt.Println("| library | " + strings.Join(subs, " | ") + " |")
	fmt.Println("|---|" + strings.Repeat("---|", len(subs)))
	for _, l := range libs {
		line := "| " + l + " |"
		for _, s := range subs {
			line += fmt.Sprintf(" %d |", by[l].sub[s])
		}
		fmt.Println(line)
	}
}

func pct(a, b int) float64 {
	if b == 0 {
		return 0
	}
	return 100 * float64(a) / float64(b)
}
