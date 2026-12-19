package health

import (
	"fmt"
	"go/ast"
	"go/build"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
	"strings"
)

// Logic operators. The first three are the set health always had and the default; the
// others are opt-in (Options.Operators, --operators). Off, the list of copies and the
// report are byte for byte what they were before the option existed.
const (
	OpCondNegate  = "cond-negate"  // if c -> if !(c)
	OpCmpFlip     = "cmp-flip"     // == <-> != (not on a whole if condition: that is cond-negate)
	OpCmpBoundary = "cmp-boundary" // < <-> <=, > <-> >=
	OpReturnZero  = "return-zero"  // a non-error result -> the zero value of its declared type
	OpReturnError = "return-error" // an error result -> a non-nil sentinel error
	OpStmtDelete  = "stmt-delete"  // a call statement (result unused) -> {}
	OpArith       = "arith"        // + <-> -, += <-> -=, ++ <-> -- on non-constant integers
)

// DefaultOperators is the set a run without --operators uses.
var DefaultOperators = []string{OpCondNegate, OpCmpFlip, OpCmpBoundary}

// AllOperators lists every logic operator; its order is the operator order of a selection.
var AllOperators = []string{OpCondNegate, OpCmpFlip, OpCmpBoundary, OpReturnZero, OpReturnError, OpStmtDelete, OpArith}

// ParseOperators reads a comma-separated list of operator names; "default" stands for
// DefaultOperators and "all" for AllOperators. The result is in the order of AllOperators,
// each name once. An unknown name or an empty list is an error.
func ParseOperators(s string) ([]string, error) {
	want := map[string]bool{}
	for _, n := range strings.Split(s, ",") {
		n = strings.TrimSpace(n)
		switch n {
		case "default":
			for _, o := range DefaultOperators {
				want[o] = true
			}
		case "all":
			for _, o := range AllOperators {
				want[o] = true
			}
		default:
			if opRank(n) < 0 {
				return nil, fmt.Errorf("unknown operator %q (known: %s, default, all)", n, strings.Join(AllOperators, ", "))
			}
			want[n] = true
		}
	}
	var out []string
	for _, o := range AllOperators {
		if want[o] {
			out = append(out, o)
		}
	}
	return out, nil
}

func opRank(op string) int {
	for i, o := range AllOperators {
		if o == op {
			return i
		}
	}
	return -1
}

type opSet map[string]bool

func setOf(ops []string) opSet {
	s := opSet{}
	for _, o := range ops {
		s[o] = true
	}
	return s
}

var defaultSet = setOf(DefaultOperators)

// sentinel is the error a return-error copy returns. The import is added on the line of
// the package clause under an alias no file uses, so no line number moves.
const (
	aliasErrors  = "crbxMutErrors"
	sentinelText = aliasErrors + `.New("crbx-fz health: mutant error")`
)

// optInMutants lists the copies of decl made by the opt-in operators in ops. path is the
// file decl is in (src is its content), used to type the operands of arith.
func optInMutants(fset *token.FileSet, src []byte, path string, decl *ast.FuncDecl, ops opSet) []Mutant {
	off := func(p token.Pos) int { return fset.Position(p).Offset }
	text := func(n ast.Node) string { return string(src[off(n.Pos()):off(n.End())]) }
	mk := func(op string, at token.Pos, was, now string, edits ...edit) Mutant {
		p := fset.Position(at)
		return Mutant{Operator: op, Line: p.Line, col: p.Column, Was: shorten(was), Now: shorten(now), Source: applyEdits(src, edits)}
	}
	var ms []Mutant
	if ops[OpReturnZero] || ops[OpReturnError] {
		ms = append(ms, returnMutants(src, decl, ops, text, off, mk)...)
	}
	if ops[OpStmtDelete] {
		ast.Inspect(decl.Body, func(n ast.Node) bool {
			es, ok := n.(*ast.ExprStmt)
			if !ok {
				return true
			}
			if c, ok := es.X.(*ast.CallExpr); ok && !keepCall(c) {
				ms = append(ms, mk(OpStmtDelete, es.Pos(), text(c), "(deleted)", edit{off(es.Pos()), off(es.End()) - off(es.Pos()), "{}"}))
			}
			return true
		})
	}
	if ops[OpArith] {
		ints := integerPlaces(path, src)
		post := map[ast.Stmt]bool{} // a loop's post statement: changed, the loop runs away
		ast.Inspect(decl.Body, func(n ast.Node) bool {
			if f, ok := n.(*ast.ForStmt); ok && f.Post != nil {
				post[f.Post] = true
			}
			return true
		})
		swap := map[token.Token]token.Token{token.ADD: token.SUB, token.SUB: token.ADD, token.ADD_ASSIGN: token.SUB_ASSIGN,
			token.SUB_ASSIGN: token.ADD_ASSIGN, token.INC: token.DEC, token.DEC: token.INC}
		flipOp := func(tok token.Token, at token.Pos) {
			to := swap[tok]
			ms = append(ms, mk(OpArith, at, tok.String(), to.String(), edit{off(at), len(tok.String()), to.String()}))
		}
		ast.Inspect(decl.Body, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.BinaryExpr:
				if (x.Op == token.ADD || x.Op == token.SUB) && ints[off(x.OpPos)] && !isZeroLit(x.X) && !isZeroLit(x.Y) {
					flipOp(x.Op, x.OpPos)
				}
			case *ast.AssignStmt:
				if (x.Tok == token.ADD_ASSIGN || x.Tok == token.SUB_ASSIGN) && ints[off(x.TokPos)] && !post[x] && !isZeroLit(x.Rhs[0]) {
					flipOp(x.Tok, x.TokPos)
				}
			case *ast.IncDecStmt:
				if ints[off(x.TokPos)] && !post[x] {
					flipOp(x.Tok, x.TokPos)
				}
			}
			return true
		})
	}
	return ms
}

// returnMutants changes the results of every return statement of decl, those of a
// function literal inside it typed by the literal's own results.
func returnMutants(src []byte, decl *ast.FuncDecl, ops opSet, text func(ast.Node) string, off func(token.Pos) int,
	mk func(string, token.Pos, string, string, ...edit) Mutant) []Mutant {
	type ret struct {
		r   *ast.ReturnStmt
		res []ast.Expr // the declared result types, one per result
	}
	var rets []ret
	var walk func(body *ast.BlockStmt, res *ast.FieldList)
	walk = func(body *ast.BlockStmt, res *ast.FieldList) {
		var rtypes []ast.Expr
		if res != nil {
			for _, f := range res.List {
				k := len(f.Names)
				if k == 0 {
					k = 1
				}
				for ; k > 0; k-- {
					rtypes = append(rtypes, f.Type)
				}
			}
		}
		ast.Inspect(body, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.FuncLit:
				walk(x.Body, x.Type.Results)
				return false
			case *ast.ReturnStmt:
				rets = append(rets, ret{x, rtypes})
			}
			return true
		})
	}
	walk(decl.Body, decl.Type.Results)
	// `if err != nil { return ..., err }`: the sentinel is non-nil like err, and only an
	// oracle that compares the error itself could tell them apart. Skipped.
	guarded := map[ast.Expr]bool{}
	ast.Inspect(decl.Body, func(n ast.Node) bool {
		is, ok := n.(*ast.IfStmt)
		if !ok {
			return true
		}
		c, ok := is.Cond.(*ast.BinaryExpr)
		if !ok || c.Op != token.NEQ || !isIdent(c.Y, "nil") {
			return true
		}
		v, ok := c.X.(*ast.Ident)
		if !ok {
			return true
		}
		for _, s := range is.Body.List {
			if r, ok := s.(*ast.ReturnStmt); ok {
				for _, e := range r.Results {
					if isIdent(e, v.Name) {
						guarded[e] = true
					}
				}
			}
		}
		return true
	})
	var ms []Mutant
	for _, rt := range rets {
		if len(rt.r.Results) != len(rt.res) { // bare return, or return f() of a multi-value call
			continue
		}
		for i, e := range rt.r.Results {
			was := text(e)
			if isIdent(rt.res[i], "error") {
				if !ops[OpReturnError] || guarded[e] {
					continue
				}
				pkgEnd := packageNameEnd(src)
				if pkgEnd < 0 {
					continue
				}
				ms = append(ms, mk(OpReturnError, e.Pos(), was, "errors.New(\"crbx-fz health: mutant error\")",
					edit{off(e.Pos()), len(was), sentinelText}, edit{pkgEnd, 0, "; import " + aliasErrors + ` "errors"`}))
				continue
			}
			if !ops[OpReturnZero] {
				continue
			}
			z := zeroText(rt.res[i], text)
			if alreadyZero(e, was, z) {
				continue
			}
			ms = append(ms, mk(OpReturnZero, e.Pos(), was, z, edit{off(e.Pos()), len(was), z}))
		}
	}
	return ms
}

// zeroText is Go source for the zero value of the type t, valid where t is written.
func zeroText(t ast.Expr, text func(ast.Node) string) string {
	switch x := t.(type) {
	case *ast.Ident:
		switch x.Name {
		case "bool":
			return "false"
		case "string":
			return `""`
		case "int", "int8", "int16", "int32", "int64", "uint", "uint8", "uint16", "uint32", "uint64", "uintptr",
			"byte", "rune", "float32", "float64", "complex64", "complex128":
			return "0"
		case "any":
			return "nil"
		}
	case *ast.StarExpr, *ast.MapType, *ast.ChanType, *ast.FuncType, *ast.InterfaceType:
		return "nil"
	case *ast.ArrayType:
		if x.Len == nil {
			return "nil"
		}
	}
	return "*new(" + text(t) + ")" // a named, struct, array or type-parameter type
}

// alreadyZero: the returned expression is the zero value already (the copy would be the
// original), or an empty composite literal of a type that has no nil.
func alreadyZero(e ast.Expr, was, z string) bool {
	if was == z || isIdent(e, "nil") && z == "nil" || strings.HasPrefix(was, "*new(") {
		return true
	}
	cl, ok := e.(*ast.CompositeLit)
	return ok && len(cl.Elts) == 0 && strings.HasPrefix(z, "*new(")
}

// keepCall: a call that stmt-delete never removes, because removing it is equivalent for
// any value oracle (logging, printing) or makes the copy hang or fail to compile rather
// than compute something else (panic, locks and wait groups).
func keepCall(c *ast.CallExpr) bool {
	switch f := c.Fun.(type) {
	case *ast.Ident:
		return f.Name == "panic" || f.Name == "print" || f.Name == "println"
	case *ast.SelectorExpr:
		if pkg, ok := f.X.(*ast.Ident); ok {
			switch pkg.Name {
			case "log", "slog", "klog", "glog":
				return true
			case "fmt":
				return strings.HasPrefix(f.Sel.Name, "Print")
			}
		}
		switch f.Sel.Name {
		case "Debug", "Debugf", "Debugw", "Info", "Infof", "Infow", "Warn", "Warnf", "Warnw", "Warning", "Warningf",
			"Trace", "Tracef", "Print", "Printf", "Println", "Log", "Logf", "Logw",
			"Lock", "Unlock", "RLock", "RUnlock", "Done", "Wait":
			return true
		}
	}
	return false
}

func isIdent(e ast.Expr, name string) bool {
	id, ok := e.(*ast.Ident)
	return ok && id.Name == name
}

func isZeroLit(e ast.Expr) bool {
	b, ok := e.(*ast.BasicLit)
	return ok && b.Kind == token.INT && b.Value == "0"
}

// packageNameEnd is the byte offset just after the package name of src, -1 if none.
func packageNameEnd(src []byte) int {
	fs := token.NewFileSet()
	f, err := parser.ParseFile(fs, "", src, parser.PackageClauseOnly)
	if err != nil || f.Name == nil {
		return -1
	}
	return fs.Position(f.Name.End()).Offset
}

// integerPlaces type-checks the package of path (with src for path itself, the other
// files from disk, without its imports, under the host's build constraints) and returns
// the byte offsets in src of the + and - operators, op-assignments and ++/-- whose operand
// is a non-constant integer. A place the checker could not type is left out: arith only
// changes what it knows to be integer arithmetic (not string concatenation, not a float).
func integerPlaces(path string, src []byte) map[int]bool {
	out := map[int]bool{}
	dir, base := filepath.Dir(path), filepath.Base(path)
	ents, err := os.ReadDir(dir)
	if err != nil {
		return out
	}
	fset := token.NewFileSet()
	var files []*ast.File
	var self *ast.File
	for _, e := range ents {
		n := e.Name()
		if e.IsDir() || !strings.HasSuffix(n, ".go") || strings.HasSuffix(n, "_test.go") {
			continue
		}
		var b []byte
		if n == base {
			b = src
		} else if ok, err := build.Default.MatchFile(dir, n); err != nil || !ok {
			continue
		} else if b, err = os.ReadFile(filepath.Join(dir, n)); err != nil {
			continue
		}
		f, err := parser.ParseFile(fset, filepath.Join(dir, n), b, parser.SkipObjectResolution)
		if err != nil {
			continue
		}
		files = append(files, f)
		if n == base {
			self = f
		}
	}
	if self == nil {
		return out
	}
	info := &types.Info{Types: map[ast.Expr]types.TypeAndValue{}}
	conf := types.Config{Importer: noImports{}, Error: func(error) {}, FakeImportC: true}
	_, _ = conf.Check("p", fset, files, info) // errors expected (no imports) and ignored
	isInt := func(e ast.Expr) bool {
		tv, ok := info.Types[e]
		if !ok || tv.Type == nil || tv.Value != nil {
			return false
		}
		b, ok := tv.Type.Underlying().(*types.Basic)
		return ok && b.Info()&types.IsInteger != 0
	}
	off := func(p token.Pos) int { return fset.Position(p).Offset }
	ast.Inspect(self, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.BinaryExpr:
			if isInt(x) {
				out[off(x.OpPos)] = true
			}
		case *ast.AssignStmt:
			if len(x.Lhs) == 1 && isInt(x.Lhs[0]) {
				out[off(x.TokPos)] = true
			}
		case *ast.IncDecStmt:
			if isInt(x.X) {
				out[off(x.TokPos)] = true
			}
		}
		return true
	})
	return out
}
