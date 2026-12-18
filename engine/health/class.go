package health

import (
	"bytes"
	"errors"
	"go/ast"
	"go/build"
	"go/constant"
	"go/parser"
	"go/scanner"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Classes of a surviving changed copy. A person reads the reachable-unobserved ones; the
// other three need no read of the harness's oracle.
const (
	// ClassEquivalent: the change cannot alter observable behaviour, by one of the proofs
	// below. It is deliberately narrow (see equivalent): undecidable in general, so a
	// survivor that is not provably equivalent is never put here.
	ClassEquivalent = "equivalent"
	// ClassReachableUnobserved: the seeds execute the changed place and nothing failed:
	// no oracle saw the difference (or there is none to see).
	ClassReachableUnobserved = "reachable-unobserved"
	// ClassNotReached: coverage says no seed executes the changed place.
	ClassNotReached = "not-reached"
	// ClassUnclassified: not provably equivalent and coverage could not say (Reach unknown).
	ClassUnclassified = "unclassified"
)

// What made a copy equivalent (Outcome.EquivalentBy).
const (
	ByTokens      = "same-tokens"      // the token stream is the original's: comments or layout only
	ByDeadBranch  = "dead-branch"      // inside an if branch whose condition is a constant that excludes it
	ByConstant    = "constant-same"    // a comparison of two constants whose value does not change
	ByUnreachable = "unreachable-stmt" // after a return in the same statement list, no goto in the file
)

// labelClasses sets the class of every survivor of rep and counts them. file is the target
// file, used for the copies that are not in a callee. Reach must be set already.
func labelClasses(rep *Report, file string) {
	rep.SurvivedEquivalent, rep.SurvivedReachableUnobserved, rep.SurvivedClassNotReached, rep.SurvivedUnclassified = 0, 0, 0, 0
	cl := newClassifier()
	for i := range rep.Results {
		o := &rep.Results[i]
		if o.Verdict != Survived || o.Family == FamilyCost {
			continue
		}
		f := file
		if o.File != "" {
			f = o.File
		}
		if by, ok := cl.equivalent(f, o.Mutant); ok {
			o.Survivor, o.EquivalentBy = ClassEquivalent, by
			rep.SurvivedEquivalent++
			continue
		}
		switch o.Reach {
		case Reached:
			o.Survivor = ClassReachableUnobserved
			rep.SurvivedReachableUnobserved++
		case NotReached:
			o.Survivor = ClassNotReached
			rep.SurvivedClassNotReached++
		default:
			o.Survivor = ClassUnclassified
			rep.SurvivedUnclassified++
		}
	}
}

// pkgInfo is one package of the unchanged code, type-checked as far as it goes.
type pkgInfo struct {
	fset  *token.FileSet
	files map[string]*ast.File // by absolute path
	info  *types.Info
	gotos bool // some file has a goto
}

type classifier struct{ pkgs map[string]*pkgInfo }

func newClassifier() *classifier { return &classifier{pkgs: map[string]*pkgInfo{}} }

// noImports makes every import fail: the checker then still evaluates what it can (the
// constants of the package) and only that is used.
type noImports struct{}

func (noImports) Import(string) (*types.Package, error) { return nil, errors.New("not loaded") }

// load parses and type-checks the package in dir, the files the host's build would use.
// Type errors are expected (imports are not loaded) and ignored: only an expression the
// checker gave a constant value is ever used, and a constant is a constant whatever else
// in the package failed to check.
func (c *classifier) load(dir string) *pkgInfo {
	if p, ok := c.pkgs[dir]; ok {
		return p
	}
	p := &pkgInfo{fset: token.NewFileSet(), files: map[string]*ast.File{}}
	c.pkgs[dir] = p
	ents, err := os.ReadDir(dir)
	if err != nil {
		return p
	}
	var names []string
	for _, e := range ents {
		n := e.Name()
		if e.IsDir() || !strings.HasSuffix(n, ".go") || strings.HasSuffix(n, "_test.go") {
			continue
		}
		if ok, err := build.Default.MatchFile(dir, n); err == nil && ok {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	var fs []*ast.File
	for _, n := range names {
		path := filepath.Join(dir, n)
		f, err := parser.ParseFile(p.fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			return &pkgInfo{} // a package that does not parse proves nothing
		}
		p.files[path] = f
		fs = append(fs, f)
		ast.Inspect(f, func(n ast.Node) bool {
			if b, ok := n.(*ast.BranchStmt); ok && b.Tok == token.GOTO {
				p.gotos = true
			}
			return true
		})
	}
	p.info = &types.Info{Types: map[ast.Expr]types.TypeAndValue{}}
	conf := types.Config{Importer: noImports{}, Error: func(error) {}, FakeImportC: true}
	conf.Check("p", p.fset, fs, p.info) // errors ignored, see above
	return p
}

// equivalent says whether the change m of file provably leaves behaviour as it was, and
// by which proof. Only these proofs exist; anything else is "not provable", which is
// not the same as "different":
//
//   - same-tokens: the changed source has the token stream of the original (comments and
//     layout aside);
//   - dead-branch: the changed place is inside the body of an `if` whose condition the type
//     checker evaluates to the constant false, or its else of a constant true;
//   - constant-same: the changed place is a comparison of two constants, and the changed
//     operator gives the same value on them;
//   - unreachable-stmt: the changed place follows a `return` in the same statement list
//     (and no file of the package has a goto).
func (c *classifier) equivalent(file string, m Mutant) (string, bool) {
	orig, err := os.ReadFile(file)
	if err != nil {
		return "", false
	}
	if sameTokens(orig, m.Source) {
		return ByTokens, true
	}
	p := c.load(filepath.Dir(file))
	f := p.files[file]
	if f == nil || p.info == nil {
		return "", false
	}
	var stack, anc []ast.Node
	var node ast.Node
	ast.Inspect(f, func(n ast.Node) bool {
		if n == nil {
			stack = stack[:len(stack)-1]
			return false
		}
		if node != nil {
			return false
		}
		switch x := n.(type) {
		case *ast.BinaryExpr:
			if m.Operator != "cond-negate" {
				at := p.fset.Position(x.OpPos)
				if at.Line == m.Line && at.Column == m.col && x.Op.String() == m.Was {
					node = n
				}
			}
		case *ast.IfStmt:
			if m.Operator == "cond-negate" && x.Cond != nil {
				at := p.fset.Position(x.Cond.Pos())
				if at.Line == m.Line && at.Column == m.col {
					node = n
				}
			}
		}
		if node != nil {
			anc = append([]ast.Node(nil), stack...) // the walk goes on and pops the stack
			return false
		}
		stack = append(stack, n)
		return true
	})
	if node == nil {
		return "", false
	}
	if p.deadAt(anc, node) {
		return ByDeadBranch, true
	}
	if p.afterReturn(anc, node) && !p.gotos {
		return ByUnreachable, true
	}
	if x, ok := node.(*ast.BinaryExpr); ok && p.constantSame(x, m) {
		return ByConstant, true
	}
	return "", false
}

// sameTokens compares the token streams of two sources, comments dropped.
func sameTokens(a, b []byte) bool {
	toks := func(src []byte) ([]string, bool) {
		var s scanner.Scanner
		fset := token.NewFileSet()
		ok := true
		s.Init(fset.AddFile("", -1, len(src)), src, func(token.Position, string) { ok = false }, 0)
		var out []string
		for {
			_, tok, lit := s.Scan()
			if tok == token.EOF {
				return out, ok
			}
			out = append(out, tok.String()+"\x00"+lit)
		}
	}
	if bytes.Equal(a, b) {
		return false // nothing changed is not a change we can reason about: refuse
	}
	ta, oka := toks(a)
	tb, okb := toks(b)
	if !oka || !okb || len(ta) != len(tb) {
		return false
	}
	for i := range ta {
		if ta[i] != tb[i] {
			return false
		}
	}
	return true
}

func (p *pkgInfo) constBool(e ast.Expr) (val, ok bool) {
	tv, found := p.info.Types[e]
	if !found || tv.Value == nil || tv.Value.Kind() != constant.Bool {
		return false, false
	}
	return constant.BoolVal(tv.Value), true
}

// deadAt: some ancestor if has a constant condition that excludes the branch holding node.
func (p *pkgInfo) deadAt(stack []ast.Node, node ast.Node) bool {
	for i, a := range stack {
		is, ok := a.(*ast.IfStmt)
		if !ok || is.Cond == nil {
			continue
		}
		child := node
		if i+1 < len(stack) {
			child = stack[i+1]
		}
		v, ok := p.constBool(is.Cond)
		if !ok {
			continue
		}
		if !v && is.Body != nil && child == ast.Node(is.Body) {
			return true
		}
		if v && is.Else != nil && child == ast.Node(is.Else) {
			return true
		}
	}
	return false
}

// afterReturn: some ancestor statement list has a return before the statement holding node.
func (p *pkgInfo) afterReturn(stack []ast.Node, node ast.Node) bool {
	for i, a := range stack {
		var list []ast.Stmt
		switch x := a.(type) {
		case *ast.BlockStmt:
			list = x.List
		case *ast.CaseClause:
			list = x.Body
		case *ast.CommClause:
			list = x.Body
		default:
			continue
		}
		child := node
		if i+1 < len(stack) {
			child = stack[i+1]
		}
		// Only a statement of the list counts: the case expressions of a clause are
		// evaluated before its body, whatever the body returns.
		returned := false
		for _, s := range list {
			if ast.Node(s) == child {
				if returned {
					return true
				}
				break
			}
			if _, ok := s.(*ast.ReturnStmt); ok {
				returned = true
			}
		}
	}
	return false
}

// constantSame: both operands are constants and the changed operator gives the same value.
func (p *pkgInfo) constantSame(x *ast.BinaryExpr, m Mutant) bool {
	to, ok := boundary[x.Op]
	if m.Operator == "cmp-flip" {
		to, ok = flip[x.Op]
	}
	if !ok || to.String() != m.Now {
		return false
	}
	l, lok := p.info.Types[x.X]
	r, rok := p.info.Types[x.Y]
	if !lok || !rok || l.Value == nil || r.Value == nil {
		return false
	}
	switch l.Value.Kind() {
	case constant.Unknown:
		return false
	}
	if r.Value.Kind() == constant.Unknown {
		return false
	}
	return constant.Compare(l.Value, x.Op, r.Value) == constant.Compare(l.Value, to, r.Value)
}
