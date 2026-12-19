// Package health asks whether a harness would notice a bug in the code it
// guards. It changes the target function a little (a comparison shifted by one,
// a condition negated), runs the harness against each changed copy and counts how
// many copies the harness catches. For a changed copy that nothing catches, the
// report says whether the seeds of the harness reach the changed line at all, which
// separates a gap in the harness's inputs from a gap in its oracle.
//
// The mutation is deliberately small and syntactic. It never touches files on disk:
// each copy goes through `go test -overlay`, the same mechanism the planted-defect
// check uses.
package health

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Mutant is one changed copy of the target function, or of a function it calls.
type Mutant struct {
	Operator string `json:"operator"` // cmp-boundary, cmp-flip, cond-negate
	// Family is "cost" for a cost mutant (cost.go) and empty for a logic one, so the
	// JSON of a run without --cost-mutants is unchanged. (Outcome.Class, the way a
	// harness reported a kill, keeps its meaning.)
	Family string `json:"family,omitempty"`
	Line   int    `json:"line"`
	Was    string `json:"was"`
	Now    string `json:"now"`
	// File and Callee are set only for a change in a called function: File is the
	// file that holds it, Callee its name (Recv.Name for a method).
	File   string `json:"file,omitempty"`
	Callee string `json:"callee,omitempty"`
	// CalleeDepth is the call level the function was found at (--callee-depth); set
	// only below the first level, so the JSON of a depth-1 run is unchanged.
	CalleeDepth int    `json:"callee_depth,omitempty"`
	Source      []byte `json:"-"` // the whole file with the change applied
	col         int    // byte column of the change on Line, for the coverage lookup
	level       int    // call level: 0 the target, 1 a direct callee, ... (for Select)
}

// Name is a short human description: operator, line and the change.
func (m Mutant) Name() string {
	if m.Callee != "" {
		return fmt.Sprintf("%s in %s, line %d: %s -> %s", m.Operator, m.Callee, m.Line, m.Was, m.Now)
	}
	return fmt.Sprintf("%s line %d: %s -> %s", m.Operator, m.Line, m.Was, m.Now)
}

var (
	boundary = map[token.Token]token.Token{token.LSS: token.LEQ, token.LEQ: token.LSS, token.GTR: token.GEQ, token.GEQ: token.GTR}
	flip     = map[token.Token]token.Token{token.EQL: token.NEQ, token.NEQ: token.EQL}
)

type edit struct {
	at, del int
	text    string
}

// Mutants builds the changed copies of the function fn (of receiver type recv, "" for a
// plain function) declared in src. The order is by position, so two runs on one file
// give the same list. At most max are returned (0 = all), spread over the function
// rather than taken from its start.
func Mutants(filename string, src []byte, fn, recv string, max int) ([]Mutant, error) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, filename, src, parser.SkipObjectResolution)
	if err != nil {
		return nil, err
	}
	decl := findDecl(f, fn, recv)
	if decl == nil {
		return nil, fmt.Errorf("function %s not found in %s", display(recv, fn), filename)
	}
	return spread(mutateDecl(fset, src, decl), max), nil
}

// MutantsOps is Mutants with the operators ops (see AllOperators) and no cap: the caller
// picks with Select.
func MutantsOps(filename string, src []byte, fn, recv string, ops []string) ([]Mutant, error) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, filename, src, parser.SkipObjectResolution)
	if err != nil {
		return nil, err
	}
	decl := findDecl(f, fn, recv)
	if decl == nil {
		return nil, fmt.Errorf("function %s not found in %s", display(recv, fn), filename)
	}
	return mutateDeclOps(fset, src, filename, decl, setOf(ops)), nil
}

// MaxCalleeDepth is the deepest call level --callee-depth accepts.
const MaxCalleeDepth = 4

// CheckCalleeDepth is nil for a depth in 1..MaxCalleeDepth.
func CheckCalleeDepth(n int) error {
	if n < 1 || n > MaxCalleeDepth {
		return fmt.Errorf("callee depth %d is out of range, want 1..%d", n, MaxCalleeDepth)
	}
	return nil
}

// CalleeMutants builds the changed copies of the functions the target calls directly
// and that are declared in the same package (same directory): a plain call f(...) and,
// for a method target, a call r.m(...) on its own receiver. Calls further down are not
// followed, and the target itself is skipped. Each copy carries the file and name of the
// function it changes. It is meant for a target that is a thin wrapper with no
// conditions of its own, which Mutants leaves with nothing to change.
func CalleeMutants(filename string, src []byte, fn, recv string, max int) ([]Mutant, error) {
	return CalleeMutantsDepth(filename, src, fn, recv, 1, max)
}

// CalleeMutantsDepth is CalleeMutants following the calls transitively to depth levels
// (1 = direct calls only, the same list CalleeMutants gives). A copy found below the
// first level has CalleeDepth set.
func CalleeMutantsDepth(filename string, src []byte, fn, recv string, depth, max int) ([]Mutant, error) {
	ms, err := calleeMutantsOps(filename, src, fn, recv, depth, defaultSet)
	if err != nil {
		return nil, err
	}
	return spread(ms, max), nil
}

// CalleeMutantsOps is CalleeMutantsDepth with the operators ops and no cap: the caller
// picks with Select.
func CalleeMutantsOps(filename string, src []byte, fn, recv string, depth int, ops []string) ([]Mutant, error) {
	return calleeMutantsOps(filename, src, fn, recv, depth, setOf(ops))
}

func calleeMutantsOps(filename string, src []byte, fn, recv string, depth int, ops opSet) ([]Mutant, error) {
	cs, err := calleeDeclsDepth(filename, src, fn, recv, depth)
	if err != nil {
		return nil, err
	}
	var ms []Mutant
	for _, c := range cs {
		for _, m := range mutateDeclOps(c.fset, c.src, c.path, c.decl, ops) {
			m.File, m.Callee, m.CalleeDepth, m.level = c.path, c.name, c.mutantDepth(), c.depth
			ms = append(ms, m)
		}
	}
	return ms, nil
}

// calleeDecl is the declaration of a function the target calls, with the file it is in.
type calleeDecl struct {
	path, name string
	fset       *token.FileSet
	src        []byte
	decl       *ast.FuncDecl
	depth      int // call level it was first found at, 1 = called by the target itself
}

// mutantDepth is the value for Mutant.CalleeDepth: 0 (omitted) at the first level.
func (c calleeDecl) mutantDepth() int {
	if c.depth > 1 {
		return c.depth
	}
	return 0
}

// calleeDecls finds the declarations of the functions the target calls directly (see
// CalleeMutants), in the order of their first call.
func calleeDecls(filename string, src []byte, fn, recv string) ([]calleeDecl, error) {
	return calleeDeclsDepth(filename, src, fn, recv, 1)
}

// calleeDeclsDepth finds the declarations of the functions the target calls, following
// calls breadth first to depth levels: all of level 1 (in the order of first call in the
// target), then level 2 (the callees of each level-1 function in turn, in that order),
// and so on. Every function is listed once, at the shallowest level it is reached at; the
// target itself is never listed; a call to a function with no declaration in the package
// is dropped. A method's own receiver variable is used for the calls it makes.
func calleeDeclsDepth(filename string, src []byte, fn, recv string, depth int) ([]calleeDecl, error) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, filename, src, parser.SkipObjectResolution)
	if err != nil {
		return nil, err
	}
	decl := findDecl(f, fn, recv)
	if decl == nil {
		return nil, fmt.Errorf("function %s not found in %s", display(recv, fn), filename)
	}
	type key struct{ recv, name string }
	// callsOf lists the calls of d that count, in the order of their first call.
	callsOf := func(d *ast.FuncDecl) []key {
		rv, rt := recvVar(d), recvName(d)
		var ks []key
		seen := map[key]bool{}
		ast.Inspect(d.Body, func(n ast.Node) bool {
			c, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			var k key
			switch fun := c.Fun.(type) {
			case *ast.Ident:
				k = key{"", fun.Name}
			case *ast.SelectorExpr:
				id, ok := fun.X.(*ast.Ident)
				if !ok || rv == "" || id.Name != rv {
					return true
				}
				k = key{rt, fun.Sel.Name}
			default:
				return true
			}
			if !seen[k] {
				seen[k] = true
				ks = append(ks, k)
			}
			return true
		})
		return ks
	}
	dir := filepath.Dir(filename)
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range ents {
		n := e.Name()
		if !e.IsDir() && strings.HasSuffix(n, ".go") && !strings.HasSuffix(n, "_test.go") {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	type parsed struct {
		fset *token.FileSet
		src  []byte
		f    *ast.File
	}
	cache := map[string]*parsed{filename: {fset, src, f}}
	load := func(path string) *parsed {
		if p, ok := cache[path]; ok {
			return p
		}
		var p *parsed
		if b, err := os.ReadFile(path); err == nil {
			pfs := token.NewFileSet()
			if pf, err := parser.ParseFile(pfs, path, b, parser.SkipObjectResolution); err == nil {
				p = &parsed{pfs, b, pf}
			}
		}
		cache[path] = p
		return p
	}
	visited := map[key]bool{{recv, fn}: true}
	var out []calleeDecl
	frontier := []*ast.FuncDecl{decl}
	for level := 1; level <= depth && len(frontier) > 0; level++ {
		var next []*ast.FuncDecl
		for _, d := range frontier {
			for _, k := range callsOf(d) {
				if visited[k] {
					continue
				}
				visited[k] = true
				for _, n := range names {
					path := filepath.Join(dir, n)
					p := load(path)
					if p == nil {
						continue
					}
					cd := findDecl(p.f, k.name, k.recv)
					if cd == nil {
						continue
					}
					out = append(out, calleeDecl{path: path, name: display(k.recv, k.name), fset: p.fset, src: p.src, decl: cd, depth: level})
					next = append(next, cd)
					break
				}
			}
		}
		frontier = next
	}
	return out, nil
}

func findDecl(f *ast.File, fn, recv string) *ast.FuncDecl {
	for _, d := range f.Decls {
		fd, ok := d.(*ast.FuncDecl)
		if ok && fd.Name.Name == fn && recvName(fd) == recv && fd.Body != nil {
			return fd
		}
	}
	return nil
}

// recvVar is the name of the receiver variable of a method, "" for a plain function.
func recvVar(fd *ast.FuncDecl) string {
	if fd.Recv == nil || len(fd.Recv.List) == 0 || len(fd.Recv.List[0].Names) == 0 {
		return ""
	}
	return fd.Recv.List[0].Names[0].Name
}

// mutateDecl lists the changed copies of one function declaration, ordered by line.
// Two changes that give the same source are one copy: `if a == b` negated and `==`
// flipped on the whole condition are the same program, so the second is dropped.
func mutateDecl(fset *token.FileSet, src []byte, decl *ast.FuncDecl) []Mutant {
	return mutateDeclOps(fset, src, "", decl, defaultSet)
}

// mutateDeclOps is mutateDecl with the operators ops; path is the file of decl (needed by
// arith only). With the default set it gives exactly what mutateDecl always gave.
func mutateDeclOps(fset *token.FileSet, src []byte, path string, decl *ast.FuncDecl, ops opSet) []Mutant {
	off := func(p token.Pos) int { return fset.Position(p).Offset }
	apply := func(edits ...edit) []byte {
		sort.Slice(edits, func(i, j int) bool { return edits[i].at > edits[j].at })
		out := append([]byte(nil), src...)
		for _, e := range edits {
			out = append(out[:e.at], append([]byte(e.text), out[e.at+e.del:]...)...)
		}
		return out
	}
	// A comparison that is the whole condition of an if: its flip is the same as
	// negating the condition, which cond-negate already does.
	wholeCond := map[ast.Expr]bool{}
	ast.Inspect(decl.Body, func(n ast.Node) bool {
		if is, ok := n.(*ast.IfStmt); ok && is.Cond != nil {
			c := is.Cond
			for {
				p, ok := c.(*ast.ParenExpr)
				if !ok {
					break
				}
				c = p.X
			}
			wholeCond[c] = true
		}
		return true
	})
	var ms []Mutant
	ast.Inspect(decl.Body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.BinaryExpr:
			at := fset.Position(x.OpPos)
			line, col := at.Line, at.Column
			if to, ok := boundary[x.Op]; ok && ops[OpCmpBoundary] {
				ms = append(ms, Mutant{Operator: "cmp-boundary", Line: line, col: col, Was: x.Op.String(), Now: to.String(),
					Source: apply(edit{off(x.OpPos), len(x.Op.String()), to.String()})})
			}
			if to, ok := flip[x.Op]; ok && ops[OpCmpFlip] && (!ops[OpCondNegate] || !wholeCond[x]) {
				ms = append(ms, Mutant{Operator: "cmp-flip", Line: line, col: col, Was: x.Op.String(), Now: to.String(),
					Source: apply(edit{off(x.OpPos), len(x.Op.String()), to.String()})})
			}
		case *ast.IfStmt:
			if x.Cond != nil && ops[OpCondNegate] {
				a, b := off(x.Cond.Pos()), off(x.Cond.End())
				was := string(bytes.TrimSpace(src[a:b]))
				at := fset.Position(x.Cond.Pos())
				ms = append(ms, Mutant{Operator: "cond-negate", Line: at.Line, col: at.Column, Was: shorten(was), Now: shorten("!(" + was + ")"),
					Source: apply(edit{a, 0, "!("}, edit{b, 0, ")"})})
			}
		}
		return true
	})
	ms = append(ms, optInMutants(fset, src, path, decl, ops)...)
	sort.SliceStable(ms, func(i, j int) bool { return ms[i].Line < ms[j].Line })
	return dedupe(ms)
}

// dedupe drops a copy whose source equals an earlier one.
func dedupe(ms []Mutant) []Mutant {
	seen := map[string]bool{}
	out := ms[:0]
	for _, m := range ms {
		k := string(m.Source)
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, m)
	}
	return out
}

func recvName(fd *ast.FuncDecl) string {
	if fd.Recv == nil || len(fd.Recv.List) == 0 {
		return ""
	}
	t := fd.Recv.List[0].Type
	if s, ok := t.(*ast.StarExpr); ok {
		t = s.X
	}
	if ix, ok := t.(*ast.IndexExpr); ok {
		t = ix.X
	}
	if id, ok := t.(*ast.Ident); ok {
		return id.Name
	}
	return ""
}

func display(recv, fn string) string {
	if recv == "" {
		return fn
	}
	return recv + "." + fn
}

func shorten(s string) string {
	if len(s) > 48 {
		return s[:45] + "..."
	}
	return s
}

// spread picks at most max mutants evenly across the list, always the first.
func spread(ms []Mutant, max int) []Mutant {
	if max <= 0 || len(ms) <= max {
		return ms
	}
	out := make([]Mutant, 0, max)
	for i := 0; i < max; i++ {
		out = append(out, ms[i*len(ms)/max])
	}
	return out
}
