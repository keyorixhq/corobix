// Package uncovered turns a Go coverage profile plus the source tree into a
// list of uncovered blocks, each with the conditions that guard it (the
// enclosing if/else/switch-case/for/range conditions and the negated
// conditions of earlier early-exit ifs), found with go/ast.
package uncovered

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/keyorixhq/corobix-private/experiments/plateau-seeds/internal/profile"
)

const Schema = "plateau-seeds/uncovered/v1"

// Guard is one condition that must hold (or fail) for a block to run.
type Guard struct {
	Kind   string `json:"kind"` // if, else, case, default, comm, for, range, after-exit-if
	Cond   string `json:"cond"`
	Switch string `json:"switch,omitempty"` // tag of the enclosing switch, for case guards
	Line   int    `json:"line"`
	Col    int    `json:"col"`
}

type Pos struct {
	Line int `json:"line"`
	Col  int `json:"col"`
}

// Block is one uncovered block.
type Block struct {
	Rank   int     `json:"rank,omitempty"`
	File   string  `json:"file"`
	Func   string  `json:"func"`
	Start  Pos     `json:"start"`
	End    Pos     `json:"end"`
	Stmts  int     `json:"stmts"`
	Guards []Guard `json:"guards"`
	// Frontier: the innermost guard was itself evaluated by covered code, so
	// the branch exists but was never taken (one condition away).
	Frontier bool `json:"frontier"`
	// Distance: lines to the nearest covered block of the same function, or
	// -1 when the function has no covered block at all.
	Distance int `json:"distance"`
}

type Totals struct {
	Blocks         int `json:"blocks"`
	Uncovered      int `json:"uncovered"`
	Stmts          int `json:"stmts"`
	UncoveredStmts int `json:"uncovered_stmts"`
}

type Report struct {
	Schema string  `json:"schema"`
	Target string  `json:"target"`
	Ranked bool    `json:"ranked"`
	Totals Totals  `json:"totals"`
	Blocks []Block `json:"blocks"`
}

type Options struct {
	Target  string
	Include *regexp.Regexp // only profile files matching; nil = all
	Exclude *regexp.Regexp // drop profile files matching; nil = none
	Rank    bool
	Top     int // 0 = all
	Resolve func(profileFile string) (string, error)
}

// MapResolver maps profile file names (import paths) to directories:
// each mapping is "importPrefix=dir"; the longest matching prefix wins.
func MapResolver(maps []string) (func(string) (string, error), error) {
	type m struct{ prefix, dir string }
	var ms []m
	for _, s := range maps {
		p, d, ok := strings.Cut(s, "=")
		if !ok || p == "" || d == "" {
			return nil, fmt.Errorf("bad --map %q (want importPrefix=dir)", s)
		}
		ms = append(ms, m{strings.TrimSuffix(p, "/"), d})
	}
	sort.Slice(ms, func(i, j int) bool { return len(ms[i].prefix) > len(ms[j].prefix) })
	return func(file string) (string, error) {
		for _, x := range ms {
			if file == x.prefix || strings.HasPrefix(file, x.prefix+"/") {
				return filepath.Join(x.dir, strings.TrimPrefix(file, x.prefix)), nil
			}
		}
		return "", fmt.Errorf("no --map covers profile file %q (add --map or narrow with --include)", file)
	}, nil
}

type srcFile struct {
	fset  *token.FileSet
	tf    *token.File
	ast   *ast.File
	src   []byte
	funcs []*ast.FuncDecl
}

func load(path string) (*srcFile, error) {
	src, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, path, src, parser.ParseComments)
	if err != nil {
		return nil, err
	}
	sf := &srcFile{fset: fset, tf: fset.File(f.Pos()), ast: f, src: src}
	for _, d := range f.Decls {
		if fd, ok := d.(*ast.FuncDecl); ok && fd.Body != nil {
			sf.funcs = append(sf.funcs, fd)
		}
	}
	return sf, nil
}

func (s *srcFile) pos(line, col int) (token.Pos, error) {
	if line < 1 || line > s.tf.LineCount() {
		return token.NoPos, fmt.Errorf("line %d outside %s (profile and source differ?)", line, s.tf.Name())
	}
	return s.tf.LineStart(line) + token.Pos(col-1), nil
}

func (s *srcFile) text(n ast.Node) string {
	if n == nil {
		return ""
	}
	a, b := s.tf.Offset(n.Pos()), s.tf.Offset(n.End())
	t := strings.Join(strings.Fields(string(s.src[a:b])), " ")
	if len(t) > 200 {
		t = t[:200] + "..."
	}
	return t
}

func (s *srcFile) lc(p token.Pos) (int, int) {
	pp := s.fset.Position(p)
	return pp.Line, pp.Column
}

// FuncName is the label used for Block.Func: "Name" or "Recv.Name".
func FuncName(fd *ast.FuncDecl) string {
	if fd.Recv == nil || len(fd.Recv.List) == 0 {
		return fd.Name.Name
	}
	t := fd.Recv.List[0].Type
	if st, ok := t.(*ast.StarExpr); ok {
		t = st.X
	}
	if ix, ok := t.(*ast.IndexExpr); ok {
		t = ix.X
	}
	if id, ok := t.(*ast.Ident); ok {
		return id.Name + "." + fd.Name.Name
	}
	return fd.Name.Name
}

// Analyze lists the uncovered blocks of the selected profile files.
func Analyze(blocks []profile.Block, o Options) (*Report, error) {
	if o.Resolve == nil {
		return nil, fmt.Errorf("Options.Resolve is required")
	}
	rep := &Report{Schema: Schema, Target: o.Target, Ranked: o.Rank, Blocks: []Block{}}
	byFile := map[string][]profile.Block{}
	var files []string
	for _, b := range blocks {
		if o.Include != nil && !o.Include.MatchString(b.File) {
			continue
		}
		if o.Exclude != nil && o.Exclude.MatchString(b.File) {
			continue
		}
		if _, ok := byFile[b.File]; !ok {
			files = append(files, b.File)
		}
		byFile[b.File] = append(byFile[b.File], b)
	}
	sort.Strings(files)
	for _, file := range files {
		path, err := o.Resolve(file)
		if err != nil {
			return nil, err
		}
		sf, err := load(path)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", file, err)
		}
		var covered []profile.Block
		for _, b := range byFile[file] {
			rep.Totals.Blocks++
			rep.Totals.Stmts += b.NumStmt
			if b.Covered() {
				covered = append(covered, b)
			} else {
				rep.Totals.Uncovered++
				rep.Totals.UncoveredStmts += b.NumStmt
			}
		}
		for _, b := range byFile[file] {
			if b.Covered() {
				continue
			}
			ub, err := describe(sf, file, b, covered)
			if err != nil {
				return nil, err
			}
			rep.Blocks = append(rep.Blocks, ub)
		}
	}
	if o.Rank {
		sort.SliceStable(rep.Blocks, func(i, j int) bool {
			a, b := rep.Blocks[i], rep.Blocks[j]
			if a.Frontier != b.Frontier {
				return a.Frontier
			}
			if (a.Distance < 0) != (b.Distance < 0) {
				return b.Distance < 0
			}
			if a.Distance != b.Distance {
				return a.Distance < b.Distance
			}
			if a.Stmts != b.Stmts {
				return a.Stmts > b.Stmts
			}
			if a.File != b.File {
				return a.File < b.File
			}
			return a.Start.Line < b.Start.Line
		})
		for i := range rep.Blocks {
			rep.Blocks[i].Rank = i + 1
		}
	}
	if o.Top > 0 && len(rep.Blocks) > o.Top {
		rep.Blocks = rep.Blocks[:o.Top]
	}
	return rep, nil
}

func describe(sf *srcFile, file string, b profile.Block, covered []profile.Block) (Block, error) {
	sp, err := sf.pos(b.StartLine, b.StartCol)
	if err != nil {
		return Block{}, err
	}
	ub := Block{
		File: file, Start: Pos{b.StartLine, b.StartCol}, End: Pos{b.EndLine, b.EndCol},
		Stmts: b.NumStmt, Guards: []Guard{}, Distance: -1,
	}
	var fn *ast.FuncDecl
	for _, f := range sf.funcs {
		if f.Pos() <= sp && sp < f.End() {
			fn = f
		}
	}
	if fn == nil {
		ub.Func = "(package level)"
		return ub, nil
	}
	ub.Func = FuncName(fn)
	ub.Guards = guards(sf, fn, sp)
	if n := len(ub.Guards); n > 0 {
		g := ub.Guards[n-1]
		for _, c := range covered {
			if inBlock(c, g.Line, g.Col) {
				ub.Frontier = true
				break
			}
		}
	}
	fs, _ := sf.lc(fn.Pos())
	fe, _ := sf.lc(fn.End())
	for _, c := range covered {
		if c.StartLine < fs || c.EndLine > fe {
			continue
		}
		var gap int
		switch {
		case c.EndLine < b.StartLine:
			gap = b.StartLine - c.EndLine
		case c.StartLine > b.EndLine:
			gap = c.StartLine - b.EndLine
		}
		if ub.Distance < 0 || gap < ub.Distance {
			ub.Distance = gap
		}
	}
	return ub, nil
}

func inBlock(b profile.Block, line, col int) bool {
	after := line > b.StartLine || (line == b.StartLine && col >= b.StartCol)
	before := line < b.EndLine || (line == b.EndLine && col < b.EndCol)
	return after && before
}

// guards returns the guards of pos inside fn, outermost first.
func guards(sf *srcFile, fn *ast.FuncDecl, pos token.Pos) []Guard {
	var path []ast.Node
	ast.Inspect(fn, func(n ast.Node) bool {
		if n == nil {
			return false
		}
		if n.Pos() <= pos && pos < n.End() {
			path = append(path, n)
			return true
		}
		return false
	})
	var out []Guard
	add := func(kind, cond, sw string, at token.Pos) {
		l, c := sf.lc(at)
		out = append(out, Guard{Kind: kind, Cond: cond, Switch: sw, Line: l, Col: c})
	}
	for i, n := range path {
		var child ast.Node
		if i+1 < len(path) {
			child = path[i+1]
		}
		switch n := n.(type) {
		case *ast.IfStmt:
			if child == ast.Node(n.Body) {
				add("if", sf.text(n.Cond), "", n.Cond.Pos())
			} else if n.Else != nil && child == n.Else {
				add("else", "!("+sf.text(n.Cond)+")", "", n.Cond.Pos())
			}
		case *ast.ForStmt:
			if n.Cond != nil && child == ast.Node(n.Body) {
				add("for", sf.text(n.Cond), "", n.Cond.Pos())
			}
		case *ast.RangeStmt:
			if child == ast.Node(n.Body) {
				add("range", "range "+sf.text(n.X), "", n.X.Pos())
			}
		case *ast.CaseClause:
			if pos > n.Colon {
				sw := ""
				if i >= 2 {
					switch p := path[i-2].(type) {
					case *ast.SwitchStmt:
						sw = sf.text(p.Tag)
					case *ast.TypeSwitchStmt:
						sw = sf.text(p.Assign)
					}
				}
				if n.List == nil {
					add("default", "default", sw, n.Pos())
				} else {
					add("case", "case "+joinExprs(sf, n.List), sw, n.Pos())
				}
				out = append(out, afterExit(sf, n.Body, child)...)
			}
		case *ast.CommClause:
			if pos > n.Colon {
				c := "default"
				if n.Comm != nil {
					c = sf.text(n.Comm)
				}
				add("comm", c, "", n.Pos())
				out = append(out, afterExit(sf, n.Body, child)...)
			}
		case *ast.BlockStmt:
			out = append(out, afterExit(sf, n.List, child)...)
		}
	}
	return out
}

func joinExprs(sf *srcFile, es []ast.Expr) string {
	var p []string
	for _, e := range es {
		p = append(p, sf.text(e))
	}
	return strings.Join(p, ", ")
}

// afterExit reports `!(cond)` for each earlier sibling `if cond { ...exit }`
// with no else: code after it only runs when cond was false.
func afterExit(sf *srcFile, list []ast.Stmt, child ast.Node) []Guard {
	k := -1
	for i, s := range list {
		if ast.Node(s) == child {
			k = i
		}
	}
	var out []Guard
	for _, s := range list[:max(k, 0)] {
		is, ok := s.(*ast.IfStmt)
		if !ok || is.Else != nil || !exits(is.Body) {
			continue
		}
		l, c := sf.lc(is.Cond.Pos())
		out = append(out, Guard{Kind: "after-exit-if", Cond: "!(" + sf.text(is.Cond) + ")", Line: l, Col: c})
	}
	return out
}

func exits(b *ast.BlockStmt) bool {
	if len(b.List) == 0 {
		return false
	}
	switch s := b.List[len(b.List)-1].(type) {
	case *ast.ReturnStmt:
		return true
	case *ast.BranchStmt:
		return true
	case *ast.ExprStmt:
		if c, ok := s.X.(*ast.CallExpr); ok {
			if id, ok := c.Fun.(*ast.Ident); ok && id.Name == "panic" {
				return true
			}
		}
	}
	return false
}
