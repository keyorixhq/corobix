// Package health asks whether a harness would notice a bug in the code it
// guards. It changes the target function a little (a comparison shifted by one,
// a condition negated), runs the harness against each changed copy and counts how
// many copies the harness catches. A changed copy that nothing catches is either
// equivalent to the original (the change does not alter behaviour) or a place
// where the harness's oracle is blind; the report lists them so a person can tell.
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
	"sort"
)

// Mutant is one changed copy of the target function.
type Mutant struct {
	Operator string `json:"operator"` // cmp-boundary, cmp-flip, cond-negate
	Line     int    `json:"line"`
	Was      string `json:"was"`
	Now      string `json:"now"`
	Source   []byte `json:"-"` // the whole file with the change applied
}

// Name is a short human description: operator, line and the change.
func (m Mutant) Name() string {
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
	var decl *ast.FuncDecl
	for _, d := range f.Decls {
		fd, ok := d.(*ast.FuncDecl)
		if ok && fd.Name.Name == fn && recvName(fd) == recv && fd.Body != nil {
			decl = fd
			break
		}
	}
	if decl == nil {
		return nil, fmt.Errorf("function %s not found in %s", display(recv, fn), filename)
	}
	off := func(p token.Pos) int { return fset.Position(p).Offset }
	apply := func(edits ...edit) []byte {
		sort.Slice(edits, func(i, j int) bool { return edits[i].at > edits[j].at })
		out := append([]byte(nil), src...)
		for _, e := range edits {
			out = append(out[:e.at], append([]byte(e.text), out[e.at+e.del:]...)...)
		}
		return out
	}
	var ms []Mutant
	ast.Inspect(decl.Body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.BinaryExpr:
			line := fset.Position(x.OpPos).Line
			if to, ok := boundary[x.Op]; ok {
				ms = append(ms, Mutant{Operator: "cmp-boundary", Line: line, Was: x.Op.String(), Now: to.String(),
					Source: apply(edit{off(x.OpPos), len(x.Op.String()), to.String()})})
			}
			if to, ok := flip[x.Op]; ok {
				ms = append(ms, Mutant{Operator: "cmp-flip", Line: line, Was: x.Op.String(), Now: to.String(),
					Source: apply(edit{off(x.OpPos), len(x.Op.String()), to.String()})})
			}
		case *ast.IfStmt:
			if x.Cond != nil {
				a, b := off(x.Cond.Pos()), off(x.Cond.End())
				was := string(bytes.TrimSpace(src[a:b]))
				ms = append(ms, Mutant{Operator: "cond-negate", Line: fset.Position(x.Cond.Pos()).Line, Was: shorten(was), Now: shorten("!(" + was + ")"),
					Source: apply(edit{a, 0, "!("}, edit{b, 0, ")"})})
			}
		}
		return true
	})
	sort.SliceStable(ms, func(i, j int) bool { return ms[i].Line < ms[j].Line })
	return spread(ms, max), nil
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
