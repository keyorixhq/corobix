package corpus

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strconv"
	"strings"
)

// Harness is what the tools need to know about one Fuzz function.
type Harness struct {
	Path         string
	Name         string
	Types        []string // canonical argument types, from the f.Fuzz callback signature
	Seeds        []string // existing f.Add seeds, each rendered as a full corpus file
	SkippedSeeds int      // f.Add calls whose arguments are not plain literals
	Source       string   // source text of the Fuzz function
}

// ParseHarness reads a Fuzz function. The encoder rules (argument types) come
// from the f.Fuzz callback signature, never from guessing at f.Add values.
func ParseHarness(path, name string) (*Harness, error) {
	src, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, path, src, 0)
	if err != nil {
		return nil, err
	}
	var fd *ast.FuncDecl
	for _, d := range file.Decls {
		if f, ok := d.(*ast.FuncDecl); ok && f.Recv == nil && f.Name.Name == name {
			fd = f
		}
	}
	if fd == nil || fd.Body == nil {
		return nil, fmt.Errorf("%s: no function %s", path, name)
	}
	ps := fd.Type.Params.List
	if len(ps) != 1 || len(ps[0].Names) != 1 {
		return nil, fmt.Errorf("%s: %s must take exactly (f *testing.F)", path, name)
	}
	recv := ps[0].Names[0].Name
	h := &Harness{
		Path:   path,
		Name:   name,
		Source: string(src[fset.Position(fd.Pos()).Offset:fset.Position(fd.End()).Offset]),
	}
	var adds [][]ast.Expr
	var ferr error
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		if id, ok := sel.X.(*ast.Ident); !ok || id.Name != recv {
			return true
		}
		switch sel.Sel.Name {
		case "Add":
			adds = append(adds, call.Args)
		case "Fuzz":
			if h.Types != nil || len(call.Args) != 1 {
				ferr = fmt.Errorf("%s: %s must call %s.Fuzz exactly once with a func literal", path, name, recv)
				return false
			}
			lit, ok := call.Args[0].(*ast.FuncLit)
			if !ok {
				ferr = fmt.Errorf("%s: %s.Fuzz argument is not a func literal", path, recv)
				return false
			}
			h.Types, ferr = callbackTypes(lit)
		}
		return ferr == nil
	})
	if ferr != nil {
		return nil, ferr
	}
	if h.Types == nil {
		return nil, fmt.Errorf("%s: %s has no %s.Fuzz(func(t *testing.T, ...)) call", path, name, recv)
	}
	for _, args := range adds {
		lines, ok := seedLines(args, h.Types)
		if !ok {
			h.SkippedSeeds++
			continue
		}
		h.Seeds = append(h.Seeds, Encode(lines))
	}
	return h, nil
}

func callbackTypes(lit *ast.FuncLit) ([]string, error) {
	ps := lit.Type.Params.List
	if len(ps) == 0 {
		return nil, fmt.Errorf("fuzz callback has no parameters")
	}
	if st, ok := ps[0].Type.(*ast.StarExpr); !ok || typeText(st.X) != "testing.T" {
		return nil, fmt.Errorf("first fuzz callback parameter is not *testing.T")
	}
	types := []string{}
	for _, p := range ps[1:] {
		t := typeText(p.Type)
		if !Supported(t) {
			return nil, fmt.Errorf("unsupported fuzz argument type %q", t)
		}
		for i := 0; i < max(len(p.Names), 1); i++ {
			types = append(types, Canon(t))
		}
	}
	if len(types) == 0 {
		return nil, fmt.Errorf("fuzz callback takes no fuzz arguments")
	}
	return types, nil
}

func typeText(e ast.Expr) string {
	switch t := e.(type) {
	case *ast.Ident:
		return t.Name
	case *ast.SelectorExpr:
		if id, ok := t.X.(*ast.Ident); ok {
			return id.Name + "." + t.Sel.Name
		}
	case *ast.ArrayType:
		return typeName(t)
	}
	return "?"
}

func seedLines(args []ast.Expr, types []string) ([]string, bool) {
	if len(args) != len(types) {
		return nil, false
	}
	var out []string
	for i, a := range args {
		l, ok := seedLiteral(a, types[i])
		if !ok {
			return nil, false
		}
		out = append(out, l)
	}
	return out, true
}

// seedLiteral accepts what harness authors write in f.Add: plain literals,
// []byte("..."), []byte{0x30, ...} and T(literal) conversions.
func seedLiteral(e ast.Expr, t string) (string, bool) {
	switch x := e.(type) {
	case *ast.CallExpr:
		if len(x.Args) == 1 && Canon(typeName(x.Fun)) == t {
			e = x.Args[0]
		}
	case *ast.CompositeLit:
		if t == "[]byte" && typeName(x.Type) == "[]byte" {
			var b []byte
			for _, el := range x.Elts {
				bl, ok := el.(*ast.BasicLit)
				if !ok {
					return "", false
				}
				switch bl.Kind {
				case token.INT:
					v, err := strconv.ParseUint(bl.Value, 0, 8)
					if err != nil {
						return "", false
					}
					b = append(b, byte(v))
				case token.CHAR:
					r, _, _, err := strconv.UnquoteChar(strings.Trim(bl.Value, "'"), '\'')
					if err != nil || r > 0xff {
						return "", false
					}
					b = append(b, byte(r))
				default:
					return "", false
				}
			}
			return "[]byte(" + strconv.Quote(string(b)) + ")", true
		}
		return "", false
	}
	l, _, err := literal(e, t)
	return l, err == nil
}
