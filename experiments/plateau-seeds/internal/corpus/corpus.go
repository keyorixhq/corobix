// Package corpus reads and writes the Go fuzz corpus v1 file format
// ("go test fuzz v1" followed by one `type(literal)` line per fuzz argument)
// and derives a harness's argument types and existing seeds from its
// f.Fuzz signature and f.Add calls. Parsing is strict and never evaluates
// anything: a candidate is accepted only if every line is a plain literal of
// exactly the type the harness declares.
package corpus

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/scanner"
	"go/token"
	"strconv"
	"strings"
	"unicode/utf8"
)

const Header = "go test fuzz v1"

var intSpec = map[string]struct {
	bits   int
	signed bool
}{
	"int": {64, true}, "int8": {8, true}, "int16": {16, true}, "rune": {32, true}, "int64": {64, true},
	"uint": {64, false}, "byte": {8, false}, "uint16": {16, false}, "uint32": {32, false}, "uint64": {64, false},
}

// Canon maps type aliases to the names the corpus encoder uses.
func Canon(t string) string {
	switch t {
	case "uint8":
		return "byte"
	case "int32":
		return "rune"
	}
	return t
}

// Supported reports whether a fuzz argument type can be encoded.
func Supported(t string) bool {
	t = Canon(t)
	if _, ok := intSpec[t]; ok {
		return true
	}
	switch t {
	case "string", "[]byte", "bool", "float32", "float64":
		return true
	}
	return false
}

// Encode renders canonical lines as a corpus file.
func Encode(lines []string) string {
	return Header + "\n" + strings.Join(lines, "\n") + "\n"
}

// Result of a successful Parse.
type Result struct {
	Lines []string // canonical `type(literal)` lines
	Bytes int      // total decoded payload size (string/[]byte lengths)
}

// Parse validates a candidate corpus file against the harness argument types.
// maxArgBytes caps each string/[]byte payload (0 = no cap).
func Parse(data []byte, types []string, maxArgBytes int) (*Result, error) {
	text := string(data)
	if !strings.HasSuffix(text, "\n") {
		return nil, fmt.Errorf("missing final newline")
	}
	rows := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	if rows[0] != Header {
		return nil, fmt.Errorf("first line is not %q", Header)
	}
	rows = rows[1:]
	if len(rows) != len(types) {
		return nil, fmt.Errorf("%d value lines, harness takes %d", len(rows), len(types))
	}
	res := &Result{}
	for i, row := range rows {
		want := Canon(types[i])
		e, err := parser.ParseExpr(row)
		if err != nil || hasComment(row) {
			return nil, fmt.Errorf("line %d: not a Go expression", i+2)
		}
		call, ok := e.(*ast.CallExpr)
		if !ok || len(call.Args) != 1 || call.Ellipsis != token.NoPos {
			return nil, fmt.Errorf("line %d: want %s(<literal>)", i+2, want)
		}
		if got := typeName(call.Fun); got == "" || Canon(got) != want {
			return nil, fmt.Errorf("line %d: wrong type, harness argument %d is %s", i+2, i+1, want)
		}
		canon, n, err := literal(call.Args[0], want)
		if err != nil {
			return nil, fmt.Errorf("line %d: %v", i+2, err)
		}
		if maxArgBytes > 0 && n > maxArgBytes {
			return nil, fmt.Errorf("line %d: payload %d bytes exceeds cap %d", i+2, n, maxArgBytes)
		}
		res.Lines = append(res.Lines, canon)
		res.Bytes += n
	}
	return res, nil
}

func hasComment(row string) bool {
	var s scanner.Scanner
	fs := token.NewFileSet()
	s.Init(fs.AddFile("", fs.Base(), len(row)), []byte(row), nil, scanner.ScanComments)
	for {
		_, tok, _ := s.Scan()
		if tok == token.EOF {
			return false
		}
		if tok == token.COMMENT {
			return true
		}
	}
}

func typeName(e ast.Expr) string {
	switch t := e.(type) {
	case *ast.Ident:
		return t.Name
	case *ast.ArrayType:
		if id, ok := t.Elt.(*ast.Ident); ok && t.Len == nil && (id.Name == "byte" || id.Name == "uint8") {
			return "[]byte"
		}
	}
	return ""
}

// literal validates e as a plain literal of canonical type t and returns the
// canonical corpus line and the payload size.
func literal(e ast.Expr, t string) (string, int, error) {
	neg := false
	if u, ok := e.(*ast.UnaryExpr); ok && (u.Op == token.SUB || u.Op == token.ADD) {
		neg = u.Op == token.SUB
		e = u.X
	}
	bl, isLit := e.(*ast.BasicLit)
	switch t {
	case "string", "[]byte":
		if !isLit || neg || bl.Kind != token.STRING {
			return "", 0, fmt.Errorf("%s needs one quoted string literal", t)
		}
		s, err := strconv.Unquote(bl.Value)
		if err != nil {
			return "", 0, fmt.Errorf("bad string literal")
		}
		return t + "(" + strconv.Quote(s) + ")", len(s), nil
	case "bool":
		id, ok := e.(*ast.Ident)
		if !ok || neg || (id.Name != "true" && id.Name != "false") {
			return "", 0, fmt.Errorf("bool needs true or false")
		}
		return "bool(" + id.Name + ")", 0, nil
	case "float32", "float64":
		if !isLit || (bl.Kind != token.FLOAT && bl.Kind != token.INT) {
			return "", 0, fmt.Errorf("%s needs a numeric literal", t)
		}
		bits := 64
		if t == "float32" {
			bits = 32
		}
		v, err := strconv.ParseFloat(bl.Value, bits)
		if err != nil {
			return "", 0, fmt.Errorf("bad %s literal", t)
		}
		if neg {
			v = -v
		}
		return t + "(" + strconv.FormatFloat(v, 'g', -1, bits) + ")", 0, nil
	}
	spec, ok := intSpec[t]
	if !ok {
		return "", 0, fmt.Errorf("unsupported type %s", t)
	}
	if !isLit || (bl.Kind != token.INT && !(bl.Kind == token.CHAR && (t == "byte" || t == "rune"))) {
		return "", 0, fmt.Errorf("%s needs an integer literal", t)
	}
	var v int64
	var u uint64
	if bl.Kind == token.CHAR {
		r, _, _, err := strconv.UnquoteChar(strings.Trim(bl.Value, "'"), '\'')
		if err != nil {
			return "", 0, fmt.Errorf("bad char literal")
		}
		v, u = int64(r), uint64(r)
	} else if spec.signed {
		txt := bl.Value
		if neg {
			txt = "-" + txt
		}
		x, err := strconv.ParseInt(txt, 0, spec.bits)
		if err != nil {
			return "", 0, fmt.Errorf("%s out of range", t)
		}
		v = x
	} else {
		if neg {
			return "", 0, fmt.Errorf("%s cannot be negative", t)
		}
		x, err := strconv.ParseUint(bl.Value, 0, spec.bits)
		if err != nil {
			return "", 0, fmt.Errorf("%s out of range", t)
		}
		u = x
	}
	if bl.Kind == token.CHAR {
		if neg || (spec.bits == 8 && u > 0xff) {
			return "", 0, fmt.Errorf("%s char out of range", t)
		}
		return t + "(" + strconv.QuoteRune(rune(v)) + ")", 0, nil
	}
	if t == "byte" {
		return "byte(" + strconv.QuoteRune(rune(u)) + ")", 0, nil
	}
	if t == "rune" {
		if !utf8.ValidRune(rune(v)) {
			return "rune(" + strconv.FormatInt(v, 10) + ")", 0, nil
		}
		return "rune(" + strconv.QuoteRune(rune(v)) + ")", 0, nil
	}
	if spec.signed {
		return t + "(" + strconv.FormatInt(v, 10) + ")", 0, nil
	}
	return t + "(" + strconv.FormatUint(u, 10) + ")", 0, nil
}
