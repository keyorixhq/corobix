package harness

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Encoder-derived seeds: an exported function of the package that turns basic values
// into bytes (Marshal*, Encode*, Write*, Append*, String*) produces a well-formed
// document of the package's own format. The harness calls it with a few fixed basic
// arguments when its seed list is built, inside the harness process, under recover
// and a time limit; the engine process only parses source and never calls it.

const (
	// MaxEncoderCalls is the most encoder functions that get called, MaxEncoderSeeds the
	// most seeds that are kept from them, MaxEncoderSeedBytes the size cap of one.
	MaxEncoderCalls     = 8
	MaxEncoderSeeds     = 16
	MaxEncoderSeedBytes = 2048
)

var encoderPrefixes = []string{"Marshal", "Encode", "Write", "Append", "String"}

// the three fixed argument sets, per basic type. Integers stay below 128 so that every
// integer type accepts the constant.
var encoderArgs = map[string][3]string{
	"string":  {`""`, `"a"`, `"hello world"`},
	"bool":    {`false`, `true`, `true`},
	"[]byte":  {`[]byte{}`, `[]byte("a")`, `[]byte("hello, world")`},
	"float32": {`0`, `1.5`, `3.25`},
	"float64": {`0`, `1.5`, `3.25`},
}

var intTypes = map[string]bool{"int": true, "int8": true, "int16": true, "int32": true, "int64": true,
	"uint": true, "uint8": true, "uint16": true, "uint32": true, "uint64": true, "byte": true, "rune": true}

// EncoderCall is one call site: Expr evaluates to []byte.
type EncoderCall struct {
	Func string
	Expr string
}

func typeString(e ast.Expr) string {
	switch x := e.(type) {
	case *ast.Ident:
		return x.Name
	case *ast.ArrayType:
		if x.Len == nil {
			if id, ok := x.Elt.(*ast.Ident); ok && (id.Name == "byte" || id.Name == "uint8") {
				return "[]byte"
			}
		}
	case *ast.SelectorExpr:
		if id, ok := x.X.(*ast.Ident); ok {
			return id.Name + "." + x.Sel.Name
		}
	case *ast.StarExpr:
		return "*" + typeString(x.X)
	}
	return ""
}

// sideEffectWords in a function or parameter name mean the function may touch the file
// system, the network or a process: it is not called at seed time.
var sideEffectWords = []string{"file", "path", "dir", "open", "remove", "delete", "exec", "command", "cmd", "dial", "listen", "conn", "http", "url", "addr", "host", "socket", "tmp", "temp", "env", "kill", "sleep", "password", "secret"}

func sideEffecting(name string) bool {
	l := strings.ToLower(name)
	for _, w := range sideEffectWords {
		if strings.Contains(l, w) {
			return true
		}
	}
	return false
}

func hasPrefixAny(name string) bool {
	for _, p := range encoderPrefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

// skipFile reports a file that is not safe to assume for every build: build constraints
// and operating-system or architecture file suffixes.
func skipFile(path string, src []byte) bool {
	base := strings.TrimSuffix(filepath.Base(path), ".go")
	for _, s := range []string{"windows", "darwin", "plan9", "js", "wasm", "wasip1", "freebsd", "openbsd", "netbsd", "solaris", "aix", "android", "ios", "arm", "arm64", "386", "amd64", "ppc64", "ppc64le", "s390x", "mips", "mipsle", "riscv64", "loong64"} {
		if strings.HasSuffix(base, "_"+s) {
			return true
		}
	}
	for _, l := range strings.Split(string(src), "\n") {
		l = strings.TrimSpace(l)
		if strings.HasPrefix(l, "//go:build") || strings.HasPrefix(l, "// +build") {
			return true
		}
		if strings.HasPrefix(l, "package ") {
			break
		}
	}
	return false
}

// EncoderCalls finds the encoder-shaped exported functions of the package in pkgDir
// (the directory itself, not its sub-directories) and returns their call sites with
// the fixed argument sets, sorted by function name, at most MaxEncoderCalls functions.
// A package named main has none.
func EncoderCalls(pkgDir string) []EncoderCall {
	files, _ := filepath.Glob(filepath.Join(pkgDir, "*.go"))
	sort.Strings(files)
	fset := token.NewFileSet()
	byName := map[string][]EncoderCall{}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil || len(src) > maxSourceSize || skipFile(f, src) {
			continue
		}
		af, err := parser.ParseFile(fset, f, src, 0)
		if err != nil {
			continue
		}
		if af.Name.Name == "main" {
			return nil
		}
		for _, d := range af.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Recv != nil || !fd.Name.IsExported() || fd.Type.TypeParams != nil || !hasPrefixAny(fd.Name.Name) || sideEffecting(fd.Name.Name) {
				continue
			}
			if calls := encoderCallsFor(fd); len(calls) > 0 {
				byName[fd.Name.Name] = calls
			}
		}
	}
	var names []string
	for n := range byName {
		names = append(names, n)
	}
	sort.Strings(names)
	if len(names) > MaxEncoderCalls {
		names = names[:MaxEncoderCalls]
	}
	var out []EncoderCall
	for _, n := range names {
		out = append(out, byName[n]...)
	}
	return out
}

func encoderCallsFor(fd *ast.FuncDecl) []EncoderCall {
	// parameters: one optional writer, all others basic
	var ps []string
	writer := -1
	for _, fl := range fd.Type.Params.List {
		ts := typeString(fl.Type)
		if _, variadic := fl.Type.(*ast.Ellipsis); variadic || ts == "" {
			return nil
		}
		n := len(fl.Names)
		if n == 0 {
			n = 1
		}
		for _, nm := range fl.Names {
			if sideEffecting(nm.Name) {
				return nil
			}
		}
		for i := 0; i < n; i++ {
			if (ts == "io.Writer" || ts == "*bytes.Buffer") && writer < 0 {
				writer = len(ps)
				ps = append(ps, ts)
				continue
			}
			if _, ok := encoderArgs[ts]; !ok && !intTypes[ts] {
				return nil
			}
			ps = append(ps, ts)
		}
	}
	// results
	var res []string
	if fd.Type.Results != nil {
		for _, fl := range fd.Type.Results.List {
			ts := typeString(fl.Type)
			n := len(fl.Names)
			if n == 0 {
				n = 1
			}
			for i := 0; i < n; i++ {
				res = append(res, ts)
			}
		}
	}
	mode := ""
	switch {
	case writer >= 0:
		mode = "writer"
	case len(res) >= 1 && res[0] == "[]byte":
		mode = "bytes"
	case len(res) >= 1 && res[0] == "string":
		mode = "string"
	default:
		return nil
	}
	if mode != "writer" && len(res) > 2 || mode != "writer" && len(res) == 2 && res[1] != "error" {
		return nil
	}
	var calls []EncoderCall
	for v := 0; v < 3; v++ {
		var args []string
		for i, ts := range ps {
			switch {
			case i == writer:
				args = append(args, "&buf")
			case intTypes[ts]:
				args = append(args, []string{"0", "1", "100"}[v])
			default:
				args = append(args, encoderArgs[ts][v])
			}
		}
		call := "target." + fd.Name.Name + "(" + strings.Join(args, ", ") + ")"
		var expr string
		switch mode {
		case "writer":
			expr = "var buf bytes.Buffer; " + call + "; return buf.Bytes()"
		case "bytes":
			if len(res) == 2 {
				expr = "b, _ := " + call + "; return b"
			} else {
				expr = "return " + call
			}
		case "string":
			if len(res) == 2 {
				expr = "s, _ := " + call + "; return []byte(s)"
			} else {
				expr = "return []byte(" + call + ")"
			}
		}
		calls = append(calls, EncoderCall{Func: fd.Name.Name, Expr: expr})
	}
	return calls
}

// renderEncoderHelpers writes the part of the seed file that calls the encoders. It is
// empty when there are no calls.
func renderEncoderHelpers(pkgPath string, calls []EncoderCall) (imports string, body string) {
	if len(calls) == 0 {
		return "", ""
	}
	needBuf := false
	var b strings.Builder
	b.WriteString("\n// crbxfzEncoderSeeds are outputs of the package's own encoders called with fixed basic\n// arguments: each call is bounded in time and survives a panic.\nfunc crbxfzEncoderSeeds() [][]byte {\n\tvar out [][]byte\n\tfor _, c := range []func() []byte{\n")
	for _, c := range calls {
		if strings.Contains(c.Expr, "bytes.Buffer") {
			needBuf = true
		}
		fmt.Fprintf(&b, "\t\tfunc() []byte { %s },\n", c.Expr)
	}
	// A call that outlives its time limit leaves a goroutine behind that cannot be stopped, so
	// the first time-out ends the whole list: at most one leaked goroutine per process, and the
	// list is built once per process.
	fmt.Fprintf(&b, "\t} {\n\t\tr, ok := crbxfzTryEncode(c)\n\t\tif !ok {\n\t\t\tbreak\n\t\t}\n\t\tif len(r) > 0 && len(r) <= %d {\n\t\t\tout = append(out, r)\n\t\t}\n\t}\n\treturn out\n}\n", MaxEncoderSeedBytes)
	b.WriteString("\nvar (\n\tcrbxfzEncOnce sync.Once\n\tcrbxfzEncOut  [][]byte\n)\n\nfunc crbxfzEncoderSeedsOnce() [][]byte {\n\tcrbxfzEncOnce.Do(func() { crbxfzEncOut = crbxfzEncoderSeeds() })\n\treturn crbxfzEncOut\n}\n")
	b.WriteString("\n// crbxfzTryEncode reports false only when the call did not finish in time.\nfunc crbxfzTryEncode(f func() []byte) ([]byte, bool) {\n\tdone := make(chan []byte, 1)\n\tgo func() {\n\t\tdefer func() {\n\t\t\tif recover() != nil {\n\t\t\t\tdone <- nil\n\t\t\t}\n\t\t}()\n\t\tdone <- f()\n\t}()\n\tselect {\n\tcase r := <-done:\n\t\treturn r, true\n\tcase <-time.After(300 * time.Millisecond):\n\t\treturn nil, false\n\t}\n}\n")
	imports = "\t\"sync\"\n\t\"time\"\n\ttarget " + fmt.Sprintf("%q", pkgPath) + "\n"
	if needBuf {
		imports = "\t\"bytes\"\n" + imports
	}
	return imports, b.String()
}
