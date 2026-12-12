package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// Failure is what the model is told about the failing replay.
type Failure struct {
	Message string // redacted, truncated
	File    string // module-relative, slash-separated; empty if no frame in the module
	Line    int
	Func    string // enclosing function with doc comment, at most 200 lines
}

var (
	frameRe = regexp.MustCompile(`^\s+(/\S+\.go):(\d+)`)
	noiseRe = regexp.MustCompile(`^\s+\S*/(runtime|testing)/\S+\.go:\d+|^\s+/\S*/go/src/`)
)

// Redact removes the reproducer values (raw and quoted) from s. Values shorter than
// 3 bytes are not redacted: they would mangle ordinary text.
func Redact(s string, repro [][]byte) string {
	for _, v := range repro {
		if len(v) < 3 {
			continue
		}
		q := strconv.Quote(string(v))
		s = strings.ReplaceAll(s, q, `"<input>"`)
		s = strings.ReplaceAll(s, q[1:len(q)-1], "<input>")
		s = strings.ReplaceAll(s, string(v), "<input>")
	}
	return s
}

// ExtractFailure reads a failing `go test` output: the message from the first
// FAIL/panic line on, the first non-test frame inside root, and its function.
func ExtractFailure(out, root string, repro [][]byte, maxMsg int) Failure {
	i := len(out)
	for _, m := range []string{"--- FAIL", "panic:"} {
		if j := strings.Index(out, m); j >= 0 && j < i {
			i = j
		}
	}
	var f Failure
	var keep []string
	for _, l := range strings.Split(out[min(i, len(out)):], "\n") {
		if m := frameRe.FindStringSubmatch(l); m != nil && f.File == "" && strings.HasPrefix(m[1], root+"/") && !strings.HasSuffix(m[1], "_test.go") {
			f.File = strings.TrimPrefix(m[1], root+"/")
			f.Line, _ = strconv.Atoi(m[2])
		}
		if !noiseRe.MatchString(l) {
			keep = append(keep, l)
		}
	}
	msg := Redact(strings.ReplaceAll(strings.Join(keep, "\n"), root, "<module>"), repro)
	if len(msg) > maxMsg {
		msg = msg[:maxMsg] + "\n...[truncated]"
	}
	f.Message = msg
	if f.File != "" {
		f.Func = enclosingFunc(filepath.Join(root, filepath.FromSlash(f.File)), f.Line)
	}
	return f
}

func enclosingFunc(file string, line int) string {
	src, err := os.ReadFile(file)
	if err != nil {
		return ""
	}
	fs := token.NewFileSet()
	af, err := parser.ParseFile(fs, file, src, parser.ParseComments)
	if err != nil {
		return ""
	}
	for _, d := range af.Decls {
		fd, ok := d.(*ast.FuncDecl)
		if !ok || fs.Position(fd.Pos()).Line > line || fs.Position(fd.End()).Line < line {
			continue
		}
		start := fd.Pos()
		if fd.Doc != nil {
			start = fd.Doc.Pos()
		}
		body := string(src[fs.Position(start).Offset:fs.Position(fd.End()).Offset])
		if ls := strings.Split(body, "\n"); len(ls) > 200 {
			body = strings.Join(ls[:200], "\n") + "\n// ...[cut]"
		}
		return body
	}
	return ""
}
