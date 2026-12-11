package main

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"regexp"
	"strconv"
	"strings"
)

var fenceRe = regexp.MustCompile("(?s)```([a-zA-Z]*)[ \t]*\n(.*?)\n```")

// ExtractFile takes the Go file out of a model reply: exactly one fenced block.
func ExtractFile(reply string) (string, error) {
	m := fenceRe.FindAllStringSubmatch(reply, -1)
	switch len(m) {
	case 0:
		return "", fmt.Errorf("no fenced code block in the reply")
	case 1:
		if l := strings.ToLower(m[0][1]); l != "go" && l != "golang" && l != "" {
			return "", fmt.Errorf("the fenced block is %q, not Go", m[0][1])
		}
		return m[0][2] + "\n", nil
	}
	return "", fmt.Errorf("%d fenced code blocks in the reply, want exactly one", len(m))
}

// deniedImports are refused by the text check. net also covers net/http and the
// other net/ packages.
var deniedImports = []string{"os/exec", "net", "syscall", "unsafe", "plugin", "C"}

var outsidePath = regexp.MustCompile(`^(/|~|[A-Za-z]:\\)|(^|[/\\])\.\.([/\\]|$)`)

// CheckSafety is a text check of a generated file: it does not run anything and
// is not a security boundary (the isolated zone is). It returns the reason for a
// rejection, "" when the file passes.
func CheckSafety(src string) string {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "harness_test.go", src, parser.ImportsOnly|parser.SkipObjectResolution)
	if err != nil {
		return "does not parse: " + FirstLines(err.Error(), 1)
	}
	for _, im := range f.Imports {
		p, _ := strconv.Unquote(im.Path.Value)
		for _, d := range deniedImports {
			if p == d || strings.HasPrefix(p, d+"/") {
				return "imports " + p
			}
		}
	}
	full, err := parser.ParseFile(fset, "harness_test.go", src, parser.SkipObjectResolution)
	if err != nil {
		return "does not parse: " + FirstLines(err.Error(), 1)
	}
	reason := ""
	ast.Inspect(full, func(n ast.Node) bool {
		if bl, ok := n.(*ast.BasicLit); ok && bl.Kind == token.STRING && reason == "" {
			if s, err := strconv.Unquote(bl.Value); err == nil && outsidePath.MatchString(s) {
				reason = "names a path outside the temp copy: " + strconv.Quote(Short(s, 40))
			}
		}
		return true
	})
	return reason
}

// Short cuts s to n bytes.
func Short(s string, n int) string {
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}
