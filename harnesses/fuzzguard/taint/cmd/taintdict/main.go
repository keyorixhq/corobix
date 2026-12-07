// Command taintdict mines a key vocabulary from Go package sources: every
// identifier-like string literal (3-40 bytes, [A-Za-z][A-Za-z0-9_]*), case preserved (MySQL DSN keys are case-sensitive),
// de-duplicated, sorted. It is a mechanical dictionary for DSN/option fuzzing:
// it does not know which keys read files. Usage: taintdict DIR... > keys.txt
package main

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

var ident = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]{2,39}$`)

func main() {
	set := map[string]bool{}
	for _, dir := range os.Args[1:] {
		fset := token.NewFileSet()
		files, _ := filepath.Glob(filepath.Join(dir, "*.go"))
		for _, f := range files {
			if strings.HasSuffix(f, "_test.go") {
				continue
			}
			af, err := parser.ParseFile(fset, f, nil, 0)
			if err != nil {
				continue
			}
			ast.Inspect(af, func(n ast.Node) bool {
				if bl, ok := n.(*ast.BasicLit); ok && bl.Kind == token.STRING {
					if s, err := strconv.Unquote(bl.Value); err == nil && ident.MatchString(s) {
						set[s] = true
					}
				}
				return true
			})
		}
	}
	var ks []string
	for k := range set {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	for _, k := range ks {
		fmt.Println(k)
	}
}
