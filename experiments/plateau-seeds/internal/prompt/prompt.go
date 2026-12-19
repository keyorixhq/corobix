// Package prompt renders the constraint prompt for one stalled target from the
// uncovered-blocks JSON. Rendering is a pure function of its inputs (no
// clock, no network, no randomness): same inputs, same bytes.
package prompt

import (
	"bytes"
	_ "embed"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strings"
	"text/template"

	"github.com/keyorixhq/corobix-private/experiments/plateau-seeds/internal/corpus"
	"github.com/keyorixhq/corobix-private/experiments/plateau-seeds/internal/uncovered"
)

//go:embed prompt.tmpl
var tmplText string

// Template returns the committed template text.
func Template() string { return tmplText }

type Options struct {
	Report       *uncovered.Report
	Harness      *corpus.Harness
	HarnessLabel string // path shown in the prompt (stable, repo-relative)
	Resolve      func(profileFile string) (string, error)
	MaxBlocks    int // uncovered blocks listed (default 25)
	MaxFuncs     int // functions whose source is included (default 3)
	MaxFuncLines int // per-function line cap (default 150)
	MaxExamples  int // existing seeds shown (default 2)
	NCand        int // candidates requested (default 20)
	MaxArgBytes  int // payload cap stated to the model (default 256)
}

type funcView struct{ Name, File, Text string }

type data struct {
	Target       string
	Harness      *corpus.Harness
	HarnessLabel string
	ExampleSeeds []string
	Funcs        []funcView
	Blocks       []uncovered.Block
	Omitted      int
	NCand        int
	MaxArgBytes  int
}

func rule(t string) string {
	switch corpus.Canon(t) {
	case "[]byte":
		return `[]byte("<Go quoted string, \xNN for any byte>")`
	case "string":
		return `string("<Go quoted string>")`
	case "bool":
		return `bool(true) or bool(false)`
	case "byte":
		return `byte(<0..255>)`
	case "rune":
		return `rune(<integer code point>)`
	case "float32", "float64":
		return corpus.Canon(t) + `(<decimal number>)`
	}
	return corpus.Canon(t) + `(<integer>)`
}

// Render produces the prompt text.
func Render(o Options) (string, error) {
	def := func(p *int, v int) {
		if *p <= 0 {
			*p = v
		}
	}
	def(&o.MaxBlocks, 25)
	def(&o.MaxFuncs, 3)
	def(&o.MaxFuncLines, 150)
	def(&o.MaxExamples, 2)
	def(&o.NCand, 20)
	def(&o.MaxArgBytes, 256)
	if o.Report == nil || o.Harness == nil || o.Resolve == nil {
		return "", fmt.Errorf("prompt: Report, Harness and Resolve are required")
	}
	if len(o.Report.Blocks) == 0 {
		return "", fmt.Errorf("prompt: report has no uncovered blocks")
	}
	d := data{
		Target: o.Report.Target, Harness: o.Harness, HarnessLabel: o.HarnessLabel,
		NCand: o.NCand, MaxArgBytes: o.MaxArgBytes,
	}
	if d.Target == "" {
		d.Target = o.Harness.Name
	}
	blocks := o.Report.Blocks
	if len(blocks) > o.MaxBlocks {
		d.Omitted = len(blocks) - o.MaxBlocks
		blocks = blocks[:o.MaxBlocks]
	}
	d.Blocks = blocks
	if n := min(o.MaxExamples, len(o.Harness.Seeds)); n > 0 {
		d.ExampleSeeds = o.Harness.Seeds[:n]
	}
	// Functions in order of first appearance among the listed blocks; the `!`
	// markers use every uncovered block of the report, not just the listed ones.
	type fk struct{ file, fn string }
	seen := map[fk]bool{}
	for _, b := range blocks {
		k := fk{b.File, b.Func}
		if seen[k] || len(d.Funcs) >= o.MaxFuncs || b.Func == "(package level)" {
			continue
		}
		seen[k] = true
		fv, err := funcSource(o, b.File, b.Func)
		if err != nil {
			return "", err
		}
		d.Funcs = append(d.Funcs, fv)
	}
	t, err := template.New("prompt").Funcs(template.FuncMap{
		"inc":  func(i int) int { return i + 1 },
		"add":  func(i, n int) int { return i + n },
		"rule": rule,
	}).Parse(tmplText)
	if err != nil {
		return "", err
	}
	var buf bytes.Buffer
	if err := t.Execute(&buf, d); err != nil {
		return "", err
	}
	return buf.String(), nil
}

func funcSource(o Options, file, name string) (funcView, error) {
	path, err := o.Resolve(file)
	if err != nil {
		return funcView{}, err
	}
	src, err := os.ReadFile(path)
	if err != nil {
		return funcView{}, err
	}
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, path, src, 0)
	if err != nil {
		return funcView{}, err
	}
	var fd *ast.FuncDecl
	for _, d := range f.Decls {
		if x, ok := d.(*ast.FuncDecl); ok && x.Body != nil && uncovered.FuncName(x) == name {
			fd = x
		}
	}
	if fd == nil {
		return funcView{}, fmt.Errorf("function %s not found in %s (report and source differ?)", name, file)
	}
	lines := strings.Split(string(src), "\n")
	first, last := fset.Position(fd.Pos()).Line, fset.Position(fd.End()).Line
	mark := map[int]bool{}
	for _, b := range o.Report.Blocks {
		if b.File == file {
			for l := b.Start.Line; l <= b.End.Line; l++ {
				mark[l] = true
			}
		}
	}
	var sb strings.Builder
	for l := first; l <= last; l++ {
		if l-first >= o.MaxFuncLines {
			fmt.Fprintf(&sb, "      ... (%d more lines omitted)\n", last-l+1)
			break
		}
		m := " "
		if mark[l] {
			m = "!"
		}
		fmt.Fprintf(&sb, "%s%5d  %s\n", m, l, strings.TrimRight(lines[l-1], " \t\r"))
	}
	return funcView{Name: name, File: file, Text: sb.String()}, nil
}
