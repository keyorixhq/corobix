package health

import (
	"crypto/sha256"
	"encoding/json"
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	fzrun "github.com/keyorixhq/corobix/engine/run"
	"github.com/keyorixhq/corobix/engine/target"
)

// The golden files were written by these tests on main before --operators existed
// (go test -run 'TestDefault' -update-default-golden), and are never rewritten by a
// change to the operators: they are what "the default is byte-for-byte main" means.
var updateDefaultGolden = flag.Bool("update-default-golden", false, "rewrite testdata/operators/golden (only on main, before an operator change)")

const goldenDir = "testdata/operators/golden"

// defaultFixtureFiles is every non-test Go file of every fixture the default list is pinned on.
func defaultFixtureFiles(t *testing.T) []string {
	t.Helper()
	var out []string
	for _, root := range []string{"testdata/costfix", "testdata/survclass", "testdata/calleedepth", "testdata/operators"} {
		err := filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
			if err != nil {
				return err
			}
			if !info.IsDir() && strings.HasSuffix(p, ".go") && !strings.HasSuffix(p, "_test.go") {
				out = append(out, p)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	sort.Strings(out)
	return out
}

func mutantLine(m Mutant, base string) string {
	f := m.File
	if f != "" {
		f = filepath.Base(f)
	}
	return fmt.Sprintf("%s|%s|%d:%d|%s|%s|%s|%s|%d|%x", m.Operator, m.Family, m.Line, m.col, m.Was, m.Now, f, m.Callee, m.CalleeDepth, sha256.Sum256(m.Source))
}

// defaultLists is the mutant list of every function of every fixture, the way RunWith
// builds it without --operators: own copies spread to max, and with callees the own and
// callee copies spread together, at the depths --callee-depth takes.
func defaultLists(t *testing.T) string {
	t.Helper()
	var b strings.Builder
	for _, rel := range defaultFixtureFiles(t) {
		p, err := filepath.Abs(rel)
		if err != nil {
			t.Fatal(err)
		}
		src, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		f, err := parser.ParseFile(token.NewFileSet(), p, src, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range f.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			fn, recv := fd.Name.Name, recvName(fd)
			for _, max := range []int{0, 3, 20} {
				own, err := Mutants(p, src, fn, recv, max)
				if err != nil {
					t.Fatal(err)
				}
				fmt.Fprintf(&b, "== %s %s own max=%d: %d\n", rel, display(recv, fn), max, len(own))
				for _, m := range own {
					fmt.Fprintln(&b, mutantLine(m, rel))
				}
				for depth := 1; depth <= MaxCalleeDepth; depth++ {
					all, err := Mutants(p, src, fn, recv, 0)
					if err != nil {
						t.Fatal(err)
					}
					cal, err := CalleeMutantsDepth(p, src, fn, recv, depth, 0)
					if err != nil {
						t.Fatal(err)
					}
					ms := spread(append(all, cal...), max)
					fmt.Fprintf(&b, "== %s %s callees depth=%d max=%d: %d\n", rel, display(recv, fn), depth, max, len(ms))
					for _, m := range ms {
						fmt.Fprintln(&b, mutantLine(m, rel))
					}
				}
			}
		}
	}
	return b.String()
}

func checkGolden(t *testing.T, name, got string) {
	t.Helper()
	p := filepath.Join(goldenDir, name)
	if *updateDefaultGolden {
		if err := os.MkdirAll(goldenDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		gl, wl := strings.Split(got, "\n"), strings.Split(string(want), "\n")
		for i := 0; i < len(gl) && i < len(wl); i++ {
			if gl[i] != wl[i] {
				t.Fatalf("%s differs from main at line %d:\n got  %s\n want %s", name, i+1, gl[i], wl[i])
			}
		}
		t.Fatalf("%s differs from main: %d lines, want %d", name, len(gl), len(wl))
	}
}

// Without --operators the mutant list of every fixture function, at every max and callee
// depth, is the one main gave: same copies, same order, same source bytes.
func TestDefaultMutantListIsMain(t *testing.T) {
	checkGolden(t, "default-mutants.txt", defaultLists(t))
}

// defaultReportJSON runs RunWith without --operators on a copy of the operators and costfix
// fixtures with a stub fuzz run and returns the JSON reports, with the temp root and the
// wall times (the only run-dependent values) blanked.
func defaultReportJSON(t *testing.T) string {
	t.Helper()
	old := fuzzOne
	t.Cleanup(func() { fuzzOne = old })
	// Deterministic: a copy is caught when its source has an even length.
	fuzzOne = func(_ string, _ target.Target, _ time.Duration, o fzrun.Options) fzrun.Outcome {
		if o.Overlay == "" {
			return fzrun.Outcome{}
		}
		var ov map[string]map[string]string
		b, _ := os.ReadFile(o.Overlay)
		_ = json.Unmarshal(b, &ov)
		for _, changed := range ov["Replace"] {
			src, _ := os.ReadFile(changed)
			if len(src)%2 == 0 {
				return fzrun.Outcome{Class: "panic"}
			}
		}
		return fzrun.Outcome{}
	}
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := copyTree(costFix, root); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(root, "lib", "a.go")
	var b strings.Builder
	for _, c := range []struct {
		fn, label string
		max       int
		opts      Options
	}{
		{"Scan", "own", 20, Options{NoControl: true}},
		{"Scan", "own", 1, Options{NoControl: true}},
		{"Wrap", "callees", 20, Options{NoControl: true, Callees: true}},
		{"Wrap", "callees", 2, Options{NoControl: true, Callees: true}},
		{"Count", "own", 20, Options{NoControl: true}},
		{"Wrap", "callees+cost", 20, Options{NoControl: true, Callees: true, CostMutants: true}},
	} {
		tg := target.Target{ID: "lib." + c.fn, Name: c.fn, File: file, FuzzFunc: "FuzzScan", HarnessDir: "hplain", Status: "unchecked"}
		rep, err := RunWith(root, tg, time.Second, c.max, func(string, ...interface{}) {}, c.opts)
		if err != nil {
			t.Fatal(err)
		}
		if rep.Totals != nil {
			rep.Totals.WallS = 0
		}
		js, err := json.MarshalIndent(rep, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&b, "== %s max=%d %s\n%s\n", c.fn, c.max, c.label, strings.ReplaceAll(string(js), root, "ROOT"))
	}
	return b.String()
}

// Without --operators the JSON report of RunWith is the one main gave, byte for byte
// (temp root and wall time blanked).
func TestDefaultReportJSONIsMain(t *testing.T) {
	if testing.Short() {
		t.Skip("measures coverage with go test")
	}
	checkGolden(t, "default-report.json.txt", defaultReportJSON(t))
}

// The golden comparison catches a leak: with the opt-in operators added to the set the
// default path uses, the default list is no longer main's.
func TestDefaultGoldenCatchesALeak(t *testing.T) {
	want, err := os.ReadFile(filepath.Join(goldenDir, "default-mutants.txt"))
	if err != nil {
		t.Fatal(err)
	}
	old := defaultSet
	t.Cleanup(func() { defaultSet = old })
	for _, op := range []string{OpReturnZero, OpReturnError, OpStmtDelete} {
		defaultSet = setOf(append(append([]string{}, DefaultOperators...), op))
		if defaultLists(t) == string(want) {
			t.Errorf("%s in the default set: the list still equals main's golden, the guard would not see it", op)
		}
	}
}
