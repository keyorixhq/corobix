package health

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const opsFix = "testdata/operators"

func opsSrc(t *testing.T) (string, []byte) {
	t.Helper()
	p, err := filepath.Abs(filepath.Join(opsFix, "lib", "shapes.go"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return p, b
}

func TestParseOperators(t *testing.T) {
	for in, want := range map[string]string{
		"default":                   "cond-negate,cmp-flip,cmp-boundary",
		"all":                       strings.Join(AllOperators, ","),
		"arith, return-zero":        "return-zero,arith",
		"default,stmt-delete,arith": "cond-negate,cmp-flip,cmp-boundary,stmt-delete,arith",
		"arith,arith":               "arith",
	} {
		got, err := ParseOperators(in)
		if err != nil || strings.Join(got, ",") != want {
			t.Errorf("%q: %v %v, want %s", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "nope", "arith,", "cond_negate"} {
		if _, err := ParseOperators(bad); err == nil {
			t.Errorf("%q: no error", bad)
		}
	}
}

// fixtureFuncs calls fn for every function with a body in every default fixture file.
func fixtureFuncs(t *testing.T, fn func(rel, path string, src []byte, name, recv string)) {
	t.Helper()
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
			if fd, ok := d.(*ast.FuncDecl); ok && fd.Body != nil {
				fn(rel, p, src, fd.Name.Name, recvName(fd))
			}
		}
	}
}

func lines(ms []Mutant) string {
	var b strings.Builder
	for _, m := range ms {
		b.WriteString(mutantLine(m, "") + "\n")
	}
	return b.String()
}

// The default set through the new path is the old list, and no opt-in operator leaks into
// it. The guard is shown to bite: with every operator the operators fixture differs.
func TestDefaultOperatorsAreTheOldList(t *testing.T) {
	leaked := false
	fixtureFuncs(t, func(rel, p string, src []byte, fn, recv string) {
		old, err := Mutants(p, src, fn, recv, 0)
		if err != nil {
			t.Fatal(err)
		}
		def, err := MutantsOps(p, src, fn, recv, DefaultOperators)
		if err != nil {
			t.Fatal(err)
		}
		if lines(def) != lines(old) {
			t.Errorf("%s %s: default operators differ from the old list", rel, display(recv, fn))
		}
		for _, m := range def {
			if !defaultSet[m.Operator] {
				t.Errorf("%s %s: %s leaked into the default", rel, display(recv, fn), m.Name())
			}
		}
		all, err := MutantsOps(p, src, fn, recv, AllOperators)
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasPrefix(rel, opsFix) && lines(all) != lines(old) {
			leaked = true
		}
	})
	if !leaked {
		t.Error("the opt-in operators change nothing in the operators fixture: the comparison above proves nothing")
	}
}

type want struct{ op, was, now string }

func summary(ms []Mutant) []want {
	var out []want
	for _, m := range ms {
		out = append(out, want{m.Operator, m.Was, m.Now})
	}
	return out
}

// The five shapes have no copy under the default operators and at least one under the
// opt-in ones; the obviously equivalent places (log call, string +) are skipped.
func TestOptInOperatorsOnTheFiveShapes(t *testing.T) {
	p, src := opsSrc(t)
	sentinel := `errors.New("crbx-fz health: mutant error")`
	for _, c := range []struct {
		fn, recv string
		want     []want
	}{
		{"Key", "PosError", []want{{OpReturnZero, "e.key", "nil"}}},
		{"Unwrap", "PosError", []want{{OpReturnError, "e.err", sentinel}}},
		{"WithClaims", "", []want{{OpReturnZero, "func(r *Request) {...", "*new(Option)"}, {OpArith, "++", "--"}}},
		{"Push", "Tracker", []want{{OpArith, "++", "--"}, {OpStmtDelete, "t.note(k)", "(deleted)"}}},
		{"Marshal", "", []want{{OpArith, "+", "-"}, {OpArith, "+", "-"}, {OpReturnZero, "b", "nil"}}},
	} {
		if old, err := Mutants(p, src, c.fn, c.recv, 0); err != nil || len(old) != 0 {
			t.Errorf("%s: default operators give %v %v, want none", c.fn, summary(old), err)
		}
		ms, err := MutantsOps(p, src, c.fn, c.recv, AllOperators)
		if err != nil {
			t.Fatal(err)
		}
		got := summary(ms)
		if len(got) != len(c.want) {
			t.Errorf("%s: %v, want %v", c.fn, got, c.want)
			continue
		}
		for i := range got {
			if got[i].op != c.want[i].op || got[i].now != c.want[i].now || !strings.HasPrefix(got[i].was, strings.TrimSuffix(c.want[i].was, "...")) {
				t.Errorf("%s copy %d: %v, want %v", c.fn, i, got[i], c.want[i])
			}
		}
		for _, m := range ms {
			if _, err := parser.ParseFile(token.NewFileSet(), "", m.Source, 0); err != nil {
				t.Errorf("%s: %s does not parse: %v", c.fn, m.Name(), err)
			}
		}
	}
}

// writeLib puts src as the only file of a package in a temp dir (arith types the operands
// from the files on disk) and returns its path.
func writeLib(t *testing.T, src string) (string, []byte) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "a.go")
	if err := os.WriteFile(p, []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	return p, []byte(src)
}

// The skip rules: places where the opt-in operator would be equivalent or would not build.
func TestOptInSkips(t *testing.T) {
	p, src := writeLib(t, `package x

import "log"

type S struct{ n int }

const k = 3

func F(a int, s string, f float64, xs []int) (int, string, error) {
	for i := 0; i < a; i++ {
		xs = append(xs, i+0)
	}
	s = s + "!"
	f = f + 1
	b := k + 1
	log.Println(a)
	println(a)
	if err := g(); err != nil {
		return 0, "", err
	}
	_ = b
	return a - 1, s, nil
}

func g() error { return nil }

func Z() (S, []int, *S, bool) {
	if true {
		return S{}, nil, nil, false
	}
	return S{n: 1}, []int{}, &S{}, true
}
`)
	ms, err := MutantsOps(p, src, "F", "", []string{OpReturnZero, OpReturnError, OpStmtDelete, OpArith})
	if err != nil {
		t.Fatal(err)
	}
	// Left, all on the last return: a - 1 -> 0, s -> "" (s was changed), nil -> sentinel, a - 1 -> a + 1.
	// Skipped: i++ (loop post), i+0, s + "!" (string), f + 1 (float), k + 1 (constant),
	// log.Println and println (logging), return 0, "" (already zero), err under err != nil.
	got := summary(ms)
	exp := []want{{OpReturnZero, "a - 1", "0"}, {OpReturnZero, "s", `""`}, {OpReturnError, "nil", `errors.New("crbx-fz health: mutant error")`}, {OpArith, "-", "+"}}
	if len(got) != len(exp) {
		t.Fatalf("F: %v, want %v", got, exp)
	}
	for i := range exp {
		if got[i] != exp[i] {
			t.Errorf("F copy %d: %v, want %v", i, got[i], exp[i])
		}
	}
	ms, err = MutantsOps(p, src, "Z", "", []string{OpReturnZero})
	if err != nil {
		t.Fatal(err)
	}
	// S{}, nil, nil, false are zero already; S{n: 1}, []int{}, &S{} and true are changed.
	got = summary(ms)
	exp = []want{{OpReturnZero, "S{n: 1}", "*new(S)"}, {OpReturnZero, "[]int{}", "nil"}, {OpReturnZero, "&S{}", "nil"}, {OpReturnZero, "true", "false"}}
	if len(got) != len(exp) {
		t.Fatalf("Z: %v, want %v", got, exp)
	}
	for i := range exp {
		if got[i] != exp[i] {
			t.Errorf("Z copy %d: %v, want %v", i, got[i], exp[i])
		}
	}
}
