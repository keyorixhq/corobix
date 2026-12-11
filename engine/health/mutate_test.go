package health

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const src = `package p

type T struct{}

func Scan(b []byte) int {
	n := 0
	for i := 0; i < len(b); i++ {
		if b[i] == 'x' && i >= 2 {
			n++
		}
	}
	return n
}

func (t *T) Method(s string) bool {
	if len(s) > 3 {
		return true
	}
	return false
}

func Other(a, b int) bool { return a < b }
`

func TestMutantsOfOneFunctionOnly(t *testing.T) {
	ms, err := Mutants("p.go", []byte(src), "Scan", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	// i < len(b): boundary; b[i] == 'x': flip; i >= 2: boundary; if cond: negate.
	got := map[string]int{}
	for _, m := range ms {
		got[m.Operator]++
		if _, err := parser.ParseFile(token.NewFileSet(), "m.go", m.Source, 0); err != nil {
			t.Errorf("%s does not parse: %v\n%s", m.Name(), err, m.Source)
		}
		if string(m.Source) == src {
			t.Errorf("%s did not change the source", m.Name())
		}
		if strings.Contains(m.Name(), "Other") {
			t.Errorf("mutant outside the target: %s", m.Name())
		}
	}
	if got["cmp-boundary"] != 2 || got["cmp-flip"] != 1 || got["cond-negate"] != 1 || len(ms) != 4 {
		t.Fatalf("operators = %v (%d mutants)", got, len(ms))
	}
	// The function after it is untouched in every copy.
	for _, m := range ms {
		if !strings.Contains(string(m.Source), "func Other(a, b int) bool { return a < b }") {
			t.Errorf("%s changed another function", m.Name())
		}
	}
}

func TestMutantsOfAMethodAndNegation(t *testing.T) {
	ms, err := Mutants("p.go", []byte(src), "Method", "T", 0)
	if err != nil {
		t.Fatal(err)
	}
	var neg *Mutant
	for i := range ms {
		if ms[i].Operator == "cond-negate" {
			neg = &ms[i]
		}
	}
	if neg == nil || !strings.Contains(string(neg.Source), "if !(len(s) > 3) {") {
		t.Fatalf("negation missing or wrong: %+v", ms)
	}
}

func TestMutantsAreStableAndCapped(t *testing.T) {
	a, _ := Mutants("p.go", []byte(src), "Scan", "", 0)
	b, _ := Mutants("p.go", []byte(src), "Scan", "", 0)
	if len(a) != len(b) {
		t.Fatal("not stable")
	}
	for i := range a {
		if a[i].Name() != b[i].Name() {
			t.Fatalf("order differs at %d: %s vs %s", i, a[i].Name(), b[i].Name())
		}
	}
	c, _ := Mutants("p.go", []byte(src), "Scan", "", 2)
	if len(c) != 2 || c[0].Name() != a[0].Name() {
		t.Fatalf("cap gave %d mutants, first %v", len(c), c)
	}
}

func TestMutantsUnknownFunction(t *testing.T) {
	if _, err := Mutants("p.go", []byte(src), "Nope", "", 0); err == nil {
		t.Fatal("expected an error for a function that is not there")
	}
	if _, err := Mutants("p.go", []byte(src), "Scan", "T", 0); err == nil {
		t.Fatal("a plain function must not match a receiver")
	}
}

func TestWholeConditionFlipIsNotAnExtraCopy(t *testing.T) {
	const s = `package p

func F(a, b int) int {
	if a == b {
		return 1
	}
	if a != 0 && b == 3 {
		return 2
	}
	return 0
}
`
	ms, err := Mutants("p.go", []byte(s), "F", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]int{}
	for _, m := range ms {
		got[m.Operator]++
	}
	// `a == b` alone is a whole condition: negating it is its flip, so one copy.
	// In `a != 0 && b == 3` the two comparisons are parts: both flips stay.
	if got["cond-negate"] != 2 || got["cmp-flip"] != 2 || len(ms) != 4 {
		t.Fatalf("operators = %v (%d copies): %v", got, len(ms), ms)
	}
	seen := map[string]bool{}
	for _, m := range ms {
		if seen[string(m.Source)] {
			t.Errorf("two copies have the same source: %s", m.Name())
		}
		seen[string(m.Source)] = true
	}
}

func TestCalleeMutantsReachWhatAWrapperCalls(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	wrapper := write("a.go", `package p

type T struct{}

func Wrap(b []byte) int { return count(b) }

func (t *T) Run(b []byte) bool { return t.check(b) }

func (t *T) check(b []byte) bool {
	if len(b) > 2 {
		return true
	}
	return false
}

func Wrap2(b []byte) int { return Wrap2(b) }

func unrelated(a int) bool { return a < 3 }
`)
	write("b.go", `package p

func count(b []byte) int {
	n := 0
	for i := 0; i < len(b); i++ {
		n++
	}
	return n
}
`)
	write("a_test.go", `package p

func count(b []byte) int { return 0 } // a test file is never read
`)
	src, _ := os.ReadFile(wrapper)

	own, err := Mutants(wrapper, src, "Wrap", "", 0)
	if err != nil || len(own) != 0 {
		t.Fatalf("a wrapper has no change of its own: %v %v", own, err)
	}
	ms, err := CalleeMutants(wrapper, src, "Wrap", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(ms) != 1 || ms[0].Callee != "count" || filepath.Base(ms[0].File) != "b.go" || ms[0].Operator != "cmp-boundary" {
		t.Fatalf("callee copies = %+v", ms)
	}
	if !strings.Contains(string(ms[0].Source), "i <= len(b)") || !strings.Contains(ms[0].Name(), "in count") {
		t.Errorf("copy = %s\n%s", ms[0].Name(), ms[0].Source)
	}

	// A method reaches the methods of its own receiver only.
	mm, err := CalleeMutants(wrapper, src, "Run", "T", 0)
	if err != nil || len(mm) != 2 { // boundary + negate of `len(b) > 2`
		t.Fatalf("method callee copies = %v %v", mm, err)
	}
	for _, m := range mm {
		if m.Callee != "T.check" || filepath.Base(m.File) != "a.go" {
			t.Errorf("unexpected callee copy %+v", m)
		}
	}
	// The function that calls itself changes nothing in itself.
	rec, err := CalleeMutants(wrapper, src, "Wrap2", "", 0)
	if err != nil || len(rec) != 0 {
		t.Fatalf("recursive wrapper: %v %v", rec, err)
	}
}
