package health

import (
	"go/parser"
	"go/token"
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
