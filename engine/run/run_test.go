package run

import (
	"testing"

	"github.com/keyorixhq/corobix/engine/target"
	"github.com/keyorixhq/corobix/engine/triage"
)

const panicText = `panic: runtime error: index out of range [5] with length 3

goroutine 1 [running]:
example.com/m/pkg.Parse(...)
	/work/m/pkg/p.go:42 +0x1d
example.com/m/.crbx-fz/harness/pkg.FuzzCrbx_Parse.func1(0x1)
	/work/m/.crbx-fz/harness/pkg/f_test.go:20 +0x5
`

func TestAnalyzeAndLocation(t *testing.T) {
	tg := target.Target{ID: "pkg.Parse", Name: "Parse", File: "/work/m/pkg/p.go", Line: 40}
	f := Analyze(tg, Outcome{Target: tg.ID, Class: triage.ClassPanicIndex, Text: panicText}, "example.com/m")
	if f.Class != triage.ClassPanicIndex || f.Rating.Label != "DEFECT" {
		t.Fatalf("%+v", f)
	}
	if f.Signature != "panic-index:example.com/m/pkg.Parse" {
		t.Fatalf("signature %q", f.Signature)
	}
	file, line := f.Location("/work/m")
	if file != "pkg/p.go" || line != 42 {
		t.Fatalf("%s:%d", file, line)
	}
}

func TestDedupeKeepsFirstPerSignature(t *testing.T) {
	a := Finding{Signature: "x"}
	b := Finding{Signature: "x", Class: "other"}
	c := Finding{Signature: "y"}
	got := Dedupe([]Finding{a, b, c})
	if len(got) != 2 || got[0].Class != "" || got[1].Signature != "y" {
		t.Fatalf("%+v", got)
	}
}
