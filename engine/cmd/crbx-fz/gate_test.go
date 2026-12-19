package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/keyorixhq/corobix/engine/gate"
	"github.com/keyorixhq/corobix/engine/harness"
	"github.com/keyorixhq/corobix/engine/target"
)

func TestHarnessLineUnchangedWithoutGateAndOnlyExtendedWithIt(t *testing.T) {
	tg := target.Target{PkgName: "p", Name: "Parse", Status: harness.StatusValidated}
	old := "validated    p.Parse                                  "
	if got := harnessLine(tg); got != old {
		t.Fatalf("a target the gate did not see changed its line: %q", got)
	}
	tg.Gate = &gate.GateResult{Verdict: gate.VerdictPass, Compile: gate.CompileOK, SelfCrash: gate.SelfOK, Reach: gate.ReachFunction, Diff: gate.DiffNA}
	if got := harnessLine(tg); !strings.HasPrefix(got, old) || !strings.HasSuffix(got, " [gate pass: compile=ok self-crash=ok reach=function diff=n/a]") {
		t.Fatalf("passing harness: %q", got)
	}
}

func TestPrintQuickShowsGateRejectionsAsNotChecked(t *testing.T) {
	var plain bytes.Buffer
	printQuick(&plain, quickOut{Module: "m", HarnessShape: 3}, nil)
	if strings.Contains(plain.String(), "gate") {
		t.Fatalf("a run without gate data must print as before:\n%s", plain.String())
	}
	g := gate.GateResult{Verdict: gate.VerdictNoReach, Compile: gate.CompileOK, SelfCrash: gate.SelfOK, Reach: gate.ReachNone, Diff: gate.DiffNA, FirstError: "no statement"}
	var b bytes.Buffer
	printQuick(&b, quickOut{Module: "m", HarnessShape: 3, Gate: []quickGate{{Target: "p.Parse", GateResult: g}}, GateRejected: []string{"p.Parse: no-reach: no statement"}}, nil)
	for _, want := range []string{"gate no-reach", "REJECTED by the harness gate, NOT fuzzed (1 target(s))", "not \"no bugs found\"", "p.Parse: no-reach: no statement"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("missing %q in:\n%s", want, b.String())
		}
	}
}
