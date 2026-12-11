package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/keyorixhq/corobix/engine/health"
)

func TestPrintHealthShowsReach(t *testing.T) {
	sur := func(line int, reach string) health.Outcome {
		return health.Outcome{Mutant: health.Mutant{Operator: "cmp-flip", Line: line, Was: "==", Now: "!="}, Verdict: health.Survived, Reach: reach}
	}
	var b bytes.Buffer
	printHealth(&b, health.Report{Target: "p.F", Control: health.ControlOK, Mutants: 3, Survived: 3,
		SurvivedReached: 2, SurvivedNotReached: 1,
		Results: []health.Outcome{sur(1, health.Reached), sur(2, health.Reached), sur(3, health.NotReached)}})
	for _, want := range []string{"line 1: == -> != [reached]", "line 3: == -> != [not-reached]", "survivors reached: 2", "survivors not-reached: 1"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("missing %q in\n%s", want, b.String())
		}
	}
	if strings.Contains(b.String(), "survivors unknown") {
		t.Errorf("an empty class is printed:\n%s", b.String())
	}
}
