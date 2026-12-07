package selftest

import (
	"os"
	"testing"
	"time"

	"github.com/keyorixhq/corobix/engine/run"
	"github.com/keyorixhq/corobix/engine/target"
)

// TestSelftestEndToEnd runs the whole pipeline on the planted module. It takes
// several minutes, so it is opt-in: CRBXFZ_SELFTEST=1 go test ./selftest
func TestSelftestEndToEnd(t *testing.T) {
	if os.Getenv("CRBXFZ_SELFTEST") == "" {
		t.Skip("slow; set CRBXFZ_SELFTEST=1 to run (same as `crbx-fz selftest`)")
	}
	checks, err := Run(15*time.Second, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range checks {
		if !c.Pass {
			t.Errorf("%s: want %s, got %s", c.Name, c.Want, c.Got)
		}
	}
}

func targets(ids ...string) []target.Target {
	var ts []target.Target
	for _, id := range ids {
		ts = append(ts, target.Target{ID: id, Status: "validated"})
	}
	return ts
}

func TestEvaluateFlagsMissingAndFalsePositive(t *testing.T) {
	got := map[string]Check{}
	for _, c := range Evaluate(
		targets("planted.ParseHeader", "fixed.Join"),
		map[string]run.Outcome{
			"planted.ParseHeader": {Class: "panic-index"},
			"fixed.Join":          {Class: "superlinear-cost"},
		}) {
		got[c.Name] = c
	}
	if !got["catches planted.ParseHeader"].Pass {
		t.Error("a correctly classified planted defect should pass")
	}
	if got["catches planted.Lookup"].Pass {
		t.Error("a missing target must fail")
	}
	if got["stays quiet on fixed.Join"].Pass {
		t.Error("a finding on a control is a false positive and must fail")
	}
}

func TestEvaluateWrongClassFails(t *testing.T) {
	cs := Evaluate(targets("planted.ParseHeader"), map[string]run.Outcome{"planted.ParseHeader": {Class: "panic-nil"}})
	for _, c := range cs {
		if c.Name == "catches planted.ParseHeader" && c.Pass {
			t.Error("a planted defect reported with the wrong class must fail")
		}
	}
}

func TestExtractWritesGoFilesWithoutTxtSuffix(t *testing.T) {
	dir := t.TempDir()
	if err := Extract(dir); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"go.mod", "planted/planted.go", "fixed/fixed.go"} {
		if _, err := os.Stat(dir + "/" + f); err != nil {
			t.Errorf("missing %s: %v", f, err)
		}
	}
}
