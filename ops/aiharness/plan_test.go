package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadPlan(t *testing.T) {
	p, err := LoadPlan(writePlan(t, planTargetRow, "mini\tmini.Label\tcontrol\t\t"))
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Rows) != 2 || p.Rows[1].Role != "control" || len(p.SHA) != 64 || !filepath.IsAbs(p.Rows[0].Defect) {
		t.Errorf("%+v", p)
	}
	if _, ok := p.Find("mini", "mini.Label"); !ok {
		t.Error("Find")
	}
	if _, ok := p.Find("mini", "mini.Other"); ok {
		t.Error("Find invented a row")
	}
	// the hash is of the file bytes: any edit changes it
	path := writePlan(t, planTargetRow)
	a, _ := LoadPlan(path)
	b, _ := os.ReadFile(path)
	write(t, path, string(b)+"# edited\n")
	c, _ := LoadPlan(path)
	if a.SHA == c.SHA {
		t.Error("plan hash did not change")
	}
}

func TestLoadPlanErrors(t *testing.T) {
	for name, body := range map[string]string{
		"role":      "lib\tid\trole\nmini\tmini.Parse\tmaybe\n",
		"column":    "lib\tid\nmini\tmini.Parse\n",
		"duplicate": "lib\tid\trole\nmini\ta.B\ttarget\nmini\ta.B\ttarget\n",
		"empty":     "lib\tid\trole\n",
	} {
		p := filepath.Join(t.TempDir(), "p.tsv")
		write(t, p, body)
		if _, err := LoadPlan(p); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

func TestCheckFunctions(t *testing.T) {
	plan, _ := LoadPlan(writePlan(t, planTargetRow))
	ft := filepath.Join(t.TempDir(), "functions.tsv")
	write(t, ft, "lib\tid\tkind\tstatus\tscope\tprimary_code\tall_codes\tdetail\nmini\tmini.Parse\tfunc\tnot-covered\tpublic\tR-any\t\t\n")
	if err := CheckFunctions(ft, "mini", plan); err != nil {
		t.Error(err)
	}
	write(t, ft, "lib\tid\tkind\tstatus\nmini\tmini.Other\tfunc\tx\n")
	if err := CheckFunctions(ft, "mini", plan); err == nil {
		t.Error("a plan function missing from functions.tsv was accepted")
	}
}

func TestRunRefusesAFunctionNotInThePlan(t *testing.T) {
	plan := writePlan(t, planTargetRow)
	cmd, mdir := fakeModel(t, fence(goodHarness))
	dir := t.TempDir()
	rep := filepath.Join(dir, "r.tsv")
	abs, _ := filepath.Abs(mini)
	var out, errb bytes.Buffer
	rc := run([]string{"--module", abs, "--lib", "mini", "--plan", plan, "--report", rep, "--model-cmd", cmd,
		"--threshold", "0.5", "--only", "mini.Label"}, &out, &errb)
	if rc != 2 || !strings.Contains(errb.String(), "refused") {
		t.Fatalf("rc %d: %s", rc, errb.String())
	}
	if ents, _ := os.ReadDir(filepath.Join(mdir, "seen")); len(ents) != 0 {
		t.Error("the model was called for a function outside the plan")
	}
	if _, err := os.Stat(rep + "-audit"); err == nil {
		t.Error("an audit directory was created")
	}
	// the threshold is mandatory: it is set before the run
	if rc := run([]string{"--module", abs, "--lib", "mini", "--plan", plan, "--report", rep, "--model-cmd", cmd}, &out, &errb); rc != 2 {
		t.Errorf("no threshold: rc %d", rc)
	}
}

func TestRunCompileOnlyWritesReport(t *testing.T) {
	plan := writePlan(t, planTargetRow, "mini\tmini.Label\tcontrol\t\t")
	cmd, _ := fakeModel(t, fence(goodHarness))
	dir := t.TempDir()
	rep := filepath.Join(dir, "r.tsv")
	abs, _ := filepath.Abs(mini)
	var out, errb bytes.Buffer
	rc := run([]string{"--module", abs, "--lib", "mini", "--plan", plan, "--report", rep, "--model-cmd", cmd, "--model-name", "fake",
		"--threshold", "0.5", "--work", t.TempDir()}, &out, &errb)
	if rc != 0 {
		t.Fatalf("rc %d: %s", rc, errb.String())
	}
	b, _ := os.ReadFile(rep)
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) != 4 || !strings.HasPrefix(lines[0], "lib\tid\trole\tbuilds\tvalidates\tkill_rate\tplanted_caught\tattempts") {
		t.Fatalf("report:\n%s", b)
	}
	if !strings.Contains(lines[1], "compile-only") || !strings.HasPrefix(lines[3], "# totals functions=2 ") || !strings.Contains(lines[3], "cost=unknown") || !strings.Contains(lines[3], "compile-only=2") {
		t.Errorf("report:\n%s", b)
	}
	// a second run into the same report and audit is refused, nothing is overwritten
	if rc := run([]string{"--module", abs, "--lib", "mini", "--plan", plan, "--report", rep, "--model-cmd", cmd, "--threshold", "0.5"}, &out, &errb); rc != 2 {
		t.Errorf("rerun rc %d", rc)
	}
}

func TestReportCostWithPrices(t *testing.T) {
	var buf bytes.Buffer
	WriteReport(&buf, []FuncResult{
		{Lib: "l", ID: "a.B", Role: "target", Verdict: VSuccess, TokensIn: 1000, TokensOut: 100, CostSum: 0.0045, CostKnown: true, Attempts: 1, KillRate: 0.9, KillKnown: true, Builds: Pass, Valid: Pass, Planted: Pass},
		{Lib: "l", ID: "a.C", Role: "target", Verdict: VFailure, TokensIn: -1, TokensOut: -1, CostKnown: false, Attempts: 3, Reason: "x\ty"},
	})
	s := buf.String()
	if !strings.Contains(s, "0.004500") || !strings.Contains(s, "tokens_in=unknown") || !strings.Contains(s, "cost=unknown") || !strings.Contains(s, "x y") {
		t.Errorf("%s", s)
	}
}
