package vdiffsweep

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Everything is invented. SECRET* strings stand for what must never be written:
// an input name, a panic text, a stderr line.
const secret = "SECRETMARK"

const planJSON = `{
  "module": "example.com/app",
  "rows": [
    {"target":"t-a","library":"example.com/lib/a","pinned":"v1.0.0","newer":"v1.1.0","kept_inputs":"yes","input_files":3,"run_id":"a.Parse"},
    {"target":"t-b","library":"example.com/lib/b","pinned":"v2.0.0","newer":"v2.0.1","kept_inputs":"yes","input_files":1,"run_id":"b.Load"},
    {"target":"t-c","library":"example.com/lib/c","pinned":"v0.1.0","newer":"v0.2.0","kept_inputs":"no","input_files":0,"run_id":"c.Read"},
    {"target":"t-d","library":"example.com/lib/d","pinned":"v1.0.0","newer":"v1.0.1","kept_inputs":"yes","input_files":2,"run_id":"d.Run"}
  ],
  "skipped": [], "resolved": true, "lead": "x"
}`

// vdiff's JSON report for t-a: two differences, one reaching a changed function.
const reportA = `{"module":"m","target":"a.Parse","compared":true,"inputs":3,
 "differences":[
  {"input":"` + secret + `-name","input_digest":"aaaaaaaaaaaa","class":"fixed-in-latest","pinned":"panic","other":"ok","reaches_changed":["f.go Parse"]},
  {"input":"b-name","input_digest":"bbbbbbbbbbbb","class":"behaviour-change","pinned":"ok","other":"ok"}],
 "normalised":true,"word_only_inputs":0,"note":"` + secret + ` panic text",
 "focus":{"funcs":[],"changed":2,"reached":1,"sampled_inputs":3},"lead":"x"}`

const reportClean = `{"module":"m","target":"b.Load","compared":true,"inputs":1,"differences":[],"normalised":true,"word_only_inputs":0,"lead":"x"}`

type fake struct {
	calls [][]string
	hang  map[string]bool // run id that blocks until the budget is over
}

func (f *fake) run(ctx context.Context, args []string) (int, []byte, error) {
	f.calls = append(f.calls, args)
	id := args[2]
	if f.hang[id] {
		<-ctx.Done()
		return 2, []byte(secret), ctx.Err()
	}
	switch id {
	case "a.Parse":
		return 1, []byte(reportA), nil
	case "b.Load":
		return 0, []byte(reportClean), nil
	}
	return 2, []byte(secret + " build failed"), nil
}

type env struct{ plan, trees, inputs, out string }

func setup(t *testing.T) env {
	t.Helper()
	d := t.TempDir()
	e := env{filepath.Join(d, "plan.json"), filepath.Join(d, "trees"), filepath.Join(d, "inputs"), filepath.Join(d, "out")}
	if err := os.WriteFile(e.plan, []byte(planJSON), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, tr := range []string{"example.com/lib/a@v1.0.0", "example.com/lib/a@v1.1.0", "example.com/lib/b@v2.0.0", "example.com/lib/b@v2.0.1", "example.com/lib/d@v1.0.0"} { // d has no newer tree
		if err := os.MkdirAll(filepath.Join(e.trees, tr), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return e
}

func sweep(t *testing.T, f *fake, e env, extra ...string) (int, string, string) {
	t.Helper()
	var so, se bytes.Buffer
	args := append([]string{"--plan", e.plan, "--trees", e.trees, "--inputs", e.inputs, "--out", e.out}, extra...)
	code := Main(args, &so, &se, f.run)
	return code, so.String(), se.String()
}

func TestDryRunRunsAndWritesNothing(t *testing.T) {
	t.Setenv("GATE", "") // a dry run needs no gate
	e := setup(t)
	f := &fake{}
	code, out, errs := sweep(t, f, e, "--dry-run")
	if code != 0 || len(f.calls) != 0 {
		t.Fatalf("exit %d, %d runs: %s", code, len(f.calls), errs)
	}
	if _, err := os.Stat(e.out); !os.IsNotExist(err) {
		t.Error("a dry run created the output directory")
	}
	for _, want := range []string{"would run t-a", "would run t-b", "would record no-inputs for t-c", "would record no-tree for t-d", "--focus-max 200", "--against"} {
		if !strings.Contains(out, want) {
			t.Errorf("dry-run output lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "--latest") {
		t.Error("the sweep never asks the network")
	}
}

func TestRealRunNeedsTheGate(t *testing.T) {
	t.Setenv("GATE", "")
	e := setup(t)
	f := &fake{}
	if code, _, _ := sweep(t, f, e); code != 2 || len(f.calls) != 0 {
		t.Fatalf("without GATE=ALLOW: exit %d, %d runs, want 2 and 0", code, len(f.calls))
	}
	t.Setenv("GATE", "ALLOW")
	if code, _, errs := sweep(t, f, e); code != 0 || len(f.calls) != 2 {
		t.Fatalf("with GATE=ALLOW: exit %d, %d runs, want 0 and 2: %s", code, len(f.calls), errs)
	}
}

func readRecord(t *testing.T, e env, id string) Record {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(e.out, id+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var r Record
	if err := json.Unmarshal(b, &r); err != nil {
		t.Fatal(err)
	}
	return r
}

func TestRecordsHoldFeaturesOnlyAndNeverInputOrCrashText(t *testing.T) {
	t.Setenv("GATE", "ALLOW")
	e := setup(t)
	f := &fake{}
	code, out, errs := sweep(t, f, e)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errs)
	}
	a := readRecord(t, e, "t-a")
	if a.Outcome != OutDifferences || a.Differences != 2 || a.Classes["fixed-in-latest"] != 1 || a.Classes["behaviour-change"] != 1 ||
		strings.Join(a.Digests, ",") != "aaaaaaaaaaaa,bbbbbbbbbbbb" || a.Reaching != 1 || a.Focus == nil || a.Focus.Changed != 2 || a.OutputHash == "" {
		t.Errorf("t-a record = %+v", a)
	}
	if b := readRecord(t, e, "t-b"); b.Outcome != OutNoDifference || b.Inputs != 1 {
		t.Errorf("t-b record = %+v", b)
	}
	if c := readRecord(t, e, "t-c"); c.Outcome != OutNoInputs {
		t.Errorf("t-c record = %+v", c)
	}
	if d := readRecord(t, e, "t-d"); d.Outcome != OutNoTree {
		t.Errorf("t-d record = %+v", d)
	}
	if len(f.calls) != 2 {
		t.Errorf("%d replays, want 2 (rows without inputs or tree do not run)", len(f.calls))
	}
	entries, _ := os.ReadDir(e.out)
	all := out + errs
	for _, en := range entries {
		b, _ := os.ReadFile(filepath.Join(e.out, en.Name()))
		all += string(b)
	}
	if strings.Contains(all, secret) || strings.Contains(all, "b-name") {
		t.Error("an input name, a panic text or stderr reached an output")
	}
	if !strings.Contains(a.Lead, "not a finding") {
		t.Errorf("lead = %q", a.Lead)
	}
}

func TestResumeSkipsRowsWithARecord(t *testing.T) {
	t.Setenv("GATE", "ALLOW")
	e := setup(t)
	f := &fake{}
	sweep(t, f, e)
	first := len(f.calls)
	code, out, _ := sweep(t, f, e)
	if code != 0 || len(f.calls) != first {
		t.Fatalf("second run replayed again: exit %d, %d -> %d runs", code, first, len(f.calls))
	}
	if !strings.Contains(out, "skip   t-a: has a result record") {
		t.Errorf("output = %s", out)
	}
	// one record removed: only that row runs again
	os.Remove(filepath.Join(e.out, "t-b.json"))
	sweep(t, f, e)
	if len(f.calls) != first+1 || f.calls[first][2] != "b.Load" {
		t.Errorf("after removing one record: %d runs, last %v", len(f.calls), f.calls[len(f.calls)-1])
	}
}

func TestBudgetKillsTheRowAndTheSweepGoesOn(t *testing.T) {
	t.Setenv("GATE", "ALLOW")
	e := setup(t)
	f := &fake{hang: map[string]bool{"a.Parse": true}}
	start := time.Now()
	code, _, _ := sweep(t, f, e, "--row-budget", "100ms")
	if time.Since(start) > 5*time.Second {
		t.Fatal("the budget did not stop the row")
	}
	if code != 1 {
		t.Errorf("exit %d, want 1 (a row timed out)", code)
	}
	if a := readRecord(t, e, "t-a"); a.Outcome != OutTimeout {
		t.Errorf("t-a = %+v", a)
	}
	if b := readRecord(t, e, "t-b"); b.Outcome != OutNoDifference {
		t.Errorf("the row after the timeout must still run: %+v", b)
	}
}

func TestRowsWithoutRunIDOrWithUnsafeIDAreRefused(t *testing.T) {
	t.Setenv("GATE", "ALLOW")
	for name, plan := range map[string]string{
		"unresolved": strings.Replace(planJSON, `"resolved": true`, `"resolved": false`, 1),
		"traversal":  strings.Replace(planJSON, `"t-a"`, `"../evil"`, 1),
		"no run id":  strings.Replace(planJSON, `"run_id":"a.Parse"`, `"run_id":""`, 1),
	} {
		e := setup(t)
		os.WriteFile(e.plan, []byte(plan), 0o644)
		f := &fake{}
		if code, _, _ := sweep(t, f, e); code != 2 || len(f.calls) != 0 {
			t.Errorf("%s: exit %d, %d runs, want 2 and 0", name, code, len(f.calls))
		}
	}
}

func TestPassesNewerAndFocusFlagsAndNeverLatest(t *testing.T) {
	t.Setenv("GATE", "ALLOW")
	e := setup(t)
	f := &fake{}
	sweep(t, f, e, "--newer", "--focus-max", "7")
	if len(f.calls) == 0 {
		t.Fatal("no run")
	}
	got := strings.Join(f.calls[0], " ")
	if !strings.Contains(got, "--newer") || strings.Contains(got, "--against") || strings.Contains(got, "--latest") || !strings.Contains(got, "--focus-max 7") {
		t.Errorf("args = %s", got)
	}
}

func TestReadPlanTSV(t *testing.T) {
	// covered in vdiffplan; here only that the sweep accepts a TSV plan
	t.Setenv("GATE", "")
	e := setup(t)
	tsv := "target\tlibrary\tpinned\tnewer\tkept_inputs\tinput_files\trun_id\nt-a\texample.com/lib/a\tv1.0.0\tv1.1.0\tyes\t3\ta.Parse\n"
	os.WriteFile(e.plan, []byte(tsv), 0o644)
	f := &fake{}
	code, out, errs := sweep(t, f, e, "--dry-run")
	if code != 0 || !strings.Contains(out, "would run t-a") {
		t.Errorf("exit %d: %s %s", code, out, errs)
	}
}
