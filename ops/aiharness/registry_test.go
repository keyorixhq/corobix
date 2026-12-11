package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const crashCanary = "CRASH_INPUT_BYTES_5e5e1d"

// fakeCrbx stands in for crbx-fz: every verb writes the canary where a real run
// would put a crash input (stdout, stderr, logs, detail columns, JSON fields).
func fakeCrbx(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "crbx-fz")
	write(t, p, `#!/bin/sh
C=`+crashCanary+`
case "$1" in
check) echo $C >&2; echo '{"targets":1,"violations":[],"seed_failures":[],"note":"'$C'"}';;
plant)
  while [ $# -gt 0 ]; do [ "$1" = --out ] && out=$2; shift; done
  mkdir -p $out/logs; echo $C > $out/logs/x.log
  printf 'gen\tlib\toutcome\tdetail\nai\tclean\tcontrol-ok\t%s\n' $C > $out/controls.tsv
  printf 'defect\tgen\tlib\toutcome\tdetail\trerun\tfirst\nplanted\tai\tclean\tkilled-by-fuzz\t%s\t\t\n' $C > $out/results.tsv
  echo $C;;
health) echo $C >&2; echo '{"target":"x","mutants":4,"killed":3,"control":"ok","results":[{"was":"'$C'"}]}';;
esac
`)
	if err := os.Chmod(p, 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestNoCrashBytesInAuditOrReport(t *testing.T) {
	plan := writePlan(t, planTargetRow)
	cmd, _ := fakeModel(t, fence(goodHarness))
	c := newConfig(t, plan, cmd, fakeCrbx(t), true)
	c.Attempts = 1
	res := c.RunFunction(c.Plan.Rows[0])
	if res.Verdict != VSuccess || res.KillRate != 0.75 {
		t.Fatalf("the fake stages should give a success: %+v", res)
	}
	var rep bytes.Buffer
	WriteReport(&rep, []FuncResult{res})
	if strings.Contains(rep.String(), crashCanary) {
		t.Error("crash bytes in the report")
	}
	if hit := leaks(t, c.Audit, crashCanary); len(hit) > 0 {
		t.Errorf("crash bytes in the audit record: %v", hit)
	}
	r := readRecord(t, AttemptDir(c.Audit, "mini", "mini.Parse", 1))
	for _, s := range r.Stages {
		if s.Name != "compile" && s.LogSHA == "" && s.Name != "planted" {
			t.Errorf("stage %s has no log hash", s.Name)
		}
		if s.Head != "" {
			t.Errorf("stage %s stores log lines", s.Name)
		}
	}
}

// The scanner of the test above must fire on a record that does hold the bytes
// (a test that cannot fail proves nothing).
func TestLeakScannerFires(t *testing.T) {
	dir := t.TempDir()
	rec := AttemptRecord{Function: "f", Stages: []StageRecord{{Name: "health", Head: "boom " + crashCanary}}}
	if err := WriteAttempt(dir, rec, "p", "r", ""); err != nil {
		t.Fatal(err)
	}
	if len(leaks(t, dir, crashCanary)) == 0 {
		t.Fatal("the scanner did not see the bytes")
	}
}

func TestCompileHeadKeepsOnlyCompilerLines(t *testing.T) {
	plan := writePlan(t, planTargetRow)
	cmd, _ := fakeModel(t, fence(brokenHarness))
	c := newConfig(t, plan, cmd, "/nonexistent/crbx-fz", true)
	c.Attempts = 1
	c.RunFunction(c.Plan.Rows[0])
	r := readRecord(t, AttemptDir(c.Audit, "mini", "mini.Parse", 1))
	last := r.Stages[len(r.Stages)-1]
	if last.Name != "compile" || last.Verdict != "fail" || !strings.Contains(last.Head, "undefined: mini.Nope") || strings.Contains(last.Head, c.WorkRoot) {
		t.Errorf("%+v", last)
	}
	if strings.Count(last.Head, "\n") > 40 {
		t.Error("more than 40 lines")
	}
}
