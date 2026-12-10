package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/keyorixhq/corobix/engine/finding"
	fzrun "github.com/keyorixhq/corobix/engine/run"
	"github.com/keyorixhq/corobix/engine/target"
	"github.com/keyorixhq/corobix/engine/triage"
)

func TestFindingGateAndConfirm(t *testing.T) {
	f := fzrun.Finding{
		Target: target.Target{ID: "p.Parse", PkgName: "p", Name: "Parse", File: "/mod/p/p.go", Line: 12},
		Class:  triage.ClassPanicIndex, Signature: "s", Message: "index out of range [5] with length 3",
		Rating: triage.Rating{Label: "DEFECT", Rule: "r", Confidence: "high"},
		Own:    []triage.Frame{{File: "/mod/p/p.go", Line: 14}},
	}
	rec := finding.New(f, finding.Options{Module: "m", Version: "v", Root: "/mod", Now: time.Now()})
	paths, err := finding.WriteDir(t.TempDir(), []finding.Record{rec})
	if err != nil {
		t.Fatal(err)
	}
	p := paths[0]
	var out, errb bytes.Buffer
	if rc := run0([]string{"finding", "gate", p}, &out, &errb); rc != 1 || !strings.Contains(errb.String(), "blocked") {
		t.Fatalf("gate before confirm: rc=%d %s", rc, errb.String())
	}
	out.Reset()
	errb.Reset()
	if rc := run0([]string{"finding", "confirm", "--by", "reviewer", "--verdict", "library_defect", p}, &out, &errb); rc != 0 {
		t.Fatalf("confirm rc=%d %s", rc, errb.String())
	}
	if rc := run0([]string{"finding", "gate", p}, &out, &errb); rc != 0 {
		t.Fatalf("gate after confirm rc=%d %s", rc, errb.String())
	}
	if rc := run0([]string{"finding", "confirm", "--verdict", "library_defect", p}, &out, &errb); rc != 2 {
		t.Fatalf("confirm without --by must fail, rc=%d", rc)
	}
	bad := filepath.Join(t.TempDir(), "bad.json")
	_ = os.WriteFile(bad, []byte(`{"schema":"x"}`), 0o644)
	if rc := run0([]string{"finding", "check", bad}, &out, &errb); rc != 1 {
		t.Fatalf("check bad rc=%d", rc)
	}
}

func run0(a []string, o, e *bytes.Buffer) int { return run(a, o, e) }

func TestFindingReviewCommand(t *testing.T) {
	f := fzrun.Finding{
		Target: target.Target{ID: "p.Parse", PkgName: "p", Name: "Parse", File: "/mod/p/p.go", Line: 12},
		Class:  triage.ClassPanicIndex, Signature: "s", Message: "index out of range [5] with length 3",
		Rating: triage.Rating{Label: "DEFECT", Rule: "r", Confidence: "high"},
		Own:    []triage.Frame{{File: "/mod/p/p.go", Line: 14}},
	}
	rec := finding.New(f, finding.Options{Module: "m", Version: "v", Root: "/mod", Now: time.Now()})
	paths, err := finding.WriteDir(t.TempDir(), []finding.Record{rec})
	if err != nil {
		t.Fatal(err)
	}
	p := paths[0]
	var out, errb bytes.Buffer
	code := run([]string{"finding", "review", "--by", "A", "--reach", "default_path", "--oracle", "yes", "--contract-checked", p}, &out, &errb)
	if code != 0 {
		t.Fatalf("exit %d: %s %s", code, out.String(), errb.String())
	}
	out.Reset()
	if code := run([]string{"finding", "check", p}, &out, &errb); code != 0 {
		t.Fatalf("record with a review must stay valid: %s", errb.String())
	}
	if code := run([]string{"finding", "review", "--by", "A", "--reach", "bogus", "--oracle", "yes", p}, &out, &errb); code != 2 {
		t.Fatalf("bad reach must exit 2, got %d", code)
	}
}
