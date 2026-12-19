package finding

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/keyorixhq/corobix/engine/run"
	"github.com/keyorixhq/corobix/engine/target"
	"github.com/keyorixhq/corobix/engine/triage"
)

func sample(class, msg string) run.Finding {
	t := target.Target{ID: "p.Parse", PkgName: "p", Name: "Parse", File: "/mod/p/p.go", Line: 12}
	return run.Finding{
		Target: t, Class: class, Signature: "sig-" + class, Message: msg,
		Rating: triage.Rating{Label: "DEFECT", Rule: "a rule", Confidence: "high"},
		Own:    []triage.Frame{{File: "/mod/p/p.go", Line: 14}},
	}
}

func opts() Options {
	return Options{Module: "example.com/m", Version: "v0", Root: "/mod", Commit: "abc123", Now: time.Date(2026, 12, 7, 20, 0, 0, 0, time.UTC)}
}

func TestNewIsValidAndRelative(t *testing.T) {
	r := New(sample(triage.ClassPanicIndex, "index out of range [5] with length 3"), opts())
	if err := Validate(r); err != nil {
		t.Fatal(err)
	}
	if r.Location.File != "p/p.go" || r.Location.Line != 14 {
		t.Fatalf("location %+v", r.Location)
	}
	if r.Severity != "unrated" || r.Dates.Found != "2026-12-07" || r.Repro.InputKept {
		t.Fatalf("record %+v", r)
	}
	if r.Evidence != "index out of range [5] with length 3" {
		t.Fatalf("evidence %q", r.Evidence)
	}
}

func TestEvidenceOnlyForRuntimeErrors(t *testing.T) {
	for _, c := range []string{triage.ClassPanicOther, triage.ClassMismatch, triage.ClassTimeout, triage.ClassSuperlinear} {
		r := New(sample(c, "secret input bytes here"), opts())
		if r.Evidence != "" {
			t.Fatalf("%s carries evidence %q", c, r.Evidence)
		}
		b, _ := json.Marshal(r)
		if strings.Contains(string(b), "secret input") {
			t.Fatalf("%s leaks the message: %s", c, b)
		}
	}
}

func TestValidateRefusals(t *testing.T) {
	good := New(sample(triage.ClassPanicNil, "nil pointer dereference"), opts())
	cases := map[string]func(*Record){
		"schema":   func(r *Record) { r.Schema = "x" },
		"severity": func(r *Record) { r.Severity = "high" },
		"input":    func(r *Record) { r.Repro.InputKept = true },
		"abs":      func(r *Record) { r.Location.File = "/etc/passwd" },
		"dotdot":   func(r *Record) { r.Location.File = "../x.go" },
		"class":    func(r *Record) { r.Class = "bogus" },
		"date":     func(r *Record) { r.Dates.Found = "yesterday" },
		"multi":    func(r *Record) { r.Evidence = "a\nb" },
		"long":     func(r *Record) { r.Evidence = strings.Repeat("x", MaxEvidence+1) },
		"evclass":  func(r *Record) { r.Class = triage.ClassMismatch },
		"empty":    func(r *Record) { r.Module = "" },
	}
	for name, mut := range cases {
		r := good
		mut(&r)
		if Validate(r) == nil {
			t.Errorf("%s: not refused", name)
		}
	}
}

func TestWriteDirNamesBySignature(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "out")
	r := New(sample(triage.ClassSuperlinear, ""), opts())
	for i := 0; i < 2; i++ { // the same root cause overwrites its file
		paths, err := WriteDir(dir, []Record{r})
		if err != nil || len(paths) != 1 {
			t.Fatal(paths, err)
		}
	}
	ents, _ := os.ReadDir(dir)
	if len(ents) != 1 || ents[0].Name() != r.Signature+".json" {
		t.Fatalf("files %v", ents)
	}
	b, _ := os.ReadFile(filepath.Join(dir, ents[0].Name()))
	var back Record
	if err := json.Unmarshal(b, &back); err != nil || back != r {
		t.Fatalf("round trip: %v %+v", err, back)
	}
	bad := r
	bad.Repro.InputKept = true
	if _, err := WriteDir(filepath.Join(dir, "x"), []Record{bad}); err == nil {
		t.Fatal("invalid record written")
	}
}

// DUALV1: the fuzzed library version travels in the record, is optional, and is
// one short token (it cannot carry a path or free text into the registry).
func TestLibraryVersionIsRecordedAndChecked(t *testing.T) {
	o := opts()
	o.LibraryVersion = "v1.4.2"
	r := New(sample(triage.ClassPanicIndex, "index out of range [5] with length 3"), o)
	if r.LibraryVersion != "v1.4.2" || Validate(r) != nil {
		t.Fatalf("record %+v: %v", r, Validate(r))
	}
	b, _ := json.Marshal(r)
	if !strings.Contains(string(b), `"library_version":"v1.4.2"`) {
		t.Errorf("not in the JSON: %s", b)
	}
	none, _ := json.Marshal(New(sample(triage.ClassPanicIndex, "x"), opts()))
	if strings.Contains(string(none), "library_version") {
		t.Errorf("an empty version must be left out: %s", none)
	}
	for _, bad := range []string{"../etc", "v1 2", "v1\n", strings.Repeat("v", 65), "-v1"} {
		r.LibraryVersion = bad
		if Validate(r) == nil {
			t.Errorf("library_version %q was accepted", bad)
		}
	}
}

// resource-flaky is not a finding class: a record with it is refused.
func TestResourceFlakyIsNotAFindingClass(t *testing.T) {
	r := New(sample(triage.ClassResourceFlaky, ""), opts())
	err := Validate(r)
	if err == nil || !strings.Contains(err.Error(), "is not a crbx-fz class") {
		t.Fatalf("%v", err)
	}
}
