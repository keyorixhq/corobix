package sarif

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/keyorixhq/corobix/engine/run"
	"github.com/keyorixhq/corobix/engine/target"
	"github.com/keyorixhq/corobix/engine/triage"
)

func finding(class, label, msg string) run.Finding {
	return run.Finding{
		Target:    target.Target{ID: "pkg.Parse", PkgName: "pkg", Name: "Parse", File: "/m/pkg/p.go", Line: 10},
		Class:     class,
		Signature: class + ":pkg.Parse",
		Message:   msg,
		Rating:    triage.Rating{Label: label, Rule: "because"},
		Own:       []triage.Frame{{Func: "pkg.Parse", File: "/m/pkg/p.go", Line: 42}},
	}
}

func TestBuildShapeAndLocation(t *testing.T) {
	l := Build("1.2.3", []run.Finding{finding(triage.ClassPanicIndex, "DEFECT", "runtime error: index out of range [5] with length 3")}, "/m")
	var buf bytes.Buffer
	if err := Write(&buf, l); err != nil {
		t.Fatal(err)
	}
	var back map[string]any
	if err := json.Unmarshal(buf.Bytes(), &back); err != nil {
		t.Fatal(err)
	}
	if back["version"] != "2.1.0" {
		t.Fatalf("version %v", back["version"])
	}
	r := l.Runs[0].Results[0]
	if r.RuleID != "crbx-fz/panic-index" || r.Level != "error" {
		t.Fatalf("rule/level: %s %s", r.RuleID, r.Level)
	}
	loc := r.Locations[0].PhysicalLocation
	if loc.ArtifactLocation.URI != "pkg/p.go" || loc.Region.StartLine != 42 || loc.ArtifactLocation.URIBaseID != "%SRCROOT%" {
		t.Fatalf("location: %+v", loc)
	}
	if !strings.Contains(r.Message.Text, "index out of range [5] with length 3") {
		t.Fatalf("runtime message missing: %s", r.Message.Text)
	}
	if len(l.Runs[0].Tool.Driver.Rules) != 1 {
		t.Fatalf("rules: %d", len(l.Runs[0].Tool.Driver.Rules))
	}
}

// A panic message written by the code under test can contain the input that
// caused it; it must never reach the report.
func TestNoPanicTextFromCodeUnderTest(t *testing.T) {
	secret := "bad header: s3cr3t-crash-bytes"
	for _, c := range []string{triage.ClassPanicOther, triage.ClassMismatch, triage.ClassAlloc, triage.ClassTimeout} {
		l := Build("v", []run.Finding{finding(c, "NEEDS HUMAN", secret)}, "/m")
		var buf bytes.Buffer
		_ = Write(&buf, l)
		if strings.Contains(buf.String(), "s3cr3t") {
			t.Fatalf("class %s leaked the panic text: %s", c, buf.String())
		}
	}
}

func TestFingerprintStableAndDistinct(t *testing.T) {
	if Fingerprint("a") != Fingerprint("a") || Fingerprint("a") == Fingerprint("b") {
		t.Fatal("fingerprint must be stable and distinct")
	}
	if len(Fingerprint("a")) != 32 {
		t.Fatalf("length %d", len(Fingerprint("a")))
	}
}

func TestLevels(t *testing.T) {
	for label, want := range map[string]string{"DEFECT": "error", "POSSIBLE VULNERABILITY": "warning", "NEEDS HUMAN": "note", "BY-DESIGN": "note"} {
		if got := Level(label); got != want {
			t.Errorf("%s: %s want %s", label, got, want)
		}
	}
}

func TestEmptyIsValid(t *testing.T) {
	l := Build("v", nil, "/m")
	var buf bytes.Buffer
	_ = Write(&buf, l)
	if !strings.Contains(buf.String(), `"results": []`) {
		t.Fatalf("empty results must be an array: %s", buf.String())
	}
}

func TestLocationFallsBackToDeclaration(t *testing.T) {
	f := finding(triage.ClassTimeout, "POSSIBLE VULNERABILITY", "")
	f.Own = nil
	file, line := f.Location("/m")
	if file != "pkg/p.go" || line != 10 {
		t.Fatalf("%s:%d", file, line)
	}
}

// resource-flaky is reported apart and is never a SARIF result or rule.
func TestResourceFlakyIsNotAResult(t *testing.T) {
	l := Build("1", []run.Finding{
		finding(triage.ClassResourceFlaky, "NEEDS HUMAN", ""),
		finding(triage.ClassTimeout, "POSSIBLE VULNERABILITY", ""),
	}, "/m")
	rs := l.Runs[0].Results
	if len(rs) != 1 || rs[0].RuleID != "crbx-fz/timeout" {
		t.Fatalf("results %+v", rs)
	}
	for _, r := range l.Runs[0].Tool.Driver.Rules {
		if strings.Contains(r.ID, triage.ClassResourceFlaky) {
			t.Fatalf("rule %s", r.ID)
		}
	}
}
