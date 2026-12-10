package finding

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/keyorixhq/corobix/engine/run"
	"github.com/keyorixhq/corobix/engine/triage"
)

func withLabel(label string, own []triage.Frame) run.Finding {
	f := sample(triage.ClassPanicIndex, "index out of range [5] with length 3")
	f.Rating.Label = label
	f.Own = own
	return f
}

func TestProposeRules(t *testing.T) {
	lib := []triage.Frame{{File: "/mod/p/p.go", Line: 14}}
	h := []triage.Frame{{File: "/mod/.crbx-fz/harness/x_test.go", Line: 3}}
	cases := []struct {
		name, fault, verdict string
		f                    run.Finding
	}{
		{"defect", FaultLibrary, VerdictLibraryDefect, withLabel("DEFECT", lib)},
		{"vuln", FaultLibrary, VerdictLibraryDefect, withLabel("POSSIBLE VULNERABILITY", lib)},
		{"by-design", FaultLibrary, VerdictExpectedRejection, withLabel("BY-DESIGN", lib)},
		{"needs-human", FaultUnknown, VerdictUnresolved, withLabel("NEEDS HUMAN", lib)},
		{"no-frames", FaultUnknown, VerdictUnresolved, withLabel("DEFECT", nil)},
		{"harness-only", FaultHarness, VerdictHarnessDefect, withLabel("DEFECT", h)},
		{"mixed-frames-not-harness", FaultLibrary, VerdictLibraryDefect, withLabel("DEFECT", append(append([]triage.Frame{}, h...), lib...))},
	}
	for _, c := range cases {
		a := Propose(c.f)
		if a.Fault != c.fault || a.Verdict != c.verdict || a.ProposedBy != ByRule || a.ConfirmedBy != "" {
			t.Errorf("%s: got %+v", c.name, a)
		}
		if err := ValidateAttribution(a); err != nil {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

func TestProposalIsNotReportable(t *testing.T) {
	r := New(withLabel("DEFECT", []triage.Frame{{File: "/mod/p/p.go", Line: 14}}), opts())
	if err := Validate(r); err != nil {
		t.Fatal(err)
	}
	if Reportable(r) == nil {
		t.Fatal("an unconfirmed proposal must not pass the gate")
	}
	if err := Confirm(&r, "  ", VerdictLibraryDefect, time.Now()); err == nil {
		t.Fatal("confirm needs a name")
	}
	if err := Confirm(&r, "reviewer", VerdictUnresolved, time.Now()); err == nil {
		t.Fatal("cannot confirm unresolved")
	}
	if err := Confirm(&r, "reviewer", VerdictLibraryDefect, time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	if err := Reportable(r); err != nil {
		t.Fatal(err)
	}
	if r.Attribution.ConfirmedAt != "2026-12-08" || r.Attribution.ProposedBy != ByRule {
		t.Fatalf("%+v", r.Attribution)
	}
}

func TestConfirmedExpectedRejectionIsNotReportable(t *testing.T) {
	r := New(withLabel("DEFECT", []triage.Frame{{File: "/mod/p/p.go", Line: 14}}), opts())
	if err := Confirm(&r, "reviewer", VerdictExpectedRejection, time.Now()); err != nil {
		t.Fatal(err)
	}
	if Reportable(r) == nil {
		t.Fatal("only a confirmed library_defect may leave the machine")
	}
	if r.Attribution.Reason == "" || r.Attribution.Verdict != VerdictExpectedRejection {
		t.Fatalf("%+v", r.Attribution)
	}
}

func TestValidateAttributionRejects(t *testing.T) {
	good := Attribution{FaultLibrary, VerdictLibraryDefect, ByRule, "r", "", ""}
	mut := []func(*Attribution){
		func(a *Attribution) { a.Fault = "x" },
		func(a *Attribution) { a.Verdict = "x" },
		func(a *Attribution) { a.ProposedBy = "me" },
		func(a *Attribution) { a.Reason = " " },
		func(a *Attribution) { a.ConfirmedBy = "a" },
		func(a *Attribution) { a.ConfirmedAt = "2026-12-08" },
		func(a *Attribution) {
			a.ConfirmedBy, a.ConfirmedAt, a.Verdict = "a", "2026-13-40", VerdictLibraryDefect
		},
		func(a *Attribution) { a.ConfirmedBy, a.ConfirmedAt, a.Verdict = "a", "2026-12-08", VerdictUnresolved },
	}
	for i, m := range mut {
		a := good
		m(&a)
		if ValidateAttribution(a) == nil {
			t.Errorf("case %d accepted: %+v", i, a)
		}
	}
	if err := ValidateAttribution(good); err != nil {
		t.Fatal(err)
	}
}

func TestFileRoundTrip(t *testing.T) {
	r := New(withLabel("DEFECT", []triage.Frame{{File: "/mod/p/p.go", Line: 14}}), opts())
	paths, err := WriteDir(t.TempDir(), []Record{r})
	if err != nil {
		t.Fatal(err)
	}
	got, err := ReadFile(paths[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := Confirm(&got, "reviewer", VerdictLibraryDefect, time.Now()); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "x.json")
	if err := WriteFile(p, got); err != nil {
		t.Fatal(err)
	}
	back, err := ReadFile(p)
	if err != nil || Reportable(back) != nil {
		t.Fatalf("%v %+v", err, back.Attribution)
	}
}
