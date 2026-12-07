package finding

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/keyorixhq/corobix/engine/run"
	"github.com/keyorixhq/corobix/engine/triage"
)

// Fault says where the failure happened; Verdict says what it means. They are
// two axes on purpose: a panic in library code (fault library) can still be a
// deliberate guard (verdict expected_rejection).
const (
	FaultLibrary = "library"
	FaultHarness = "harness"
	FaultRunner  = "runner"
	FaultUnknown = "unknown"

	VerdictLibraryDefect     = "library_defect"
	VerdictHarnessDefect     = "harness_defect"
	VerdictExpectedRejection = "expected_rejection"
	VerdictKnownClass        = "known_class"
	VerdictUnresolved        = "unresolved"

	ByRule = "rule"
	ByLLM  = "llm"
)

var (
	faults    = map[string]bool{FaultLibrary: true, FaultHarness: true, FaultRunner: true, FaultUnknown: true}
	verdicts  = map[string]bool{VerdictLibraryDefect: true, VerdictHarnessDefect: true, VerdictExpectedRejection: true, VerdictKnownClass: true, VerdictUnresolved: true}
	proposers = map[string]bool{ByRule: true, ByLLM: true}
)

// Attribution is a proposal until a person confirms it. The engine only ever
// writes proposals (proposed_by rule, or llm when a model suggested it);
// confirmed_by is set by Confirm and nothing else.
type Attribution struct {
	Fault       string `json:"fault"`
	Verdict     string `json:"verdict"`
	ProposedBy  string `json:"proposed_by"`
	Reason      string `json:"reason"`
	ConfirmedBy string `json:"confirmed_by,omitempty"`
	ConfirmedAt string `json:"confirmed_at,omitempty"` // YYYY-MM-DD
}

// Propose derives the first proposal from facts the engine measured. It says
// "unresolved" whenever the facts do not decide.
func Propose(f run.Finding) Attribution {
	own := f.Own
	if len(own) > 0 && allInHarness(own) {
		return Attribution{FaultHarness, VerdictHarnessDefect, ByRule,
			"every frame of the code under test is inside the generated harness (.crbx-fz): the harness, not the library, failed", "", ""}
	}
	if len(own) == 0 {
		return Attribution{FaultUnknown, VerdictUnresolved, ByRule,
			"no frame of the code under test in the failure: it may come from a dependency, the runner or the harness", "", ""}
	}
	switch f.Rating.Label {
	case "BY-DESIGN":
		return Attribution{FaultLibrary, VerdictExpectedRejection, ByRule,
			"the function panics on purpose for wrong use (rating BY-DESIGN); a person must check whether the input can come from outside", "", ""}
	case "DEFECT", "POSSIBLE VULNERABILITY":
		return Attribution{FaultLibrary, VerdictLibraryDefect, ByRule,
			"failure inside the library on input it should reject (rating " + f.Rating.Label + "); not yet replayed against a fixed baseline", "", ""}
	}
	return Attribution{FaultUnknown, VerdictUnresolved, ByRule,
		"the rating is " + f.Rating.Label + ": the rules do not decide between a defect and intended behavior", "", ""}
}

func allInHarness(fr []triage.Frame) bool {
	for _, x := range fr {
		if !strings.Contains(x.File, "/.crbx-fz/") {
			return false
		}
	}
	return true
}

// ValidateAttribution checks vocabulary and the proposal/confirmation rule.
func ValidateAttribution(a Attribution) error {
	var errs []string
	bad := func(f string, x ...interface{}) { errs = append(errs, fmt.Sprintf(f, x...)) }
	if !faults[a.Fault] {
		bad("attribution.fault %q is not one of library, harness, runner, unknown", a.Fault)
	}
	if !verdicts[a.Verdict] {
		bad("attribution.verdict %q is not in the closed vocabulary", a.Verdict)
	}
	if !proposers[a.ProposedBy] {
		bad("attribution.proposed_by %q must be rule or llm", a.ProposedBy)
	}
	if strings.TrimSpace(a.Reason) == "" {
		bad("attribution.reason is empty")
	}
	if (a.ConfirmedBy == "") != (a.ConfirmedAt == "") {
		bad("attribution.confirmed_by and confirmed_at go together")
	}
	if a.ConfirmedAt != "" {
		if _, err := time.Parse("2006-01-02", a.ConfirmedAt); err != nil {
			bad("attribution.confirmed_at %q is not YYYY-MM-DD", a.ConfirmedAt)
		}
	}
	if a.ConfirmedBy != "" && a.Verdict == VerdictUnresolved {
		bad("a record cannot be confirmed while its verdict is unresolved")
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

// Confirm records a person's decision. Only this function sets confirmed_by.
// The person may change the verdict; fault follows the verdict.
func Confirm(r *Record, who, verdict string, now time.Time) error {
	who = strings.TrimSpace(who)
	if who == "" {
		return errors.New("confirm: the name of the person is required")
	}
	if !verdicts[verdict] || verdict == VerdictUnresolved {
		return fmt.Errorf("confirm: verdict %q must be one of library_defect, harness_defect, expected_rejection, known_class", verdict)
	}
	a := r.Attribution
	if a.Verdict != verdict {
		a.Reason = "changed by " + who + " from " + a.Verdict + " (proposed by " + a.ProposedBy + "): " + a.Reason
	}
	a.Verdict = verdict
	switch verdict {
	case VerdictHarnessDefect:
		a.Fault = FaultHarness
	case VerdictLibraryDefect, VerdictExpectedRejection:
		a.Fault = FaultLibrary
	}
	a.ConfirmedBy = who
	a.ConfirmedAt = now.UTC().Format("2006-01-02")
	if err := ValidateAttribution(a); err != nil {
		return err
	}
	r.Attribution = a
	return nil
}

// ErrNotConfirmed is returned by Reportable for every record a person has not
// confirmed as a library defect.
var ErrNotConfirmed = errors.New("not confirmed as a library defect by a person")

// Reportable is the gate for every step that leaves the machine (a report, an
// issue, an advisory): only a confirmed library_defect passes. A proposal from
// a rule or a model never does.
func Reportable(r Record) error {
	a := r.Attribution
	if a.ConfirmedBy == "" || a.Verdict != VerdictLibraryDefect {
		return ErrNotConfirmed
	}
	return nil
}

// ReadFile loads and validates one record.
func ReadFile(path string) (Record, error) {
	var r Record
	b, err := os.ReadFile(path)
	if err != nil {
		return r, err
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return r, fmt.Errorf("%s: %w", path, err)
	}
	if err := Validate(r); err != nil {
		return r, fmt.Errorf("%s: %w", path, err)
	}
	return r, nil
}

// WriteFile writes one validated record back to path.
func WriteFile(path string, r Record) error {
	if err := Validate(r); err != nil {
		return err
	}
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o644)
}
