// Package finding is the record crbx-fz hands to the corobix findings registry:
// one JSON file per root cause. It
// is the same record the registry already keeps, not a second format: the field
// names (title, module, class, severity, dates, repro, signature, triage) are
// the registry's, and what only a person or the intake step can know (id,
// scope, disposition, who it was reported to) is left out for intake to fill.
//
// What is deliberately not in the file: the crashing input. The record names a
// command that finds the failure again, and the only text taken from the run is
// the message of a Go runtime error (see run.Finding.RuntimeMessage).
package finding

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/keyorixhq/corobix/engine/run"
	"github.com/keyorixhq/corobix/engine/sarif"
	"github.com/keyorixhq/corobix/engine/triage"
)

// Schema names the record version. Intake refuses a record with another value.
const Schema = "crbx-fz.finding/v1"

// Record is one root cause found by crbx-fz.
type Record struct {
	Schema    string   `json:"schema"`
	Title     string   `json:"title"`
	Module    string   `json:"module"`
	Class     string   `json:"class"`
	Severity  string   `json:"severity"`  // always "unrated": a person rates it at intake
	Signature string   `json:"signature"` // stable id of the root cause across runs and machines
	Source    Source   `json:"source"`
	Triage    Triage   `json:"triage"`
	Location  Location `json:"location"`
	Commit    string   `json:"commit,omitempty"` // revision of the code under test
	// LibraryVersion is the version of the library that was fuzzed (module
	// version or tag), so that a finding found on the pinned version and one
	// found on the newer version of a dual-version run (DUALV1) are told apart.
	// Optional and additive to v1; the registry keeps it as crbxfz.library_version
	// and, when the record has no `versions` yet, as `versions`.
	LibraryVersion string `json:"library_version,omitempty"`
	Evidence       string `json:"evidence,omitempty"`
	Repro          Repro  `json:"repro"`
	Dates          Dates  `json:"dates"`
	// Attribution is a proposal (fault and verdict) until a person confirms it;
	// see attribution.go. Additive to crbx-fz.finding/v1.
	Attribution Attribution `json:"attribution"`
	// Review is the person's pre-report checks (see review.go). Optional and
	// additive to v1: nil means not reviewed. The reportable gate ignores it.
	Review *Review `json:"review,omitempty"`
}

// Source says which tool produced the record.
type Source struct {
	Tool    string `json:"tool"`
	Version string `json:"version"`
	Target  string `json:"target"`
}

// Triage is the engine's own rating and the rule behind it.
type Triage struct {
	Label      string `json:"label"`
	Rule       string `json:"rule"`
	Confidence string `json:"confidence"`
}

// Location is a path relative to the module root and a line.
type Location struct {
	File string `json:"file"`
	Line int    `json:"line"`
}

// Repro tells how to see the failure again. The input is never kept.
type Repro struct {
	Command   string `json:"command"`
	InputKept bool   `json:"input_kept"`
}

// Dates uses the registry's date layout (YYYY-MM-DD).
type Dates struct {
	Found string `json:"found"`
}

// Options is what New needs besides the finding.
type Options struct {
	Module  string // module path of the code under test
	Version string // crbx-fz version
	Root    string // module directory, locations are made relative to it
	Commit  string // revision under test, may be empty
	// LibraryVersion is the version of the fuzzed library, may be empty.
	LibraryVersion string
	Now            time.Time // found date
}

// New builds the record of a finding.
func New(f run.Finding, o Options) Record {
	file, line := f.Location(o.Root)
	if line < 1 {
		line = 1
	}
	return Record{
		Schema:         Schema,
		Title:          f.Target.DisplayName() + " " + triage.Describe(f.Class),
		Module:         o.Module,
		Class:          f.Class,
		Severity:       "unrated",
		Signature:      sarif.Fingerprint(f.Signature),
		Source:         Source{Tool: "crbx-fz", Version: o.Version, Target: f.Target.ID},
		Triage:         Triage{Label: f.Rating.Label, Rule: f.Rating.Rule, Confidence: f.Rating.Confidence},
		Location:       Location{File: filepath.ToSlash(file), Line: line},
		Commit:         o.Commit,
		LibraryVersion: o.LibraryVersion,
		Evidence:       f.RuntimeMessage(),
		Repro:          Repro{Command: "crbx-fz quick --target '" + f.Target.ID + "' .", InputKept: false},
		Dates:          Dates{Found: o.Now.UTC().Format("2006-01-02")},
		Attribution:    Propose(f),
	}
}

var classes = map[string]bool{
	triage.ClassPanicIndex: true, triage.ClassPanicNil: true, triage.ClassPanicOther: true,
	triage.ClassStack: true, triage.ClassOOM: true, triage.ClassAlloc: true, triage.ClassTimeout: true,
	triage.ClassSuperlinear: true, triage.ClassMismatch: true, triage.ClassUnknown: true,
	triage.ClassCSanitizer: true, triage.ClassCFault: true, triage.ClassSibling: true,
}

// versionRe is what a library version may look like: a module version, a pseudo
// version or a tag. One short token, nothing that could carry a path or text.
var versionRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$`)

// MaxEvidence is the longest evidence text a record may carry.
const MaxEvidence = 160

// Validate checks what intake relies on, including the rule that no crash
// bytes travel in the record.
func Validate(r Record) error {
	var errs []string
	bad := func(f string, a ...interface{}) { errs = append(errs, fmt.Sprintf(f, a...)) }
	if r.Schema != Schema {
		bad("schema is %q, want %q", r.Schema, Schema)
	}
	for name, v := range map[string]string{
		"title": r.Title, "module": r.Module, "class": r.Class, "signature": r.Signature,
		"source.tool": r.Source.Tool, "source.target": r.Source.Target,
		"location.file": r.Location.File, "repro.command": r.Repro.Command, "dates.found": r.Dates.Found,
	} {
		if strings.TrimSpace(v) == "" {
			bad("%s is empty", name)
		}
	}
	if !classes[r.Class] {
		bad("class %q is not a crbx-fz class", r.Class)
	}
	if r.LibraryVersion != "" && !versionRe.MatchString(r.LibraryVersion) {
		bad("library_version %q is not a module version or tag (letters, digits, . _ + -; at most 64 bytes)", r.LibraryVersion)
	}
	if r.Severity != "unrated" {
		bad("severity must be \"unrated\" (a person rates it at intake), got %q", r.Severity)
	}
	if r.Location.Line < 1 {
		bad("location.line must be >= 1")
	}
	if r.Repro.InputKept {
		bad("repro.input_kept must be false: crash input is never stored in a record")
	}
	if filepath.IsAbs(r.Location.File) || strings.Contains(r.Location.File, "..") {
		bad("location.file %q must be relative to the module root", r.Location.File)
	}
	if _, err := time.Parse("2006-01-02", r.Dates.Found); err != nil {
		bad("dates.found %q is not YYYY-MM-DD", r.Dates.Found)
	}
	if len(r.Evidence) > MaxEvidence || strings.ContainsAny(r.Evidence, "\n\r") {
		bad("evidence must be one line of at most %d bytes", MaxEvidence)
	}
	if r.Evidence != "" && r.Class != triage.ClassPanicIndex && r.Class != triage.ClassPanicNil {
		bad("evidence is only allowed for Go runtime errors (panic-index, panic-nil), class is %q", r.Class)
	}
	if err := ValidateAttribution(r.Attribution); err != nil {
		errs = append(errs, err.Error())
	}
	if err := ValidateReview(r.Review); err != nil {
		errs = append(errs, err.Error())
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

// FileName is the file a record is written to. It follows the signature, so a
// run that meets the same root cause again overwrites the same file.
func FileName(r Record) string { return r.Signature + ".json" }

// WriteDir writes one validated record per file into dir, creating it. It
// returns the paths written.
func WriteDir(dir string, recs []Record) ([]string, error) {
	for _, r := range recs {
		if err := Validate(r); err != nil {
			return nil, fmt.Errorf("finding %s: %w", r.Source.Target, err)
		}
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	var paths []string
	for _, r := range recs {
		b, err := json.MarshalIndent(r, "", "  ")
		if err != nil {
			return paths, err
		}
		p := filepath.Join(dir, FileName(r))
		if err := os.WriteFile(p, append(b, '\n'), 0o644); err != nil {
			return paths, err
		}
		paths = append(paths, p)
	}
	return paths, nil
}
