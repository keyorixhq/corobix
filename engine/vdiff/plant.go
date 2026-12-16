package vdiff

import (
	"bufio"
	"fmt"
	"io"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Planted differences: the recall side of vdiff. An entry names a patch that is
// applied to a COPY of the other-version tree and the class vdiff must list for
// the input (named by its digest) that should expose it. The question it answers
// is "if a difference exists in the other version, does vdiff list it?". A
// recall measured on invented plants is not a recall on real upstream changes.

// ExpectByDesign is the expectation of an entry that vdiff cannot see by design
// (a result that is a pointer, map or struct is compared on the result word alone).
const ExpectByDesign = "missed-by-design"

// Outcomes of one planted entry.
const (
	Detected         = "detected"
	Missed           = "missed"
	WrongClass       = "wrong-class"
	MissedByDesign   = "missed-by-design"   // expected not to be seen, and was not
	ByDesignDetected = "by-design-detected" // expected not to be seen, but was: the premise of the entry is wrong
	HarnessError     = "harness-error"      // the entry could not be judged (patch, build, unknown input, control already differs)
)

var digestRe = regexp.MustCompile(`^[0-9a-f]{12}$`)

// PlantEntry is one row of the entries file.
type PlantEntry struct {
	ID     string
	Patch  string // path as written, relative to the entries file
	Expect string // a class, or ExpectByDesign
	Input  string // 12 hex digits of the SHA-256 of the input that should expose it
	Note   string // required for ExpectByDesign: why vdiff cannot see it
	Line   int
}

// PlantResult is the judgement of one entry.
type PlantResult struct {
	ID       string `json:"id"`
	Expect   string `json:"expect"`
	Input    string `json:"input_digest"`
	Outcome  string `json:"outcome"`
	Got      string `json:"got,omitempty"` // the class vdiff listed, if any
	Detail   string `json:"detail,omitempty"`
	Allowed  string `json:"allowed,omitempty"` // reason from the allowlist
	ByDesign string `json:"by_design,omitempty"`
}

func validClass(c string) bool {
	return c == FixedInLatest || c == RegressionInLatest || c == BehaviourChange
}

// ParsePlantEntries reads the entries file: tab separated, one entry per line,
// columns id, patch, expect, input digest, note. Blank lines and lines starting
// with # are ignored. Errors name the line, never its text.
func ParsePlantEntries(r io.Reader) ([]PlantEntry, error) {
	var out []PlantEntry
	seen := map[string]bool{}
	sc := bufio.NewScanner(r)
	n := 0
	for sc.Scan() {
		n++
		l := strings.TrimRight(sc.Text(), "\r")
		if strings.TrimSpace(l) == "" || strings.HasPrefix(l, "#") {
			continue
		}
		f := strings.Split(l, "\t")
		if len(f) < 4 || len(f) > 5 {
			return nil, fmt.Errorf("line %d: want 4 or 5 tab separated columns (id, patch, expect, input digest[, note])", n)
		}
		e := PlantEntry{ID: f[0], Patch: f[1], Expect: f[2], Input: f[3], Line: n}
		if len(f) == 5 {
			e.Note = f[4]
		}
		switch {
		case e.ID == "" || strings.ContainsAny(e.ID, " \t") || seen[e.ID]:
			return nil, fmt.Errorf("line %d: empty, spaced or duplicate id", n)
		case e.Patch == "" || !filepath.IsLocal(e.Patch):
			return nil, fmt.Errorf("line %d: the patch must be a local path next to the entries file", n)
		case !validClass(e.Expect) && e.Expect != ExpectByDesign:
			return nil, fmt.Errorf("line %d: expect must be %s, %s, %s or %s", n, FixedInLatest, RegressionInLatest, BehaviourChange, ExpectByDesign)
		case !digestRe.MatchString(e.Input):
			return nil, fmt.Errorf("line %d: the input must be 12 lowercase hex digits (a digest as vdiff prints it)", n)
		case e.Expect == ExpectByDesign && strings.TrimSpace(e.Note) == "":
			return nil, fmt.Errorf("line %d: a %s entry needs a note saying why vdiff cannot see it", n, ExpectByDesign)
		}
		seen[e.ID] = true
		out = append(out, e)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no entries")
	}
	return out, nil
}

// ParsePlantAllow reads the allowlist: id TAB reason, the reason required.
func ParsePlantAllow(r io.Reader) (map[string]string, error) {
	out := map[string]string{}
	sc := bufio.NewScanner(r)
	n := 0
	for sc.Scan() {
		n++
		l := strings.TrimRight(sc.Text(), "\r")
		if strings.TrimSpace(l) == "" || strings.HasPrefix(l, "#") {
			continue
		}
		id, reason, ok := strings.Cut(l, "\t")
		if !ok || id == "" || strings.TrimSpace(reason) == "" {
			return nil, fmt.Errorf("allowlist line %d: want id, a tab and a reason", n)
		}
		if _, dup := out[id]; dup {
			return nil, fmt.Errorf("allowlist line %d: duplicate id", n)
		}
		out[id] = strings.TrimSpace(reason)
	}
	return out, sc.Err()
}

// JudgePlant decides one entry from the report of the patched run and the set of
// digests that already differed in the control (the unpatched other tree against
// the pinned one). A difference on the input that the control already shows
// cannot be credited to the patch: that entry is a harness error.
func JudgePlant(e PlantEntry, patched Report, control map[string]bool) PlantResult {
	r := PlantResult{ID: e.ID, Expect: e.Expect, Input: e.Input}
	if control[e.Input] {
		r.Outcome, r.Detail = HarnessError, "the input already differs without the patch (control): the entry cannot be judged"
		return r
	}
	for _, d := range patched.Differences {
		if d.InputDigest == e.Input {
			r.Got = d.Class
			break
		}
	}
	switch {
	case e.Expect == ExpectByDesign && r.Got == "":
		r.Outcome, r.ByDesign = MissedByDesign, e.Note
	case e.Expect == ExpectByDesign:
		r.Outcome, r.Detail = ByDesignDetected, "vdiff listed it although the entry says it cannot: the note is wrong or the oracle changed"
	case r.Got == "":
		r.Outcome = Missed
	case r.Got == e.Expect:
		r.Outcome = Detected
	default:
		r.Outcome, r.Detail = WrongClass, "listed as "+r.Got
	}
	return r
}

// PlantSummary counts the outcomes. Recall is Detected out of Counted; Counted
// leaves out by-design entries and harness errors, which are reported apart.
type PlantSummary struct {
	Entries    int `json:"entries"`
	Counted    int `json:"counted"`
	Detected   int `json:"detected"`
	Missed     int `json:"missed"`
	WrongClass int `json:"wrong_class"`
	ByDesign   int `json:"missed_by_design"`
	ByDesignOK int `json:"by_design_detected"`
	Errors     int `json:"harness_errors"`
	Failing    int `json:"failing"` // misses, wrong classes and broken by-design premises not on the allowlist
}

// SummarisePlant applies the allowlist (setting Allowed on matching results) and counts.
func SummarisePlant(rs []PlantResult, allow map[string]string) PlantSummary {
	var s PlantSummary
	s.Entries = len(rs)
	for i := range rs {
		r := &rs[i]
		switch r.Outcome {
		case Detected:
			s.Counted++
			s.Detected++
		case Missed:
			s.Counted++
			s.Missed++
		case WrongClass:
			s.Counted++
			s.WrongClass++
		case MissedByDesign:
			s.ByDesign++
		case ByDesignDetected:
			s.ByDesignOK++
		case HarnessError:
			s.Errors++
		}
		if r.Outcome == Missed || r.Outcome == WrongClass || r.Outcome == ByDesignDetected {
			if reason, ok := allow[r.ID]; ok {
				r.Allowed = reason
			} else {
				s.Failing++
			}
		}
	}
	return s
}

// StaleAllow returns the allowlist ids that name no entry of the run.
func StaleAllow(rs []PlantResult, allow map[string]string) []string {
	have := map[string]bool{}
	for _, r := range rs {
		have[r.ID] = true
	}
	var out []string
	for id := range allow {
		if !have[id] {
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out
}

// RecallLine is the one line with the number and its denominator. A recall is
// never printed without the entry count.
func (s PlantSummary) RecallLine() string {
	if s.Counted == 0 {
		return "recall n/a: 0 counted entries"
	}
	return fmt.Sprintf("recall %d/%d (%.0f%%) of %d counted planted difference(s); %d missed-by-design and %d harness error(s) are not in the denominator", s.Detected, s.Counted, 100*float64(s.Detected)/float64(s.Counted), s.Counted, s.ByDesign, s.Errors)
}

// WritePlantText prints the per-entry table and the recall line.
func WritePlantText(w io.Writer, targetID string, rs []PlantResult, s PlantSummary) {
	fmt.Fprintf(w, "vdiff plant %s: %d planted entr(y/ies)\n", targetID, s.Entries)
	for _, r := range rs {
		extra := r.Detail
		if r.ByDesign != "" {
			extra = "by design: " + r.ByDesign
		}
		if r.Allowed != "" {
			extra += " [allowlisted: " + r.Allowed + "]"
		}
		fmt.Fprintf(w, "  %-20s %-18s expect %s (sha256 %s)%s\n", r.ID, r.Outcome, r.Expect, r.Input, pad(extra))
	}
	fmt.Fprintln(w, s.RecallLine())
	fmt.Fprintln(w, "Planted differences are invented: this recall is not a recall on real upstream changes. "+Lead)
}

func pad(s string) string {
	if s == "" {
		return ""
	}
	return " - " + s
}
