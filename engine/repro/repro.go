// Package repro is the reproduction contract of docs/design/2026-12-10-reproduction-contract.md:
// what "reproduced" and "not reproduced" mean. Every replay is described by one of four modes
// and recorded as runs and fails; the verdict is derived from the records and never typed.
//
// Records name an input by hash, never by its bytes.
//
// Starved mode is a mode of this vocabulary but no code here or in package confirm runs it:
// it lives in ops/ (contract section 8, decision 2) and writes records of this shape.
package repro

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Version is the version of the record document (schema.json).
const Version = 1

// Mode is how a replay was run. The set is closed.
type Mode string

// The four modes of the contract (section 2).
const (
	WarmFunction Mode = "warm-function" // the whole fuzz function in one process, seeds and saved inputs included
	ColdInput    Mode = "cold-input"    // a fresh process, one input (-run '^Fn$/^input$')
	Parallel     Mode = "parallel"      // N copies at once, normal priority
	Starved      Mode = "starved"       // N copies, nice 19, -test.cpu 1, about 2x CPU parallelism
)

// Modes lists the closed set in a fixed order.
var Modes = []Mode{WarmFunction, ColdInput, Parallel, Starved}

// Parse reads a mode word and nothing else.
func ParseMode(s string) (Mode, bool) {
	for _, m := range Modes {
		if string(m) == s {
			return m, true
		}
	}
	return "", false
}

// Limit says what the mode cannot show (contract section 2).
func (m Mode) Limit() string {
	switch m {
	case WarmFunction:
		return "first-use costs, pool and cache effects, timing; a budget probe that samples every Nth input does not measure an off-cadence reproducer"
	case ColdInput:
		return "timing and scheduling effects"
	case Parallel:
		return "starvation-only races"
	case Starved:
		return "stateful backends (Postgres) run one copy at a time, so they are only partly covered"
	}
	return ""
}

// MeasuresReproducer is false for a replay of the whole function: its budget probe
// samples inputs by cadence, so an off-cadence reproducer is never measured and the
// replay can pass for that reason alone (contract section 2). A budget-class replay
// must be a one-input run.
func (m Mode) MeasuresReproducer() bool { return m != WarmFunction }

// Record is what one replay series showed: runs and fails for one
// (function, failure class, input hash, mode), on one tree and machine.
type Record struct {
	Function  string `json:"function"`
	Class     string `json:"class"`      // failure class, e.g. "panic", "budget"
	InputHash string `json:"input_hash"` // hex sha256 of the input, never the bytes
	Mode      Mode   `json:"mode"`
	Runs      int    `json:"runs"`
	Fails     int    `json:"fails"`
	Commit    string `json:"commit"` // commit of the tree that was replayed
	Date      string `json:"date"`   // YYYY-MM-DD
	Machine   string `json:"machine"`
	Arch      string `json:"arch"`
}

var (
	hashRe   = regexp.MustCompile(`^[0-9a-f]{8,64}$`)
	commitRe = regexp.MustCompile(`^[0-9a-f]{7,40}$`)
	classRe  = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*$`)
	nameRe   = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_./$-]*$`)
	wordRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
)

// HashInput is the identity of an input in records. Callers keep the bytes out of the record.
func HashInput(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// Validate says whether the record is well formed. A record without runs is not one.
func (r Record) Validate() error {
	switch {
	case !nameRe.MatchString(r.Function):
		return fmt.Errorf("function %q is not a name", r.Function)
	case !classRe.MatchString(r.Class):
		return fmt.Errorf("class %q is not a lowercase word", r.Class)
	case !hashRe.MatchString(r.InputHash):
		return fmt.Errorf("input_hash must be 8-64 lowercase hex characters (a hash, not the input)")
	}
	if _, ok := ParseMode(string(r.Mode)); !ok {
		return fmt.Errorf("mode %q is not one of %v", r.Mode, Modes)
	}
	switch {
	case r.Runs < 1:
		return fmt.Errorf("a record needs runs >= 1, got %d", r.Runs)
	case r.Fails < 0 || r.Fails > r.Runs:
		return fmt.Errorf("fails %d is outside 0..runs (%d)", r.Fails, r.Runs)
	case !commitRe.MatchString(r.Commit):
		return fmt.Errorf("commit %q is not a hex commit id", r.Commit)
	case !wordRe.MatchString(r.Machine) || !wordRe.MatchString(r.Arch):
		return fmt.Errorf("machine and arch must be single words")
	}
	if _, err := time.Parse("2006-01-02", r.Date); err != nil {
		return fmt.Errorf("date %q is not YYYY-MM-DD", r.Date)
	}
	return nil
}

// Document is the stored form: a version and the records. A legacy document holds
// records written before the contract: a free-text note and no records. It can never
// be derived into a verdict and never closes a finding.
type Document struct {
	Version int      `json:"version"`
	Legacy  bool     `json:"legacy,omitempty"`
	Note    string   `json:"note,omitempty"` // legacy documents only
	Records []Record `json:"records,omitempty"`
}

// Validate checks the document and every record.
func (d Document) Validate() error {
	if d.Version != Version {
		return fmt.Errorf("version %d is not %d", d.Version, Version)
	}
	if d.Legacy {
		if len(d.Records) != 0 {
			return fmt.Errorf("a legacy document holds no records")
		}
		if strings.TrimSpace(d.Note) == "" {
			return fmt.Errorf("a legacy document needs a note")
		}
		return nil
	}
	if d.Note != "" {
		return fmt.Errorf("note is for legacy documents only")
	}
	if len(d.Records) == 0 {
		return fmt.Errorf("a document without records and without the legacy marker says nothing")
	}
	for i, r := range d.Records {
		if err := r.Validate(); err != nil {
			return fmt.Errorf("record %d: %w", i, err)
		}
	}
	return nil
}

// Kind is the derived verdict, a closed set.
type Kind string

// Kinds of verdict (contract section 3).
const (
	Deterministic   Kind = "deterministic"
	Transient       Kind = "transient"
	LoadDependent   Kind = "load-dependent"
	NotReproduced   Kind = "not-reproduced"
	FailedUnsettled Kind = "failed-unsettled" // fails every run but is not deterministic (fewer than 3 cold runs, or only warm): the finding stays open
	LegacyKind      Kind = "legacy"           // an old record without the structure
)

// ModeStat is the sum of the records of one mode.
type ModeStat struct {
	Mode  Mode    `json:"mode"`
	Runs  int     `json:"runs"`
	Fails int     `json:"fails"`
	Rate  float64 `json:"rate"`            // fails/runs
	Bound float64 `json:"bound,omitempty"` // 3/runs, capped at 1; only for zero failures
}

// Verdict is derived by Derive. It is never typed or stored by hand.
type Verdict struct {
	Function  string     `json:"function"`
	Class     string     `json:"class"`
	InputHash string     `json:"input_hash"`
	Kind      Kind       `json:"kind"`
	Modes     []ModeStat `json:"modes"`
	// Rate is the highest per-mode failure rate, set for transient and load-dependent.
	Rate float64 `json:"rate,omitempty"`
	// Bound is the rule-of-three upper bound (about 95%) on the failure rate, set for
	// not-reproduced: the weakest (highest) per-mode 3/runs, capped at 1. Modes are not
	// pooled: they find different failures, so clean runs in one say nothing of another.
	Bound float64 `json:"bound,omitempty"`
}

// Bound is the rule of three: with zero failures in n runs the failure rate is at
// most 3/n at about 95% confidence. It is capped at 1.
func Bound(n int) float64 {
	if n < 1 {
		return 1
	}
	b := 3 / float64(n)
	if b > 1 {
		return 1
	}
	return b
}

// MinColdForDeterministic is the least number of cold-input runs for "deterministic".
const MinColdForDeterministic = 3

// Derive computes the verdict of the records of one (function, class, input hash).
// Records of different keys are rejected: the bound of one input says nothing about another.
func Derive(recs []Record) (Verdict, error) {
	if len(recs) == 0 {
		return Verdict{}, fmt.Errorf("no records: a verdict needs runs and modes")
	}
	for i, r := range recs {
		if err := r.Validate(); err != nil {
			return Verdict{}, fmt.Errorf("record %d: %w", i, err)
		}
		if r.Function != recs[0].Function || r.Class != recs[0].Class || r.InputHash != recs[0].InputHash {
			return Verdict{}, fmt.Errorf("record %d is for another (function, class, input): use Group", i)
		}
	}
	sum := map[Mode]*ModeStat{}
	for _, r := range recs {
		s := sum[r.Mode]
		if s == nil {
			s = &ModeStat{Mode: r.Mode}
			sum[r.Mode] = s
		}
		s.Runs += r.Runs
		s.Fails += r.Fails
	}
	v := Verdict{Function: recs[0].Function, Class: recs[0].Class, InputHash: recs[0].InputHash}
	for _, m := range Modes {
		if s := sum[m]; s != nil {
			s.Rate = float64(s.Fails) / float64(s.Runs)
			if s.Fails == 0 {
				s.Bound = Bound(s.Runs)
			}
			v.Modes = append(v.Modes, *s)
		}
	}
	v.Kind = kindOf(v.Modes)
	switch v.Kind {
	case NotReproduced:
		for _, s := range v.Modes {
			if s.Bound > v.Bound {
				v.Bound = s.Bound
			}
		}
	case LoadDependent, Transient:
		v.Rate = maxRate(v.Modes)
	}
	return v, nil
}

// kindOf is the one rule that turns per-mode sums into a kind.
func kindOf(modes []ModeStat) Kind {
	var cold ModeStat
	anyFail, partial, local := false, false, false // local: a failure in warm-function or cold-input
	for _, s := range modes {
		if s.Mode == ColdInput {
			cold = s
		}
		if s.Fails > 0 {
			anyFail = true
			if s.Fails < s.Runs {
				partial = true
			}
			if s.Mode == WarmFunction || s.Mode == ColdInput {
				local = true
			}
		}
	}
	switch {
	case cold.Runs >= MinColdForDeterministic && cold.Fails == cold.Runs:
		return Deterministic
	case !anyFail:
		return NotReproduced
	case !local: // fails only under parallel or starved load
		return LoadDependent
	case partial:
		return Transient
	}
	return FailedUnsettled
}

func maxRate(ms []ModeStat) float64 {
	var r float64
	for _, s := range ms {
		if s.Rate > r {
			r = s.Rate
		}
	}
	return r
}

// Group derives one verdict per (function, class, input hash), in key order.
func Group(recs []Record) ([]Verdict, error) {
	by := map[string][]Record{}
	var keys []string
	for _, r := range recs {
		k := r.Function + "\x00" + r.Class + "\x00" + r.InputHash
		if _, ok := by[k]; !ok {
			keys = append(keys, k)
		}
		by[k] = append(by[k], r)
	}
	sort.Strings(keys)
	var out []Verdict
	for _, k := range keys {
		v, err := Derive(by[k])
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

// Validate says whether a verdict can be shown at all: it needs a kind and, but for
// legacy, runs and modes. A verdict built by hand is checked here; one from Derive passes.
func (v Verdict) Validate() error {
	switch v.Kind {
	case Deterministic, Transient, LoadDependent, NotReproduced, FailedUnsettled:
	case LegacyKind:
		return nil
	default:
		return fmt.Errorf("kind %q is not a verdict of the contract", v.Kind)
	}
	if len(v.Modes) == 0 {
		return fmt.Errorf("a verdict without modes says nothing")
	}
	seen := map[Mode]bool{}
	for _, s := range v.Modes {
		if _, ok := ParseMode(string(s.Mode)); !ok {
			return fmt.Errorf("mode %q is not one of %v", s.Mode, Modes)
		}
		if seen[s.Mode] {
			return fmt.Errorf("mode %s twice", s.Mode)
		}
		seen[s.Mode] = true
		if s.Runs < 1 {
			return fmt.Errorf("a verdict without runs says nothing (mode %s)", s.Mode)
		}
		if s.Fails < 0 || s.Fails > s.Runs {
			return fmt.Errorf("mode %s: fails %d outside 0..%d", s.Mode, s.Fails, s.Runs)
		}
	}
	if want := kindOf(v.Modes); want != v.Kind {
		return fmt.Errorf("kind %s does not follow from the runs and fails (they give %s): a verdict is derived, not typed", v.Kind, want)
	}
	if v.Kind == NotReproduced {
		var want float64
		for _, s := range v.Modes {
			if b := Bound(s.Runs); b > want {
				want = b
			}
		}
		if v.Bound != want {
			return fmt.Errorf("bound %v does not follow from the runs (%v)", v.Bound, want)
		}
	}
	return nil
}

// Percent renders a rate or bound as a number the reader can weigh: 0.075 -> "7.5%".
func Percent(x float64) string {
	return strings.TrimSuffix(strings.TrimRight(fmt.Sprintf("%.3f", x*100), "0"), ".") + "%"
}

// String renders the verdict as the only text the rig may write for it.
func (v Verdict) String() string {
	if v.Kind == LegacyKind {
		return "legacy (no runs, no modes)"
	}
	var parts []string
	for _, s := range v.Modes {
		r := "runs"
		if s.Runs == 1 {
			r = "run"
		}
		parts = append(parts, fmt.Sprintf("%s %d %s, %d failed", s.Mode, s.Runs, r, s.Fails))
	}
	body := strings.Join(parts, "; ")
	switch v.Kind {
	case NotReproduced:
		return fmt.Sprintf("not-reproduced in %s; bound %s", body, Percent(v.Bound))
	case Transient, LoadDependent:
		return fmt.Sprintf("%s in %s; rate %s", v.Kind, body, Percent(v.Rate))
	}
	return fmt.Sprintf("%s in %s", v.Kind, body)
}

// ValidatePhrase checks a verdict written as text (a registry field, a report line).
// The bare phrases "not reproducible" and "unknown-flaky" are not verdicts, with or
// without a tail; a verdict word must be one of the contract's and a not-reproduced
// must name at least one mode and a number of runs.
func ValidatePhrase(s string) error {
	n := strings.ToLower(strings.Join(strings.Fields(s), " "))
	n = strings.Trim(n, " .!;:,")
	if n == "" {
		return fmt.Errorf("empty verdict")
	}
	for _, bad := range []string{"not reproducible", "unknown-flaky", "unknown flaky"} {
		if strings.Contains(n, bad) {
			return fmt.Errorf("%q is not a verdict: say %q with modes, runs and the bound", bad, "not-reproduced in <modes>")
		}
	}
	for _, k := range []Kind{Deterministic, Transient, LoadDependent, FailedUnsettled} {
		if strings.HasPrefix(n, string(k)) {
			return nil
		}
	}
	if strings.HasPrefix(n, string(LegacyKind)) {
		return nil
	}
	if strings.HasPrefix(n, string(NotReproduced)) || strings.HasPrefix(n, "not reproduced") {
		hasMode := false
		for _, m := range Modes {
			if strings.Contains(n, string(m)) {
				hasMode = true
			}
		}
		if !hasMode || !strings.ContainsAny(n, "0123456789") || !strings.Contains(n, "run") {
			return fmt.Errorf("not-reproduced must name the modes and the runs")
		}
		return nil
	}
	return fmt.Errorf("%q does not start with a verdict of the contract", s)
}
