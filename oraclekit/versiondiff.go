package oraclekit

import (
	"fmt"
	"sync"
)

// Result of one build of a library on one input, in a form two builds can be
// compared in. Adapters fill it; the kit never looks inside the library.
type Result struct {
	// Value is a canonical rendering of the decoded value (empty on error).
	Value string
	// ErrClass is "" on success, otherwise a coarse class chosen by the
	// adapter ("syntax", "limit", "eof", ...). Do not put messages here: they
	// change between versions and would drown the signal.
	ErrClass string
}

func (r Result) String() string {
	if r.ErrClass != "" {
		return "error:" + r.ErrClass
	}
	return fmt.Sprintf("ok(%d bytes)", len(r.Value))
}

// Adapter is the tiny interface each build of a library implements. Two
// versions of one module are loaded under different import paths (a rewritten
// module path, see README) and each is wrapped by one Adapter.
type Adapter interface {
	Name() string
	Run(input []byte) Result
}

// Expected lists one known, justified difference between two builds.
type Expected struct {
	ID     string // short stable id, for the report
	Reason string // why the difference is intended (changelog entry, spec fix)
	// Match decides whether a disagreement on this input is this difference.
	Match func(input []byte, oldR, newR Result) bool
}

// Verdict classifies one comparison.
type Verdict int

const (
	Agree Verdict = iota
	ExpectedDifference
	CandidateDefect
)

func (v Verdict) String() string {
	return [...]string{"agree", "expected-difference", "candidate-defect"}[v]
}

// Diff is the outcome of Compare for one input.
type Diff struct {
	Verdict    Verdict
	ExpectedID string
	Old, New   Result
}

func safeRun(a Adapter, in []byte) (r Result) {
	defer func() {
		if p := recover(); p != nil {
			r = Result{ErrClass: "panic"}
		}
	}()
	return a.Run(in)
}

// Compare runs input through both adapters (a panic becomes ErrClass "panic")
// and classifies the disagreement. Two results agree when Value and ErrClass
// are equal. A disagreement matched by an Expected entry is
// ExpectedDifference, anything else is a CandidateDefect: a lead to triage,
// never proof. The first matching Expected wins.
//
// It does NOT say which build is right, and it cannot see differences hidden
// by the adapter's canonicalisation or by a coarse ErrClass. When both builds
// are wrong in the same way it is silent.
func Compare(oldA, newA Adapter, input []byte, expected []Expected) Diff {
	o, n := safeRun(oldA, input), safeRun(newA, input)
	d := Diff{Old: o, New: n}
	if o == n {
		return d
	}
	for _, e := range expected {
		if e.Match != nil && e.Match(input, o, n) {
			d.Verdict, d.ExpectedID = ExpectedDifference, e.ID
			return d
		}
	}
	d.Verdict = CandidateDefect
	return d
}

// Err returns an error for a candidate defect only (for fuzz targets). The
// message carries lengths and result classes, never input bytes.
func (d Diff) Err(inputLen int) error {
	if d.Verdict != CandidateDefect {
		return nil
	}
	return fmt.Errorf("version differential: builds disagree on %d-byte input: old=%s new=%s", inputLen, d.Old, d.New)
}

// Tally counts verdicts across many inputs; safe for concurrent use.
type Tally struct {
	mu       sync.Mutex
	Agree    int
	Expected map[string]int
	Defects  int
}

// Add records a Diff.
func (t *Tally) Add(d Diff) {
	t.mu.Lock()
	defer t.mu.Unlock()
	switch d.Verdict {
	case Agree:
		t.Agree++
	case ExpectedDifference:
		if t.Expected == nil {
			t.Expected = map[string]int{}
		}
		t.Expected[d.ExpectedID]++
	default:
		t.Defects++
	}
}
