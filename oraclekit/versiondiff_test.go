package oraclekit

import (
	"strings"
	"testing"
)

type fnAdapter struct {
	name string
	f    func([]byte) Result
}

func (a fnAdapter) Name() string         { return a.name }
func (a fnAdapter) Run(in []byte) Result { return a.f(in) }

func upper(in []byte) Result { return Result{Value: strings.ToUpper(string(in))} }

func TestCompareSyntheticPair(t *testing.T) {
	old := fnAdapter{"v1", upper}
	same := fnAdapter{"v2-same", upper}
	// v2 trims trailing spaces (an intended change) and also drops digits (a
	// regression nobody listed).
	v2 := fnAdapter{"v2", func(in []byte) Result {
		s := strings.ToUpper(strings.TrimRight(string(in), " "))
		return Result{Value: strings.Map(func(r rune) rune {
			if r >= '0' && r <= '9' {
				return -1
			}
			return r
		}, s)}
	}}
	expected := []Expected{{
		ID: "trim-trailing-space", Reason: "v2 changelog: trailing spaces are trimmed",
		Match: func(in []byte, o, n Result) bool {
			return strings.TrimRight(o.Value, " ") == n.Value
		},
	}}
	if d := Compare(old, same, []byte("abc"), expected); d.Verdict != Agree || d.Err(3) != nil {
		t.Fatalf("identical builds: %v", d.Verdict)
	}
	d := Compare(old, v2, []byte("abc  "), expected)
	if d.Verdict != ExpectedDifference || d.ExpectedID != "trim-trailing-space" || d.Err(5) != nil {
		t.Fatalf("listed difference: %+v", d)
	}
	d = Compare(old, v2, []byte("abc1"), expected)
	if d.Verdict != CandidateDefect || d.Err(4) == nil {
		t.Fatalf("red (unlisted regression) must be a candidate defect: %+v", d)
	}
	if strings.Contains(d.Err(4).Error(), "abc1") {
		t.Fatal("message leaks the input")
	}
}

func TestComparePanicAndTally(t *testing.T) {
	boom := fnAdapter{"boom", func(in []byte) Result { panic("x") }}
	d := Compare(fnAdapter{"v1", upper}, boom, []byte("a"), nil)
	if d.Verdict != CandidateDefect || d.New.ErrClass != "panic" {
		t.Fatalf("panic must become a result: %+v", d)
	}
	var tl Tally
	tl.Add(d)
	tl.Add(Diff{Verdict: Agree})
	tl.Add(Diff{Verdict: ExpectedDifference, ExpectedID: "e"})
	if tl.Defects != 1 || tl.Agree != 1 || tl.Expected["e"] != 1 {
		t.Fatalf("tally agree=%d defects=%d expected=%v", tl.Agree, tl.Defects, tl.Expected)
	}
}
