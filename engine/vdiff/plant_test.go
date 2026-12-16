package vdiff

import (
	"strings"
	"testing"
)

func TestJudgePlant(t *testing.T) {
	rep := Report{Differences: []Difference{{InputDigest: "aaaaaaaaaaaa", Class: BehaviourChange}}}
	cases := []struct {
		name    string
		e       PlantEntry
		control map[string]bool
		want    string
	}{
		{"detected", PlantEntry{ID: "a", Expect: BehaviourChange, Input: "aaaaaaaaaaaa"}, nil, Detected},
		{"wrong class", PlantEntry{ID: "a", Expect: FixedInLatest, Input: "aaaaaaaaaaaa"}, nil, WrongClass},
		{"missed", PlantEntry{ID: "a", Expect: BehaviourChange, Input: "bbbbbbbbbbbb"}, nil, Missed},
		{"by design", PlantEntry{ID: "a", Expect: ExpectByDesign, Input: "bbbbbbbbbbbb", Note: "x"}, nil, MissedByDesign},
		{"by design but seen", PlantEntry{ID: "a", Expect: ExpectByDesign, Input: "aaaaaaaaaaaa", Note: "x"}, nil, ByDesignDetected},
		{"control already differs", PlantEntry{ID: "a", Expect: BehaviourChange, Input: "aaaaaaaaaaaa"}, map[string]bool{"aaaaaaaaaaaa": true}, HarnessError},
	}
	for _, c := range cases {
		if got := JudgePlant(c.e, rep, c.control).Outcome; got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
}

func TestRecallLineAlwaysHasDenominator(t *testing.T) {
	for _, s := range []PlantSummary{{}, {Counted: 4, Detected: 3}} {
		l := s.RecallLine()
		if !strings.Contains(l, "n/a") && !strings.Contains(l, "/4") {
			t.Errorf("no denominator: %q", l)
		}
	}
}

func TestParsePlantAllowNeedsReason(t *testing.T) {
	if _, err := ParsePlantAllow(strings.NewReader("a\t \n")); err == nil {
		t.Error("a row without a reason was accepted")
	}
	if m, err := ParsePlantAllow(strings.NewReader("# c\na\twhy\n")); err != nil || m["a"] != "why" {
		t.Errorf("%v %v", m, err)
	}
}
