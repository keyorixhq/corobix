package repro

import "testing"

func verdict(t *testing.T, recs ...Record) Verdict {
	t.Helper()
	v, err := Derive(recs)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// The closing rule, contract section 8: red/green. Each row is a verdict a protocol or
// timing finding must not close on, and one it may.
func TestCanCloseProtocolNeedsColdAndStarved(t *testing.T) {
	cases := []struct {
		name  string
		class FindingClass
		recs  []Record
		want  bool
	}{
		{"protocol, warm only", ClassProtocol, []Record{rec(WarmFunction, 1, 0)}, false},
		{"protocol, cold and warm, no starved", ClassProtocol, []Record{rec(ColdInput, 3, 0), rec(WarmFunction, 1, 0)}, false},
		{"protocol, starved without cold", ClassProtocol, []Record{rec(Starved, 300, 0)}, false},
		{"protocol, cold and 299 starved", ClassProtocol, []Record{rec(ColdInput, 3, 0), rec(Starved, 299, 0)}, false},
		{"protocol, cold and 300 starved", ClassProtocol, []Record{rec(ColdInput, 3, 0), rec(Starved, 300, 0)}, true},
		{"timing, cold only", ClassTiming, []Record{rec(ColdInput, 3, 0)}, false},
		{"timing, cold and starved 300", ClassTiming, []Record{rec(ColdInput, 3, 0), rec(Starved, 300, 0)}, true},
		{"other, cold and warm", ClassOther, []Record{rec(ColdInput, 3, 0), rec(WarmFunction, 1, 0)}, true},
		{"protocol, fails in starved", ClassProtocol, []Record{rec(ColdInput, 3, 0), rec(Starved, 7200, 18)}, false},
		{"other, deterministic", ClassOther, []Record{rec(ColdInput, 3, 3)}, false},
		{"other, transient", ClassOther, []Record{rec(ColdInput, 3, 1)}, false},
	}
	for _, c := range cases {
		got, why := CanClose(c.class, verdict(t, c.recs...))
		if got != c.want || (!got && why == "") {
			t.Errorf("%s: CanClose = %v %q, want %v", c.name, got, why, c.want)
		}
	}
}

func TestCanCloseRefusesLegacyAndInvalid(t *testing.T) {
	if ok, _ := CanClose(ClassOther, Verdict{Kind: LegacyKind}); ok {
		t.Error("legacy closed a finding")
	}
	if ok, _ := CanClose(ClassOther, Verdict{Kind: NotReproduced, Bound: 0.01}); ok {
		t.Error("a verdict without runs and modes closed a finding")
	}
	if ok, _ := CanCloseAll(ClassOther, nil); ok {
		t.Error("no verdict closed a finding")
	}
	good := verdict(t, rec(ColdInput, 3, 0))
	bad := verdict(t, rec(ColdInput, 3, 3))
	if ok, _ := CanCloseAll(ClassOther, []Verdict{good, bad}); ok {
		t.Error("an input that fails in a mode did not keep the finding open")
	}
	if ok, _ := CanCloseAll(ClassOther, []Verdict{good, good}); !ok {
		t.Error("two clean verdicts do not close")
	}
}
