package repro

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func rec(mode Mode, runs, fails int) Record {
	return Record{Function: "FuzzX", Class: "panic", InputHash: HashInput([]byte("x")), Mode: mode,
		Runs: runs, Fails: fails, Commit: "23fb8b9", Date: "2026-12-12", Machine: "linux", Arch: "amd64"}
}

func TestBoundNumbersOfTheDesign(t *testing.T) {
	for _, c := range []struct {
		n    int
		want float64
		text string
	}{{40, 0.075, "7.5%"}, {2400, 0.00125, "0.125%"}, {300, 0.01, "1%"}, {3, 1, "100%"}, {1, 1, "100%"}} {
		if got := Bound(c.n); got < c.want-1e-12 || got > c.want+1e-12 {
			t.Errorf("Bound(%d) = %v, want %v", c.n, got, c.want)
		}
		if got := Percent(Bound(c.n)); got != c.text {
			t.Errorf("Percent(Bound(%d)) = %s, want %s", c.n, got, c.text)
		}
	}
}

func TestDerive(t *testing.T) {
	cases := []struct {
		name  string
		recs  []Record
		kind  Kind
		rate  float64
		bound float64
	}{
		{"deterministic", []Record{rec(ColdInput, 3, 3), rec(WarmFunction, 1, 1)}, Deterministic, 0, 0},
		{"cold failed twice of three", []Record{rec(ColdInput, 3, 2)}, Transient, 2.0 / 3, 0},
		{"transient in warm", []Record{rec(ColdInput, 3, 0), rec(WarmFunction, 10, 1)}, Transient, 0.1, 0},
		{"load dependent (the mysql case)", []Record{rec(ColdInput, 3, 0), rec(Parallel, 20, 0), rec(Starved, 7200, 18)}, LoadDependent, 0.0025, 0},
		{"fails in parallel only", []Record{rec(ColdInput, 3, 0), rec(Parallel, 20, 20)}, LoadDependent, 1, 0},
		{"one cold run that failed is not deterministic", []Record{rec(ColdInput, 1, 1)}, FailedUnsettled, 0, 0},
		{"warm only, always", []Record{rec(ColdInput, 3, 0), rec(WarmFunction, 1, 1)}, FailedUnsettled, 0, 0},
		{"3 cold + 1 warm clean: bound 100%", []Record{rec(ColdInput, 3, 0), rec(WarmFunction, 1, 0)}, NotReproduced, 0, 1},
		{"40 clean", []Record{rec(Starved, 40, 0)}, NotReproduced, 0, 0.075},
		{"2400 clean", []Record{rec(Starved, 2400, 0)}, NotReproduced, 0, 0.00125},
		{"300 clean", []Record{rec(Starved, 300, 0)}, NotReproduced, 0, 0.01},
		{"records of one mode add up", []Record{rec(Starved, 100, 0), rec(Starved, 200, 0)}, NotReproduced, 0, 0.01},
		{"weakest mode sets the bound", []Record{rec(ColdInput, 300, 0), rec(Starved, 3000, 0)}, NotReproduced, 0, 0.01},
	}
	for _, c := range cases {
		v, err := Derive(c.recs)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if v.Kind != c.kind || diff(v.Rate, c.rate) || diff(v.Bound, c.bound) {
			t.Errorf("%s: got %s rate %v bound %v, want %s rate %v bound %v", c.name, v.Kind, v.Rate, v.Bound, c.kind, c.rate, c.bound)
		}
		if err := v.Validate(); err != nil {
			t.Errorf("%s: derived verdict does not validate: %v", c.name, err)
		}
		if err := ValidatePhrase(v.String()); err != nil {
			t.Errorf("%s: rendered verdict %q rejected: %v", c.name, v.String(), err)
		}
	}
}

func diff(a, b float64) bool { d := a - b; return d > 1e-12 || d < -1e-12 }

func TestDeriveRejects(t *testing.T) {
	other := rec(ColdInput, 3, 0)
	other.InputHash = HashInput([]byte("y"))
	zero := rec(ColdInput, 3, 0)
	zero.Runs = 0
	over := rec(ColdInput, 3, 4)
	badMode := rec("hot", 3, 0)
	for name, recs := range map[string][]Record{
		"none": nil, "mixed inputs": {rec(ColdInput, 3, 0), other}, "no runs": {zero}, "fails over runs": {over}, "unknown mode": {badMode},
	} {
		if _, err := Derive(recs); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	vs, err := Group([]Record{rec(ColdInput, 3, 0), other})
	if err != nil || len(vs) != 2 {
		t.Errorf("Group: %v %d", err, len(vs))
	}
}

func TestRecordRejectsInputBytes(t *testing.T) {
	r := rec(ColdInput, 3, 0)
	r.InputHash = "\x00\x01 not a hash"
	if r.Validate() == nil {
		t.Error("a non-hash input_hash was accepted")
	}
}

// A verdict typed by hand that does not follow from its runs is rejected.
func TestHandTypedVerdictRejected(t *testing.T) {
	good, _ := Derive([]Record{rec(ColdInput, 3, 0), rec(WarmFunction, 1, 0)})
	lie := good
	lie.Bound = 0.001
	typed := Verdict{Kind: NotReproduced, Bound: 1}
	deterministicLie := Verdict{Kind: Deterministic, Modes: []ModeStat{{Mode: ColdInput, Runs: 3, Fails: 0}}}
	noRuns := Verdict{Kind: NotReproduced, Bound: 1, Modes: []ModeStat{{Mode: ColdInput, Runs: 0}}}
	for name, v := range map[string]Verdict{"bound typed": lie, "no modes": typed, "kind typed": deterministicLie, "no runs": noRuns} {
		if v.Validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestPhrases(t *testing.T) {
	for _, s := range []string{"not reproducible", "Not reproducible.", "unknown-flaky", "unknown flaky", "  ", "not reproducible in cold-input, 3 runs",
		"not-reproduced", "not reproduced", "not-reproduced in cold-input", "not-reproduced in cold-input; bound 100%", "flaky", "fine"} {
		if ValidatePhrase(s) == nil {
			t.Errorf("%q accepted", s)
		}
	}
	for _, s := range []string{"not reproduced in cold-input and warm-function, 3 and 1 runs, bound 100%", "deterministic in cold-input 3 runs, 3 failed",
		"transient in warm-function 10 runs, 1 failed; rate 10%", "load-dependent in starved", "legacy"} {
		if err := ValidatePhrase(s); err != nil {
			t.Errorf("%q rejected: %v", s, err)
		}
	}
}

func TestDocument(t *testing.T) {
	ok := Document{Version: Version, Records: []Record{rec(ColdInput, 3, 0)}}
	legacy := Document{Version: Version, Legacy: true, Note: "pre-contract record, free text only"}
	for name, d := range map[string]Document{"records": ok, "legacy": legacy} {
		if err := d.Validate(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, d := range map[string]Document{
		"version":        {Version: 2, Records: ok.Records},
		"empty":          {Version: Version},
		"legacy+records": {Version: Version, Legacy: true, Note: "x", Records: ok.Records},
		"legacy no note": {Version: Version, Legacy: true},
		"note no legacy": {Version: Version, Note: "x", Records: ok.Records},
		"bad record":     {Version: Version, Records: []Record{rec(ColdInput, 0, 0)}},
	} {
		if d.Validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The JSON schema and the Go code say the same: version, modes, required fields.
func TestSchemaMatchesCode(t *testing.T) {
	var s struct {
		Props map[string]json.RawMessage `json:"properties"`
		Defs  struct {
			Record struct {
				Required []string                   `json:"required"`
				Props    map[string]json.RawMessage `json:"properties"`
			} `json:"record"`
		} `json:"$defs"`
	}
	if err := json.Unmarshal(Schema, &s); err != nil {
		t.Fatal(err)
	}
	var ver struct{ Const int }
	json.Unmarshal(s.Props["version"], &ver)
	if ver.Const != Version {
		t.Errorf("schema version %d, code %d", ver.Const, Version)
	}
	var mode struct{ Enum []Mode }
	json.Unmarshal(s.Defs.Record.Props["mode"], &mode)
	if strings.Join(modeStrings(mode.Enum), ",") != strings.Join(modeStrings(Modes), ",") {
		t.Errorf("schema modes %v, code %v", mode.Enum, Modes)
	}
	b, _ := json.Marshal(rec(ColdInput, 3, 0))
	var fields map[string]any
	json.Unmarshal(b, &fields)
	if len(fields) != len(s.Defs.Record.Required) || len(fields) != len(s.Defs.Record.Props) {
		t.Errorf("record has %d fields, schema requires %d and lists %d", len(fields), len(s.Defs.Record.Required), len(s.Defs.Record.Props))
	}
	for _, f := range s.Defs.Record.Required {
		if _, ok := fields[f]; !ok {
			t.Errorf("schema requires %q, the record has no such field", f)
		}
	}
}

func modeStrings(ms []Mode) []string {
	var o []string
	for _, m := range ms {
		o = append(o, string(m))
	}
	return o
}

func TestClosedSetOfModes(t *testing.T) {
	if len(Modes) != 4 {
		t.Fatalf("%d modes", len(Modes))
	}
	if _, ok := ParseMode("hot"); ok {
		t.Error("unknown mode parsed")
	}
	if WarmFunction.MeasuresReproducer() || !ColdInput.MeasuresReproducer() {
		t.Error("only the one-input run measures the reproducer itself")
	}
}

// testdata/derive_cases.json is shared with registry/tests/test_repro.py: both
// implementations of the derivation must give the same answers on it.
func TestSharedDeriveCases(t *testing.T) {
	b, err := os.ReadFile("testdata/derive_cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Name  string          `json:"name"`
		Modes [][]interface{} `json:"modes"`
		Kind  Kind            `json:"kind"`
		Rate  float64         `json:"rate"`
		Bound float64         `json:"bound"`
	}
	if err := json.Unmarshal(b, &cases); err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		var recs []Record
		for _, m := range c.Modes {
			recs = append(recs, rec(Mode(m[0].(string)), int(m[1].(float64)), int(m[2].(float64))))
		}
		v, err := Derive(recs)
		if err != nil || v.Kind != c.Kind || diff(v.Rate, c.Rate) || diff(v.Bound, c.Bound) {
			t.Errorf("%s: got %s %v %v (%v), want %s %v %v", c.Name, v.Kind, v.Rate, v.Bound, err, c.Kind, c.Rate, c.Bound)
		}
	}
}
