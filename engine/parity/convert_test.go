package parity

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"github.com/keyorixhq/corobix/engine/outcome"
)

func conv(t *testing.T, src, in string) map[string]outcome.Outcome {
	t.Helper()
	rows, err := Convert(src, strings.NewReader(in))
	if err != nil {
		t.Fatalf("%s: %v", src, err)
	}
	m := map[string]outcome.Outcome{}
	for _, r := range rows {
		m[r.ID] = r.Outcome
	}
	return m
}

func TestConvertBashEveryWord(t *testing.T) {
	b, err := os.ReadFile("testdata/bash-all.txt")
	if err != nil {
		t.Fatal(err)
	}
	got := conv(t, SourceBash, string(b))
	want := map[string]outcome.Outcome{
		"plant-a": outcome.KilledBySeeds, "plant-b": outcome.Survived, "plant-c": outcome.KnownBlind,
		"plant-d": outcome.KilledBySeeds, "plant-e": outcome.WrongMarker, "plant-f": outcome.ControlFailed,
		"plant-g": outcome.HarnessError, "plant-h": outcome.HarnessError, "plant-i": outcome.Skip,
	}
	if len(got) != len(want) {
		t.Fatalf("got %d entries, want %d", len(got), len(want))
	}
	for id, w := range want {
		if got[id] != w {
			t.Errorf("%s: %q, want %q", id, got[id], w)
		}
	}
	if len(BashWords) != len(want) {
		t.Errorf("table has %d words, fixture covers %d", len(BashWords), len(want))
	}
}

func TestConvertJSONEveryVerdict(t *testing.T) {
	b, err := os.ReadFile("testdata/json-all.json")
	if err != nil {
		t.Fatal(err)
	}
	got := conv(t, SourceJSON, string(b))
	want := map[string]outcome.Outcome{
		"m1": outcome.KilledBySeeds, "m2": outcome.Survived, "m3": outcome.Survived,
		"m4": outcome.HarnessError, "m5": outcome.HarnessError, "m6": outcome.HarnessError,
	}
	for id, w := range want {
		if got[id] != w {
			t.Errorf("%s: %q, want %q", id, got[id], w)
		}
	}
	if len(got) != len(want) || len(JSONVerdicts) != len(want) {
		t.Errorf("fixture covers %d, table has %d, want %d", len(got), len(JSONVerdicts), len(want))
	}
	// a bare array is accepted too
	if g := conv(t, SourceJSON, `[{"id":"x","verdict":"KILLED"}]`); g["x"] != outcome.KilledBySeeds {
		t.Error("array form")
	}
}

// The explicit table must say what the shared vocabulary says.
func TestBashTableAgreesWithOutcomeMap(t *testing.T) {
	n := 0
	for _, m := range outcome.Table {
		if m.Source != "oracle-health.sh" {
			continue
		}
		n++
		if BashWords[m.Word] != m.Is {
			t.Errorf("%s: converter %q, outcome.Table %q", m.Word, BashWords[m.Word], m.Is)
		}
	}
	if n != len(BashWords) {
		t.Errorf("converter has %d words, outcome.Table has %d for oracle-health.sh", len(BashWords), n)
	}
}

func TestConvertErrors(t *testing.T) {
	cases := []struct {
		name, src, in, want string
	}{
		{"unknown bash word", SourceBash, "a\tDETECTED\nb\tPASSED\n", `unknown oracle-health word "PASSED"`},
		{"unified word is not a bash word", SourceBash, "a\tsurvived\n", `"survived"`},
		{"lower case", SourceBash, "a\tdetected\n", `"detected"`},
		{"unknown json verdict", SourceJSON, `{"mutants":[{"id":"a","verdict":"KILLED"},{"id":"b","verdict":"LOST"}]}`, `"LOST"`},
		{"duplicate bash", SourceBash, "a\tDETECTED\na\tMISSED\n", "duplicate entry id"},
		{"duplicate json", SourceJSON, `[{"id":"a","verdict":"KILLED"},{"name":"a","verdict":"ERROR"}]`, "duplicate entry id"},
		{"empty bash", SourceBash, "", "no entries"},
		{"only comments", SourceBash, "# x\n\n", "no entries"},
		{"empty json", SourceJSON, `{"mutants":[]}`, "no mutants"},
		{"not json", SourceJSON, "DETECTED", "not a JSON"},
		{"partial last line", SourceBash, "a\tDETECTED\nb\tMISS", "partial last line"},
		{"partial last line that is a word", SourceBash, "a\tDETECTED\nb\tMISSED", "partial last line"},
		{"one field", SourceBash, "a\n", "want id and word"},
		{"json no id", SourceJSON, `[{"verdict":"KILLED"}]`, "no id"},
		{"unknown source", "bogus", "", "unknown source"},
	}
	for _, c := range cases {
		_, err := Convert(c.src, strings.NewReader(c.in))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err %v, want %q", c.name, err, c.want)
		}
	}
	// free text of the input is never echoed
	_, err := Convert(SourceBash, strings.NewReader("a\tsecret token with spaces\x1b[0m\n"))
	if err != nil && strings.Contains(err.Error(), "\x1b") {
		t.Error("control bytes echoed")
	}
	_, err = Convert(SourceBash, strings.NewReader("a\t\x1bX\n"))
	if err == nil || !strings.Contains(err.Error(), "(not printable)") {
		t.Errorf("non-printable word: %v", err)
	}
}

func TestConvertCRLFAndBlanks(t *testing.T) {
	got := conv(t, SourceBash, "# c\r\n\r\na\tDETECTED\r\nb \t MISSED\r\n")
	if got["a"] != outcome.KilledBySeeds || got["b"] != outcome.Survived || len(got) != 2 {
		t.Errorf("%v", got)
	}
}

// The output is what the gate reads: converter and LoadBash agree.
func TestConvertedFileLoadsInTheGate(t *testing.T) {
	rows, err := ConvertBash(strings.NewReader("z\tSKIP\na\tDETECTED\n"))
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := WriteResults(&buf, rows); err != nil {
		t.Fatal(err)
	}
	if buf.String() != "a\tkilled-by-seeds\nz\tskip\n" {
		t.Errorf("%q", buf.String())
	}
	d := t.TempDir()
	if err := os.WriteFile(d+"/results.tsv", buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	m, err := LoadBash(d)
	if err != nil || m["a"] != outcome.KilledBySeeds || m["z"] != outcome.Skip {
		t.Errorf("%v %v", m, err)
	}
	if err := WriteResults(&buf, []Converted{{"#x", outcome.Skip}}); err == nil {
		t.Error("an id the gate would drop as a comment was written")
	}
}
