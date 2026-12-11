package outcome

import (
	"os"
	"strings"
	"testing"
)

func TestParseRoundTrip(t *testing.T) {
	for _, o := range All {
		got, ok := Parse(o.String())
		if !ok || got != o {
			t.Errorf("Parse(%q) = %q, %v", o, got, ok)
		}
	}
	if _, ok := Parse("DETECTED"); ok {
		t.Error("Parse accepts a legacy word; only Map may")
	}
	if len(All) != 8 {
		t.Errorf("the vocabulary has %d words, want 8", len(All))
	}
}

func TestMap(t *testing.T) {
	for in, want := range map[string]Outcome{
		"killed-by-fuzz": KilledByFuzz, "control-ok": Survived, "control-FAIL(survived)": ControlFailed,
		"control-FAIL:harness-error": ControlFailed, "killed": KilledByFuzz, "ok": Survived, "failed": ControlFailed,
		"inconclusive": HarnessError, "BLIND-FIXED": KilledBySeeds, "PLANT-STALE": HarnessError, "wrong-marker": WrongMarker,
	} {
		if got, ok := Map(in); !ok || got != want {
			t.Errorf("Map(%q) = %q, %v; want %q", in, got, ok, want)
		}
	}
	if _, ok := Map("bogus"); ok {
		t.Error("an unknown word was mapped")
	}
}

// Every row of Table must be in the README: the table there is the documented one.
func TestTableIsDocumented(t *testing.T) {
	b, err := os.ReadFile("../README.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range Table {
		if !strings.Contains(string(b), "| `"+m.Word+"` | "+m.Is.String()+" |") {
			t.Errorf("README has no row for %s %q -> %s", m.Source, m.Word, m.Is)
		}
	}
	for _, m := range Table {
		if _, ok := Parse(m.Is.String()); !ok {
			t.Errorf("row %q maps to a word outside the vocabulary", m.Word)
		}
	}
}
