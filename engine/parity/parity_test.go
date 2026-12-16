package parity

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keyorixhq/corobix/engine/outcome"
)

func write(t *testing.T, dir, name, s string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// Invented fixtures: one entry per case.
const bashFix = "# invented\nid\toutcome\n" +
	"e-same\tDETECTED\n" + // killed-by-seeds
	"e-diff\tMISSED\n" + // survived
	"e-only-bash\tDETECTED\n" +
	"e-allowed\tPLANT-STALE\n" + // harness-error
	"e-blind\tKNOWN-BLIND\n"

const engFix = "defect\tgen\tlib\toutcome\tdetail\trerun\tfirst\n" +
	"e-same\tg1\tl\tkilled-by-seeds\t-\t\t\n" +
	"e-diff\tg1\tl\tkilled-by-seeds\t-\t\t\n" +
	"e-only-engine\tg1\tl\tsurvived\tx\t\t\n" +
	"e-allowed\tg1\tl\tskip\tx\t\t\n" +
	"e-blind\tg1\tl\tknown-blind\tx\t\t\n"

func load(t *testing.T, allowText string) Report {
	t.Helper()
	d := t.TempDir()
	write(t, d, "results.tsv", bashFix)
	b, err := LoadBash(d)
	if err != nil {
		t.Fatal(err)
	}
	e, err := LoadEngine(write(t, d, "eng.tsv", engFix))
	if err != nil {
		t.Fatal(err)
	}
	var al map[string]string
	if allowText != "" {
		if al, err = LoadAllow(write(t, d, "allow.tsv", allowText)); err != nil {
			t.Fatal(err)
		}
	}
	return Compare(b, e, al)
}

func TestAllFourCases(t *testing.T) {
	rep := load(t, "")
	want := map[string]Status{
		"e-same": Same, "e-diff": Different, "e-only-bash": OnlyBash,
		"e-only-engine": OnlyEngine, "e-allowed": Different, "e-blind": Same,
	}
	for _, r := range rep.Rows {
		if want[r.ID] != r.Status {
			t.Errorf("%s: %s, want %s", r.ID, r.Status, want[r.ID])
		}
	}
	if len(rep.Rows) != len(want) {
		t.Errorf("rows %d", len(rep.Rows))
	}
	if rep.Failing() != 4 {
		t.Errorf("failing %d, want 4", rep.Failing())
	}
}

func TestWordsAreMapped(t *testing.T) {
	rep := load(t, "")
	for _, r := range rep.Rows {
		if r.ID == "e-allowed" && (r.Bash != outcome.HarnessError || r.Engine != outcome.Skip) {
			t.Errorf("mapping: %v %v", r.Bash, r.Engine)
		}
	}
}

func TestAllowlistCoversOnlyWhatItNames(t *testing.T) {
	rep := load(t, "e-allowed\tengine skips heavy entries, bash reports the patch stale\n")
	if rep.Failing() != 3 {
		t.Errorf("failing %d, want 3 (one difference allowed)", rep.Failing())
	}
	for _, r := range rep.Rows {
		if r.ID == "e-allowed" && r.Allowed == "" {
			t.Error("reason not carried")
		}
		if r.ID == "e-diff" && r.Allowed != "" {
			t.Error("allowlist leaked to another entry")
		}
	}
}

func TestStaleAllowRowFails(t *testing.T) {
	// e-same does not differ; e-gone is in neither result.
	rep := load(t, "e-same\twhy\ne-gone\twhy\n")
	if len(rep.StaleAllow) != 2 || rep.Failing() != 6 {
		t.Errorf("stale %v failing %d", rep.StaleAllow, rep.Failing())
	}
}

func TestCleanWhenAllSameOrAllowed(t *testing.T) {
	b := map[string]outcome.Outcome{"a": outcome.Survived, "b": outcome.Skip}
	e := map[string]outcome.Outcome{"a": outcome.Survived, "b": outcome.KilledBySeeds}
	if Compare(b, e, map[string]string{"b": "reason"}).Failing() != 0 {
		t.Error("allowed difference should be clean")
	}
	if Compare(b, e, nil).Failing() != 1 {
		t.Error("unallowed difference must fail")
	}
}

func TestBadInputs(t *testing.T) {
	d := t.TempDir()
	cases := map[string]string{
		"unknown word": "a\tNOT-A-WORD\n",
		"short row":    "a\n",
		"duplicate id": "a\tDETECTED\na\tMISSED\n",
	}
	for name, body := range cases {
		write(t, d, "results.tsv", body)
		_, err := LoadBash(d)
		if err == nil {
			t.Errorf("%s: no error", name)
		} else if strings.Contains(err.Error(), "NOT-A-WORD") {
			t.Errorf("%s: input word echoed: %v", name, err)
		}
	}
	if _, err := LoadAllow(write(t, d, "a.tsv", "id-only\n")); err == nil {
		t.Error("allowlist row without a reason accepted")
	}
	if _, err := LoadEngine(write(t, d, "e.tsv", "foo\tbar\nx\ty\n")); err == nil {
		t.Error("engine file without defect/outcome header accepted")
	}
}
