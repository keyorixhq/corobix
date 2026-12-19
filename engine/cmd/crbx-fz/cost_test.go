package main

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/keyorixhq/corobix/engine/telemetry"
)

func names(t *testing.T, dir string) []string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range ents {
		out = append(out, e.Name())
	}
	slices.Sort(out)
	return out
}

// Without a price (or with the 0 that measurement-day env.sh passes when the host
// is unknown) record writes the files it always wrote and no cost.json.
func TestRecordWithoutPriceWritesNoCost(t *testing.T) {
	needSh(t)
	var want []string
	for i, price := range [][]string{nil, {"--price-per-hour", "0"}} {
		dir := filepath.Join(t.TempDir(), "run")
		args := append([]string{"record", "--out", dir, "--interval", "100ms"}, price...)
		var out, errb bytes.Buffer
		if rc := run(append(args, "--", "sh", "-c", "exit 0"), &out, &errb); rc != 0 {
			t.Fatalf("rc=%d %s", rc, errb.String())
		}
		got := names(t, dir)
		if slices.Contains(got, telemetry.CostFile) {
			t.Fatalf("cost.json written without a price: %v", got)
		}
		m := readManifestFile(t, dir)
		if m.PricePerHour != nil {
			t.Fatalf("price in manifest: %v", *m.PricePerHour)
		}
		if i == 0 {
			want = got
		} else if !slices.Equal(got, want) {
			t.Fatalf("files differ between no price and price 0: %v vs %v", got, want)
		}
	}
}

// With a price, cost.json holds the rate, the hours and the product, and the
// manifest and the report keep saying what they said.
func TestRecordWithPriceWritesCost(t *testing.T) {
	needSh(t)
	dir := filepath.Join(t.TempDir(), "run")
	var out, errb bytes.Buffer
	if rc := run([]string{"record", "--out", dir, "--interval", "100ms", "--price-per-hour", "0.321", "--", "sh", "-c", "exit 0"}, &out, &errb); rc != 0 {
		t.Fatalf("rc=%d %s", rc, errb.String())
	}
	c, ok, err := telemetry.ReadCost(dir)
	if err != nil || !ok {
		t.Fatalf("no cost.json: %v", err)
	}
	if c.ServerEURPerHour == nil || *c.ServerEURPerHour != 0.321 || c.Hours == nil || c.ServerEUR == nil {
		t.Fatalf("cost block incomplete: %+v", c)
	}
	if got, want := *c.ServerEUR, *c.Hours**c.ServerEURPerHour; got != want {
		t.Fatalf("server_eur %v is not hours*rate %v", got, want)
	}
	if c.ModelUSDEquiv != nil || c.TokensIn != nil || c.TriageMinutes != nil {
		t.Fatalf("record invented model or triage numbers: %+v", c)
	}
	if m := readManifestFile(t, dir); m.PricePerHour == nil || *m.PricePerHour != 0.321 {
		t.Fatalf("manifest lost the price: %+v", m.PricePerHour)
	}
}

func copyDir(t *testing.T, from, to string) {
	t.Helper()
	err := filepath.Walk(from, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(from, p)
		if info.IsDir() {
			return os.MkdirAll(filepath.Join(to, rel), 0o755)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(to, rel), b, 0o644)
	})
	if err != nil {
		t.Fatal(err)
	}
}

const fixtures = "../../telemetry/testdata/cost"

func TestNoteTriage(t *testing.T) {
	recs := filepath.Join(t.TempDir(), "records")
	copyDir(t, filepath.Join(fixtures, "records"), recs)
	var out, errb bytes.Buffer

	// 20-pd2-110500 has no cost.json yet: the note creates one with only the minutes.
	if rc := run([]string{"note-triage", "--records", recs, "20-pd2-110500", "30"}, &out, &errb); rc != 0 {
		t.Fatalf("rc=%d %s", rc, errb.String())
	}
	if !strings.Contains(out.String(), "+30 min, 30 min in total") {
		t.Fatalf("output: %q", out.String())
	}
	dir := filepath.Join(recs, "2026-12-10T0900Z", "telemetry", "20-pd2-110500")
	c, ok, err := telemetry.ReadCost(dir)
	if err != nil || !ok || c.TriageMinutes == nil || *c.TriageMinutes != 30 || c.ServerEUR != nil {
		t.Fatalf("after note: %+v %v %v", c, ok, err)
	}
	// A second note adds; a run that already has numbers keeps them.
	out.Reset()
	if rc := run([]string{"note-triage", "--records", recs, "20-pd2-090500", "5"}, &out, &errb); rc != 0 {
		t.Fatalf("rc=%d %s", rc, errb.String())
	}
	c, _, _ = telemetry.ReadCost(filepath.Join(recs, "2026-12-10T0900Z", "telemetry", "20-pd2-090500"))
	if *c.TriageMinutes != 20 || *c.ServerEUR != 0.642 {
		t.Fatalf("existing numbers changed: %+v", c)
	}
}

func TestNoteTriageRefuses(t *testing.T) {
	recs := filepath.Join(t.TempDir(), "records")
	copyDir(t, filepath.Join(fixtures, "records"), recs)
	// the same name in two campaigns is ambiguous
	copyDir(t, filepath.Join(recs, "2026-12-10T0900Z", "telemetry", "20-pd2-110500"), filepath.Join(recs, "2026-12-11T0900Z", "telemetry", "20-pd2-110500"))
	for _, tc := range [][]string{
		{"20-pd2-110500", "5"},   // ambiguous
		{"nope", "5"},            // unknown
		{"../x", "5"},            // not a run
		{"20-pd2-090500", "abc"}, // not a number
		{"20-pd2-090500", "-1"},  // negative
		{"20-pd2-090500", "NaN"}, // not finite
		{"20-pd2-090500"},        // missing minutes
	} {
		var out, errb bytes.Buffer
		if rc := run(append([]string{"note-triage", "--records", recs}, tc...), &out, &errb); rc != 2 || errb.Len() == 0 {
			t.Errorf("%v: rc=%d stderr=%q", tc, rc, errb.String())
		}
	}
}

func TestCostSummarizeCLI(t *testing.T) {
	var out, errb bytes.Buffer
	rc := run([]string{"cost", "summarize", "--findings", filepath.Join(fixtures, "findings"), "--map", filepath.Join(fixtures, "map.tsv"), filepath.Join(fixtures, "records")}, &out, &errb)
	if rc != 0 {
		t.Fatalf("rc=%d %s", rc, errb.String())
	}
	if !strings.Contains(out.String(), "## Cost per credited defect") || !strings.Contains(out.String(), "unrecorded") {
		t.Fatalf("output lacks the defect section:\n%s", out.String())
	}
	for _, bad := range [][]string{
		{"cost"},
		{"cost", "summarize"},
		{"cost", "summarize", "--map", "x.tsv", filepath.Join(fixtures, "records")}, // map without findings
		{"cost", "summarize", filepath.Join(fixtures, "no-such-dir")},
		{"cost", "summarize", filepath.Join(fixtures, "findings")}, // no runs in it
	} {
		out.Reset()
		errb.Reset()
		if rc := run(bad, &out, &errb); rc != 2 {
			t.Errorf("%v: rc=%d", bad, rc)
		}
	}
}
