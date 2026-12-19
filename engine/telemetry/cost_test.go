package telemetry

import (
	"bytes"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite testdata/cost/summary.golden.md")

func readFile(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// The cost ledger adds files and commands; it must not change what a run without a
// price writes or what the report says about it. golden-run.report.md was written
// by the crbx-fz built from main before the cost ledger existed.
func TestReportWithoutCostUnchanged(t *testing.T) {
	var out bytes.Buffer
	if err := Report(&out, "testdata/golden-run"); err != nil {
		t.Fatal(err)
	}
	if want := readFile(t, "testdata/golden-run.report.md"); out.String() != want {
		t.Fatalf("report changed:\n--- got\n%s\n--- want\n%s", out.String(), want)
	}
}

func fixtureRecords(t *testing.T) (records string, reg Registry, rows []MapRow) {
	t.Helper()
	records = "testdata/cost/records"
	reg, _, err := ReadRegistry("testdata/cost/findings")
	if err != nil {
		t.Fatal(err)
	}
	rows, err = ReadMapping("testdata/cost/map.tsv")
	if err != nil {
		t.Fatal(err)
	}
	return records, reg, rows
}

func TestSummarizeGolden(t *testing.T) {
	records, reg, rows := fixtureRecords(t)
	var out bytes.Buffer
	if err := Summarize(&out, records, reg, rows); err != nil {
		t.Fatal(err)
	}
	const golden = "testdata/cost/summary.golden.md"
	if *update {
		if err := os.WriteFile(golden, out.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if want := readFile(t, golden); out.String() != want {
		t.Fatalf("summary changed (go test -run TestSummarizeGolden -update to rewrite):\n--- got\n%s\n--- want\n%s", out.String(), want)
	}
}

// A number nobody wrote down is "unrecorded" and is not summed as zero.
func TestSummarizeUnrecordedIsNotZero(t *testing.T) {
	records, _, _ := fixtureRecords(t)
	runs, _, err := FindRuns(records)
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]RunCost{}
	for _, r := range runs {
		by[r.Step+"|"+r.Campaign] = r
	}
	noPrice := by["25-eng1v|2026-12-10T0900Z"]
	if noPrice.Hours == nil || noPrice.ServerEUR != nil || noPrice.ModelUSD != nil || noPrice.TriageMin != nil {
		t.Fatalf("run without a price: hours must be known and money must not be: %+v", noPrice)
	}
	modelOnly := by["10-eng3-scaling|2026-12-11T0900Z"]
	if modelOnly.Hours != nil || modelOnly.ServerEUR != nil || modelOnly.TokensIn == nil {
		t.Fatalf("run with tokens only: %+v", modelOnly)
	}
	var one Total
	one.add(nil)
	if one.String() != Unrecorded {
		t.Fatalf("a sum of nothing printed as %q", one.String())
	}
	var some Total
	some.add(nil)
	f := 2.0
	some.add(&f)
	if got := some.String(); got != "2.00 (1 of 2 runs, lower bound)" {
		t.Fatalf("partial sum printed as %q", got)
	}
}

// The mapping file may name a run that is not there, a defect that is not in the
// registry or one that is not active: each is said, none is credited.
func TestSummarizeMappingProblems(t *testing.T) {
	records, reg, rows := fixtureRecords(t)
	var out bytes.Buffer
	if err := Summarize(&out, records, reg, rows); err != nil {
		t.Fatal(err)
	}
	s := out.String()
	for _, want := range []string{
		"Credited defects D = 2 (KFZ-2026-0001, KFZ-2026-0003)",
		`KFZ-2026-0002 has disposition "duplicate", not credited`,
		"KFZ-2026-0999 is not in the registry, not credited",
		`no run "no-such-run"`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("summary lacks %q", want)
		}
	}
}

func TestCostFileStrict(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{
		"unknown field":  `{"schema":1,"surprise":1}`,
		"negative":       `{"schema":1,"server_eur":-1}`,
		"wrong schema":   `{"schema":2}`,
		"negative count": `{"schema":1,"tokens_in":-3}`,
		"bad note":       `{"schema":1,"currency_note":"a\nb"}`,
	} {
		if err := os.WriteFile(filepath.Join(dir, CostFile), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, _, err := ReadCost(dir); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, ok, err := ReadCost(t.TempDir()); ok || err != nil {
		t.Errorf("no file: ok=%v err=%v", ok, err)
	}
}

func TestAddTriage(t *testing.T) {
	dir := t.TempDir()
	if _, err := AddTriage(dir, 0); err == nil {
		t.Error("0 minutes accepted")
	}
	if _, err := AddTriage(dir, -5); err == nil {
		t.Error("negative minutes accepted")
	}
	if n, err := AddTriage(dir, 12.5); err != nil || n != 12.5 {
		t.Fatalf("first: %v %v", n, err)
	}
	if n, err := AddTriage(dir, 7.5); err != nil || n != 20 {
		t.Fatalf("second: %v %v", n, err)
	}
	c, ok, err := ReadCost(dir)
	if err != nil || !ok || c.Schema != CostSchema || *c.TriageMinutes != 20 {
		t.Fatalf("read back: %+v %v %v", c, ok, err)
	}
	if c.ServerEUR != nil || c.ModelUSDEquiv != nil {
		t.Error("note-triage invented a number it was not given")
	}
}
