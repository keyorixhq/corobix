package main

import (
	"bytes"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var update = os.Getenv("COMPARE_UPDATE") != ""

func goldenArgs(extra ...string) []string {
	t := "testdata/"
	return append([]string{"--defects", t + "defects.tsv", "--sast-compare", t + "sast.json", "--sastllm-eval", t + "eval.json",
		"--plant-results", t + "results.tsv", "--plant-controls", t + "controls.tsv", "--review", t + "review.jsonl"}, extra...)
}

func TestGolden(t *testing.T) {
	dir := t.TempDir()
	js := filepath.Join(dir, "t.json")
	var out, errb bytes.Buffer
	if code := run(goldenArgs("--json-out", js), &out, &errb); code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	jb, _ := os.ReadFile(js)
	for name, got := range map[string][]byte{"golden.md": out.Bytes(), "golden.json": jb} {
		p := filepath.Join("testdata", name)
		if update {
			os.WriteFile(p, got, 0o644)
			continue
		}
		want, err := os.ReadFile(p)
		if err != nil || !bytes.Equal(want, got) {
			t.Fatalf("%s differs from golden (rerun with COMPARE_UPDATE=1 and review the diff)", name)
		}
	}
}

// Expected values below were computed by hand from the fixtures (see README).
func TestHandComputed(t *testing.T) {
	var out, errb bytes.Buffer
	dir := t.TempDir()
	js := filepath.Join(dir, "t.json")
	if run(goldenArgs("--json-out", js), &out, &errb) != 0 {
		t.Fatal(errb.String())
	}
	ds, _ := ReadDefects("testdata/defects.tsv")
	m := func(f func() (map[string]string, error)) map[string]string {
		r, err := f()
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	tb, err := Build(ds, map[string]map[string]string{
		"sast":     m(func() (map[string]string, error) { return ReadSast("testdata/sast.json") }),
		"sast+llm": m(func() (map[string]string, error) { return ReadLLM("testdata/eval.json") }),
		"fuzz": m(func() (map[string]string, error) {
			return ReadPlant("testdata/results.tsv", "", "", "testdata/controls.tsv")
		}),
		"review": m(func() (map[string]string, error) { return ReadReview("testdata/review.jsonl") }),
	})
	if err != nil {
		t.Fatal(err)
	}
	cells := map[string][]string{
		"D1": {"found", "found", "found", "found"},
		"D2": {"found", "dropped-by-llm", "found", "missed"},
		"D3": {"found", "unsure", "missed", "not-run"},
		"D4": {"missed", "missed", "found", "unsure"},
		"D5": {"missed", "missed", "not-run", "not-run"},
	}
	for _, r := range tb.Rows {
		for i, mm := range Methods {
			if r.Cells[mm] != cells[r.ID][i] {
				t.Errorf("%s %s = %s want %s", r.ID, mm, r.Cells[mm], cells[r.ID][i])
			}
		}
	}
	// found, n: sast 3/5, sast+llm 1/5, fuzz 3/4 (D5 not-run), review 1/3 (D3, D5 not-run)
	wantK := map[string][2]int{"sast": {3, 5}, "sast+llm": {1, 5}, "fuzz": {3, 4}, "review": {1, 3}}
	// Clopper-Pearson 95% from published tables: 3/5 [.1466,.9473]; 1/5 [.0050,.7164]; 3/4 [.1941,.9937]; 1/3 [.0084,.9057]
	wantCI := map[string][2]float64{"sast": {.1466, .9473}, "sast+llm": {.0050, .7164}, "fuzz": {.1941, .9937}, "review": {.0084, .9057}}
	for _, x := range tb.Totals {
		if [2]int{x.Found, x.N} != wantK[x.Method] {
			t.Errorf("%s k,n = %d,%d", x.Method, x.Found, x.N)
		}
		if math.Abs(x.Lo-wantCI[x.Method][0]) > 6e-4 || math.Abs(x.Hi-wantCI[x.Method][1]) > 6e-4 {
			t.Errorf("%s CI = %.4f %.4f want %v", x.Method, x.Lo, x.Hi, wantCI[x.Method])
		}
	}
	// discordant pairs (defects both ran on): sast vs fuzz D1-D4: D3 only sast, D4 only fuzz.
	pairs := map[[2]string][3]float64{
		{"sast", "fuzz"}:     {1, 1, 1},   // p = min(1, 2*P(X<=1 | 2, .5)=1.5) = 1
		{"sast", "sast+llm"}: {2, 0, 0.5}, // 2*P(X<=0 | 2, .5) = 2*.25
		{"sast+llm", "fuzz"}: {0, 2, 0.5}, // D1-D4; D2, D4 only fuzz
		{"sast", "review"}:   {1, 0, 1},   // D1,D2,D4; D2 only sast: 2*P(X<=0|1)=1
	}
	for _, p := range tb.Pairs {
		if w, ok := pairs[[2]string{p.A, p.B}]; ok {
			if float64(p.OnlyA) != w[0] || float64(p.OnlyB) != w[1] || math.Abs(p.P-w[2]) > 1e-12 {
				t.Errorf("pair %s/%s = %d %d %v want %v", p.A, p.B, p.OnlyA, p.OnlyB, p.P, w)
			}
		}
	}
	// overlap over {sast, fuzz, review}: D1 3, D2 2, D3 1, D4 1, D5 0
	o := tb.Overlaps[0].ByCount
	if o[0] != 1 || o[1] != 2 || o[2] != 1 || o[3] != 1 {
		t.Errorf("overlap %v", o)
	}
	if strings.Join(tb.OnlyFuzz, ",") != "D4" || strings.Join(tb.OnlySast, ",") != "D3" || strings.Join(tb.LLMLost, ",") != "D2" {
		t.Errorf("only-lists %v %v %v", tb.OnlyFuzz, tb.OnlySast, tb.LLMLost)
	}
}

func TestClopperPearsonClosedForms(t *testing.T) {
	// k=0: hi = 1-(0.025)^(1/n); k=n: lo = 0.025^(1/n).
	for _, n := range []int{1, 3, 5, 20} {
		lo, hi := ClopperPearson(0, n)
		if lo != 0 || math.Abs(hi-(1-math.Pow(0.025, 1/float64(n)))) > 1e-9 {
			t.Errorf("0/%d: %v %v", n, lo, hi)
		}
		lo, hi = ClopperPearson(n, n)
		if hi != 1 || math.Abs(lo-math.Pow(0.025, 1/float64(n))) > 1e-9 {
			t.Errorf("%d/%d: %v %v", n, n, lo, hi)
		}
	}
	if lo, hi := ClopperPearson(2, 5); math.Abs(lo-.0527) > 6e-4 || math.Abs(hi-.8534) > 6e-4 {
		t.Errorf("2/5: %v %v", lo, hi)
	}
}

// A not-run defect must not lower a rate: with the plant outcomes of the
// fixture, harness-error leaves n at 4, not 5.
func TestNotRunIsNotMissed(t *testing.T) {
	if PlantOutcome("harness-error") != NotRun || PlantOutcome("skip") != NotRun || PlantOutcome("control-failed") != NotRun {
		t.Fatal("invalid plant outcomes must be not-run")
	}
	var out, errb bytes.Buffer
	run(goldenArgs(), &out, &errb)
	if !strings.Contains(out.String(), "| fuzz | 3 | 1 | 0 | 0 | 1 | 3/4 = 75.0%") {
		t.Fatalf("fuzz row wrong:\n%s", out.String())
	}
	// a failed control makes every row of that gen/lib not-run
	dir := t.TempDir()
	c := filepath.Join(dir, "c.tsv")
	os.WriteFile(c, []byte("gen\tlib\toutcome\tdetail\ng\tlib\tcontrol-FAIL(survived)\t\n"), 0o644)
	m, err := ReadPlant("testdata/results.tsv", "", "", c)
	if err != nil {
		t.Fatal(err)
	}
	for id, v := range m {
		if v != NotRun {
			t.Errorf("%s = %s", id, v)
		}
	}
}

// No percentage without its n: every % in the output belongs to a "k/n = " rate.
func TestNoPercentWithoutN(t *testing.T) {
	var out, errb bytes.Buffer
	run(goldenArgs(), &out, &errb)
	run([]string{"--defects", "testdata/defects.tsv", "--review", "testdata/review.jsonl"}, &out, &errb)
	s := out.String()
	if !strings.Contains(s, "%") {
		t.Fatal("expected some rates")
	}
	rateRe := regexp.MustCompile(`\d+/\d+ = \d+\.\d% \(95% CI \d+\.\d-\d+\.\d%, Clopper-Pearson\)`)
	rest := rateRe.ReplaceAllString(s, "")
	// what remains may mention "%" only in the rules prose ("95%")
	for _, line := range strings.Split(rest, "\n") {
		if strings.Contains(line, "%") && !strings.Contains(line, "Clopper-Pearson 95%") {
			t.Errorf("percent without k/n: %q", line)
		}
	}
	if got := NewRate(0, 0).String(); strings.Contains(got, "%") || !strings.Contains(got, "n=0") {
		t.Errorf("n=0 rate: %q", got)
	}
}

func TestNoInputBytesAndStrictInputs(t *testing.T) {
	dir := t.TempDir()
	w := func(name, s string) string {
		p := filepath.Join(dir, name)
		os.WriteFile(p, []byte(s), 0o644)
		return p
	}
	if _, err := ReadDefects(w("d.tsv", "id\tfile:line\nD1\ta.go:1 \x00crash\n")); err == nil {
		t.Error("location with odd bytes accepted")
	}
	if _, err := ReadDefects(w("d2.tsv", "id\nD 1\n")); err == nil {
		t.Error("bad id accepted")
	}
	if _, err := ReadReview(w("r.jsonl", `{"id":"D1","found":"maybe"}`)); err == nil {
		t.Error("bad found accepted")
	}
	if _, err := ReadReview(w("r2.jsonl", `{"id":"D1","found":"yes","input":"AAAA"}`)); err == nil {
		t.Error("unknown field accepted")
	}
	// the plant detail column is never copied to the output
	p := w("p.tsv", "defect\tgen\tlib\toutcome\tdetail\nD1\tg\tl\tkilled-by-fuzz\tSECRETBYTES\n")
	m, _ := ReadPlant(p, "", "", "")
	var out bytes.Buffer
	ds := []Defect{{ID: "D1"}}
	tb, _ := Build(ds, map[string]map[string]string{"fuzz": m})
	out.WriteString(tb.Markdown())
	if strings.Contains(out.String(), "SECRETBYTES") {
		t.Error("detail leaked")
	}
	// ids of another defect set are refused
	if _, err := Build(ds, map[string]map[string]string{"fuzz": {"X9": Found}}); err == nil {
		t.Error("foreign id accepted")
	}
}

func TestOnlyReadsFiles(t *testing.T) {
	var out, errb bytes.Buffer
	if run([]string{"--defects", "testdata/defects.tsv", "--json-out", "testdata/golden.json"}, &out, &errb) == 0 {
		t.Error("existing output file overwritten")
	}
}
