package telemetry

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func write(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

// The shared test vector: every writer of schema 1 must turn testdata/vector.tsv
// into exactly the files under testdata/golden.
func TestGoldenVector(t *testing.T) {
	w, err := Create(filepath.Join(t.TempDir(), "run"))
	if err != nil {
		t.Fatal(err)
	}
	num := func(s string) *int64 {
		if s == "-" {
			return nil
		}
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		return &n
	}
	for _, line := range strings.Split(strings.TrimSuffix(read(t, "testdata/vector.tsv"), "\n"), "\n") {
		f := strings.Split(line, "\t")
		switch f[0] {
		case "event":
			at, err := time.Parse(timeLayout, f[1])
			if err != nil {
				t.Fatal(err)
			}
			w.now = func() time.Time { return at }
			var fields map[string]string
			for _, kv := range f[5:] {
				k, v, _ := strings.Cut(kv, "=")
				if fields == nil {
					fields = map[string]string{}
				}
				fields[k] = v
			}
			w.Event(f[2], f[3], f[4], fields)
		case "result":
			wall, err := strconv.ParseFloat(f[4], 64)
			if err != nil {
				t.Fatal(err)
			}
			w.Result(Result{Kind: f[1], ID: f[2], Outcome: f[3], WallS: wall, Execs: num(f[5]), ExecsPerSec: num(f[6]), NewInteresting: num(f[7])})
		default:
			t.Fatalf("bad vector line %q", line)
		}
	}
	if err := w.Err(); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{EventsFile, ResultsFile} {
		if got, want := read(t, filepath.Join(w.Dir(), name)), read(t, "testdata/golden/"+name); got != want {
			t.Errorf("%s:\ngot:\n%s\nwant:\n%s", name, got, want)
		}
	}
	if err := Validate(w.Dir()); err != nil {
		t.Error(err)
	}
}

// What could carry input bytes or output is not written, and the refusal does not repeat it.
func TestWriterRefusesFreeText(t *testing.T) {
	for name, do := range map[string]func(*Writer){
		"value with a space":   func(w *Writer) { w.Event("p", Note, "i", map[string]string{"k": "panic: SENTINEL here"}) },
		"value too long":       func(w *Writer) { w.Event("p", Note, "i", map[string]string{"k": "SENTINEL" + strings.Repeat("a", 64)}) },
		"id with a newline":    func(w *Writer) { w.Event("p", Note, "SENTINEL\nx", nil) },
		"unknown event":        func(w *Writer) { w.Event("p", "SENTINEL", "i", nil) },
		"outcome with a quote": func(w *Writer) { w.Result(Result{Kind: "k", ID: "i", Outcome: `SENTINEL"`}) },
		"negative time":        func(w *Writer) { w.Result(Result{Kind: "k", ID: "i", Outcome: "o", WallS: -1}) },
	} {
		w, err := Open(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		do(w)
		if w.Err() == nil || strings.Contains(w.Err().Error(), "SENTINEL") {
			t.Errorf("%s: err = %v", name, w.Err())
		}
		if entries, _ := os.ReadDir(w.Dir()); len(entries) != 0 {
			t.Errorf("%s: something was written", name)
		}
	}
}

func TestNilWriterAndCreate(t *testing.T) {
	var w *Writer
	w.Event("p", Note, "i", nil)
	w.Result(Result{})
	w.Sample(Sample{})
	w.StartSampler(time.Second)()
	if w.Err() != nil {
		t.Error(w.Err())
	}
	if _, err := Create(t.TempDir()); err == nil {
		t.Error("Create took a directory that exists")
	}
}

func TestSanitizeArgs(t *testing.T) {
	for _, c := range []struct{ in, want []string }{
		{[]string{"/usr/bin/env", "TOKEN=hunter2", "A=/etc/x"}, []string{"env", "TOKEN=<dropped>", "A=<dropped>"}},
		{[]string{"x", "--header=API_TOKEN=hunter2", "xTOKEN=hunter2", "see TOKEN=hunter2", "/p/TOKEN=hunter2", "-eTOKEN=hunter2"},
			[]string{"x", "--header=<dropped>", "xTOKEN=<dropped>", "<dropped>", "<dropped>", "<dropped>"}},
		{[]string{"x", "--token", "/looks/like/a/path", "--password=/p", "--out", "/tmp/r", "--lib=./lib", "../d"},
			[]string{"x", "--token", "<dropped>", "--password=<dropped>", "--out", "/tmp/r", "--lib=./lib", "../d"}},
		{[]string{"curl", "-u", "bob:hunter2", "-phunter", "https://u:hunter2@h/x", "-H", "Authorization: Bearer hunter2", "hunter2", "aGVs+bG8/hunter2=="},
			[]string{"curl", "-u", "<dropped>", "<dropped>", "<dropped>", "-H", "<dropped>", "<dropped>", "<dropped>"}},
		{[]string{"go", "test", "-run", "^$", "-fuzztime=30s", "./...", "--", "-v"},
			[]string{"go", "<dropped>", "-run", "<dropped>", "-fuzztime=<dropped>", "./...", "--", "-v"}},
		{[]string{"TOKEN=hunter2"}, []string{"<dropped>"}},
	} {
		if got := SanitizeArgs(c.in); !slices.Equal(got, c.want) {
			t.Errorf("%q:\ngot  %q\nwant %q", c.in, got, c.want)
		}
	}
}

func TestParseEventLine(t *testing.T) {
	e, err := ParseEventLine("CRBX-EVENT build start go  n=2 api_key=hunter2")
	if err != nil || e.Phase != "build" || e.Event != Start || e.ID != "go" || e.Fields["n"] != "2" || e.Fields["api_key"] != Dropped {
		t.Errorf("%+v %v", e, err)
	}
	for _, bad := range []string{"", "hello", "CRBX-EVENT p begin i", "CRBX-EVENT p start", "CRBX-EVENT p start i loose", "CRBX-EVENT p start i k=a=b", "CRBX-EVENT p start i a=1 b=1 c=1 d=1 e=1 f=1 g=1 h=1 i=1"} {
		if _, err := ParseEventLine(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestValidate(t *testing.T) {
	if err := Validate(t.TempDir()); err == nil {
		t.Error("an empty directory passed")
	}
	good := `{"schema":1,"host":{"cores":2,"os":"linux","arch":"amd64","go_version":"go1"},"engine":{"version":"v","commit":"c"},"command":["x"],"start":"2026-12-11T10:00:00.000Z","sampling":{"host":false}}`
	dir := t.TempDir()
	write(t, filepath.Join(dir, ManifestFile), good)
	if err := Validate(dir); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string][2]string{
		"wrong schema":           {ManifestFile, strings.Replace(good, `"schema":1`, `"schema":2`, 1)},
		"unknown manifest field": {ManifestFile, strings.Replace(good, `"schema":1`, `"schema":1,"env":["A=1"]`, 1)},
		"unknown result field":   {ResultsFile, `{"kind":"k","id":"i","outcome":"o","wall_s":1,"input":"x"}` + "\n"},
		"event without time":     {EventsFile, `{"phase":"p","event":"note","id":"i"}` + "\n"},
		"secret value":           {EventsFile, `{"ts":"2026-12-11T10:00:00.000Z","phase":"p","event":"note","id":"i","fields":{"token":"abc"}}` + "\n"},
		"two objects on a line":  {EventsFile, strings.Repeat(`{"ts":"2026-12-11T10:00:00.000Z","phase":"p","event":"note","id":"i"}`, 2) + "\n"},
		"cpu_busy above 1":       {HostFile, `{"ts":"2026-12-11T10:00:00.000Z","cpu_busy":2}` + "\n"},
	} {
		d := t.TempDir()
		write(t, filepath.Join(d, c[0]), c[1])
		if err := Validate(d); err == nil {
			t.Errorf("%s: passed", name)
		}
	}
}

func TestReport(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, ManifestFile), `{"schema":1,"host":{"cores":8,"mem_total_bytes":8589934592,"os":"linux","arch":"amd64","go_version":"go1.27"},"engine":{"version":"v","commit":"c"},"command":["crbx-fz","plant"],"start":"2026-12-11T10:00:00.000Z","end":"2026-12-11T12:00:00.000Z","exit_code":0,"price_per_hour_eur":0.5,"sampling":{"host":true,"interval_s":5}}`)
	write(t, filepath.Join(dir, HostFile), `{"ts":"2026-12-11T10:00:00.000Z","load1":0,"mem_available_bytes":6442450944}
{"ts":"2026-12-11T11:00:00.000Z","load1":8,"cpu_busy":0.9,"mem_available_bytes":2147483648}
not json
`)
	write(t, filepath.Join(dir, EventsFile), read(t, "testdata/golden/events.jsonl"))
	write(t, filepath.Join(dir, ResultsFile), read(t, "testdata/golden/results.jsonl"))
	var b bytes.Buffer
	if err := Report(&b, dir); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"- wall time: 2h0m0s\n", "- cost: 1.0000 EUR (0.5000 EUR per hour)",
		"| plant-defect | 1 | 1m30.3s | 1m30.3s | 0 |", "| plant | 1 | 3m0s | 3m0s | 0 |",
		"load1: mean 4.00, peak 8.00", "```\n▁█\n```", "memory used: mean 4.0 GiB, peak 6.0 GiB", "CPU busy: mean 90%, peak 90%",
		"| fuzz | ok | 1 |", "| health-mutant | survived | 1 |", "| plant-defect | killed-by-fuzz | 1 |",
		"1 invalid lines were skipped (host 1, events 0, results 0)",
	} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("report lacks %q:\n%s", want, b.String())
		}
	}
}

func TestReportWithMissingFiles(t *testing.T) {
	var b bytes.Buffer
	if err := Report(&b, t.TempDir()); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"No manifest.json.", "No phases recorded.", "No host samples.", "No results recorded."} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("empty: lacks %q:\n%s", want, b.String())
		}
	}
	// Events only, as a standalone --telemetry run leaves: the wall time is a lower bound.
	dir := t.TempDir()
	write(t, filepath.Join(dir, EventsFile), read(t, "testdata/golden/events.jsonl"))
	b.Reset()
	if err := Report(&b, dir); err != nil || !strings.Contains(b.String(), "- wall time: at least 3m0s\n") {
		t.Errorf("%v:\n%s", err, b.String())
	}
	if err := Report(&b, filepath.Join(dir, "no-such")); err == nil {
		t.Error("a directory that is not there")
	}
}

func TestSparkline(t *testing.T) {
	if got := sparkline([]float64{0, 0, 4, 4, 8, 8}, 3); got != "▁▅█" {
		t.Errorf("%q", got)
	}
	if got := sparkline(make([]float64, 500), 60); len([]rune(got)) != 60 || strings.Trim(got, "▁") != "" {
		t.Errorf("%q", got)
	}
}
