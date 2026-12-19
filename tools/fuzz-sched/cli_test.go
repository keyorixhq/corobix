package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func cli(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var o, e bytes.Buffer
	rc := run(args, &o, &e)
	return rc, o.String(), e.String()
}

func TestRecordPlanRoundTrip(t *testing.T) {
	dir := t.TempDir()
	hist := filepath.Join(dir, "state", "history.json") // dir does not exist yet
	tf := filepath.Join(dir, "targets.txt")
	if err := os.WriteFile(tf, []byte("# comment\nFuzzA\nFuzzB\n\nFuzzA\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	rc, out, errs := cli(t, "plan", "-history", hist, "-targets", tf, "-seed", "1")
	if rc != 0 || !strings.HasPrefix(out, "FuzzA\t300\tfloor\n") {
		t.Fatalf("first plan (no history file) rc=%d out=%q err=%q", rc, out, errs)
	}
	for i := 0; i < 4; i++ {
		if rc, _, e := cli(t, "record", "-history", hist, "-target", "FuzzA", "-seconds", "300", "-cores", "4", "-new-interesting", "7", "-keep", "3"); rc != 0 {
			t.Fatalf("record rc=%d %s", rc, e)
		}
	}
	h, err := readHistory(hist)
	if err != nil || len(h.Slices) != 3 || h.Slices[2].Seq != 4 || h.Version != 1 {
		t.Fatalf("keep=3 must retain the newest 3, seq monotonic: %+v %v", h, err)
	}
	if _, err := os.Stat(hist + ".tmp"); err == nil {
		t.Error("temp file left behind")
	}
	rc, out, _ = cli(t, "plan", "-history", hist, "-targets", tf, "-json")
	if rc != 0 || !strings.Contains(out, `"target": "FuzzB"`) || !strings.Contains(out, `"reason": "floor"`) {
		t.Fatalf("FuzzB still owes its floor: rc=%d %s", rc, out)
	}
}

func TestCLIErrorsAreActionable(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "h.json")
	os.WriteFile(bad, []byte("{not json"), 0o644)
	tf := filepath.Join(dir, "t.txt")
	os.WriteFile(tf, []byte("FuzzA\n"), 0o644)
	cases := [][]string{
		{},
		{"nope"},
		{"plan", "-history", bad, "-targets", tf},
		{"plan", "-history", bad},
		{"record", "-history", bad},
		{"plan", "-targets", filepath.Join(dir, "absent.txt")},
		{"sim", "-seeds", "0"},
	}
	for _, c := range cases {
		rc, out, e := cli(t, c...)
		if rc != 2 || out != "" || !strings.HasPrefix(e, "fuzz-sched:") {
			t.Errorf("%v: rc=%d out=%q err=%q", c, rc, out, e)
		}
	}
}

func TestScoreTablePrintsEveryComponent(t *testing.T) {
	dir := t.TempDir()
	tf := filepath.Join(dir, "t.txt")
	os.WriteFile(tf, []byte("FuzzA\nFuzzB\n"), 0o644)
	mf := filepath.Join(dir, "m.json")
	os.WriteFile(mf, []byte(`{"FuzzA":{"sink_kind":"deserialize","trust_boundary":"external","churn_lines":2000,"mutation_survivors":20,"coverage":0.25}}`), 0o644)
	rc, out, e := cli(t, "score", "-targets", tf, "-meta", mf)
	if rc != 0 {
		t.Fatalf("rc=%d %s", rc, e)
	}
	for _, want := range []string{"churn", "sink", "trust", "survivors", "uncovered", "FuzzA", "2.000  1.500  1.500  2.000      0.750      6.750", "FuzzB"} {
		if !strings.Contains(out, want) {
			t.Errorf("score table lacks %q:\n%s", want, out)
		}
	}
	os.WriteFile(mf, []byte(`{"FuzzA":{"trust_boundry":"external"}}`), 0o644)
	if rc, _, _ := cli(t, "score", "-targets", tf, "-meta", mf); rc != 2 {
		t.Error("a misspelled meta field must be rejected")
	}
}

func TestSimCommandStatesItIsSynthetic(t *testing.T) {
	rc, out, e := cli(t, "sim", "-seeds", "2", "-hours", "24")
	if rc != 0 || !strings.Contains(out, "SYNTHETIC") || !strings.Contains(out, "static-rr") {
		t.Fatalf("rc=%d out=%q err=%q", rc, out, e)
	}
}
