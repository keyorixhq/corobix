package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParityExitCodes(t *testing.T) {
	d := t.TempDir()
	w := func(n, s string) string {
		p := filepath.Join(d, n)
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	w("results.tsv", "a\tDETECTED\nb\tMISSED\n")
	eng := w("eng.tsv", "defect\tgen\tlib\toutcome\tdetail\na\tg\tl\tkilled-by-seeds\t-\nb\tg\tl\tkilled-by-seeds\t-\n")
	var out, errb bytes.Buffer
	if rc := run([]string{"parity", "--bash-results", d, "--entries", eng}, &out, &errb); rc != 1 {
		t.Fatalf("rc %d, want 1: %s", rc, errb.String())
	}
	if !strings.Contains(out.String(), "different") || !strings.Contains(out.String(), "FAIL") {
		t.Errorf("table:\n%s", out.String())
	}
	al := w("allow.tsv", "b\tinvented reason\n")
	out.Reset()
	if rc := run([]string{"parity", "--bash-results", d, "--entries", eng, "--allow", al}, &out, &errb); rc != 0 {
		t.Fatalf("rc %d, want 0:\n%s", rc, out.String())
	}
	if rc := run([]string{"parity", "--bash-results", d}, &out, &errb); rc != 2 {
		t.Errorf("missing flag: rc %d", rc)
	}
}

func TestParityConvertCmd(t *testing.T) {
	d := t.TempDir()
	in := filepath.Join(d, "oh.txt")
	os.WriteFile(in, []byte("a\tDETECTED\nb\tMISSED\n"), 0o644)
	var out, errb bytes.Buffer
	if rc := run([]string{"parity", "convert", "--from", "oracle-health-bash", "--in", in, "--out", filepath.Join(d, "o")}, &out, &errb); rc != 0 {
		t.Fatalf("rc %d: %s", rc, errb.String())
	}
	// the converted dir is accepted by the gate
	eng := filepath.Join(d, "eng.tsv")
	os.WriteFile(eng, []byte("defect\toutcome\na\tkilled-by-seeds\nb\tsurvived\n"), 0o644)
	out.Reset()
	if rc := run([]string{"parity", "--bash-results", filepath.Join(d, "o"), "--entries", eng}, &out, &errb); rc != 0 {
		t.Fatalf("gate rc %d:\n%s", rc, out.String())
	}
	// no overwrite
	if rc := run([]string{"parity", "convert", "--from", "oracle-health-bash", "--in", in, "--out", filepath.Join(d, "o")}, &out, &errb); rc != 2 {
		t.Errorf("overwrite rc %d", rc)
	}
	// unknown word: exit 2, nothing written, word named
	bad := filepath.Join(d, "bad.txt")
	os.WriteFile(bad, []byte("a\tWEIRD\n"), 0o644)
	errb.Reset()
	if rc := run([]string{"parity", "convert", "--from", "oracle-health-bash", "--in", bad, "--out", filepath.Join(d, "o2")}, &out, &errb); rc != 2 || !strings.Contains(errb.String(), "WEIRD") {
		t.Errorf("rc %d: %s", rc, errb.String())
	}
	if _, err := os.Stat(filepath.Join(d, "o2", "results.tsv")); err == nil {
		t.Error("results.tsv written for a bad input")
	}
	if rc := run([]string{"parity", "convert", "--from", "x"}, &out, &errb); rc != 2 {
		t.Errorf("usage rc %d", rc)
	}
}
