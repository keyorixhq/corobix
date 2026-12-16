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
