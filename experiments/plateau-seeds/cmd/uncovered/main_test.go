package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/keyorixhq/corobix-private/experiments/plateau-seeds/internal/uncovered"
)

const synth = "../../testdata/synth"

func TestRunWritesReport(t *testing.T) {
	out := filepath.Join(t.TempDir(), "u.json")
	code := run([]string{"--profile", synth + "/synth.cover", "--map", "example.com/synth=" + synth,
		"--target", "FuzzDecode", "--rank", "--top", "4", "-o", out})
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var r uncovered.Report
	if err := json.Unmarshal(b, &r); err != nil {
		t.Fatal(err)
	}
	if r.Target != "FuzzDecode" || len(r.Blocks) != 4 || r.Blocks[0].Rank != 1 || r.Totals.Uncovered != 8 {
		t.Fatalf("%+v", r)
	}
}

func TestRunErrors(t *testing.T) {
	if run([]string{}) != 2 {
		t.Error("missing flags must exit 2")
	}
	if run([]string{"--profile", synth + "/synth.cover", "--map", "other.org=" + synth}) != 1 {
		t.Error("unmapped profile files must fail, not be skipped")
	}
	if run([]string{"--profile", "nope.cover", "--map", "a=b"}) != 1 {
		t.Error("missing profile must exit 1")
	}
}
