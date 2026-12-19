package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRunAcceptsAndRejects(t *testing.T) {
	root := t.TempDir()
	in := filepath.Join(root, "in")
	if err := os.Mkdir(in, 0o755); err != nil {
		t.Fatal(err)
	}
	good := "go test fuzz v1\n[]byte(\"\\x7f\\x05\")\nstring(\"n\")\nint(2)\nbyte(9)\n"
	os.WriteFile(filepath.Join(in, "cand-001"), []byte(good), 0o644)
	os.WriteFile(filepath.Join(in, "cand-002"), []byte("hello"), 0o644)
	q := filepath.Join(root, "q")
	code := run([]string{"--harness", "../../testdata/harness/synth_fuzz.go.txt", "--func", "FuzzDecode", "--in", in, "--quarantine", q})
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	ents, _ := os.ReadDir(q)
	if len(ents) != 2 { // one accepted seed + manifest.json
		t.Fatalf("%d entries in quarantine", len(ents))
	}
}

func TestRunErrors(t *testing.T) {
	if run([]string{}) != 2 {
		t.Error("missing flags must exit 2")
	}
	if run([]string{"--harness", "../../testdata/harness/synth_fuzz.go.txt", "--func", "FuzzBad", "--in", ".", "--quarantine", filepath.Join(t.TempDir(), "q")}) != 1 {
		t.Error("harness with unsupported argument types must exit 1")
	}
}
