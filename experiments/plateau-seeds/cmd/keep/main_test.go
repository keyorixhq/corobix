package main

import (
	"path/filepath"
	"runtime"
	"testing"
)

func TestRunArgsAndIsolationGuard(t *testing.T) {
	if run([]string{}) != 2 {
		t.Error("missing flags must exit 2")
	}
	t.Setenv("PLATEAU_KEEP_ISOLATED", "")
	d := t.TempDir()
	code := run([]string{"--pkg", d, "--func", "FuzzX", "--quarantine", d, "--out", filepath.Join(d, "o")})
	if code != 3 {
		t.Fatalf("without the isolation flag keep must exit 3, got %d", code)
	}
	if runtime.GOOS == "darwin" {
		t.Setenv("PLATEAU_KEEP_ISOLATED", "1")
		if run([]string{"--pkg", d, "--func", "FuzzX", "--quarantine", d, "--out", filepath.Join(d, "o")}) != 3 {
			t.Fatal("darwin must be refused even with the flag")
		}
	}
}
