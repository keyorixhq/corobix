package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A tree in the module cache is read-only: vdiff must replay on a copy of it
// instead of failing on the harness directory.
func TestVdiffReadOnlyPinnedTree(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	pinned, _ := fixture(t, fixtureV1, fixtureV2)
	in := writeInputs(t, fixtureInputs)
	id := targetID(t, pinned, "Check")
	if err := os.Chmod(pinned, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(pinned, 0o755) })
	code, out, stdout, stderr := runVdiff(t, "--target", id, "--input", in, "--newer", "--json", pinned)
	if code != 1 || len(out.Differences) != 3 || out.Inputs != len(fixtureInputs) {
		t.Fatalf("exit %d, differences %v\n%s\n%s", code, out.Differences, stdout, stderr)
	}
	if !strings.Contains(stderr, "read-only") {
		t.Errorf("no note about the copy on stderr: %s", stderr)
	}
	if _, err := os.Stat(filepath.Join(pinned, ".crbx-fz")); err == nil {
		t.Error("the harness was written into the read-only tree")
	}
}
