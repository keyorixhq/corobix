package check

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, dir, name, src string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
}

const hdr = "package x\n\nimport \"testing\"\n\n"

func TestPairing(t *testing.T) {
	root := t.TempDir()
	write(t, root, "a_test.go", hdr+`
func FuzzMirror(f *testing.F)   {}
func TestPositiveControl_Mirror(t *testing.T) {}
func FuzzPoC(f *testing.F)      {}
func TestPoC_PoC_known(t *testing.T) {}
func FuzzBare(f *testing.F)     {}
func FuzzHelper(x int)          {} // not a fuzz signature
func Fuzz(f *testing.F)         {} // no name to pair
// func FuzzCommented(f *testing.F) {}
var _ = "func FuzzInString(f *testing.F)"
`)
	res, err := Tree(root)
	if err != nil {
		t.Fatal(err)
	}
	if res.Targets != 3 {
		t.Fatalf("targets = %d, want 3 (Mirror, PoC, Bare)", res.Targets)
	}
	if len(res.Violations) != 1 || res.Violations[0].Target != "FuzzBare" {
		t.Fatalf("violations = %+v, want only FuzzBare", res.Violations)
	}
	if !strings.Contains(res.Violations[0].String(), "TestPositiveControl_Bare") {
		t.Fatalf("message does not name the expected control: %s", res.Violations[0])
	}
}

// A control in another package (directory) must not satisfy a target.
func TestPerDirectory(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "p1"), "a_test.go", hdr+"func FuzzA(f *testing.F) {}\n")
	write(t, filepath.Join(root, "p2"), "a_test.go", hdr+"func TestPositiveControl_A(t *testing.T) {}\n")
	res, err := Tree(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Violations) != 1 || !strings.Contains(res.Violations[0].File, "p1") {
		t.Fatalf("want one violation in p1, got %+v", res.Violations)
	}
}

func TestSkipsHiddenAndTestdata(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, ".crbx-fz", "harness"), "a_test.go", hdr+"func FuzzG(f *testing.F) {}\n")
	write(t, filepath.Join(root, "testdata"), "a_test.go", hdr+"func FuzzT(f *testing.F) {}\n")
	res, err := Tree(root)
	if err != nil {
		t.Fatal(err)
	}
	if res.Targets != 0 || len(res.Violations) != 0 {
		t.Fatalf("hidden and testdata must be skipped, got %+v", res)
	}
}

func TestParseError(t *testing.T) {
	root := t.TempDir()
	write(t, root, "a_test.go", "package x\nfunc (")
	if _, err := Tree(root); err == nil {
		t.Fatal("want an error for an unparsable file")
	}
}
