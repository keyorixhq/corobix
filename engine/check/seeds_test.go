package check

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keyorixhq/corobix/engine/harness"
)

func TestSeedsFindsAFailingStartingInput(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"go.mod": "module example.com/s\n\ngo 1.22\n",
		"s.go": `package s

// Head panics on empty input: a defect of the code, not of the harness.
func Head(b []byte) byte { return b[0] }

func Safe(b []byte) int { return len(b) }
`,
		"s_test.go": `package s

import "testing"

func FuzzHead(f *testing.F) {
	f.Add([]byte(""))
	f.Fuzz(func(t *testing.T, b []byte) { Head(b) })
}

func FuzzSafe(f *testing.F) {
	f.Add([]byte("x"))
	f.Fuzz(func(t *testing.T, b []byte) { Safe(b) })
}
`,
	}
	for n, s := range files {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := Seeds(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Target != "FuzzHead" {
		t.Fatalf("want exactly FuzzHead, got %+v", got)
	}
	if got[0].Cause != harness.CauseTarget || !strings.HasPrefix(got[0].Where, "s.go:") {
		t.Errorf("cause %q at %q, want the target's own code in s.go", got[0].Cause, got[0].Where)
	}
	if !strings.Contains(got[0].String(), "already fails") {
		t.Errorf("message does not say what is wrong: %s", got[0])
	}
}
