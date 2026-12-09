package harness

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keyorixhq/corobix/engine/discover"
)

const spinner = `package spin

// Scan never returns on an input that starts with 'X'.
//
//go:noinline
func Scan(b []byte) int {
	n := 0
	if len(b) > 0 && b[0] == 'X' {
		for {
			n++
		}
	}
	return n + len(b)
}
`

// A starting input that makes the target loop forever must not stop the target from being
// fuzzed: it is left out and kept as the seed hit.
func TestSeedThatSpinsInTargetIsLeftOutAndReported(t *testing.T) {
	if testing.Short() {
		t.Skip("runs the go tool several times")
	}
	t.Setenv("CRBXFZ_CALL_TIMEOUT", "1s")
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{"go.mod": "module example.com/spin\n\ngo 1.22\n", "spin.go": spinner} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	seeds := filepath.Join(t.TempDir(), "seeds")
	if err := os.MkdirAll(seeds, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{"a": "hello", "b": "Xloop", "c": "world"} {
		if err := os.WriteFile(filepath.Join(seeds, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	res, err := discover.Scan(discover.Options{Root: root, Max: 10})
	if err != nil {
		t.Fatal(err)
	}
	if err := Generate(root, res.Targets, Options{SeedDir: seeds}); err != nil {
		t.Fatal(err)
	}
	Validate(root, res.Targets, t.Logf)
	if len(res.Targets) != 1 {
		t.Fatalf("expected 1 target, got %d", len(res.Targets))
	}
	tg := res.Targets[0]
	if tg.Status == StatusSeedCrash {
		t.Fatalf("the target stayed seed-crash: %s", tg.StatusNote)
	}
	if !strings.Contains(tg.SeedHit, "1 of") || !strings.Contains(tg.SeedHit, "infinite loop") {
		t.Fatalf("seed hit not reported: %q", tg.SeedHit)
	}
	b, err := os.ReadFile(filepath.Join(root, tg.HarnessDir, "crbxfz_seeds_test.go"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "Xloop") {
		t.Fatal("the failing starting input is still in the seeds file")
	}
	if !strings.Contains(string(b), "hello") || !strings.Contains(string(b), "world") {
		t.Fatal("the passing starting inputs were removed too")
	}
}
