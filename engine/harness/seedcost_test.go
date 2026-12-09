package harness

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/keyorixhq/corobix/engine/discover"
)

const quadratic = `package quad

// Count allocates in proportion to the square of the input.
func Count(b []byte) int {
	m := make([]int64, len(b)*len(b))
	return len(m)
}
`

// A starting input that already costs more than linear must not make the target
// a seed-crash: the target is still fuzzed, and the validation reports it.
func TestSeedCostDoesNotRejectTheTarget(t *testing.T) {
	if testing.Short() {
		t.Skip("runs the go tool several times")
	}
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{"go.mod": "module example.com/quad\n\ngo 1.22\n", "quad.go": quadratic} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	seeds := filepath.Join(t.TempDir(), "seeds")
	if err := os.MkdirAll(seeds, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(seeds, "s1"), []byte(strings.Repeat("abcdefgh", 8)), 0o644); err != nil {
		t.Fatal(err)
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
		t.Fatalf("a costly starting input made the target a seed-crash: %s", tg.StatusNote)
	}
	if tg.Status != StatusValidated {
		t.Fatalf("status %s (%s)", tg.Status, tg.StatusNote)
	}
	if !strings.Contains(tg.SeedCost, "SUPERLINEAR") {
		t.Fatalf("seed_cost not reported: %q", tg.SeedCost)
	}
	b, err := os.ReadFile(filepath.Join(root, tg.HarnessDir, tg.FuzzFunc+"_test.go"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "// Harness shape: "+strconv.Itoa(Shape)+"\n") {
		t.Fatalf("generated harness does not carry its shape:\n%s", b[:200])
	}
}
