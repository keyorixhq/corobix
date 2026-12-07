package harness

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keyorixhq/corobix/engine/discover"
	"github.com/keyorixhq/corobix/engine/target"
)

const toy = `package toy

// Head crashes on 'H' followed by too little data.
func Head(b []byte) []byte {
	if len(b) > 0 && b[0] == 'H' {
		return b[1:4]
	}
	return nil
}

// Upper is harmless.
func Upper(s string) string { return s }
`

func toyModule(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{"go.mod": "module example.com/toy\n\ngo 1.22\n", "toy.go": toy} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestGenerateAndValidateToyModule(t *testing.T) {
	if testing.Short() {
		t.Skip("runs the go tool several times")
	}
	root := toyModule(t)
	res, err := discover.Scan(discover.Options{Root: root, Max: 10})
	if err != nil {
		t.Fatal(err)
	}
	if err := Generate(root, res.Targets, Options{}); err != nil {
		t.Fatal(err)
	}
	Validate(root, res.Targets, t.Logf)
	if len(res.Targets) != 2 {
		t.Fatalf("expected 2 targets, got %d", len(res.Targets))
	}
	for _, tg := range res.Targets {
		if tg.Status != StatusValidated {
			t.Errorf("%s: status %s (%s)", tg.ID, tg.Status, tg.StatusNote)
		}
	}
}

func TestValidateRejectsHarnessThatNeverReachesTheFunction(t *testing.T) {
	if testing.Short() {
		t.Skip("runs the go tool several times")
	}
	root := toyModule(t)
	res, err := discover.Scan(discover.Options{Root: root, Max: 10})
	if err != nil {
		t.Fatal(err)
	}
	if err := Generate(root, res.Targets, Options{}); err != nil {
		t.Fatal(err)
	}
	// Sabotage one harness so that it no longer calls the target: the
	// planted-defect check must notice.
	var victim *target.Target
	for i := range res.Targets {
		if res.Targets[i].Name == "Head" {
			victim = &res.Targets[i]
		}
	}
	p := filepath.Join(root, victim.HarnessDir, victim.FuzzFunc+"_test.go")
	b, _ := os.ReadFile(p)
	b = []byte(strings.Replace(string(b), "_ = target.Head(a0)", "_ = a0", 1))
	b = []byte(strings.Replace(string(b), "target.Head(a0)", "a0", 1))
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
	Validate(root, res.Targets, t.Logf)
	if victim.Status == StatusValidated {
		t.Fatalf("a harness that never calls the function must not be validated: %s", victim.StatusNote)
	}
}

func TestPlantedSourceInsertsPanicFirst(t *testing.T) {
	root := toyModule(t)
	_, src, err := plantedSource(root, "Head", "")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(src, "{panic(\""+PlantMarker+"\");") {
		t.Fatalf("panic not inserted at the top of the body:\n%s", src)
	}
	if _, _, err := plantedSource(root, "Nope", ""); err == nil {
		t.Fatal("expected an error for an unknown function")
	}
}

func TestWithPWD(t *testing.T) {
	dir := t.TempDir()
	got := withPWD([]string{"A=1", "PWD=/stale/link"}, dir)
	n, pwd := 0, ""
	for _, e := range got {
		if strings.HasPrefix(e, "PWD=") {
			n++
			pwd = strings.TrimPrefix(e, "PWD=")
		}
	}
	want, _ := filepath.EvalSymlinks(dir)
	if n != 1 || pwd != want {
		t.Fatalf("PWD entries %d, value %q, want %q", n, pwd, want)
	}
}
