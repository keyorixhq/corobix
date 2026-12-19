package health

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// goTestOps copies the operators fixture, puts src in place of lib/shapes.go (nil = the
// original) and runs args in it; it returns whether the command passed.
func goTestOps(t *testing.T, src []byte, args ...string) (bool, string) {
	t.Helper()
	dir := t.TempDir()
	if err := copyTree(opsFix, dir); err != nil {
		t.Fatal(err)
	}
	if src != nil {
		if err := os.WriteFile(filepath.Join(dir, "lib", "shapes.go"), src, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command("go", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOFLAGS=-mod=mod", "GOWORK=off")
	out, err := cmd.CombinedOutput()
	return err == nil, string(out)
}

// Every opt-in copy of the five shapes is vet-clean (the return-error sentinel included),
// and the toy harness kills the ones its oracle looks at and misses the others.
func TestOptInMutantsVetCleanAndKilledOrMissed(t *testing.T) {
	if testing.Short() {
		t.Skip("runs go vet and go test on the fixture")
	}
	p, src := opsSrc(t)
	if ok, out := goTestOps(t, nil, "test", "-count=1", "./h"); !ok {
		t.Fatalf("control: the harness fails on the original:\n%s", out)
	}
	type shape struct {
		fn, recv, fuzz string
		killed         []bool // per copy, in the order of MutantsOps
	}
	kills, misses := 0, 0
	for _, s := range []shape{
		{"Key", "PosError", "FuzzKey", []bool{true}},
		{"Unwrap", "PosError", "FuzzUnwrap", []bool{false}},       // only checks non-nil
		{"WithClaims", "", "FuzzWithClaims", []bool{true, false}}, // nil option panics; the counter is not checked
		{"Push", "Tracker", "FuzzPush", []bool{true, false}},      // depth is checked; the notes are not
		{"Marshal", "", "FuzzMarshal", []bool{true, false, true}}, // negative cap panics; v-1 is not checked
	} {
		ms, err := MutantsOps(p, src, s.fn, s.recv, AllOperators)
		if err != nil {
			t.Fatal(err)
		}
		if len(ms) != len(s.killed) {
			t.Fatalf("%s: %d copies, want %d", s.fn, len(ms), len(s.killed))
		}
		for i, m := range ms {
			if ok, out := goTestOps(t, m.Source, "vet", "./lib"); !ok {
				t.Errorf("%s: go vet fails:\n%s", m.Name(), out)
				continue
			}
			passed, out := goTestOps(t, m.Source, "test", "-count=1", "-run", "^"+s.fuzz+"$", "./h")
			if strings.Contains(out, "[build failed]") {
				t.Errorf("%s does not build:\n%s", m.Name(), out)
				continue
			}
			if passed == s.killed[i] {
				t.Errorf("%s: harness passed=%v, want killed=%v\n%s", m.Name(), passed, s.killed[i], out)
			}
			if s.killed[i] {
				kills++
			} else {
				misses++
			}
		}
	}
	if kills == 0 || misses == 0 {
		t.Errorf("kills %d, misses %d: the fixture must show both", kills, misses)
	}
}
