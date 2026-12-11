package health

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/keyorixhq/corobix/engine/target"
)

// twoCopies is a harness for lib.Pick, which has exactly two changed copies: one per
// comparison. Both copies fail on the same inputs (seven bytes with given high halves), but
// only the copy of "x == 1" can be caught by a short fuzz run: it checks one byte at a
// time, one in 16 each, so coverage leads the fuzzer there. The copy of "x == 2" checks all
// seven at once, one in 16^7. So "x == 2" is in practice caught only if the input found for
// "x == 1" is replayed as a seed.
const twoCopies = `package h

import (
	"testing"

	"example.com/MODULE/lib"
)

func at(s string, i int, high byte) bool { return len(s) > i && s[i]>>4 == high }

// bit is 1 when at is true. The padding keeps the index in range without a branch on s.
func bit(s string, i int, high byte) int {
	x := (s + "\x00\x00\x00\x00\x00\x00\x00")[i]>>4 ^ high
	return int((uint32(x) - 1) >> 31)
}

func FuzzPick(f *testing.F) {
	f.Add("")
	f.Fuzz(func(t *testing.T, s string) {
		switch {
		case lib.Pick(1) == 0:
			if at(s, 0, 6) {
				if at(s, 1, 3) {
					if at(s, 2, 7) {
						if at(s, 3, 2) {
							if at(s, 4, 5) {
								if at(s, 5, 4) {
									if at(s, 6, 6) {
										t.Fatal("caught")
									}
								}
							}
						}
					}
				}
			}
		case lib.Pick(2) == 0:
			// Counted without branches, so the fuzzer gets no step to climb.
			n := bit(s, 0, 6) + bit(s, 1, 3) + bit(s, 2, 7) + bit(s, 3, 2) + bit(s, 4, 5) + bit(s, 5, 4) + bit(s, 6, 6)
			if n == 7 {
				t.Fatal("caught")
			}
		}
	})
}
`

// pickModule writes a module with lib.Pick, whose two comparisons come in the given order,
// and the harness twoCopies. The module name is new each time, so the fuzz cache of an
// earlier run is never used.
func pickModule(t *testing.T, first, second int) (root, module string, tg target.Target) {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	module = fmt.Sprintf("eclean%d", time.Now().UnixNano())
	lib := "package lib\n\nfunc Pick(x int) int {\n\tr := 0\n"
	for _, n := range []int{first, second} {
		lib += fmt.Sprintf("\tif x == %d {\n\t\tr += %d0\n\t}\n", n, n)
	}
	lib += "\treturn r\n}\n"
	writeFiles(t, root, map[string]string{
		"go.mod":      "module example.com/" + module + "\n\ngo 1.26.0\n",
		"lib/a.go":    lib,
		"h/h_test.go": strings.Replace(twoCopies, "MODULE", module, 1),
	})
	tg = target.Target{ID: "lib.Pick", Name: "Pick", File: filepath.Join(root, "lib", "a.go"), FuzzFunc: "FuzzPick", HarnessDir: "h", Status: "unchecked"}
	return root, module, tg
}

func writeFiles(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for name, body := range files {
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// fuzzCacheDir is where go keeps the inputs it found interesting for a module. That cache
// also carries inputs from one copy to the next; it is not what these tests are about, so
// they empty it (for their own throwaway module only) before every copy.
func fuzzCacheDir(t *testing.T, module string) string {
	t.Helper()
	out, err := exec.Command("go", "env", "GOCACHE").Output()
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Join(strings.TrimSpace(string(out)), "fuzz", "example.com", module)
}

// A copy's verdict must not depend on which copies ran before it, and nothing the run
// wrote under testdata may stay. This test fuzzes: two copies, two seconds each at most.
func TestCopyOrderDoesNotChangeVerdicts(t *testing.T) {
	if testing.Short() {
		t.Skip("fuzzes")
	}
	for _, order := range [][2]int{{1, 2}, {2, 1}} {
		t.Run(fmt.Sprintf("x==%d first", order[0]), func(t *testing.T) {
			root, module, tg := pickModule(t, order[0], order[1])
			cache := fuzzCacheDir(t, module)
			defer os.RemoveAll(cache)
			rep, err := RunWith(root, tg, 2*time.Second, 0, func(f string, a ...interface{}) {
				t.Logf(f, a...)
				if err := os.RemoveAll(cache); err != nil {
					t.Error(err)
				}
			}, Options{})
			if err != nil {
				t.Fatal(err)
			}
			if rep.Control != ControlOK || len(rep.Results) != 2 {
				t.Fatalf("control %q, %d copies", rep.Control, len(rep.Results))
			}
			for _, o := range rep.Results {
				t.Logf("%s: %s", o.Name(), o.Verdict)
			}
			want := []string{Killed, Survived}
			if order[0] == 2 {
				want = []string{Survived, Killed}
			}
			for i, o := range rep.Results {
				if o.Verdict != want[i] {
					t.Errorf("copy %d (%s): %s, want %s", i+1, o.Name(), o.Verdict, want[i])
				}
			}
			if _, err := os.Lstat(filepath.Join(root, "h", "testdata")); !os.IsNotExist(err) {
				t.Errorf("h/testdata is left behind: %v", err)
			}
		})
	}
}
