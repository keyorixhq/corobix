package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const cmdTinyTest = `package tiny

import "testing"

func TestOne(t *testing.T) {
	if One() != 1 {
		t.Errorf("OneIsWrong %d", One())
	}
}
`

const cmdPatch = "--- a/tiny.go\n+++ b/tiny.go\n@@ -1,3 +1,3 @@\n package tiny\n \n-func One() int { return 1 }\n+func One() int { return 2 }\n"
const cmdNoopPatch = "--- a/tiny.go\n+++ b/tiny.go\n@@ -1,3 +1,3 @@\n package tiny\n \n-func One() int { return 1 }\n+func One() int { return 1 + 0 }\n"

// entriesRun writes a tree and an entries directory (conf text per id) and runs
// the plant command on them with the extra flags.
func entriesRun(t *testing.T, confs map[string]string, flags ...string) (int, string, string) {
	t.Helper()
	dir := t.TempDir()
	files := map[string]string{
		"tree/go.mod":       "module example.com/tiny\n\ngo 1.22\n",
		"tree/tiny.go":      "package tiny\n\nfunc One() int { return 1 }\n",
		"tree/tiny_test.go": cmdTinyTest,
		"e/kill.patch":      cmdPatch,
		"e/noop.patch":      cmdNoopPatch,
	}
	for id, c := range confs {
		files["e/"+id+".conf"] = "PKG=.\nRUN=^TestOne$\n" + c
	}
	for path, text := range files {
		p := filepath.Join(dir, path)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	args := append([]string{"plant", "--lib", filepath.Join(dir, "tree"), "--entries", filepath.Join(dir, "e"),
		"--out", filepath.Join(dir, "res"), "--isolated"}, flags...)
	var out, errb bytes.Buffer
	rc := run(args, &out, &errb)
	return rc, out.String(), errb.String()
}

func TestPlantEntriesExitCodes(t *testing.T) {
	good := "MARKERS=OneIsWrong\nPATCH=kill.patch\n"
	for name, c := range map[string]struct {
		confs map[string]string
		flags []string
		rc    int
		want  string
	}{
		"all healthy, a skip is only listed": {map[string]string{"a": good, "h": good + "HEAVY=1\n"}, nil, 0, "skip 1"},
		"strict: only skips":                 {map[string]string{"a": good + "HEAVY=1\n"}, []string{"--strict"}, 3, "skip 1"},
		"strict with a failure is 1":         {map[string]string{"a": good + "HEAVY=1\n", "b": good + "MARKERS=Nope\n"}, []string{"--strict"}, 1, "wrong-marker 1"},
		"a missed defect":                    {map[string]string{"a": good, "m": "MARKERS=OneIsWrong\nPATCH=noop.patch\n"}, nil, 1, "survived 1"},
		"heavy with --heavy":                 {map[string]string{"h": good + "HEAVY=1\n"}, []string{"--heavy", "--strict"}, 0, "killed-by-seeds 1"},
		"a requirement met by --require-env": {map[string]string{"p": good + "NEEDS=pg\n"}, []string{"--require-env", "postgres=PATH"}, 0, "killed-by-seeds 1"},
	} {
		t.Run(name, func(t *testing.T) {
			rc, out, errb := entriesRun(t, c.confs, c.flags...)
			if rc != c.rc || !strings.Contains(strings.Join(strings.Fields(out), " "), c.want) {
				t.Errorf("rc %d (want %d), want %q in:\n%s\nstderr:\n%s", rc, c.rc, c.want, out, errb)
			}
		})
	}
}

func TestPlantEntriesUsage(t *testing.T) {
	good := map[string]string{"a": "MARKERS=OneIsWrong\nPATCH=kill.patch\n"}
	for name, flags := range map[string][]string{
		"with --defects":         {"--defects", "x"},
		"with --harness":         {"--harness", "x"},
		"in fuzz mode":           {"--mode", "fuzz"},
		"bad --require-env":      {"--require-env", "nope"},
		"missing exemption list": {"--generic-markers-exempt", "/nonexistent-list"},
	} {
		t.Run(name, func(t *testing.T) {
			if rc, out, errb := entriesRun(t, good, flags...); rc != 2 {
				t.Errorf("rc %d, want 2\n%s\n%s", rc, out, errb)
			}
		})
	}
}
