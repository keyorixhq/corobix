package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/keyorixhq/corobix/engine/sast"
	"github.com/keyorixhq/corobix/engine/triage"
)

const srcA = `package src

func Caller() {
	Parse("x")
}

func Parse(s string) int {
	n := 0
	for range s {
		n++
	}
	return n
}

func Other() int {
	return Parse("y") + 1
}
`

const patch1 = "--- a/src/a.go\n+++ b/src/a.go\n@@ -7,3 +7,3 @@\n func Parse(s string) int {\n-\tn := 0\n+\tn := 1\n \tfor range s {\n"
const patch2 = "--- a/src/a.go\n+++ b/src/a.go\n@@ -11,3 +11,3 @@\n \t}\n-\treturn n\n+\treturn n + 1\n }\n"

func write(t *testing.T, path, s string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(s), mode); err != nil {
		t.Fatal(err)
	}
}

// module makes a module directory with src/a.go and a defects dir with two patches.
func module(t *testing.T) (mod, defects string) {
	t.Helper()
	d := t.TempDir()
	mod = filepath.Join(d, "mod")
	write(t, filepath.Join(mod, "src", "a.go"), srcA, 0o644)
	defects = filepath.Join(d, "defects")
	write(t, filepath.Join(defects, "patches", "P01.patch"), patch1, 0o644)
	write(t, filepath.Join(defects, "patches", "P02.patch"), patch2, 0o644)
	return
}

func cand(rule string, start, end int) Cand {
	fr := []triage.Frame{{Func: "t:" + rule, File: "src/a.go", Line: start}}
	return Cand{Candidate: sast.Candidate{Source: "sast", Tool: "t", Rule: rule, Level: "warning",
		Class: triage.ClassUnknown, Signature: rule + "@" + "src/a.go", Message: "m " + rule, Frames: fr, EndLine: end}}
}

// fake writes an executable fake model script and returns a Model for it.
func fake(t *testing.T, script string) *Model {
	t.Helper()
	p := filepath.Join(t.TempDir(), "model.sh")
	write(t, p, "#!/bin/sh\n"+script+"\n", 0o755)
	return &Model{Cmd: p, Name: "fake", Version: "v0", Temperature: "0", Timeout: 10 * time.Second, MaxReply: 4096,
		PriceIn: 1, PriceOut: 2}
}

const behaviour = `p=$(cat)
case "$p" in
*"rule: keep-me"*) echo '{"verdict":"keep","reason":"real","data_path":[{"file":"src/a.go","line":8,"note":"n"}]}' ;;
*"rule: drop-me"*) echo '{"verdict":"drop","reason":"fp","data_path":[]}' ;;
*) echo 'I think this is fine' ;;
esac
echo "USAGE in=100 out=10" >&2`

func readFile(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func has(s, sub string) bool { return strings.Contains(s, sub) }
