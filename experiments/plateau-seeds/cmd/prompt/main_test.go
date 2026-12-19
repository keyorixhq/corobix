package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunRendersTwiceIdentically(t *testing.T) {
	// Build the input JSON with the uncovered tool's library, via its CLI shape.
	dir := t.TempDir()
	js := filepath.Join(dir, "u.json")
	const synth = "../../testdata/synth"
	rep := `{"schema":"plateau-seeds/uncovered/v1","target":"FuzzDecode","ranked":true,"totals":{},"blocks":[` +
		`{"rank":1,"file":"example.com/synth/synth.go","func":"Decode","start":{"line":21,"col":4},"end":{"line":22,"col":1},"stmts":1,` +
		`"guards":[{"kind":"if","cond":"len(data) > 8 && data[2] == 0xff","line":20,"col":6}],"frontier":true,"distance":1}]}`
	if err := os.WriteFile(js, []byte(rep), 0o644); err != nil {
		t.Fatal(err)
	}
	args := func(out string) []string {
		return []string{"--uncovered", js, "--harness", "../../testdata/harness/synth_fuzz.go.txt", "--func", "FuzzDecode",
			"--map", "example.com/synth=" + synth, "-o", out}
	}
	a, b := filepath.Join(dir, "a.md"), filepath.Join(dir, "b.md")
	if run(args(a)) != 0 || run(args(b)) != 0 {
		t.Fatal("render failed")
	}
	ab, _ := os.ReadFile(a)
	bb, _ := os.ReadFile(b)
	if string(ab) != string(bb) || !strings.Contains(string(ab), "len(data) > 8 && data[2] == 0xff") {
		t.Fatal("prompt differs between runs or lacks the guard")
	}
}

func TestRunErrors(t *testing.T) {
	if run([]string{}) != 2 {
		t.Error("missing flags must exit 2")
	}
	bad := filepath.Join(t.TempDir(), "bad.json")
	os.WriteFile(bad, []byte(`{"schema":"x"}`), 0o644)
	if run([]string{"--uncovered", bad, "--harness", "h.go", "--func", "F", "--map", "a=b", "-o", bad + ".md"}) != 1 {
		t.Error("wrong schema must exit 1")
	}
}
