package sast

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fixture reads testdata/name with {ROOT} replaced by root.
func fixture(t *testing.T, name, root string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return strings.ReplaceAll(string(b), "{ROOT}", root)
}

func parse(t *testing.T, name, root string) []Finding {
	t.Helper()
	fs, err := Parse(strings.NewReader(fixture(t, name, root)), root)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return fs
}

func TestToolStyles(t *testing.T) {
	root := t.TempDir()
	g := parse(t, "gosec.sarif", root)
	if len(g) != 2 || g[0].File != "lib/other.go" || g[0].Start != 30 || g[0].Level != "error" || g[0].Rule != "G401" {
		t.Fatalf("gosec (string lines, absolute paths, rule default level): %+v", g)
	}
	if g[1].File != "lib/tiny.go" || g[1].Start != 12 || g[1].End != 12 || g[1].Level != "warning" {
		t.Fatalf("gosec: %+v", g[1])
	}
	if strings.Contains(g[0].Message, "\n") {
		t.Fatalf("message not one line: %q", g[0].Message)
	}
	s := parse(t, "semgrep.sarif", root)
	if len(s) != 2 || s[0].File != "lib/tiny.go" || s[0].Start != 5 || s[0].End != 7 || s[1].File != "lib/tiny.go" || s[1].Start != 40 {
		t.Fatalf("semgrep: %+v", s)
	}
	c := parse(t, "codeql.sarif", root)
	if len(c) != 2 || c[1].Rule != "go/path-injection" || c[1].Level != "warning" || c[0].Rule != "go/sql-injection" {
		t.Fatalf("codeql (ruleIndex, rule.id): %+v", c)
	}
}

func TestNoSourceBytes(t *testing.T) {
	root := t.TempDir()
	for _, n := range []string{"gosec.sarif", "semgrep.sarif", "codeql.sarif"} {
		fs := parse(t, n, root)
		b, _ := json.Marshal(fs)
		cb, _ := json.Marshal(Candidates(fs, root))
		if strings.Contains(string(b), "SECRET_SOURCE_BYTES") || strings.Contains(string(cb), "SECRET_SOURCE_BYTES") {
			t.Fatalf("%s: source snippet leaked into findings or candidates", n)
		}
	}
}

func TestErrorRules(t *testing.T) {
	root := t.TempDir()
	loc := func(uri string, region string) string {
		return `"locations":[{"physicalLocation":{"artifactLocation":{"uri":"` + uri + `"},"region":` + region + `}}]`
	}
	wrap := func(res string) string {
		return `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"t"}},"results":[` + res + `]}]}`
	}
	ok := loc("a.go", `{"startLine":3}`)
	cases := []struct{ name, in, want string }{
		{"not json", `{"version":`, "not valid SARIF"},
		{"version", `{"version":"2.0.0","runs":[]}`, "only 2.1.0"},
		{"no runs", `{"version":"2.1.0","runs":[]}`, "no runs"},
		{"no tool", `{"version":"2.1.0","runs":[{"results":[]}]}`, "tool.driver.name"},
		{"no rule", wrap(`{"message":{"text":"m"},` + ok + `}`), "result 0: no rule id"},
		{"bad level", wrap(`{"ruleId":"R1","level":"fatal","message":{"text":"m"},` + ok + `}`), "rule R1"},
		{"no location", wrap(`{"ruleId":"R2","message":{"text":"m"}}`), "rule R2): no location"},
		{"no uri", wrap(`{"ruleId":"R3","message":{"text":"m"},` + loc("", `{"startLine":3}`) + `}`), "rule R3"},
		{"line 0", wrap(`{"ruleId":"R4","message":{"text":"m"},` + loc("a.go", `{"startLine":0}`) + `}`), "file a.go: bad line range"},
		{"end before start", wrap(`{"ruleId":"R5","message":{"text":"m"},` + loc("a.go", `{"startLine":9,"endLine":4}`) + `}`), "bad line range 9-4"},
		{"line text", wrap(`{"ruleId":"R6","message":{"text":"m"},` + loc("a.go", `{"startLine":"abc"}`) + `}`), "not valid SARIF"},
		{"outside abs", wrap(`{"ruleId":"R7","message":{"text":"m"},` + loc("/etc/passwd", `{"startLine":1}`) + `}`), "outside the module root"},
		{"outside file uri", wrap(`{"ruleId":"R8","message":{"text":"m"},` + loc("file:///etc/passwd", `{"startLine":1}`) + `}`), "outside the module root"},
		{"dotdot", wrap(`{"ruleId":"R9","message":{"text":"m"},` + loc("../x/a.go", `{"startLine":1}`) + `}`), "leaves the module root"},
		{"dotdot encoded", wrap(`{"ruleId":"R9","message":{"text":"m"},` + loc("%2e%2e/a.go", `{"startLine":1}`) + `}`), "leaves the module root"},
		{"remote uri", wrap(`{"ruleId":"R10","message":{"text":"m"},` + loc("file://evil/share/a.go", `{"startLine":1}`) + `}`), "not a local file"},
		{"https uri", wrap(`{"ruleId":"R11","message":{"text":"m"},` + loc("https://x/a.go", `{"startLine":1}`) + `}`), "not a local file"},
	}
	for _, c := range cases {
		_, err := Parse(strings.NewReader(c.in), root)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err %v, want %q", c.name, err, c.want)
		}
	}
	// A path that escapes via a sibling with the root as a prefix.
	_, err := Parse(strings.NewReader(wrap(`{"ruleId":"R","message":{"text":"m"},`+loc(root+"-evil/a.go", `{"startLine":1}`)+`}`)), root)
	if err == nil {
		t.Error("sibling directory sharing the root as a name prefix was accepted")
	}
	// No module root: absolute paths are refused, relative ones read.
	if _, err := Parse(strings.NewReader(wrap(`{"ruleId":"R","message":{"text":"m"},`+loc("/x/a.go", `{"startLine":1}`)+`}`)), ""); err == nil {
		t.Error("absolute path accepted without a module root")
	}
	// A diagnostic names the rule and the file, never message text.
	_, err = Parse(strings.NewReader(wrap(`{"ruleId":"R12","message":{"text":"TOPSECRETTEXT"},`+loc("a.go", `{"startLine":0}`)+`}`)), root)
	if err == nil || strings.Contains(err.Error(), "TOPSECRETTEXT") || !strings.Contains(err.Error(), "R12") {
		t.Errorf("diagnostic: %v", err)
	}
}

func TestSymlinkedRoot(t *testing.T) {
	real := t.TempDir()
	link := filepath.Join(t.TempDir(), "l")
	if err := os.Symlink(real, link); err != nil {
		t.Skip(err)
	}
	in := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"t"}},"results":[{"ruleId":"R","message":{"text":"m"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"` + real + `/a.go"},"region":{"startLine":1}}}]}]}]}`
	fs, err := Parse(strings.NewReader(in), link)
	if err != nil || len(fs) != 1 || fs[0].File != "a.go" {
		t.Fatalf("%v %+v", err, fs)
	}
}

func TestCandidates(t *testing.T) {
	root := t.TempDir()
	cs := Candidates(parse(t, "gosec.sarif", root), root)
	if len(cs) != 2 || cs[0].Source != "sast" || cs[0].Class != "unclassified" || cs[0].Rating.Label != "NEEDS HUMAN" {
		t.Fatalf("%+v", cs[0])
	}
	if strings.Contains(cs[0].Message, root) || !strings.Contains(cs[0].Message, "<module>") {
		t.Fatalf("path not scrubbed: %q", cs[0].Message)
	}
	if cs[0].Signature == cs[1].Signature || cs[0].Frames[0].File != "lib/other.go" {
		t.Fatalf("signature/frames: %+v", cs)
	}
	n := Counts(parse(t, "gosec.sarif", root))
	if len(n) != 2 || n[0].Rule != "G104" || n[0].N != 1 {
		t.Fatalf("%+v", n)
	}
}
