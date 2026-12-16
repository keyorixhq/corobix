package sast

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// doc builds an invented SARIF document; results are raw JSON objects.
func doc(tool string, results ...string) string {
	return `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"` + tool + `"}},"results":[` + strings.Join(results, ",") + `]}]}`
}

func res(rule, file string, start, end int, extra string) string {
	return fmt.Sprintf(`{"ruleId":%q,"level":"warning","message":{"text":"INVENTED-MESSAGE-TEXT"},"locations":[{%s"physicalLocation":{"artifactLocation":{"uri":%q},"region":{"startLine":%d,"endLine":%d}}}]}`,
		rule, extra, file, start, end)
}

func TestMark(t *testing.T) {
	for _, c := range []struct{ tool, rule, want string }{
		{"gosec", "G104", "sast:gosec:G104"},
		{"CodeQL", "go/path-injection", "sast:codeql:go_path-injection"},
		{"Semgrep OSS", "a.b.c rule\n", "sast:semgrep_oss:a.b.c_rule_"},
		{"x", "", "sast:x:_"},
	} {
		if got := Mark(c.tool, c.rule); got != c.want {
			t.Errorf("Mark(%q,%q)=%q want %q", c.tool, c.rule, got, c.want)
		}
	}
	if m := Mark("t", strings.Repeat("a", 500)); len(m) > len("sast:t:")+80 {
		t.Errorf("mark not bounded: %d", len(m))
	}
	cs := Candidates([]Finding{{Tool: "gosec", Rule: "G104", Level: "warning", File: "a.go", Start: 1, End: 1}}, "")
	if cs[0].Mark != "sast:gosec:G104" || cs[0].Source != "sast" || cs[0].Rating.Label != "NEEDS HUMAN" {
		t.Fatalf("%+v", cs[0])
	}
}

func TestMalformedDocuments(t *testing.T) {
	root := t.TempDir()
	for name, in := range map[string]string{
		"empty":         ``,
		"not json":      `<sarif/>`,
		"truncated":     `{"version":"2.1.0","runs":[{"tool":`,
		"wrong version": `{"version":"2.0.0","runs":[{}]}`,
		"no runs":       `{"version":"2.1.0","runs":[]}`,
		"no tool":       `{"version":"2.1.0","runs":[{"tool":{"driver":{}},"results":[]}]}`,
		"no location":   doc("t", `{"ruleId":"R","message":{"text":"m"},"locations":[]}`),
		"no rule":       doc("t", `{"message":{"text":"m"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.go"},"region":{"startLine":1}}}]}`),
		"bad line":      doc("t", res("R", "a.go", 0, 0, "")),
		"reversed":      doc("t", res("R", "a.go", 9, 3, "")),
		"escape":        doc("t", res("R", "../x.go", 1, 1, "")),
		"abs outside":   doc("t", res("R", "/etc/passwd", 1, 1, "")),
		"remote":        doc("t", res("R", "https://example.invalid/a.go", 1, 1, "")),
		"bad level":     strings.Replace(doc("t", res("R", "a.go", 1, 1, "")), `"warning"`, `"fatal"`, 1),
	} {
		_, err := Parse(strings.NewReader(in), root)
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if strings.Contains(err.Error(), "INVENTED-MESSAGE-TEXT") {
			t.Errorf("%s: message text in the error", name)
		}
	}
}

func TestHugeDocuments(t *testing.T) {
	// More results than the cap: refused whole, not truncated.
	one := res("R", "a.go", 1, 1, "")
	many := strings.Repeat(one+",", maxResults) + one
	if _, err := Parse(strings.NewReader(doc("t", many)), ""); err == nil || !strings.Contains(err.Error(), "results") {
		t.Fatalf("too many results accepted: %v", err)
	}
	// Larger than the byte cap: refused without being read to the end.
	big := doc("t") + strings.Repeat(" ", maxSarifBytes)
	if _, err := Parse(strings.NewReader(big), ""); err == nil || !strings.Contains(err.Error(), "larger") {
		t.Fatalf("oversize accepted: %v", err)
	}
	// Just under the cap of results is read.
	ok := strings.Repeat(one+",", 999) + one
	if fs, err := Parse(strings.NewReader(doc("t", ok)), ""); err != nil || len(fs) != 1000 {
		t.Fatalf("%v %d", err, len(fs))
	}
}

func TestDuplicateResults(t *testing.T) {
	in := doc("gosec", res("G104", "a.go", 5, 5, ""), res("G104", "a.go", 5, 5, ""),
		res("G104", "a.go", 6, 6, ""), res("G107", "a.go", 5, 5, ""))
	fs, err := Parse(strings.NewReader(in), "")
	if err != nil || len(fs) != 4 {
		t.Fatalf("%v %d", err, len(fs))
	}
	d, n := Dedupe(fs)
	if len(d) != 3 || n != 1 {
		t.Fatalf("kept %d dropped %d", len(d), n)
	}
}

const goSrc = `package lib

func A(b []byte) int {
	return len(b)
}

func (r *R) B() {
	_ = 1
}
`

func writeMod(t *testing.T) string {
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "lib"), 0o755)
	os.WriteFile(filepath.Join(root, "lib", "a.go"), []byte(goSrc), 0o644)
	os.WriteFile(filepath.Join(root, "lib", "bad.go"), []byte("package ("), 0o644)
	return root
}

func TestResolveFuncs(t *testing.T) {
	root := writeMod(t)
	in := []Finding{
		{File: "lib/a.go", Start: 4, End: 4},   // in A
		{File: "lib/a.go", Start: 8, End: 8},   // in B
		{File: "lib/a.go", Start: 6, End: 6},   // between functions
		{File: "lib/bad.go", Start: 1, End: 1}, // does not parse
		{File: "lib/none.go", Start: 1, End: 1},
		{File: "lib/a.go", Start: 4, End: 4, Func: "Kept"}, // the tool's own name wins
	}
	got := ResolveFuncs(in, root)
	want := []string{"A", "B", "", "", "", "Kept"}
	for i := range want {
		if got[i].Func != want[i] {
			t.Errorf("%d: %q want %q", i, got[i].Func, want[i])
		}
	}
	if in[0].Func != "" {
		t.Error("input was changed")
	}
}

func TestLogicalLocationFunction(t *testing.T) {
	extra := `"logicalLocations":[{"name":"pkg.(*R).Handle","kind":"function"}],`
	fs, err := Parse(strings.NewReader(doc("codeql", res("go/x", "a.go", 3, 3, extra))), "")
	if err != nil || fs[0].Func != "Handle" {
		t.Fatalf("%v %+v", err, fs)
	}
	extra = `"logicalLocations":[{"name":"evil name; rm -rf","kind":"function"}],`
	fs, _ = Parse(strings.NewReader(doc("codeql", res("go/x", "a.go", 3, 3, extra))), "")
	if fs[0].Func != "" {
		t.Fatalf("odd name kept: %q", fs[0].Func)
	}
}

func TestDedupeAgainstFuzz(t *testing.T) {
	fs := []Finding{
		{Tool: "gosec", Rule: "G1", Level: "warning", File: "lib/a.go", Start: 4, End: 4, Func: "A"},
		{Tool: "gosec", Rule: "G2", Level: "warning", File: "lib/a.go", Start: 8, End: 8, Func: "B"},
		{Tool: "gosec", Rule: "G3", Level: "warning", File: "lib/other.go", Start: 4, End: 4, Func: "A"},
		{Tool: "gosec", Rule: "G4", Level: "warning", File: "lib/a.go", Start: 40, End: 41},
	}
	sites := []Site{
		{File: "lib/a.go", Func: "A", Start: 3, End: 3}, // same file+function (other line)
		{File: "lib/a.go", Start: 40, End: 40},          // no function: line overlap
	}
	got := map[string]bool{}
	for _, f := range Features(fs, sites) {
		got[f.Rule] = f.DuplicateOfFuzz
	}
	want := map[string]bool{"G1": true, "G2": false, "G3": false, "G4": true}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: dup=%v want %v", k, got[k], v)
		}
	}
	if len(Features(fs, sites)) != len(fs) {
		t.Error("a duplicate was dropped")
	}
}

func TestFeaturesCarryNoSourceOrMessage(t *testing.T) {
	root := writeMod(t)
	in := doc("gosec", res("G104", "lib/a.go", 4, 4, ""))
	fs, err := Parse(strings.NewReader(in), root)
	if err != nil {
		t.Fatal(err)
	}
	fs = ResolveFuncs(fs, root)
	rows := Features(fs, nil)
	out := TSV(rows)
	for _, bad := range []string{"INVENTED-MESSAGE-TEXT", "return len(b)", "package lib", root} {
		if strings.Contains(out, bad) {
			t.Errorf("export holds %q", bad)
		}
	}
	if !strings.Contains(out, "sast:gosec:G104\tgosec\tG104\twarning\tlib/a.go\tA\t4\t4\tfalse") {
		t.Errorf("row: %q", out)
	}
}
