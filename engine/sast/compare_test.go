package sast

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func patchOf(t *testing.T, id string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "defects", "patches", id+".patch"))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestPatchRanges(t *testing.T) {
	cases := []struct {
		id   string
		want map[string][]Range
	}{
		{"P01", map[string][]Range{"lib/tiny.go": {{13, 13, false}}}},
		{"P02", map[string][]Range{"lib/tiny.go": {{6, 7, false}, {42, 42, false}}}}, // two hunks, the second shifted by the first
		{"P03", map[string][]Range{"lib/other.go": {{23, 23, true}}}},                // deleted-only
	}
	for _, c := range cases {
		got, err := PatchRanges(patchOf(t, c.id))
		if err != nil || !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %v %+v, want %+v", c.id, err, got, c.want)
		}
	}
	for name, in := range map[string]string{
		"empty":     "",
		"no file":   "@@ -1,1 +1,1 @@\n-a\n+b\n",
		"truncated": "--- a/x.go\n+++ b/x.go\n@@ -1,3 +1,3 @@\n a\n",
	} {
		if _, err := PatchRanges(in); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestOverlapEdges(t *testing.T) {
	r := Range{Start: 13, End: 13}
	for _, c := range []struct {
		s, e, w int
		want    bool
	}{
		{13, 13, 0, true}, {12, 12, 0, false}, {14, 14, 0, false},
		{12, 12, 1, true}, {10, 10, 3, true}, {9, 9, 3, false},
		{16, 16, 3, true}, {17, 17, 3, false}, {5, 20, 0, true}, {1, 12, 0, false}, {1, 12, 1, true},
	} {
		if got := Overlaps(c.s, c.e, r, c.w); got != c.want {
			t.Errorf("finding %d-%d window %d: %v", c.s, c.e, c.w, got)
		}
	}
}

func verdicts(t *testing.T, fs []Finding, window int) map[string]string {
	t.Helper()
	rs, err := Compare(fs, filepath.Join("testdata", "defects"), window)
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]string{}
	for _, r := range rs {
		m[r.ID] = r.Verdict
	}
	m["summary"] = Summary(rs)
	return m
}

func TestCompare(t *testing.T) {
	root := t.TempDir()
	fs := append(parse(t, "gosec.sarif", root), parse(t, "semgrep.sarif", root)...)
	// gosec G104 at tiny.go:12 sits one line before P01's line 13; semgrep 5-7 overlaps P02's 6-7;
	// semgrep note at 40 is two lines before P02's second hunk; nothing is near P03 (other.go:23).
	got := verdicts(t, fs, 0)
	want := map[string]string{"P01": NotSeen, "P02": Seen, "P03": NotSeen, "summary": "seen 1 of 3"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("window 0: %v", got)
	}
	if got := verdicts(t, fs, 1); got["P01"] != Seen || got["summary"] != "seen 2 of 3" {
		t.Errorf("window 1: %v", got)
	}
	// Only the line-40 finding, which can see P02's second hunk (42) only with window >= 2.
	only40 := []Finding{{Tool: "s", Rule: "r", File: "lib/tiny.go", Start: 40, End: 40}}
	if verdicts(t, only40, 1)["P02"] != NotSeen || verdicts(t, only40, 2)["P02"] != Seen {
		t.Error("multi-hunk: the second hunk's range is not used")
	}
	// Deleted-only hunk: a finding on the line where the removed lines were sees it.
	del := []Finding{{Tool: "s", Rule: "r", File: "lib/other.go", Start: 23, End: 23}}
	if verdicts(t, del, 0)["P03"] != Seen {
		t.Error("deleted-only hunk not seen at its position")
	}
	// Same line, other file: not seen.
	other := []Finding{{Tool: "s", Rule: "r", File: "lib/else.go", Start: 13, End: 13}}
	if verdicts(t, other, 5)["P01"] != NotSeen {
		t.Error("a finding in another file counted")
	}
}

func TestCompareErrors(t *testing.T) {
	if _, err := Compare(nil, t.TempDir(), 0); err == nil {
		t.Error("no patches dir accepted")
	}
	d := t.TempDir()
	os.MkdirAll(filepath.Join(d, "patches"), 0o755)
	if _, err := Compare(nil, d, 0); err == nil || !strings.Contains(err.Error(), "no patches") {
		t.Errorf("empty patches: %v", err)
	}
	os.WriteFile(filepath.Join(d, "patches", "B1.patch"), []byte("garbage\n"), 0o644)
	if _, err := Compare(nil, d, 0); err == nil || !strings.Contains(err.Error(), "B1.patch") {
		t.Errorf("garbage patch: %v", err)
	}
	if _, err := Compare(nil, "testdata/defects", -1); err == nil {
		t.Error("negative window accepted")
	}
}
