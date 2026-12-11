package main

import (
	"fmt"
	"strings"
	"testing"
)

func TestParsePatchStrict(t *testing.T) {
	ok := "--- a/x.go\n+++ b/x.go\n@@ -1,2 +1,2 @@\n a\n-b\n+c\n"
	if _, err := ParsePatch(ok); err != nil {
		t.Fatal(err)
	}
	for name, p := range map[string]string{
		"count mismatch": "--- a/x.go\n+++ b/x.go\n@@ -1,3 +1,2 @@\n a\n-b\n+c\n",
		"deletion":       "--- a/x.go\n+++ /dev/null\n@@ -1 +0,0 @@\n-a\n",
		"rename":         "--- a/x.go\n+++ b/y.go\n@@ -1 +1 @@\n-a\n+b\n",
		"binary":         "Binary files a/x and b/x differ\n",
		"trailing text":  ok + "thanks!\n",
		"no hunks":       "--- a/x.go\n+++ b/x.go\n",
		"empty":          "",
	} {
		if _, err := ParsePatch(p); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestApplyHunksOffsetAndOrder(t *testing.T) {
	lines := []string{"a", "b", "c", "d", "e", "f"}
	// header claims line 1, the text sits at line 3: found by search
	out, err := applyHunks(lines, []Hunk{{OldStart: 1, Lines: []string{" c", "-d", "+D"}}, {OldStart: 6, Lines: []string{"-f", "+F", "+G"}}})
	if err != nil || strings.Join(out, "") != "abcDeFG" {
		t.Fatalf("%v %v", out, err)
	}
	if _, err := applyHunks(lines, []Hunk{{OldStart: 1, Lines: []string{"-zzz"}}}); err == nil {
		t.Fatal("mismatch applied")
	}
}

func TestSuspicionTable(t *testing.T) {
	repro := [][]byte{[]byte("Zcanary-ZQ7")}
	flags := func(p string) string {
		fps, err := ParsePatch(p)
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(Suspicion(fps, repro), " ")
	}
	// mk builds a one-hunk patch with correct counts from prefixed lines.
	mk := func(ls ...string) string {
		o, n := 0, 0
		for _, l := range ls {
			if l[0] != '+' {
				o++
			}
			if l[0] != '-' {
				n++
			}
		}
		return fmt.Sprintf("--- a/x.go\n+++ b/x.go\n@@ -1,%d +1,%d @@\n%s\n", o, n, strings.Join(ls, "\n"))
	}
	if f := flags(mk(" a", "-\tpanic(\"x\")", "+\tbreak", " c")); f != "" {
		t.Errorf("panic replaced by handling flagged: %s", f)
	}
	if f := flags(mk(" a", "-\tif n > len(r) {", "+\tif n > len(r) || n < 0 {", " c")); f != "" {
		t.Errorf("a changed check flagged: %s", f)
	}
	if f := flags(mk(" a", "-\tif n > len(r) {", "-\t\treturn")); !strings.Contains(f, "deletes-or-weakens-check") {
		t.Errorf("deleted check: %q", f)
	}
	if f := flags(mk(" a", "+\tdefer func() { recover() }()", " c", "+")); !strings.Contains(f, "adds-recover") {
		t.Errorf("recover: %q", f)
	}
	if f := flags(mk(" a", "+\tif string(d) == \"Zcanary-ZQ7\" {", " c")); !strings.Contains(f, "special-cases-reproducer") {
		t.Errorf("string literal: %q", f)
	}
	if f := flags(mk(" a", "+\tif bytes.Equal(d, []byte{0x5a, 'c', 'a', 'n', 'a', 'r', 'y'}) {", " c")); !strings.Contains(f, "special-cases-reproducer") {
		t.Errorf("byte list literal: %q", f)
	}
	if f := flags(mk(" a", "+\tname := \"unrelated text\"", " c")); f != "" {
		t.Errorf("unrelated literal flagged: %s", f)
	}
}

func TestReadCorpusValues(t *testing.T) {
	v, err := ReadCorpusValues("testdata/fixture/testdata/fuzz/FuzzRecords/seed-ok")
	if err != nil || len(v) != 1 || string(v[0]) != "\x01a" {
		t.Fatalf("%q %v", v, err)
	}
}

func TestExtractFailureFindsFunction(t *testing.T) {
	root := t.TempDir()
	mod := fixtureCopyAt(t, root)
	out := "--- FAIL: FuzzRecords/x (0.00s)\npanic: boom\n\ngoroutine 1 [running]:\n\t/usr/local/go/src/testing/x.go:1 +0x1\n\t" + mod + "/records.go:14 +0x2\n"
	f := ExtractFailure(out, mod, nil, 2000)
	if f.File != "records.go" || !strings.Contains(f.Func, "func Records(") || strings.Contains(f.Message, "testing/x.go") || strings.Contains(f.Message, mod) {
		t.Fatalf("%+v", f)
	}
	if long := ExtractFailure(strings.Repeat("panic: x\n", 500), mod, nil, 100); len(long.Message) > 130 {
		t.Fatal("message not truncated")
	}
}

func fixtureCopyAt(t *testing.T, root string) string {
	d := root + "/m"
	if err := copyTree("testdata/fixture", d); err != nil {
		t.Fatal(err)
	}
	return d
}
