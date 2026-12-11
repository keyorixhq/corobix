package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keyorixhq/corobix/engine/discover"
	"github.com/keyorixhq/corobix/engine/target"
)

func writeHarness(t *testing.T, root, rel, src string) {
	t.Helper()
	d := filepath.Join(root, rel)
	if err := os.MkdirAll(d, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d, "fuzz_test.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestFindForHarness(t *testing.T) {
	res := &discover.Result{
		Targets: []target.Target{{ID: "a.F", Name: "F"}},
		Near:    []target.Target{{ID: "a.Near", Name: "Near"}},
		Inv: []discover.InvEntry{
			{ID: "a.Plain", File: "/m/a.go", Line: 3},
			{ID: "a.Type.Method", File: "/m/b.go", Line: 9},
			{ID: "a.NoFile"},
		},
	}
	for _, c := range []struct{ id, recv, name, file string }{
		{"a.F", "", "F", ""},
		{"a.Near", "", "Near", ""},
		{"a.Plain", "", "Plain", "/m/a.go"},
		{"a.Type.Method", "Type", "Method", "/m/b.go"},
	} {
		got, ok := findForHarness(res, c.id)
		if !ok || got.Recv != c.recv || got.Name != c.name || got.File != c.file {
			t.Errorf("%s: %+v %v", c.id, got, ok)
		}
	}
	for _, id := range []string{"a.NoFile", "a.Missing"} {
		if _, ok := findForHarness(res, id); ok {
			t.Errorf("%s should not resolve", id)
		}
	}
}

func TestAttachHarness(t *testing.T) {
	root := t.TempDir()
	if r, err := filepath.EvalSymlinks(root); err == nil {
		root = r
	}
	writeHarness(t, root, "h/one", "package one\nimport \"testing\"\nfunc FuzzA(f *testing.F) {}\nfunc helper(t *testing.T) {}\n")
	writeHarness(t, root, "h/two", "package two\nimport \"testing\"\nfunc FuzzA(f *testing.F) {}\nfunc FuzzB(f *testing.F) {}\n")
	writeHarness(t, root, "h/none", "package none\nimport \"testing\"\nfunc TestX(t *testing.T) {}\n")

	var tg target.Target
	if err := attachHarness(root, &tg, "h/one", ""); err != nil {
		t.Fatal(err)
	}
	if tg.HarnessDir != "h/one" || tg.FuzzFunc != "FuzzA" || tg.Status != "unchecked" {
		t.Fatalf("got %+v", tg)
	}
	if err := attachHarness(root, &tg, filepath.Join(root, "h/two"), "FuzzB"); err != nil || tg.FuzzFunc != "FuzzB" {
		t.Fatalf("explicit func: %v %+v", err, tg)
	}
	for _, c := range []struct{ dir, fn, want string }{
		{"h/two", "", "several fuzz functions"},
		{"h/two", "FuzzZ", "no func FuzzZ"},
		{"h/none", "", "no FuzzXxx"},
		{"h/missing", "", "does not exist"},
		{"../outside", "", "not inside"},
	} {
		var x target.Target
		err := attachHarness(root, &x, c.dir, c.fn)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s/%s: err %v, want %q", c.dir, c.fn, err, c.want)
		}
		if x.Status != "" {
			t.Errorf("%s: target changed on error", c.dir)
		}
	}
}
