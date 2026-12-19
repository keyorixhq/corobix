package gate

import (
	"os"
	"path/filepath"
	"testing"
)

func write(t *testing.T, root, rel, body string) string {
	t.Helper()
	p := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestFindHumanFuzzFunction(t *testing.T) {
	root := t.TempDir()
	tg := Target{PkgDir: filepath.Join(root, "p"), PkgPath: "m/p", PkgName: "p", Name: "Parse"}
	// generated harness and testdata copies must never count as human
	write(t, root, ".crbx-fz/harness/p/FuzzCrbx_Parse_test.go", "package p\nimport \"testing\"\nfunc FuzzParse(f *testing.F) { Parse(nil) }\n")
	write(t, root, "p/testdata/x_test.go", "package p\nimport \"testing\"\nfunc FuzzParse(f *testing.F) { Parse(nil) }\n")
	// a Fuzz function that calls something else, and a non-fuzz test that calls Parse
	write(t, root, "p/a_test.go", "package p\nimport \"testing\"\nfunc FuzzOther(f *testing.F) { Other(nil) }\nfunc TestParse(t *testing.T) { Parse(nil) }\n")
	if h, err := FindHuman(root, tg); err != nil || h != nil {
		t.Fatalf("no human harness exists: %+v %v", h, err)
	}
	// the one that counts: in-package, bare call
	want := write(t, root, "p/b_test.go", "package p\nimport \"testing\"\nfunc FuzzParse(f *testing.F) { f.Fuzz(func(t *testing.T, b []byte) { _, _ = Parse(b) }) }\n")
	h, err := FindHuman(root, tg)
	if err != nil || h == nil || h.Func != "FuzzParse" || h.File != want || h.Dir != filepath.Join(root, "p") {
		t.Fatalf("got %+v %v", h, err)
	}
}

func TestFindHumanThroughImportAndMethod(t *testing.T) {
	root := t.TempDir()
	fn := Target{PkgDir: filepath.Join(root, "p"), PkgPath: "m/p", PkgName: "p", Name: "Parse"}
	meth := Target{PkgDir: filepath.Join(root, "p"), PkgPath: "m/p", PkgName: "p", Name: "Decode", Recv: "Dec"}
	write(t, root, "q/q_test.go", "package q\nimport (\n\t\"testing\"\n\tpp \"m/p\"\n)\nfunc FuzzViaAlias(f *testing.F) { pp.Parse(nil); var d pp.Dec; d.Decode(nil) }\n")
	if h, _ := FindHuman(root, fn); h == nil || h.Func != "FuzzViaAlias" {
		t.Fatalf("function through an aliased import: %+v", h)
	}
	if h, _ := FindHuman(root, meth); h == nil || h.Func != "FuzzViaAlias" {
		t.Fatalf("method through an importing file: %+v", h)
	}
	// a same-named function of another package is not the target
	write(t, root, "r/r_test.go", "package r\nimport (\n\t\"testing\"\n\t\"m/other\"\n)\nfunc FuzzNo(f *testing.F) { other.Parse(nil) }\n")
	other := Target{PkgDir: filepath.Join(root, "o"), PkgPath: "m/o", PkgName: "o", Name: "Parse"}
	if h, _ := FindHuman(root, other); h != nil {
		t.Fatalf("matched a call into another package: %+v", h)
	}
}

func TestLinesFromProfileKeepsExecutedBlocksOnly(t *testing.T) {
	root := t.TempDir()
	p := write(t, root, "c.out", "mode: set\nm/p/parse.go:10.2,12.3 2 1\nm/p/parse.go:13.2,15.3 1 0\nm/p/other.go:3.1,3.9 1 1\n")
	l, err := LinesFromProfile(p)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"parse.go:10", "parse.go:11", "parse.go:12", "other.go:3"} {
		if !l[k] {
			t.Errorf("%s should be covered", k)
		}
	}
	if l["parse.go:13"] || len(l) != 4 {
		t.Errorf("unexecuted block counted: %v", l)
	}
}

func TestSpanOf(t *testing.T) {
	root := t.TempDir()
	f := write(t, root, "a.go", "package p\n\nfunc (d *Dec) Parse() {\n\t_ = 1\n}\n\nfunc Parse() {\n\n}\n")
	if s, e := SpanOf(f, "Parse", ""); s != 7 || e != 9 {
		t.Errorf("function span %d-%d", s, e)
	}
	if s, e := SpanOf(f, "Parse", "Dec"); s != 3 || e != 5 {
		t.Errorf("method span %d-%d", s, e)
	}
	if s, _ := SpanOf(f, "Missing", ""); s != 0 {
		t.Errorf("missing found")
	}
}
