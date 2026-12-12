package vdiff

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestClassify(t *testing.T) {
	d := func(word string, norm bool, hash string) Digest {
		return Digest{Input: "i", Word: word, Norm: norm, Hash: hash}
	}
	cases := []struct {
		name         string
		pinned, oth  Digest
		class        string
		outputDiffer bool
	}{
		{"same", d("ok", true, "a"), d("ok", true, "a"), "", false},
		{"panic fixed", d("panic", false, ""), d("ok", true, "a"), FixedInLatest, false},
		{"timeout fixed", d("timeout", false, ""), d("error", true, "a"), FixedInLatest, false},
		{"regression", d("ok", true, "a"), d("panic", false, ""), RegressionInLatest, false},
		{"regression to timeout", d("ok", true, "a"), d("timeout", false, ""), RegressionInLatest, false},
		{"both panic", d("panic", false, ""), d("panic", false, ""), "", false},
		{"crash against hang", d("panic", false, ""), d("timeout", false, ""), "", false},
		{"word changes", d("ok", true, "a"), d("error", true, "a"), BehaviourChange, false},
		{"hash changes", d("ok", true, "a"), d("ok", true, "b"), BehaviourChange, true},
		{"hash ignored when one side is not normalised", d("ok", true, "a"), d("ok", false, ""), "", false},
		{"hash ignored when neither is normalised", d("ok", false, ""), d("ok", false, ""), "", false},
	}
	for _, c := range cases {
		class, od := Classify(c.pinned, c.oth)
		if class != c.class || od != c.outputDiffer {
			t.Errorf("%s: got (%q, %v), want (%q, %v)", c.name, class, od, c.class, c.outputDiffer)
		}
	}
}

func TestCompare(t *testing.T) {
	pinned := []Digest{
		{Input: "b", Word: "panic"},
		{Input: "a", Word: "ok", Norm: true, Hash: "1"},
		{Input: "c", Word: "ok", Note: "results cannot be normalised (*x.T)"},
		{Input: "only-pinned", Word: "ok"},
	}
	other := []Digest{
		{Input: "a", Word: "ok", Norm: true, Hash: "2"},
		{Input: "b", Word: "ok", Norm: true, Hash: "9"},
		{Input: "c", Word: "ok", Note: "results cannot be normalised (*x.T)"},
	}
	rep := Compare(pinned, other, map[string]string{"a": "da", "b": "db"})
	if rep.Inputs != 3 {
		t.Errorf("inputs = %d, want 3 (an input that only one side ran is not compared)", rep.Inputs)
	}
	var got []string
	for _, d := range rep.Differences {
		got = append(got, d.Input+":"+d.Class)
	}
	if want := []string{"a:" + BehaviourChange, "b:" + FixedInLatest}; !reflect.DeepEqual(got, want) {
		t.Errorf("differences = %v, want %v (sorted by input)", got, want)
	}
	if rep.Differences[0].InputDigest != "da" || !rep.Differences[0].OutputDiffers {
		t.Errorf("first difference = %+v", rep.Differences[0])
	}
	if rep.Normalised || rep.WordOnly != 1 || !strings.Contains(rep.Note, "*x.T") {
		t.Errorf("normalised %v word-only %d note %q", rep.Normalised, rep.WordOnly, rep.Note)
	}
	if empty := Compare(nil, nil, nil); empty.Differences == nil || !empty.Normalised {
		t.Errorf("an empty comparison must have an empty, non-nil difference list: %+v", empty)
	}
}

func TestParse(t *testing.T) {
	out := strings.Join([]string{
		"=== RUN   TestCrbxVdiff_x",
		`CRBXFZ-VDIFF-START {"inputs":2}`,
		`CRBXFZ-VDIFF {"input":"a","word":"ok","norm":true,"hash":"abc"}`,
		`CRBXFZ-VDIFF not json`,
		`CRBXFZ-VDIFF {"word":"ok"}`,
		`CRBXFZ-VDIFF {"input":"b","word":"panic","norm":false}`,
		"--- PASS",
	}, "\n")
	started, ds := Parse(out)
	if !started || len(ds) != 2 || ds[0].Hash != "abc" || ds[1].Word != "panic" {
		t.Errorf("started %v digests %+v", started, ds)
	}
	if started, ds := Parse("build failed"); started || len(ds) != 0 {
		t.Errorf("a build failure must not look like a start: %v %v", started, ds)
	}
}

func TestStage(t *testing.T) {
	src := t.TempDir()
	os.WriteFile(filepath.Join(src, "b"), []byte("two"), 0o644)
	os.WriteFile(filepath.Join(src, "a"), []byte("one"), 0o644)
	os.Mkdir(filepath.Join(src, "sub"), 0o755)
	dir, names, digests, err := Stage(src)
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	if !reflect.DeepEqual(names, []string{"a", "b"}) || len(digests["a"]) != 12 || digests["a"] == digests["b"] {
		t.Errorf("names %v digests %v", names, digests)
	}
	if _, _, _, err := Stage(t.TempDir()); err == nil {
		t.Error("an empty input directory must be an error")
	}
	if _, _, _, err := Stage(filepath.Join(src, "none")); err == nil {
		t.Error("a missing input must be an error")
	}
}

func TestEnv(t *testing.T) {
	// Env inherits the process environment; an ambient GOPROXY (for example
	// GOPROXY=off on an offline host) must not decide this test.
	t.Setenv("GOPROXY", "")
	t.Setenv("GOSUMDB", "")
	has := func(env []string, kv string) bool {
		for _, e := range env {
			if e == kv {
				return true
			}
		}
		return false
	}
	off := Env(true, "https://p.example")
	if !has(off, "GOPROXY=off") || !has(off, "GOSUMDB=off") {
		t.Errorf("offline env lacks GOPROXY=off / GOSUMDB=off")
	}
	on := Env(false, "https://p.example")
	if has(on, "GOPROXY=off") || !has(on, "GOPROXY=https://p.example") {
		t.Errorf("online env must name only the given proxy")
	}
}

// The package that replays and compares must be unable to open a connection
// itself: the network lives in cmd/crbx-fz and is reached only with --latest.
func TestPackageDoesNotImportNetHTTP(t *testing.T) {
	files, _ := filepath.Glob("*.go")
	for _, f := range files {
		af, err := parser.ParseFile(token.NewFileSet(), f, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, im := range af.Imports {
			if p := strings.Trim(im.Path.Value, `"`); p == "net/http" || p == "net" {
				t.Errorf("%s imports %s", f, p)
			}
		}
	}
}
