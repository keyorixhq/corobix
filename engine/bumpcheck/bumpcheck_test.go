package bumpcheck

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keyorixhq/corobix/engine/fuzzconf"
	"github.com/keyorixhq/corobix/engine/vdiffplan"
)

const goModOld = `module example.com/app

go 1.21

require (
	example.com/a v1.2.0
	example.com/b v0.3.0 // indirect
	example.com/c v1.0.0
	example.com/gone v1.0.0
)

require example.com/d v1.0.0 // indirect
`

const goModNew = `module example.com/app

go 1.21

require (
	example.com/a v1.1.0
	example.com/b v0.4.0 // indirect
	example.com/c v1.0.0
	example.com/fresh v1.0.0
)

require example.com/d v1.0.1 // indirect
`

func parse(t *testing.T, s string) GoModInfo {
	t.Helper()
	g, err := ParseGoMod([]byte(s))
	if err != nil {
		t.Fatal(err)
	}
	return g
}

// Direct and indirect are told apart (block and single-line form), a downgrade is
// a change, an added or removed module is listed apart.
func TestChangesAndKinds(t *testing.T) {
	ch, added, removed := Changes(parse(t, goModOld), parse(t, goModNew))
	want := []Change{
		{"example.com/a", "v1.2.0", "v1.1.0", "direct"},
		{"example.com/b", "v0.3.0", "v0.4.0", "indirect"},
		{"example.com/d", "v1.0.0", "v1.0.1", "indirect"},
	}
	if len(ch) != len(want) {
		t.Fatalf("changes = %+v", ch)
	}
	for i := range want {
		if ch[i] != want[i] {
			t.Errorf("change %d = %+v, want %+v", i, ch[i], want[i])
		}
	}
	if strings.Join(added, ",") != "example.com/fresh" || strings.Join(removed, ",") != "example.com/gone" {
		t.Errorf("added %v removed %v", added, removed)
	}
}

const reportDiff = `{"module":"m","target":"x","compared":true,"inputs":3,
 "differences":[
  {"input":"n1","input_digest":"111111111111","class":"regression-in-latest","pinned":"ok","other":"panic","reaches_changed":["f.go F"]},
  {"input":"n2","input_digest":"222222222222","class":"fixed-in-latest","pinned":"panic","other":"ok"}],
 "normalised":true,"word_only_inputs":0,"focus":{"funcs":[],"changed":3,"reached":1,"sampled_inputs":3},"lead":"x"}`

// The replay compares OLD (the pinned tree) with NEW (--against), also for a
// downgrade; the classes of vdiff are renamed without a verdict.
func TestDowngradeReplaysOldAsPinnedAndNamesNoVerdict(t *testing.T) {
	t.Setenv("GATE", "ALLOW")
	trees := t.TempDir()
	for _, d := range []string{"example.com/a@v1.2.0", "example.com/a@v1.1.0"} {
		os.MkdirAll(filepath.Join(trees, d), 0o755)
	}
	inputs := t.TempDir()
	os.MkdirAll(filepath.Join(inputs, "example.com-a__FuzzCheck"), 0o755)
	os.WriteFile(filepath.Join(inputs, "example.com-a__FuzzCheck", "n1"), []byte("x"), 0o644)
	var got []string
	run := func(ctx context.Context, args []string) (int, []byte, error) {
		got = args
		return 1, []byte(reportDiff), nil
	}
	scan := func(tree string) ([]vdiffplan.Discovered, error) {
		return []vdiffplan.Discovered{{ID: "a.Check", PkgPath: "example.com/a", Name: "Check"}}, nil
	}
	rep, err := Check(Inputs{Old: parse(t, goModOld), New: parse(t, goModNew),
		Targets:   []fuzzconf.Target{{ID: "example.com-a__FuzzCheck", Pkg: "example.com/a", FuzzFunc: "FuzzCheck"}},
		InputsDir: inputs, Trees: trees, Scan: scan, SweepRunner: run, GateOK: true})
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(got, " ")
	if !strings.Contains(joined, "--against "+filepath.Join(trees, "example.com", "a@v1.1.0")) || !strings.HasSuffix(joined, filepath.Join(trees, "example.com", "a@v1.2.0")) {
		t.Errorf("vdiff args = %s: old v1.2.0 must be the pinned tree, new v1.1.0 the --against tree", joined)
	}
	a := rep.Modules[0]
	if a.State != StateDiffers || a.Differing != 2 || a.Reached != 1 || a.Changed != 3 {
		t.Errorf("row = %+v", a)
	}
	for _, text := range []string{string(WriteJSON(rep)), string(Markdown(rep))} {
		if strings.Contains(strings.ToLower(text), "regress") || strings.Contains(text, "fixed") {
			t.Errorf("a vdiff class name with a verdict leaked into the output:\n%s", text)
		}
	}
	if c := rep.Targets[0].Classes; c["old-returns-new-fails"] != 1 || c["old-fails-new-returns"] != 1 {
		t.Errorf("classes = %v", c)
	}
}

// A replay of a module that is replaced in go.mod is not claimed: what is built
// is not the version in the require line.
func TestReplacedModuleIsAnErrorRowNotAReplay(t *testing.T) {
	n := goModNew + "\nreplace example.com/a => ../a\n"
	rep, err := Check(Inputs{Old: parse(t, goModOld), New: parse(t, n),
		Targets:   []fuzzconf.Target{{ID: "example.com-a__FuzzCheck", Pkg: "example.com/a", FuzzFunc: "FuzzCheck"}},
		InputsDir: t.TempDir(), Trees: t.TempDir(), GateOK: false})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Modules[0].Library != "example.com/a" || rep.Modules[0].State != StateError || !strings.Contains(rep.Modules[0].Reason, "replaced") {
		t.Errorf("row = %+v", rep.Modules[0])
	}
}
