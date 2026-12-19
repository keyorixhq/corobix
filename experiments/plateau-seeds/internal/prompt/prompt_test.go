package prompt

import (
	"os"
	"strings"
	"testing"

	"github.com/keyorixhq/corobix-private/experiments/plateau-seeds/internal/corpus"
	"github.com/keyorixhq/corobix-private/experiments/plateau-seeds/internal/profile"
	"github.com/keyorixhq/corobix-private/experiments/plateau-seeds/internal/uncovered"
)

const synthDir = "../../testdata/synth"

func opts(t *testing.T) Options {
	t.Helper()
	f, err := os.Open(synthDir + "/synth.cover")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	bl, err := profile.Parse(f)
	if err != nil {
		t.Fatal(err)
	}
	res, _ := uncovered.MapResolver([]string{"example.com/synth=" + synthDir})
	rep, err := uncovered.Analyze(bl, uncovered.Options{Target: "FuzzDecode", Rank: true, Resolve: res})
	if err != nil {
		t.Fatal(err)
	}
	h, err := corpus.ParseHarness("../../testdata/harness/synth_fuzz.go.txt", "FuzzDecode")
	if err != nil {
		t.Fatal(err)
	}
	return Options{Report: rep, Harness: h, HarnessLabel: "synth_fuzz.go", Resolve: res}
}

func TestRender(t *testing.T) {
	out, err := Render(opts(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"# Seed candidates for fuzz target FuzzDecode",
		"- argument 1: `[]byte`",
		"- argument 4: `byte`",
		"go test fuzz v1",
		"- line 2: `[]byte(\"<Go quoted string, \\xNN for any byte>\")`",
		"- line 5: `byte(<0..255>)`",
		"func FuzzDecode(f *testing.F) {",
		"Existing seeds already in the corpus",
		"[]byte(\"\\x7f\\x01\")",
		"### `Decode` (example.com/synth/synth.go)",
		"!   21  \t\t\treturn \"long-ff\"", // uncovered line marked
		"    11  \tif data[0] != 0x7f {",   // covered line not marked
		"1. example.com/synth/synth.go:38.2-39.25 in `Checked`, 2 statement(s), frontier",
		"- after-exit-if at 35:5: `!(sum != 0x2a)`",
		"- default at 19:2: `default` (switch on `data[1]`)",
		"- if at 20:6: `len(data) > 8 && data[2] == 0xff`",
		"Write at most 20 candidate files",
		"`candidates/`",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("prompt lacks %q", want)
		}
	}
	if strings.Contains(out, "(package level)") || strings.Contains(out, "further uncovered") {
		t.Error("unexpected package-level function or omitted note")
	}
}

func TestDeterministicAndCaps(t *testing.T) {
	a, _ := Render(opts(t))
	b, _ := Render(opts(t))
	if a != b {
		t.Fatal("same inputs produced different prompts")
	}
	o := opts(t)
	o.MaxBlocks, o.MaxFuncs, o.MaxFuncLines, o.NCand = 2, 1, 5, 7
	out, err := Render(o)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "6 further uncovered block(s) omitted") || strings.Count(out, "### `") != 1 ||
		!strings.Contains(out, "more lines omitted") || !strings.Contains(out, "at most 7 candidate files") {
		t.Fatalf("caps not applied:\n%s", out)
	}
}

func TestRenderErrors(t *testing.T) {
	o := opts(t)
	o.Report.Blocks = nil
	if _, err := Render(o); err == nil {
		t.Error("empty report must fail")
	}
	if _, err := Render(Options{}); err == nil {
		t.Error("missing inputs must fail")
	}
	o = opts(t)
	o.Report.Blocks[0].Func = "NoSuchFunc"
	if _, err := Render(o); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Errorf("unknown function: %v", err)
	}
}

func TestTemplateIsCommittedText(t *testing.T) {
	disk, err := os.ReadFile("prompt.tmpl")
	if err != nil || string(disk) != Template() {
		t.Fatal("embedded template differs from prompt.tmpl")
	}
	for _, banned := range []string{"http://", "https://"} {
		if strings.Contains(Template(), banned) {
			t.Errorf("template must not reference the network (%s)", banned)
		}
	}
}
