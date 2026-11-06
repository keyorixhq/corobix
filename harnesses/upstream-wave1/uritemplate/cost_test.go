package uritemplatewave1

import (
	"strings"
	"testing"

	"github.com/yosida95/uritemplate/v3"

	"fuzzcorpus/fuzzguard"
	"fuzzcorpus/fuzzguard/cost"
)

// CPU-growth oracle (harnesses/fuzzguard/cost) for Template.Match. Independent
// of the uritemplate-1 waivers: it never skips Match, it keeps the inputs small
// (template <= 40 bytes, URI <= 40 bytes, scaled k=1,2,4 => <= 160 bytes) and
// asks only whether the cost grows faster than 3x per doubling.
//
// Scaling: the whole problem, template AND URI each repeated k times, New and
// Match both measured. (Scaling the URI alone is linear even for the known bad
// shape: the quadratic term needs the template's literal to grow with it.)

const costTmplCap, costURICap, costPrefixCap = 40, 40, 8

func matchCostRun(tmplStr, uri string) (func(k int), bool) {
	if len(tmplStr) == 0 || len(tmplStr) > costTmplCap || len(uri) == 0 || len(uri) > costURICap {
		return nil, false
	}
	if _, err := uritemplate.New(tmplStr); err != nil || maxPrefix(tmplStr) > costPrefixCap {
		return nil, false
	}
	return func(k int) {
		if tmpl, err := uritemplate.New(strings.Repeat(tmplStr, k)); err == nil {
			_ = tmpl.Match(strings.Repeat(uri, k))
		}
	}, true
}

// Seeds: the first is the uritemplate-1b shape (KFZ-2026-027) and is the
// positive control; the others are linear controls.
var costSeeds = [][2]string{
	{"{a,b}" + strings.Repeat("x", 16) + "{c,d}", strings.Repeat("x", 16)},
	{"/x/{a}", "/x/" + strings.Repeat("y", 8)},
	{"{/a,b}", "/p/q/r/s/t/u/v/w"},
	{"{?q,r}", "?q=1&r=2"},
}

func FuzzURITemplateCost(f *testing.F) {
	for _, s := range costSeeds[1:] { // the known-bad seed is the dedicated test below
		f.Add(s[0], s[1])
	}
	f.Fuzz(func(t *testing.T, tmplStr, uri string) {
		run, ok := matchCostRun(tmplStr, uri)
		if !ok {
			return
		}
		fuzzguard.FuzzGuard(t.Fatalf, "uritemplate.Match cost sweep", func() {
			cost.AssertNotSuperlinear(t.Errorf, "uritemplate.Match", cost.Opts{}, run)
		})
	})
}

// Positive control: the oracle must flag the known quadratic Match without any
// waiver in the way.
func TestCostPositiveControlURITemplate1b(t *testing.T) {
	run, ok := matchCostRun(costSeeds[0][0], costSeeds[0][1])
	if !ok {
		t.Fatal("seed rejected")
	}
	if v := cost.Verdict("uritemplate.Match", cost.Sweep(run, 1, 2, 4), cost.Opts{}); !strings.HasPrefix(v, "SUPERLINEAR") {
		t.Fatalf("known quadratic Match not flagged: %q", v)
	}
}

// Control: a linear template must not be flagged.
func TestCostControlURITemplateLinear(t *testing.T) {
	run, ok := matchCostRun(costSeeds[1][0], costSeeds[1][1])
	if !ok {
		t.Fatal("seed rejected")
	}
	if v := cost.Verdict("uritemplate.Match", cost.Sweep(run, 1, 2, 4), cost.Opts{}); v != "" {
		t.Fatalf("linear control flagged: %q", v)
	}
}
