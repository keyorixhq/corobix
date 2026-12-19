package main

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	fzrun "github.com/keyorixhq/corobix/engine/run"
	"github.com/keyorixhq/corobix/engine/sarif"
	"github.com/keyorixhq/corobix/engine/target"
	"github.com/keyorixhq/corobix/engine/triage"
)

const flakyText = "--- FAIL: FuzzCrbx_FA\n    crbx-fz: timeout: call ran past 1s\n\ngoroutine 1 [running]:\nexample.com/m/pkg.FA(...)\n\t/work/m/pkg/p.go:42 +0x1d\n"

func quickFlakyFixture(t *testing.T, failed, runs int) (quickOut, []fzrun.Finding, []fzrun.Finding, []quickRes) {
	t.Helper()
	ts := quickTargets(2)
	fuzz := func(_ string, tg target.Target, _ time.Duration, _ fzrun.Options) fzrun.Outcome {
		o := fzrun.Outcome{Target: tg.ID, Class: triage.ClassTimeout, Text: flakyText, Input: "/in"}
		c := fzrun.ResourceConfirm{Runs: runs, Failed: failed, Class: triage.ClassTimeout}
		o.Resource = &c
		if tg.ID == "p.FA" && failed != runs {
			o.Class = triage.ClassResourceFlaky
		}
		if tg.ID == "p.FB" {
			o.Class = triage.ClassPanicIndex // a deterministic finding next to it
			o.Resource = nil
		}
		return o
	}
	res := fuzzTargets(context.Background(), "/work/m", ts, 1, 0, time.Now(), time.Second, 2, nolog, fuzz, "example.com/m", fzrun.Options{}, nil, false)
	var found, flaky []fzrun.Finding
	out := quickOut{Module: "example.com/m", Fuzzed: 2, Findings: []quickFinder{}}
	for _, r := range res {
		if r.found != nil {
			found = append(found, *r.found)
		}
		if r.flaky != nil {
			flaky = append(flaky, *r.flaky)
		}
	}
	for _, f := range flaky {
		file, line := f.Location("/work/m")
		out.ResourceFlaky = append(out.ResourceFlaky, newQuickFlaky(f, file, line))
	}
	for _, f := range found {
		out.Findings = append(out.Findings, quickFinder{Target: f.Target.ID, Class: f.Class, Rating: f.Rating.Label, ResourceConfirm: f.Resource})
	}
	return out, found, flaky, res
}

// An unstable timeout is not a finding: not counted, not in SARIF, nothing for the exit code to see.
func TestQuickResourceFlakyIsNotAFinding(t *testing.T) {
	out, found, flaky, _ := quickFlakyFixture(t, 2, 5)
	if len(found) != 1 || found[0].Target.ID != "p.FB" || len(flaky) != 1 || flaky[0].Target.ID != "p.FA" {
		t.Fatalf("found %d flaky %d", len(found), len(flaky))
	}
	// the exit code of cmdQuick is "1 if len(found) > 0": the flaky list never reaches it
	// SARIF is built from found only; even when a flaky one is handed over it is not a result
	l := sarif.Build("1", append(append([]fzrun.Finding{}, found...), withClass(flaky, triage.ClassResourceFlaky)...), "/work/m")
	if n := len(l.Runs[0].Results); n != 1 {
		t.Fatalf("sarif results %d", n)
	}
	var b bytes.Buffer
	printQuick(&b, out, found)
	txt := b.String()
	if !strings.Contains(txt, "1 finding(s)") {
		t.Fatalf("the finding count must exclude resource-flaky:\n%s", txt)
	}
	for _, w := range []string{"RESOURCE-FLAKY", "fails only some of the time (slow or resource-heavy under load)", "confirmed 2/5", "was timeout", "not findings, not in SARIF, not in the exit code"} {
		if !strings.Contains(txt, w) {
			t.Errorf("text lacks %q:\n%s", w, txt)
		}
	}
	js, _ := json.Marshal(out)
	for _, w := range []string{`"resource_flaky":[`, `"confirmed":"2/5"`, `"runs":5`, `"failed":2`, `"class":"resource-flaky"`, `"was_class":"timeout"`} {
		if !strings.Contains(string(js), w) {
			t.Errorf("json lacks %s: %s", w, js)
		}
	}
}

func withClass(fs []fzrun.Finding, c string) []fzrun.Finding {
	var out []fzrun.Finding
	for _, f := range fs {
		f.Class = c
		out = append(out, f)
	}
	return out
}

// A confirmed finding says so in the text and the JSON; the other classes carry nothing new.
func TestQuickConfirmedFindingNamesCounts(t *testing.T) {
	out, found, _, _ := quickFlakyFixture(t, 5, 5)
	if len(found) != 2 || len(out.ResourceFlaky) != 0 {
		t.Fatalf("found %d flaky %d", len(found), len(out.ResourceFlaky))
	}
	var b bytes.Buffer
	printQuick(&b, out, found)
	if !strings.Contains(b.String(), "confirmed 5/5") || strings.Contains(b.String(), "RESOURCE-FLAKY") {
		t.Fatalf("%s", b.String())
	}
	js, _ := json.Marshal(out)
	if strings.Contains(string(js), "resource_flaky") {
		t.Fatalf("empty section must be absent: %s", js)
	}
	if strings.Count(string(js), `"resource_confirm"`) != 1 {
		t.Fatalf("only the timeout carries counts: %s", js)
	}
}
