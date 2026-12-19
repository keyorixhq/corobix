package run

import (
	"fmt"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/keyorixhq/corobix/engine/target"
	"github.com/keyorixhq/corobix/engine/triage"
)

func timeoutText(fn string) string {
	return "--- FAIL: FuzzCrbx_Parse (1.02s)\n    crbx-fz: timeout: call ran past 1s\n\ngoroutine 1 [running]:\nexample.com/m/pkg." + fn + "(...)\n\t/work/m/pkg/p.go:42 +0x1d\n"
}

const oomText = "fatal error: runtime: out of memory\n\ngoroutine 1 [running]:\nexample.com/m/pkg.Grow(...)\n\t/work/m/pkg/p.go:9 +0x1\n"
const passText = "PASS\nok  \texample.com/m/.crbx-fz/harness/pkg\t0.3s\n"

// seq returns a replay that answers with the given outputs in order, and records the limits asked.
func seq(outs []string, limits *[]string) func(string) string {
	i := 0
	return func(limit string) string {
		*limits = append(*limits, limit)
		o := outs[i%len(outs)]
		i++
		return o
	}
}

func rep(n int, s string) []string {
	var o []string
	for i := 0; i < n; i++ {
		o = append(o, s)
	}
	return o
}

func TestConfirmResourceVerdictRule(t *testing.T) {
	to, a, b := timeoutText("Parse"), timeoutText("Parse"), timeoutText("Other")
	cases := []struct {
		name      string
		class     string
		outs      []string
		wantFail  int
		confirmed bool
	}{
		{"5/5 fail is a finding", triage.ClassTimeout, rep(5, to), 5, true},
		{"4/5 is resource-flaky", triage.ClassTimeout, []string{to, to, passText, to, to}, 4, false},
		{"0/5 is resource-flaky", triage.ClassTimeout, rep(5, passText), 0, false},
		{"mixed classes across replays", triage.ClassTimeout, []string{to, oomText, to, to, to}, 4, false},
		{"another top frame across replays", triage.ClassTimeout, []string{a, a, b, a, a}, 4, false},
		{"first replay passes, rest agree", triage.ClassTimeout, []string{passText, to, to, to, to}, 4, false},
		{"oom 5/5", triage.ClassOOM, rep(5, oomText), 5, true},
		{"oom 2/5", triage.ClassOOM, []string{oomText, passText, oomText, passText, passText}, 2, false},
		{"minimum 3/3", triage.ClassOOM, rep(3, oomText), 3, true},
	}
	for _, c := range cases {
		runs := 5
		if strings.HasPrefix(c.name, "minimum") {
			runs = 3
		}
		var limits []string
		got := confirmResource(c.class, runs, seq(c.outs, &limits))
		if got.Runs != runs || got.Failed != c.wantFail || got.Confirmed() != c.confirmed || got.Class != c.class {
			t.Errorf("%s: %+v", c.name, got)
		}
		if got.Confirmed() == strings.Contains(got.Summary(), "not counted as a finding") {
			t.Errorf("%s: summary does not say which verdict applies: %s", c.name, got.Summary())
		}
		if !strings.Contains(got.Summary(), fmt.Sprintf("confirmed %d/%d", c.wantFail, runs)) {
			t.Errorf("%s: summary lacks the counts: %s", c.name, got.Summary())
		}
	}
}

// A timeout gets one extra replay at the long limit; out-of-memory does not; it never changes the verdict.
func TestConfirmResourceLongReplay(t *testing.T) {
	var limits []string
	to := timeoutText("Parse")
	got := confirmResource(triage.ClassTimeout, 5, seq(append(rep(5, to), passText), &limits))
	if !slices.Equal(limits, []string{"", "", "", "", "", "5s"}) {
		t.Fatalf("limits %q", limits)
	}
	if got.LongLimitFailed == nil || *got.LongLimitFailed || got.LongLimit() != "slow" || !got.Confirmed() {
		t.Fatalf("finishes at 5s must be slow and keep the verdict: %+v", got)
	}
	limits = nil
	got = confirmResource(triage.ClassTimeout, 5, seq(rep(6, to), &limits))
	if got.LongLimit() != "hang" || !got.Confirmed() || !strings.Contains(got.Summary(), "(hang)") {
		t.Fatalf("%+v", got)
	}
	limits = nil
	got = confirmResource(triage.ClassOOM, 5, seq(rep(5, oomText), &limits))
	if len(limits) != 5 || got.LongLimitFailed != nil || got.LongLimit() != "" {
		t.Fatalf("oom: %q %+v", limits, got)
	}
	// 0/5 with a long replay that fails is still resource-flaky: information only
	limits = nil
	got = confirmResource(triage.ClassTimeout, 5, seq(append(rep(5, passText), to), &limits))
	if got.Confirmed() || got.LongLimit() != "hang" {
		t.Fatalf("%+v", got)
	}
}

func TestValidConfirmRuns(t *testing.T) {
	for n, ok := range map[int]bool{-1: false, 0: false, 1: false, 2: false, 3: true, 5: true, 20: true, 21: false} {
		if err := ValidConfirmRuns(n); (err == nil) != ok {
			t.Errorf("%d: %v", n, err)
		}
	}
	if DefaultConfirmRuns != 5 {
		t.Fatal("default is 5")
	}
}

func fakeOutcome(class string) Outcome {
	return Outcome{Target: "pkg.Parse", Class: class, Text: timeoutText("Parse"), Input: "/x/testdata/fuzz/F/abc", runExpr: "FuzzCrbx_Parse/abc"}
}

func counting(outs []string, calls *int) Replayer {
	return func(_ string, _ target.Target, _ string, _ Options, _ string) string {
		o := outs[*calls%len(outs)]
		*calls++
		return o
	}
}

func TestConfirmOutcome(t *testing.T) {
	tg := target.Target{ID: "pkg.Parse"}
	var calls int
	opt := Options{ConfirmRuns: 5, Replayer: counting(rep(6, timeoutText("Parse")), &calls)}
	o := confirmOutcome("", tg, fakeOutcome(triage.ClassTimeout), opt)
	if o.Class != triage.ClassTimeout || o.Resource == nil || !o.Resource.Confirmed() || calls != 6 {
		t.Fatalf("5/5 stays a finding: %+v calls %d", o, calls)
	}
	calls = 0
	opt.Replayer = counting([]string{timeoutText("Parse"), passText}, &calls)
	o = confirmOutcome("", tg, fakeOutcome(triage.ClassTimeout), opt)
	if o.Class != triage.ClassResourceFlaky || o.Resource.Class != triage.ClassTimeout || o.Resource.Failed != 3 || o.Resource.Runs != 5 {
		t.Fatalf("%+v %+v", o, o.Resource)
	}
	if o.Note != "" || o.Input == "" {
		t.Fatalf("outcome fields other than the class must stay: %+v", o)
	}
}

// Panics, mismatches, cost classes and anything else are deterministic in value: no replay at all.
func TestConfirmOutcomeSkipsOtherClasses(t *testing.T) {
	for _, c := range []string{
		triage.ClassPanicIndex, triage.ClassPanicNil, triage.ClassPanicOther, triage.ClassMismatch, triage.ClassSibling,
		triage.ClassSuperlinear, triage.ClassAlloc, triage.ClassStack, triage.ClassCSanitizer, triage.ClassCFault, triage.ClassUnknown, "",
	} {
		var calls int
		opt := Options{ConfirmRuns: 5, Replayer: counting([]string{passText}, &calls)}
		in := fakeOutcome(c)
		got := confirmOutcome("", target.Target{}, in, opt)
		if calls != 0 || got.Resource != nil || got.Class != c || got.Text != in.Text {
			t.Errorf("class %q went through confirmation: calls %d %+v", c, calls, got)
		}
	}
}

// Without a saved input, or with confirmation off, the outcome is exactly what it was (earlier behavior).
func TestConfirmOutcomeNeedsInputAndOption(t *testing.T) {
	var calls int
	rp := counting([]string{passText}, &calls)
	noInput := fakeOutcome(triage.ClassTimeout)
	noInput.Input, noInput.runExpr = "", ""
	if got := confirmOutcome("", target.Target{}, noInput, Options{ConfirmRuns: 5, Replayer: rp}); got.Class != triage.ClassTimeout || got.Resource != nil {
		t.Fatalf("%+v", got)
	}
	if got := confirmOutcome("", target.Target{}, fakeOutcome(triage.ClassOOM), Options{Replayer: rp}); got.Class != triage.ClassOOM || got.Resource != nil {
		t.Fatalf("%+v", got)
	}
	if calls != 0 {
		t.Fatalf("%d replays", calls)
	}
}

// The real replay is the plain replay, one test at a time, built like the fuzz run.
func TestConfirmReplayArgsAndEnv(t *testing.T) {
	tg := target.Target{ID: "pkg.Parse", HarnessDir: ".crbx-fz/harness/pkg"}
	args := strings.Join(confirmReplayArgs(tg, "FuzzCrbx_Parse/abc", Options{}), " ")
	for _, w := range []string{"-count=1", "-parallel 1", "-run ^FuzzCrbx_Parse/abc$"} {
		if !strings.Contains(args, w) {
			t.Errorf("%q lacks %q", args, w)
		}
	}
	if !slices.Contains(goEnv(tg, Options{}), "CRBXFZ_CALL_TIMEOUT=1s") || !slices.Contains(goEnv(tg, Options{}), "CRBXFZ_HEAP_MIB=1024") {
		t.Fatal("the oracle limits changed")
	}
	if longLimit != "5s" || callLimit != "1s" {
		t.Fatal("the long limit is 5 times the standard one")
	}
}

// Analyze of a not-confirmed outcome never produces a finding class that is in the finding set.
func TestAnalyzeKeepsResourceCounts(t *testing.T) {
	tg := target.Target{ID: "pkg.Parse", Name: "Parse"}
	o := fakeOutcome(triage.ClassTimeout)
	o.Resource = &ResourceConfirm{Runs: 5, Failed: 2, Class: triage.ClassTimeout}
	f := Analyze(tg, o, "example.com/m")
	if f.Resource == nil || f.Resource.Counts() != "2/5" {
		t.Fatalf("%+v", f.Resource)
	}
}

// The control fixtures are hand-written and never run on the Mac: they only have to parse. They are
// run by the selftest pipeline on a server day (it executes generated harnesses).
func TestControlFixturesParse(t *testing.T) {
	for _, f := range []string{"always_slow.go.txt", "every_other_slow.go.txt"} {
		b, err := os.ReadFile(filepath.Join("testdata", "controls", f))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := parser.ParseFile(token.NewFileSet(), f, b, parser.AllErrors); err != nil {
			t.Errorf("%s: %v", f, err)
		}
		if !strings.Contains(string(b), "SERVER-DAY CHECK") {
			t.Errorf("%s must say it is a server-day check", f)
		}
	}
}
