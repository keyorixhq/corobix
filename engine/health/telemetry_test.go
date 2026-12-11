package health

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	fzrun "github.com/keyorixhq/corobix/engine/run"
	"github.com/keyorixhq/corobix/engine/target"
	"github.com/keyorixhq/corobix/engine/telemetry"
)

// The control and every changed copy get a result; the failing input in the
// output of a run does not get anywhere.
func TestRunWritesTelemetry(t *testing.T) {
	root, _, tg := pickModule(t, 1, 2)
	old := fuzzOne
	defer func() { fuzzOne = old }()
	fuzzOne = func(_ string, _ target.Target, _ time.Duration, o fzrun.Options) fzrun.Outcome {
		if o.Overlay == "" {
			return fzrun.Outcome{}
		}
		return fzrun.Outcome{Class: "panic", Output: "fuzz: elapsed: 3s, execs: 900 (300/sec), new interesting: 4 (total: 5)\ninput-canary-6612\n"}
	}
	w, err := telemetry.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := RunWith(root, tg, time.Second, 0, func(string, ...interface{}) {}, Options{Telemetry: w}); err != nil {
		t.Fatal(err)
	}
	if err := w.Err(); err != nil {
		t.Fatal(err)
	}
	if err := telemetry.Validate(w.Dir()); err != nil {
		t.Fatal(err)
	}
	results, err := os.ReadFile(filepath.Join(w.Dir(), telemetry.ResultsFile))
	if err != nil {
		t.Fatal(err)
	}
	events, err := os.ReadFile(filepath.Join(w.Dir(), telemetry.EventsFile))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`{"kind":"health-control","id":"lib.Pick","outcome":"ok",`,
		`{"kind":"health-mutant","id":"lib.Pick#1","outcome":"killed",`,
		`{"kind":"health-mutant","id":"lib.Pick#2","outcome":"killed",`,
		`"execs":900,"execs_per_sec":300,"new_interesting":4}`,
	} {
		if !strings.Contains(string(results), want) {
			t.Errorf("results lack %s:\n%s", want, results)
		}
	}
	if n := strings.Count(string(events), "\n"); n != 6 {
		t.Errorf("%d events, want a start and an end for three runs:\n%s", n, events)
	}
	if strings.Contains(string(results)+string(events), "input-canary") {
		t.Error("output of a run was recorded")
	}
}
