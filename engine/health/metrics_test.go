package health

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	fzrun "github.com/keyorixhq/corobix/engine/run"
)

const (
	fuzzed  = "fuzz: elapsed: 3s, execs: 1234 (411/sec), new interesting: 5 (total: 17)\n"
	seedOut = "failure while testing seed corpus entry: FuzzX/seed#0\n--- FAIL: FuzzX (0.00s)\n"
)

func jsonOf(t *testing.T, v interface{}) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestMetricsOf(t *testing.T) {
	killed := jsonOf(t, Outcome{Verdict: Killed, Metrics: metricsOf(fzrun.Outcome{Output: fuzzed, Wall: 4 * time.Second}, Killed)})
	for _, want := range []string{`"execs":1234`, `"execs_per_sec":411`, `"new_interesting":5`, `"elapsed_s":3`, `"wall_s":4`} {
		if !strings.Contains(killed, want) {
			t.Errorf("missing %s in %s", want, killed)
		}
	}
	if strings.Contains(killed, "cpu_s") || strings.Contains(killed, "peak_rss") {
		t.Errorf("resources without sampling: %s", killed)
	}
	seed := jsonOf(t, metricsOf(fzrun.Outcome{Output: seedOut}, Killed))
	if !strings.Contains(seed, `"elapsed_s":"seed"`) || strings.Contains(seed, "execs") {
		t.Errorf("seed kill: %s", seed)
	}
	if s := jsonOf(t, metricsOf(fzrun.Outcome{Output: fuzzed}, Survived)); strings.Contains(s, "elapsed_s") {
		t.Errorf("a survivor has no time to kill: %s", s)
	}
	// A kill at 0s is a time, not an absent field.
	if s := jsonOf(t, metricsOf(fzrun.Outcome{Output: "fuzz: elapsed: 0s, execs: 7 (70/sec)\n"}, Killed)); !strings.Contains(s, `"elapsed_s":0`) {
		t.Errorf("kill at 0s: %s", s)
	}
	// Killed with neither a progress line nor the seed message: nothing is made up.
	if m := metricsOf(fzrun.Outcome{Output: "panic: x\n"}, Killed); m.Elapsed != nil {
		t.Errorf("time to kill from nothing: %+v", m.Elapsed)
	}
	m := metricsOf(fzrun.Outcome{Usage: &fzrun.Usage{CPUSeconds: 1.5, PeakRSSBytes: 4096}}, Survived)
	if m.CPUS == nil || *m.CPUS != 1.5 || m.PeakRSSBytes == nil || *m.PeakRSSBytes != 4096 {
		t.Errorf("usage not carried: %s", jsonOf(t, m))
	}
}

func TestTotalsOf(t *testing.T) {
	with := func(rate int64, cpu float64) Outcome {
		return Outcome{Metrics: Metrics{ExecsPerSec: &rate, CPUS: &cpu}}
	}
	// The copy without a rate (seed kill, not built) is left out of median and minimum.
	tt := totalsOf([]Outcome{with(400, 1), with(10, 2), with(300, 3), with(200, 4), {}}, 90*time.Second)
	if tt.WallS != 90 || *tt.CPUS != 10 || *tt.MedianExecsPerSec != 250 || *tt.MinExecsPerSec != 10 {
		t.Errorf("totals = %s", jsonOf(t, tt))
	}
	if tt := totalsOf([]Outcome{with(5, 0), with(1, 0), with(9, 0)}, 0); *tt.MedianExecsPerSec != 5 {
		t.Errorf("odd median = %v", *tt.MedianExecsPerSec)
	}
	if s := jsonOf(t, totalsOf([]Outcome{{}}, 0)); s != `{"wall_s":0}` {
		t.Errorf("nothing measured: %s", s)
	}
}
