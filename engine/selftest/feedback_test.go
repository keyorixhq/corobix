package selftest

import (
	"strings"
	"testing"
)

const sample = `fuzz: elapsed: 0s, gathering baseline coverage: 1/1 completed, now fuzzing with 10 workers
fuzz: elapsed: 3s, execs: 1400289 (466743/sec), new interesting: 25 (total: 26)
fuzz: elapsed: 4s, execs: 1400289 (0/sec), new interesting: 25 (total: 26)
PASS`

func TestParseProgressTakesBestLine(t *testing.T) {
	p, ok := ParseProgress(sample)
	if !ok || p.Execs != 1400289 || p.NewInteresting != 25 || p.PerSec != 466743 {
		t.Fatalf("got %+v ok=%v", p, ok)
	}
	if _, ok := ParseProgress("PASS\nok\n"); ok {
		t.Fatal("no status line must give ok=false")
	}
}

func TestJudgeFeedback(t *testing.T) {
	good, _ := ParseProgress(sample)
	if c := JudgeFeedback(good, true); !c.Pass {
		t.Fatalf("instrumented run must pass: %+v", c)
	}
	// the signature from the ledger: very fast, nothing new
	blind := Progress{Execs: 1_000_000, PerSec: 142000, NewInteresting: 0}
	c := JudgeFeedback(blind, true)
	if c.Pass || !strings.Contains(c.Got, "without coverage feedback") {
		t.Fatalf("blind run must fail: %+v", c)
	}
	if JudgeFeedback(Progress{}, false).Pass || JudgeFeedback(Progress{}, true).Pass {
		t.Fatal("missing or empty progress must fail")
	}
}

// The real toolchain must pass the real check (about 4 seconds).
func TestCheckFeedbackRealToolchain(t *testing.T) {
	if testing.Short() {
		t.Skip("fuzzes for a few seconds")
	}
	if c := CheckFeedback(3 * 1e9); !c.Pass {
		t.Fatalf("%+v", c)
	}
}
