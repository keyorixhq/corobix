package death_test

import (
	"os"
	"testing"
	"time"

	"github.com/keyorixhq/corobix/cgo/death"
)

func TestMain(m *testing.M) {
	death.Register("clean", func() {})
	death.Register("exit0", func() { os.Exit(0) })
	death.Register("exit3", func() { os.Exit(3) })
	death.Register("panic", func() { var m map[int]int; m[1] = 1 })
	death.Register("hang", func() { time.Sleep(time.Hour) })
	death.MaybeChild()
	os.Exit(m.Run())
}

func TestVerdicts(t *testing.T) {
	want := map[string]death.Verdict{
		"clean": death.Clean, "exit0": death.ExitZeroEarly, "exit3": death.ExitNonzero, "panic": death.GoPanic,
	}
	for name, v := range want {
		if got := death.RunSelf(name, 20*time.Second); got.Verdict != v {
			t.Errorf("%s: %q, want %q", name, got.Verdict, v)
		}
	}
	if got := death.RunSelf("hang", 1500*time.Millisecond); got.Verdict != death.Timeout {
		t.Errorf("hang: %q", got.Verdict)
	}
}

func TestResultHoldsNoOutput(t *testing.T) {
	// The Result type has only words and numbers; a reproducer cannot leak through it.
	r := death.RunSelf("panic", 20*time.Second)
	if r.Signal != "" && r.Signal[:3] != "SIG" {
		t.Errorf("unexpected signal field %q", r.Signal)
	}
}
