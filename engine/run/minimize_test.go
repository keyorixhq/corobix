package run

import (
	"strings"
	"testing"
	"time"

	"github.com/keyorixhq/corobix/engine/target"
)

func TestFuzzArgsMinimize(t *testing.T) {
	tg := target.Target{FuzzFunc: "FuzzX", HarnessDir: "h"}
	if got := strings.Join(fuzzArgs(tg, 5*time.Second, Options{}), " "); !strings.Contains(got, "-fuzzminimizetime 10s") {
		t.Errorf("default: %s", got)
	}
	if got := strings.Join(fuzzArgs(tg, 5*time.Second, Options{NoMinimize: true}), " "); !strings.Contains(got, "-fuzzminimizetime 0s") {
		t.Errorf("NoMinimize: %s", got)
	}
}

func TestFuzzArgsParallel(t *testing.T) {
	tg := target.Target{FuzzFunc: "FuzzX", HarnessDir: "h"}
	if got := strings.Join(fuzzArgs(tg, time.Second, Options{}), " "); !strings.Contains(got, "-parallel 2 ") {
		t.Errorf("default is not -parallel 2: %s", got)
	}
	if got := strings.Join(fuzzArgs(tg, time.Second, Options{Parallel: 5}), " "); !strings.Contains(got, "-parallel 5 ") {
		t.Errorf("Parallel 5 not passed: %s", got)
	}
}
