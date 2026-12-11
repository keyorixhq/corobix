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
