package main

import (
	"bytes"
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/keyorixhq/corobix/engine/harness"
	fzrun "github.com/keyorixhq/corobix/engine/run"
	"github.com/keyorixhq/corobix/engine/target"
)

func quickTargets(n int) []target.Target {
	var ts []target.Target
	for i := 0; i < n; i++ {
		ts = append(ts, target.Target{ID: "p.F" + string(rune('A'+i)), Name: "F" + string(rune('A'+i)), Status: harness.StatusValidated, HarnessDir: "h" + string(rune('a'+i))})
	}
	return ts
}

func nolog(string, ...interface{}) {}

// At most N targets run at once, and the results are in target order whatever the finish order.
func TestFuzzTargetsBoundAndOrder(t *testing.T) {
	ts := quickTargets(9)
	ts[3].Status = "no-harness"
	var active, peak int32
	fuzz := func(_ string, tg target.Target, _ time.Duration, o fzrun.Options) fzrun.Outcome {
		a := atomic.AddInt32(&active, 1)
		for {
			p := atomic.LoadInt32(&peak)
			if a <= p || atomic.CompareAndSwapInt32(&peak, p, a) {
				break
			}
		}
		time.Sleep(time.Duration(10-int(tg.ID[len(tg.ID)-1]-'A')) * 10 * time.Millisecond) // earlier targets end later
		atomic.AddInt32(&active, -1)
		if o.Parallel != 3 {
			t.Errorf("parallel %d", o.Parallel)
		}
		return fzrun.Outcome{Target: tg.ID, Note: "slow"}
	}
	res := fuzzTargets(context.Background(), "", ts, 3, 0, time.Now(), time.Second, 8, nolog, fuzz, "m", fzrun.Options{Parallel: 3})
	if peak > 3 || peak < 2 {
		t.Errorf("peak %d, want 2..3", peak)
	}
	for i, r := range res {
		if !r.done {
			t.Errorf("target %d not done", i)
		}
		if i == 3 {
			if len(r.notRun) != 1 || r.fuzzed {
				t.Errorf("unrunnable target: %+v", r)
			}
			continue
		}
		if len(r.notRun) != 1 || !strings.HasPrefix(r.notRun[0], ts[i].DisplayName()) {
			t.Errorf("result %d belongs to %v", i, r.notRun)
		}
	}
}

// A signal (cancelled context): the running targets finish, no further one is started.
func TestFuzzTargetsDrainsOnCancel(t *testing.T) {
	ts := quickTargets(8)
	ctx, cancel := context.WithCancel(context.Background())
	var started, finished int32
	var ready sync.WaitGroup
	ready.Add(2)
	fuzz := func(string, target.Target, time.Duration, fzrun.Options) fzrun.Outcome {
		atomic.AddInt32(&started, 1)
		ready.Done()
		ready.Wait()
		cancel()
		time.Sleep(50 * time.Millisecond)
		atomic.AddInt32(&finished, 1)
		return fzrun.Outcome{}
	}
	res := fuzzTargets(ctx, "", ts, 2, 0, time.Now(), time.Second, 8, nolog, fuzz, "m", fzrun.Options{})
	if started != 2 || finished != 2 {
		t.Errorf("started %d finished %d, want 2 and 2", started, finished)
	}
	done := 0
	for _, r := range res {
		if r.done {
			done++
		}
	}
	if done != 2 {
		t.Errorf("%d results done, want 2", done)
	}
}

func TestJobsFlagRange(t *testing.T) {
	for _, bad := range []string{"0", "-1", "17"} {
		var out, errb bytes.Buffer
		if rc := cmdQuick([]string{"--jobs", bad}, &out, &errb); rc != 2 || !strings.Contains(errb.String(), "--jobs") {
			t.Errorf("quick --jobs %s: rc %d %q", bad, rc, errb.String())
		}
		errb.Reset()
		if rc := cmdHealth([]string{"--jobs", bad, "--target", "x"}, &out, &errb); rc != 2 || !strings.Contains(errb.String(), "--jobs") {
			t.Errorf("health --jobs %s: rc %d %q", bad, rc, errb.String())
		}
	}
}
