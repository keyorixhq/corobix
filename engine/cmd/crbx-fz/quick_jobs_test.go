package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/keyorixhq/corobix/engine/harness"
	fzrun "github.com/keyorixhq/corobix/engine/run"
	"github.com/keyorixhq/corobix/engine/target"
	"github.com/keyorixhq/corobix/engine/telemetry"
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
	res := fuzzTargets(context.Background(), "", ts, 3, 0, time.Now(), time.Second, 8, nolog, fuzz, "m", fzrun.Options{Parallel: 3}, nil, false)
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
	res := fuzzTargets(ctx, "", ts, 2, 0, time.Now(), time.Second, 8, nolog, fuzz, "m", fzrun.Options{}, nil, false)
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

// Every concurrent target has its own TMPDIR (own GOCACHE with privateCache), the telemetry has
// a start and an end per target, a finding in one target stops no other, and the results do not
// depend on N or on the finish order.
func TestFuzzTargetsPrivateEnvTelemetryIndependence(t *testing.T) {
	run := func(n int, private bool) ([]quickRes, map[string][]string, string) {
		ts := quickTargets(6)
		var mu sync.Mutex
		envs := map[string][]string{}
		fuzz := func(_ string, tg target.Target, _ time.Duration, o fzrun.Options) fzrun.Outcome {
			mu.Lock()
			envs[tg.ID] = o.Env
			mu.Unlock()
			time.Sleep(time.Duration(7-int(tg.ID[len(tg.ID)-1]-'A')) * 8 * time.Millisecond)
			if tg.ID == "p.FB" {
				return fzrun.Outcome{Target: tg.ID, Class: "panic", Output: "boom"}
			}
			return fzrun.Outcome{Target: tg.ID, Note: "note " + tg.ID}
		}
		w, err := telemetry.Open(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		res := fuzzTargets(context.Background(), "", ts, n, 0, time.Now(), time.Second, 6, nolog, fuzz, "m", fzrun.Options{}, w, private)
		if err := w.Err(); err != nil {
			t.Fatal(err)
		}
		ev, _ := os.ReadFile(filepath.Join(w.Dir(), telemetry.EventsFile))
		return res, envs, string(ev)
	}
	r1, e1, _ := run(1, false)
	r4, e4, ev := run(4, true)
	for _, id := range []string{"p.FA", "p.FB", "p.FC", "p.FD", "p.FE", "p.FF"} {
		if len(e1[id]) != 0 {
			t.Errorf("--jobs 1 changed the environment of %s: %v", id, e1[id])
		}
		var tmp, cache string
		for _, kv := range e4[id] {
			if strings.HasPrefix(kv, "TMPDIR=") {
				tmp = kv
			}
			if strings.HasPrefix(kv, "GOCACHE=") {
				cache = kv
			}
		}
		if tmp == "" || cache == "" {
			t.Errorf("%s has no private TMPDIR/GOCACHE: %v", id, e4[id])
		}
		if strings.Count(ev, `"event":"start","id":"`+id+`"`) != 1 || strings.Count(ev, `"event":"end","id":"`+id+`"`) != 1 {
			t.Errorf("%s: want one start and one end in\n%s", id, ev)
		}
	}
	seen := map[string]bool{}
	for _, e := range e4 {
		seen[e[0]] = true
	}
	if len(seen) != 6 {
		t.Errorf("TMPDIR shared between targets: %v", seen)
	}
	if r4[1].found == nil || r1[1].found == nil {
		t.Fatalf("the failing target was not reported: %+v / %+v", r1[1], r4[1])
	}
	for i := range r1 {
		if r1[i].done != r4[i].done || !reflect.DeepEqual(r1[i].notRun, r4[i].notRun) || (r1[i].found == nil) != (r4[i].found == nil) {
			t.Errorf("target %d: result depends on --jobs: %+v vs %+v", i, r1[i], r4[i])
		}
	}
	for _, id := range []string{"p.FA", "p.FF"} {
		if !r4[map[string]int{"p.FA": 0, "p.FF": 5}[id]].done {
			t.Errorf("%s was not run after another target failed", id)
		}
	}
	// Private directories are removed.
	for _, e := range e4 {
		if _, err := os.Stat(strings.TrimPrefix(e[0], "TMPDIR=")); err == nil {
			t.Errorf("private directory %s left behind", e[0])
		}
	}
}
