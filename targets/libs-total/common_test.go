// libs-total fuzz harness — "total fuzzing" of third-party libraries that hand
// untrusted bytes to our products: the whole exported API surface of one library per
// file group, not only the entry points keyorix/dashdiag call today. Detection layers:
//   - panics/crashes         (native)
//   - OOM / memory blow-up   (rig cgroup MemoryMax, and the resguard budget below)
//   - CPU-time / complexity  (per-input deadline, below)
//   - correctness            (oracles in each *_fuzz_test.go; each lists what it does NOT verify)
//
// Versions are pinned in go.mod to what keyorix ships. The resource guard is the
// standard-library-only module ../../resguard (budget = p99 x factor of the seeds).
package libstotal

import (
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/keyorixhq/fuzz-harness/resguard"
)

// perInputDeadline bounds a single input. Native go-fuzz has NO per-input timeout, so
// without this a CPU-DoS input merely drags throughput instead of being flagged.
const perInputDeadline = 2 * time.Second

// withinDeadline fails the input if fn does not return within perInputDeadline.
// A panic in fn still propagates and crashes the worker (native crasher detection);
// the helper only adds hang/CPU-DoS detection. On a genuine hang the goroutine leaks
// until the worker exits on the resulting t.Fatal, so nothing lingers.
func withinDeadline(t *testing.T, fn func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { defer close(done); fn() }()
	// Wait (stall.go, synced from shared/) gives a miss one more full budget when the
	// process itself was frozen (GC/swap/host contention), so only a call still running
	// after that is reported.
	if _, ok, frozen := Wait(done, perInputDeadline); !ok {
		t.Fatalf("input exceeded %s deadline (process frozen %s of it) — possible algorithmic-complexity DoS", perInputDeadline, frozen)
	}
}

// seedSet registers a seed with the fuzz target AND remembers it, so the same seeds
// calibrate the resource budget.
type seedSet struct {
	f   *testing.F
	all [][]byte
}

func (s *seedSet) add(b []byte) {
	s.f.Add(b)
	s.all = append(s.all, b)
}

// guard is one target's resource budget (calibrated from its seeds) and probe.
type guard struct {
	probe  *resguard.Probe
	budget resguard.Budget
}

// newGuard calibrates a budget by running run over every seed (after one uncounted
// warm-up pass, so one-off init such as reflect type caches is not baked into the
// floor) and returns the guard used on every fuzz input.
func newGuard(tb testing.TB, name string, seeds [][]byte, run func([]byte)) *guard {
	tb.Helper()
	for _, s := range seeds {
		run(s)
	}
	cal := resguard.New(tb, resguard.Options{SampleEvery: 1})
	costs := make([]resguard.Cost, 0, len(seeds))
	for _, s := range seeds {
		s := s
		costs = append(costs, cal.Measure(len(s), func() { run(s) }))
	}
	b := resguard.Calibrate(name, costs, 0)
	// Noise floor: a handful of tiny seeds calibrate a floor of a few hundred bytes, below
	// the jitter of the runtime itself (GC timing, error-path allocations, first use of a
	// cache). Only amplification above these floors is actionable.
	for meter, floor := range map[string]float64{"alloc_bytes": 64 << 10, "live_heap": 64 << 10, "mallocs": 1024} {
		if mb, ok := b.Meters[meter]; ok && mb.Floor < floor {
			mb.Floor = floor
			b.Meters[meter] = mb
		}
	}
	return &guard{probe: resguard.New(tb, resguard.Options{}), budget: b}
}

// measure runs fn as one measured input of n bytes.
func (g *guard) measure(n int, fn func()) resguard.Cost { return g.probe.Measure(n, fn) }

// check fails t when c is over budget (alloc / live heap / disk / net meters; wall and
// CPU are advisory because they are noisy on shared rigs).
func (g *guard) check(t *testing.T, c resguard.Cost) {
	t.Helper()
	g.budget.Check(t.Fatalf, c)
}

var allocSink atomic.Pointer[[]byte]

// sinkAlloc allocates n bytes and keeps them reachable; it stands in for the work of a
// planted defective parser in the guard self-tests.
func sinkAlloc(n int) {
	b := make([]byte, n)
	allocSink.Store(&b)
}

// canon renders a decoded value for equality that treats NaN as equal to itself and
// is independent of map iteration order (fmt sorts map keys).
func canon(v any) string { return fmt.Sprintf("%#v", v) }
