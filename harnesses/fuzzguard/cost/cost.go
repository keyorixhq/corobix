// Package cost holds opt-in resource-cost oracles for fuzz targets, next to
// fuzzguard (same module, no dependencies, so a harness that already replaces
// fuzzcorpus/fuzzguard can import fuzzcorpus/fuzzguard/cost without changing
// the version of the library under test).
//
// fuzzguard bounds one call: wall clock and TotalAlloc against a generous
// envelope. This package asks a different question: how does the cost GROW?
// Deterministic counters only (runtime.MemStats Mallocs and TotalAlloc deltas,
// never wall time), so a verdict does not depend on the machine's load.
//
//	CPU     AssertNotSuperlinear: run the target on an input scaled by k=1,2,4
//	        and fail when the cost more than MaxRatio-folds on a doubling.
//	NET     NetRecorder: a dialer / RoundTripper that never connects, records
//	        host:port, flags anything not on the allow list, and counts bytes.
//	DISK    AssertBoundedDisk: bytes and files a call leaves in a directory.
//
// Verdicts print the oracle name, the label and numbers (counts, ratios,
// exponent), never input bytes.
package cost

import (
	"fmt"
	"math"
	"runtime"
)

// Sample is the deterministic cost of one run at scale K.
type Sample struct {
	K       int
	Mallocs uint64
	Bytes   uint64
}

// Measure runs fn once and returns the Mallocs and TotalAlloc deltas. Both
// counters only grow, so garbage collection does not disturb them.
func Measure(fn func()) (mallocs, bytes uint64) {
	var m0, m1 runtime.MemStats
	runtime.ReadMemStats(&m0)
	fn()
	runtime.ReadMemStats(&m1)
	return m1.Mallocs - m0.Mallocs, m1.TotalAlloc - m0.TotalAlloc
}

// Sweep runs run(k) for every k (after one unmeasured warm-up at the first k,
// so one-time costs such as regexp caches and pool fills do not count).
func Sweep(run func(k int), ks ...int) []Sample {
	if len(ks) > 0 {
		run(ks[0])
	}
	out := make([]Sample, 0, len(ks))
	for _, k := range ks {
		m, b := Measure(func() { run(k) })
		out = append(out, Sample{K: k, Mallocs: m, Bytes: b})
	}
	return out
}

// Exponent is the least-squares slope of log(cost) against log(k): about 1 for
// linear work, 2 for quadratic. Zero when fewer than two usable points.
func Exponent(s []Sample, pick func(Sample) uint64) float64 {
	var n, sx, sy, sxx, sxy float64
	for _, p := range s {
		c := pick(p)
		if c == 0 || p.K <= 0 {
			continue
		}
		x, y := math.Log(float64(p.K)), math.Log(float64(c))
		n++
		sx += x
		sy += y
		sxx += x * x
		sxy += x * y
	}
	if n < 2 || n*sxx-sx*sx == 0 {
		return 0
	}
	return (n*sxy - sx*sy) / (n*sxx - sx*sx)
}

// Opts tunes AssertNotSuperlinear. Zero values mean the defaults.
type Opts struct {
	// Ks are the scales swept (default 1, 2, 4). Consecutive entries should
	// double so a ratio of 2 means linear and 4 means quadratic.
	Ks []int
	// MaxRatio is the largest allowed cost(2k)/cost(k) (default 3.0, between
	// linear 2 and quadratic 4).
	MaxRatio float64
	// FloorBytes and FloorMallocs: a doubling is only judged when the larger
	// of the two costs is at least this much, so tiny inputs cannot trip the
	// oracle on constant overhead (defaults 256 KiB and 2000 allocations).
	FloorBytes, FloorMallocs uint64
}

func (o Opts) withDefaults() Opts {
	if len(o.Ks) == 0 {
		o.Ks = []int{1, 2, 4}
	}
	if o.MaxRatio == 0 {
		o.MaxRatio = 3.0
	}
	if o.FloorBytes == 0 {
		o.FloorBytes = 256 << 10
	}
	if o.FloorMallocs == 0 {
		o.FloorMallocs = 2000
	}
	return o
}

// Verdict returns "" when the sweep looks linear or smaller, else a one-line
// description (oracle, label, scales, ratios, fitted exponent).
func Verdict(label string, s []Sample, o Opts) string {
	o = o.withDefaults()
	for i := 1; i < len(s); i++ {
		a, b := s[i-1], s[i]
		if b.K != 2*a.K {
			continue
		}
		if rb := ratio(a.Bytes, b.Bytes); b.Bytes >= o.FloorBytes && rb > o.MaxRatio {
			return fmt.Sprintf("SUPERLINEAR: %s: k=%d -> k=%d TotalAlloc x%.1f (%d -> %d B), exponent bytes %.2f mallocs %.2f",
				label, a.K, b.K, rb, a.Bytes, b.Bytes,
				Exponent(s, func(p Sample) uint64 { return p.Bytes }),
				Exponent(s, func(p Sample) uint64 { return p.Mallocs }))
		}
		if rm := ratio(a.Mallocs, b.Mallocs); b.Mallocs >= o.FloorMallocs && rm > o.MaxRatio {
			return fmt.Sprintf("SUPERLINEAR: %s: k=%d -> k=%d Mallocs x%.1f (%d -> %d), exponent bytes %.2f mallocs %.2f",
				label, a.K, b.K, rm, a.Mallocs, b.Mallocs,
				Exponent(s, func(p Sample) uint64 { return p.Bytes }),
				Exponent(s, func(p Sample) uint64 { return p.Mallocs }))
		}
	}
	return ""
}

func ratio(a, b uint64) float64 {
	if a == 0 {
		a = 1
	}
	return float64(b) / float64(a)
}

// AssertNotSuperlinear sweeps run over the scales and reports through fatalf
// (pass t.Fatalf) when the cost grows faster than MaxRatio per doubling.
// run(k) must run the target on the input scaled by k (for example the same
// document repeated k times) and must do nothing else.
func AssertNotSuperlinear(fatalf func(format string, args ...any), label string, o Opts, run func(k int)) {
	o = o.withDefaults()
	if v := Verdict(label, Sweep(run, o.Ks...), o); v != "" {
		fatalf("%s", v)
	}
}
