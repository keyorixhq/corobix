// Package rss accounts for resources the Go runtime cannot see.
//
// runtime.MemStats covers the Go heap only. Memory that C allocates (C.malloc,
// C.CString never freed, a library's own caches) shows up in the process RSS
// and nowhere else, as do native threads pinned by blocked cgo calls and file
// descriptors a C library leaks. The oracles here sample the process, not the
// runtime, and compare growth against thresholds.
package rss

import (
	"runtime"
	"sync"
	"time"
)

// Sample is one reading of the process.
type Sample struct {
	RSS     int64 // resident bytes, from the OS
	Threads int
	FDs     int
	GoInuse int64 // heap + stack in use, from the Go runtime
}

// Take reads the process after a GC, so Go-heap noise is small.
func Take() Sample {
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	r, t, f := osSample()
	return Sample{RSS: r, Threads: t, FDs: f, GoInuse: int64(m.Sys - m.HeapReleased)}
}

// LeakOpts configures Leak. Zero values take the defaults in brackets.
type LeakOpts struct {
	Warmup      int     // iterations before measuring [2000]
	Iters       int     // measured iterations [100000]
	Samples     int     // readings taken during the run [10]
	MaxRSSSlope float64 // bytes per iteration of RSS growth not explained by the Go heap [16]
	MaxFDSlope  float64 // file descriptors per iteration [0.0005]
	MaxThreads  int     // growth in thread count [4]
}

func (o *LeakOpts) defaults() {
	if o.Warmup == 0 {
		o.Warmup = 2000
	}
	if o.Iters == 0 {
		o.Iters = 100000
	}
	if o.Samples == 0 {
		o.Samples = 10
	}
	if o.MaxRSSSlope == 0 {
		o.MaxRSSSlope = 16
	}
	if o.MaxFDSlope == 0 {
		o.MaxFDSlope = 0.0005
	}
	if o.MaxThreads == 0 {
		o.MaxThreads = 4
	}
}

// Words reported by Leak.
const (
	RSSGrowth    = "rss-growth"
	FDGrowth     = "fd-growth"
	ThreadGrowth = "thread-growth"
)

// LeakReport is the result of Leak. Only numbers and words, never input.
type LeakReport struct {
	CSideBytesPerIter float64 // RSS slope minus Go in-use slope over the whole run
	LateBytesPerIter  float64 // the same over the second half: a real leak is still growing there, allocator warm-up is not
	FDPerIter         float64
	ThreadDelta       int
	Words             []string
}

// Leaked reports whether any threshold was exceeded.
func (r LeakReport) Leaked() bool { return len(r.Words) > 0 }

// Leak calls fn Warmup+Iters times and fits the growth of RSS (less Go heap),
// file descriptors and threads over the measured iterations. RSS growth is
// reported only when the slope over the whole run and over its second half both
// exceed the threshold: allocators grow while they warm up and then stop, a
// leak keeps going.
func Leak(fn func(), o LeakOpts) LeakReport {
	o.defaults()
	for i := 0; i < o.Warmup; i++ {
		fn()
	}
	chunk := o.Iters / o.Samples
	xs := make([]float64, 0, o.Samples+1)
	rs, gs, fs := []float64{}, []float64{}, []float64{}
	first := Take()
	add := func(i int, s Sample) {
		xs = append(xs, float64(i))
		rs = append(rs, float64(s.RSS))
		gs = append(gs, float64(s.GoInuse))
		fs = append(fs, float64(s.FDs))
	}
	add(0, first)
	var last Sample
	for k := 1; k <= o.Samples; k++ {
		for i := 0; i < chunk; i++ {
			fn()
		}
		last = Take()
		add(k*chunk, last)
	}
	h := len(xs) / 2
	rep := LeakReport{
		CSideBytesPerIter: slope(xs, rs) - slope(xs, gs),
		LateBytesPerIter:  slope(xs[h:], rs[h:]) - slope(xs[h:], gs[h:]),
		FDPerIter:         slope(xs, fs),
		ThreadDelta:       last.Threads - first.Threads,
	}
	if rep.CSideBytesPerIter > o.MaxRSSSlope && rep.LateBytesPerIter > o.MaxRSSSlope {
		rep.Words = append(rep.Words, RSSGrowth)
	}
	if rep.FDPerIter > o.MaxFDSlope {
		rep.Words = append(rep.Words, FDGrowth)
	}
	if rep.ThreadDelta > o.MaxThreads {
		rep.Words = append(rep.Words, ThreadGrowth)
	}
	return rep
}

// slope is the least-squares slope of y over x.
func slope(x, y []float64) float64 {
	n := float64(len(x))
	var sx, sy, sxy, sxx float64
	for i := range x {
		sx += x[i]
		sy += y[i]
		sxy += x[i] * y[i]
		sxx += x[i] * x[i]
	}
	d := n*sxx - sx*sx
	if d == 0 {
		return 0
	}
	return (n*sxy - sx*sy) / d
}

// ThreadReport is the result of Flood.
type ThreadReport struct {
	Baseline int
	Peak     int
	Exceeded bool
}

// Flood starts n goroutines that each call fn (a blocking cgo call) at the
// same time and watches the native thread count. Each blocked cgo call holds
// an OS thread, so a flood of slow calls can reach the thread limit and kill
// the process. Exceeded is true when the peak is more than cap above baseline.
func Flood(n int, fn func(), cap int) ThreadReport {
	rep := ThreadReport{Baseline: Take().Threads}
	var wg sync.WaitGroup
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			case <-time.After(20 * time.Millisecond):
				if _, t, _ := osSample(); t > rep.Peak {
					rep.Peak = t
				}
			}
		}
	}()
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); fn() }()
	}
	wg.Wait()
	close(stop)
	<-done
	rep.Exceeded = rep.Peak-rep.Baseline > cap
	return rep
}
