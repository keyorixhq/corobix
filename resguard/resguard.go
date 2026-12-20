// Package resguard is a standard-library-only resource-measurement layer for
// fuzz targets. It wraps one fuzz input and returns a Cost vector: allocation
// (bytes and objects), live heap retained by the input, wall time, process CPU,
// goroutine, thread and fd deltas, disk growth under a watched directory, and
// the application seams network (NetMeter), virtual sleep (SleepClock) and log
// volume (LogMeter).
//
// A Budget is calibrated from a seed corpus (p99 x factor, see budget.go) and
// judges every later input: slope (Floor + PerByte*N) for parsers, an absolute
// ceiling (AbsMax) for decompression-shaped targets. Drift watches the absolute
// live heap, goroutines and fds across many inputs for a slow leak.
//
// It is extracted by reading from keyorix internal/fuzzutil/resguard so that
// library clones (which cannot import an internal package) can use the same
// oracles. Not in the core: the gorm query meter, the KDF meter, the secret
// sentinel and anything that imports keyorix packages. See INVARIANTS.md.
//
// # Cheap vs expensive meters
//
// Cheap meters run on EVERY input: wall clock, process CPU, goroutines, OS
// threads, open fds, disk walk, seams. Expensive meters run on a SAMPLE: the
// exact allocation delta (runtime.ReadMemStats, a stop-the-world, around fn)
// and the live heap after a forced GC. An input is sampled when its index is a
// multiple of Options.SampleEvery, or when the cheap wall clock showed it slow
// (over SlowWall). A slow-promoted input gets only the live-heap sample, so its
// AllocBytes/Mallocs stay a structural zero and Cost.AllocSampled is false.
// Off-cadence inputs that allocate at least cheapAllocReport bytes are still
// reported from the runtime's cumulative allocation counter (no stop-the-world).
//
// # Live heap is a per-input DELTA
//
// Cost.LiveHeap is the post-GC heap after fn minus the post-GC heap taken
// immediately before fn, clamped at 0: what THIS input retained, not what the
// worker accumulated across iterations. Cost.LiveHeapAbs is the absolute value,
// for Drift only; a per-input budget must never read it.
//
// # Concurrency (RESGUARD-PAR-1)
//
// Allocation and live-heap meters are whole-process deltas, so a measured
// window that overlaps another input's work is charged for that work. Every
// Probe.Measure in a process therefore holds one lock for its whole window.
// The wait is bounded: after measureLockWait the input runs unserialised with
// Cost.WindowShared set and its alloc and live-heap meters left unmeasured
// (never a measured zero), so a window held by a hung fn cannot wedge a target.
// Goroutines outside any Measure still allocate into the open window; run
// measured inputs from one goroutine at a time per fuzz body if that matters.
package resguard

import (
	"fmt"
	"os"
	"runtime"
	"runtime/metrics"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// procStats is one sample of the cheap per-process meters (see platform_*.go).
type procStats struct {
	ok         bool
	cpu        time.Duration
	threads    int
	openFDs    int
	writeBytes uint64
}

// Cost is the measured cost of a single fuzz input. Fields measured only on a
// sampled input are zero on an unsampled input; Sampled and AllocSampled say
// which were measured, so a budget never compares an unmeasured zero against a
// ceiling.
type Cost struct {
	InputLen int
	// Sampled: LiveHeap was measured (an on-cadence or slow-promoted input).
	Sampled bool
	// AllocSampled: AllocBytes/Mallocs were measured around fn.
	AllocSampled bool
	// WindowShared: this input ran while another measured window stayed open past
	// measureLockWait, so it was not serialised; Sampled and AllocSampled are
	// false and its alloc and live-heap meters are unmeasured.
	WindowShared bool

	// Cheap meters (every input). CPU/Threads/OpenFDs are process-wide deltas
	// and advisory under concurrent use.
	Wall       time.Duration
	CPU        time.Duration
	Goroutines int
	Threads    int
	OpenFDs    int

	AllocBytes uint64
	Mallocs    uint64
	// LiveHeap is the per-input live-heap delta; 0 on a slow-promoted input
	// (no pre-fn baseline).
	LiveHeap uint64
	// LiveHeapAbs is the absolute post-GC live heap at the end of the input, for
	// Drift only.
	LiveHeapAbs uint64

	// WriteBytes is the /proc/self/io write_bytes delta (Linux only, ~0 on a
	// tmpfs TMPDIR); the disk fields below are the reliable disk meter there.
	WriteBytes uint64

	// Disk: growth of the watched tree across the input (every input).
	DiskFiles    int
	DiskDirs     int
	DiskSymlinks int
	DiskBytes    int64
	DiskBlocks   int64

	// Application meters (every input, but only count what the seams saw).
	Dials            int
	NonLoopbackDials int
	NetBytesIn       int64
	NetBytesOut      int64
	Sleep            time.Duration
	LogBytes         int64
}

// Options configures a Probe. The zero value is usable.
type Options struct {
	// TempDir is the directory whose growth the disk meter watches ("" disables).
	TempDir string
	// SampleEvery N means the expensive meters fire on inputs 0, N, 2N, ...
	// 0 selects defaultSampleEvery.
	SampleEvery int
	// SlowWall forces an expensive sample on any input slower than this.
	// 0 selects defaultSlowWall.
	SlowWall time.Duration
	// Net, Clock and Log are the application-meter seams; nil skips that meter.
	Net   *NetMeter
	Clock *SleepClock
	Log   *LogMeter
}

const (
	defaultSampleEvery = 64
	defaultSlowWall    = 100 * time.Millisecond
)

// cheapAllocReport is the smallest off-cadence allocation delta reported from the
// cheap counter (128 MiB). The counter is process-wide and flushed per span, so
// it is trusted only for gross amplification.
const cheapAllocReport = 128 << 20

var cheapSample = metrics.Sample{Name: "/gc/heap/allocs:bytes"}

// cheapAllocs returns the process-wide cumulative heap allocation in bytes from
// runtime/metrics: no stop-the-world, no GC.
func cheapAllocs() (bytes uint64, ok bool) {
	smp := []metrics.Sample{cheapSample}
	metrics.Read(smp)
	if smp[0].Value.Kind() != metrics.KindUint64 {
		return 0, false
	}
	return smp[0].Value.Uint64(), true
}

// readAlloc returns cumulative allocated bytes and objects (ReadMemStats).
func readAlloc() (bytes, objects uint64) {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return m.TotalAlloc, m.Mallocs
}

// Probe is created once per testing.F (before f.Fuzz) and measures each input.
// Measure may be called concurrently, on one Probe or across Probes: windows are
// serialised process-wide (see the package doc).
type Probe struct {
	opts  Options
	n     atomic.Int64
	drift *Drift
}

// New builds a Probe. It warms the runtime/metrics and MemStats read paths so the
// first measured input is not charged for them.
func New(tb testing.TB, opts Options) *Probe {
	tb.Helper()
	if opts.SampleEvery <= 0 {
		opts.SampleEvery = defaultSampleEvery
	}
	if opts.SlowWall <= 0 {
		opts.SlowWall = defaultSlowWall
	}
	cheapAllocs()
	readAlloc()
	readProcStats()
	return &Probe{opts: opts, drift: newDrift()}
}

var (
	measureMu    sync.Mutex
	measureStuck atomic.Bool
	// measureLockWait bounds the wait for another window. A var so tests can
	// shorten it.
	measureLockWait = 4 * time.Second
)

// lockMeasure takes measureMu and reports true, or reports false when another
// window held it for longer than measureLockWait (or is already known stuck).
// The wait polls TryLock with time.Sleep, which allocates nothing, so a waiter
// does not charge its own bookkeeping to the window it is waiting on.
func lockMeasure() bool {
	if measureMu.TryLock() {
		measureStuck.Store(false)
		return true
	}
	if measureStuck.Load() {
		return false
	}
	deadline := time.Now().Add(measureLockWait)
	for time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
		if measureMu.TryLock() {
			measureStuck.Store(false)
			return true
		}
	}
	if measureMu.TryLock() { // the holder may have just returned
		measureStuck.Store(false)
		return true
	}
	if measureStuck.CompareAndSwap(false, true) {
		fmt.Fprintf(os.Stderr, "resguard: another measured window is still open for over %s; measuring the following inputs unserialised, with alloc_bytes/mallocs/live_heap NOT measured, until it returns\n", measureLockWait)
	}
	return false
}

// Measure runs fn once and returns its Cost. inputLen is the size in bytes of
// the attacker-controlled input the ratios are measured against, NOT the size of
// any decoded or expanded form (which is what an amplification inflates).
//
// fn must drive exactly one input through the code under test and must not call
// Measure itself (it would wait out measureLockWait and run unserialised).
func (p *Probe) Measure(inputLen int, fn func()) Cost {
	serialised := lockMeasure()
	if serialised {
		defer measureMu.Unlock()
	}
	n := p.n.Add(1) - 1
	// Only a cadence input gets a pre-fn GC baseline, so only it reports a
	// live-heap delta; a slow-promoted input reports LiveHeapAbs but a 0 delta.
	// An unserialised input is never sampled.
	cadence := serialised && n%int64(p.opts.SampleEvery) == 0
	expensive := cadence

	p.resetSeams()

	var baseHeap uint64
	if cadence {
		baseHeap = liveHeapGC()
	}

	before := readProcStats()
	g0 := runtime.NumGoroutine()
	var diskBefore diskSnap
	watch := p.opts.TempDir != ""
	if watch {
		diskBefore = walkDisk(p.opts.TempDir)
	}

	c := Cost{InputLen: inputLen, WindowShared: !serialised}
	if expensive {
		b0, o0 := readAlloc()
		start := time.Now()
		fn()
		c.Wall = time.Since(start)
		b1, o1 := readAlloc()
		c.AllocBytes, c.Mallocs, c.AllocSampled = b1-b0, o1-o0, true
	} else {
		a0, cheapOK := cheapAllocs()
		start := time.Now()
		fn()
		c.Wall = time.Since(start)
		// Gross amplification on an off-cadence input would otherwise go
		// unmeasured. Bytes only: the object counter is too coarse to judge a
		// malloc budget calibrated on exact deltas.
		if a1, ok := cheapAllocs(); serialised && cheapOK && ok && a1-a0 >= cheapAllocReport {
			c.AllocBytes, c.AllocSampled = a1-a0, true
		}
		if serialised && c.Wall > p.opts.SlowWall {
			expensive = true
		}
	}

	after := readProcStats()
	c.Goroutines = runtime.NumGoroutine() - g0
	if before.ok && after.ok {
		c.CPU = after.cpu - before.cpu
		c.Threads = after.threads - before.threads
		c.OpenFDs = after.openFDs - before.openFDs
		c.WriteBytes = after.writeBytes - before.writeBytes
	}
	if watch {
		d := walkDisk(p.opts.TempDir).sub(diskBefore)
		c.DiskFiles, c.DiskDirs, c.DiskSymlinks = d.files, d.dirs, d.symlinks
		c.DiskBytes, c.DiskBlocks = d.bytes, d.blocks
	}

	c.Sampled = expensive
	if expensive {
		afterHeap := liveHeapGC()
		c.LiveHeapAbs = afterHeap
		if cadence {
			c.LiveHeap = heapDelta(afterHeap, baseHeap)
		}
	}

	p.readSeams(&c)
	return c
}

func (p *Probe) resetSeams() {
	if p.opts.Net != nil {
		p.opts.Net.reset()
	}
	if p.opts.Clock != nil {
		p.opts.Clock.reset()
	}
	if p.opts.Log != nil {
		p.opts.Log.reset()
	}
}

func (p *Probe) readSeams(c *Cost) {
	if p.opts.Net != nil {
		c.Dials, c.NonLoopbackDials, c.NetBytesIn, c.NetBytesOut = p.opts.Net.read()
	}
	if p.opts.Clock != nil {
		c.Sleep = p.opts.Clock.Total()
	}
	if p.opts.Log != nil {
		c.LogBytes = p.opts.Log.Bytes()
	}
}

// liveHeapGC forces a GC and returns the live (reachable) heap.
func liveHeapGC() uint64 {
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return m.HeapAlloc
}

// heapDelta is after-before clamped at 0: a single input can only ADD live heap.
func heapDelta(after, before uint64) uint64 {
	if after <= before {
		return 0
	}
	return after - before
}

// WatchDir points the disk meter at dir for subsequent Measure calls (use it
// when the harness creates a fresh t.TempDir() per input).
func (p *Probe) WatchDir(dir string) { p.opts.TempDir = dir }

// Platform reports the meter backend ("linux", "darwin" or "unsupported").
func Platform() string { return platformName }

func nonNeg(v int) int {
	if v < 0 {
		return 0
	}
	return v
}

func nonNeg64(v int64) int64 {
	if v < 0 {
		return 0
	}
	return v
}
