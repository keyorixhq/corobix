package resguard

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// sink keeps planted allocations reachable until the fn returns, so the compiler
// cannot drop them. It is overwritten on the next call, so it retains one buffer.
var sink atomic.Pointer[[]byte]

func alloc(n int) {
	b := make([]byte, n)
	if n > 0 {
		b[0] = 1
	}
	sink.Store(&b)
}

// recorder is a fatalf that remembers the first message.
type recorder struct{ msg string }

func (r *recorder) fatalf(format string, args ...any) {
	if r.msg == "" {
		r.msg = fmt.Sprintf(format, args...)
	}
}

// linearParser stands in for a well-behaved parser: 64 bytes of allocation per
// input byte. quadraticParser is the planted defect: len*len bytes.
func linearParser(in []byte)    { alloc(64 * len(in)) }
func quadraticParser(in []byte) { alloc(len(in) * len(in)) }

// calibrated builds a Budget from linear-parser costs over small seeds.
func calibrated(t *testing.T) Budget {
	t.Helper()
	p := New(t, Options{SampleEvery: 1})
	var costs []Cost
	for _, n := range []int{16, 64, 256, 512, 1024} {
		in := make([]byte, n)
		costs = append(costs, p.Measure(n, func() { linearParser(in) }))
	}
	return Calibrate("linear-parser", costs, 0)
}

func TestCalibrateAndCheck_LinearPasses(t *testing.T) {
	b := calibrated(t)
	if b.Meters["alloc_bytes"].AbsMax <= 0 {
		t.Fatalf("alloc_bytes not calibrated: %s", b.Summary())
	}
	p := New(t, Options{SampleEvery: 1})
	in := make([]byte, 4096)
	c := p.Measure(len(in), func() { linearParser(in) })
	var r recorder
	if b.Check(r.fatalf, c) {
		t.Fatalf("linear input at 4x the largest seed wrongly flagged: %s", r.msg)
	}
}

// Planted violation 1: a quadratic allocation must fail the guard.
func TestPlantedQuadraticAllocationFailsGuard(t *testing.T) {
	b := calibrated(t)
	p := New(t, Options{SampleEvery: 1})
	in := make([]byte, 4096)
	c := p.Measure(len(in), func() { quadraticParser(in) })
	var r recorder
	if !b.Check(r.fatalf, c) {
		t.Fatalf("quadratic allocation (%d bytes for %d input bytes) was NOT flagged", c.AllocBytes, len(in))
	}
	if !strings.Contains(r.msg, "alloc_bytes") {
		t.Fatalf("failure does not name alloc_bytes: %s", r.msg)
	}
}

// An off-cadence input is judged too once it allocates gross amounts.
func TestOffCadenceGrossAllocationIsReported(t *testing.T) {
	p := New(t, Options{SampleEvery: 1 << 20})
	p.Measure(1, func() {}) // index 0 is the cadence input
	c := p.Measure(1, func() { alloc(cheapAllocReport + 1<<20) })
	if !c.AllocSampled || c.AllocBytes < cheapAllocReport {
		t.Fatalf("gross off-cadence allocation not reported: sampled=%v bytes=%d", c.AllocSampled, c.AllocBytes)
	}
}

func TestUnsampledMeterIsSkippedNotZero(t *testing.T) {
	b := Budget{Target: "x", Factor: 4, Meters: map[string]MeterBudget{"alloc_bytes": {Floor: 1, PerByte: 0, AbsMax: 4}}}
	var r recorder
	if b.Check(r.fatalf, Cost{InputLen: 1, AllocBytes: 1 << 30}) { // AllocSampled false
		t.Fatalf("an unmeasured alloc meter must be skipped, got %s", r.msg)
	}
	if !b.Check(r.fatalf, Cost{InputLen: 1, AllocBytes: 1 << 30, AllocSampled: true}) {
		t.Fatalf("a measured alloc meter over budget must fail")
	}
}

func TestBudgetModes(t *testing.T) {
	b := Budget{Target: "x", Factor: 4, Meters: map[string]MeterBudget{"alloc_bytes": {Floor: 100, PerByte: 1, AbsMax: 4000}}}
	big := Cost{InputLen: 100000, AllocSampled: true, AllocBytes: 50000}
	var r recorder
	if b.Check(r.fatalf, big) {
		t.Fatalf("slope mode should allow %d bytes for a 100000 byte input: %s", big.AllocBytes, r.msg)
	}
	b.UseAbsolute("alloc_bytes", "unknown-meter-is-ignored")
	if !b.Check(r.fatalf, big) {
		t.Fatalf("absolute mode must judge by AbsMax alone")
	}
	b2 := Budget{Target: "x", Factor: 4, Meters: map[string]MeterBudget{"alloc_bytes": {Floor: 100, AbsMax: 400}}}
	b2.UseBoundedAbsolute("alloc_bytes", 1000)
	b2.UseBoundedAbsolute("alloc_bytes", -5) // no-op
	if got := b2.Meters["alloc_bytes"].AbsMax; got != 1400 {
		t.Fatalf("bounded absolute AbsMax = %v, want 1400", got)
	}
}

func TestMaxBytesPerInputByteCapsSlope(t *testing.T) {
	// A floor-dominated calibration (tiny seeds) must not allow ~Floor bytes per
	// input byte for a larger input.
	b := Budget{Target: "x", Factor: 4, Meters: map[string]MeterBudget{"alloc_bytes": {Floor: 400 << 10, PerByte: 400 << 10}}}
	var r recorder
	c := Cost{InputLen: 40 << 10, AllocSampled: true, AllocBytes: 600 << 20}
	if !b.Check(r.fatalf, c) {
		t.Fatalf("600 MB for a 40 KB input passed a floor-dominated budget")
	}
}

func TestBudgetJSONRoundTripAndFactorGuard(t *testing.T) {
	b := calibrated(t)
	path := filepath.Join(t.TempDir(), "resguard.json")
	if err := b.WriteJSON(path); err != nil {
		t.Fatal(err)
	}
	got, err := LoadBudget(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.Meters["alloc_bytes"] != b.Meters["alloc_bytes"] || got.Factor != b.Factor {
		t.Fatalf("round trip changed the budget: %+v vs %+v", got, b)
	}
	bad := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(bad, []byte(`{"target":"x","meters":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadBudget(bad); err == nil {
		t.Fatalf("a budget without a positive factor must be rejected (it would disarm every slope meter)")
	}
}

func TestKeepOnly(t *testing.T) {
	b := Budget{Meters: map[string]MeterBudget{"alloc_bytes": {Floor: 1}, "live_heap": {Floor: 1}}}
	b.KeepOnly("live_heap", "nope")
	if _, ok := b.Meters["alloc_bytes"]; ok || len(b.Meters) != 1 {
		t.Fatalf("KeepOnly left %v", b.Meters)
	}
}

// raiseFDLimit lifts the soft fd limit so the fd-leak test cannot hit EMFILE; it
// skips the test when the limit cannot be raised.
func raiseFDLimit(t *testing.T, want uint64) {
	t.Helper()
	var rl syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &rl); err != nil {
		t.Skipf("getrlimit: %v", err)
	}
	if uint64(rl.Cur) >= want {
		return
	}
	old := rl
	rl.Cur = want
	if uint64(rl.Max) < want {
		t.Skipf("hard fd limit %d below %d", rl.Max, want)
	}
	if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &rl); err != nil {
		t.Skipf("setrlimit: %v", err)
	}
	t.Cleanup(func() { _ = syscall.Setrlimit(syscall.RLIMIT_NOFILE, &old) })
}

func requireProcMeters(t *testing.T) {
	t.Helper()
	if !readProcStats().ok {
		t.Skip("no process meters on this platform")
	}
}

func TestMeasureSeesLeakedFDs(t *testing.T) {
	requireProcMeters(t)
	raiseFDLimit(t, 1024)
	var held []*os.File
	t.Cleanup(func() {
		for _, f := range held {
			_ = f.Close()
		}
	})
	p := New(t, Options{SampleEvery: 1})
	c := p.Measure(1, func() {
		for range 10 {
			f, err := os.Open(os.DevNull)
			if err != nil {
				t.Error(err)
				return
			}
			held = append(held, f)
		}
	})
	if c.OpenFDs < 10 {
		t.Fatalf("10 leaked fds measured as %d", c.OpenFDs)
	}
}

// Planted violation 2: an input that leaks fds on every call fails Drift.
func TestPlantedFDLeakFailsDrift(t *testing.T) {
	requireProcMeters(t)
	raiseFDLimit(t, 4096)
	var held []*os.File
	t.Cleanup(func() {
		for _, f := range held {
			_ = f.Close()
		}
	})
	p := New(t, Options{SampleEvery: 1})
	var verdict string
	for i := 0; i < 20 && verdict == ""; i++ {
		c := p.Measure(1, func() {
			for range driftFDSlack + 6 {
				f, err := os.Open(os.DevNull)
				if err != nil {
					t.Error(err)
					return
				}
				held = append(held, f)
			}
		})
		verdict = p.CheckDrift(c)
	}
	if !strings.Contains(verdict, "DRIFT fds") {
		t.Fatalf("leaking %d fds per input never failed drift (verdict %q)", driftFDSlack+6, verdict)
	}
}

func TestBenignFDChurnPassesDrift(t *testing.T) {
	requireProcMeters(t)
	p := New(t, Options{SampleEvery: 1})
	for i := range 30 {
		c := p.Measure(1, func() {
			f, err := os.Open(os.DevNull)
			if err != nil {
				t.Error(err)
				return
			}
			_ = f.Close()
		})
		if v := p.CheckDrift(c); v != "" {
			t.Fatalf("input %d: open+close flagged as a leak: %s", i, v)
		}
	}
}

var heldHeap [][]byte

// Planted violation 3: a heap that grows across inputs fails Drift.
func TestPlantedGrowingHeapFailsDrift(t *testing.T) {
	heldHeap = nil
	t.Cleanup(func() { heldHeap = nil })
	p := New(t, Options{SampleEvery: 1})
	var verdict string
	for i := 0; i < 24 && verdict == ""; i++ {
		c := p.Measure(1, func() {
			b := make([]byte, 12<<20)
			for j := 0; j < len(b); j += 4096 {
				b[j] = 1
			}
			heldHeap = append(heldHeap, b)
		})
		verdict = p.CheckDrift(c)
	}
	if !strings.Contains(verdict, "DRIFT live-heap") {
		t.Fatalf("a heap growing 12 MiB per input never failed drift (verdict %q)", verdict)
	}
}

func TestSteadyHeapPassesDrift(t *testing.T) {
	p := New(t, Options{SampleEvery: 1})
	for i := range 20 {
		c := p.Measure(1, func() { alloc(1 << 20) })
		if v := p.CheckDrift(c); v != "" {
			t.Fatalf("input %d: transient allocation flagged as drift: %s", i, v)
		}
	}
}

func TestLiveHeapIsPerInputDelta(t *testing.T) {
	heldHeap = nil
	t.Cleanup(func() { heldHeap = nil })
	// Accumulated heap from earlier iterations must not be charged to a tiny input.
	heldHeap = append(heldHeap, make([]byte, 64<<20))
	p := New(t, Options{SampleEvery: 1})
	small := p.Measure(2, func() {})
	if small.LiveHeap > 4<<20 {
		t.Fatalf("a no-op input was charged %d bytes of accumulated heap", small.LiveHeap)
	}
	if small.LiveHeapAbs < 64<<20 {
		t.Fatalf("LiveHeapAbs %d lost the accumulated heap", small.LiveHeapAbs)
	}
	var keep []byte
	big := p.Measure(2, func() { keep = make([]byte, 32<<20); keep[0] = 1 })
	runtime.KeepAlive(keep)
	if big.LiveHeap < 16<<20 {
		t.Fatalf("an input retaining 32 MiB measured %d", big.LiveHeap)
	}
}

func TestDiskMeter(t *testing.T) {
	dir := t.TempDir()
	p := New(t, Options{TempDir: dir, SampleEvery: 1})
	c := p.Measure(1, func() {
		if err := os.WriteFile(filepath.Join(dir, "a"), make([]byte, 5000), 0o600); err != nil {
			t.Error(err)
		}
		if err := os.Mkdir(filepath.Join(dir, "d"), 0o700); err != nil {
			t.Error(err)
		}
	})
	if c.DiskFiles != 1 || c.DiskDirs != 1 || c.DiskBytes != 5000 {
		t.Fatalf("disk growth = files %d dirs %d bytes %d, want 1/1/5000", c.DiskFiles, c.DiskDirs, c.DiskBytes)
	}
	b := Budget{Target: "x", Factor: 4, Meters: map[string]MeterBudget{"disk_bytes": {Floor: 100, PerByte: 0}}}
	var r recorder
	if !b.Check(r.fatalf, c) {
		t.Fatalf("5000 bytes written against a 400 byte disk budget passed")
	}
}

func TestSleepClockSumsWithoutBlocking(t *testing.T) {
	clk := NewSleepClock()
	p := New(t, Options{Clock: clk})
	start := time.Now()
	c := p.Measure(1, func() {
		clk.Sleep(time.Hour)
		clk.Sleep(-time.Hour) // a negative request is a defect signal, recorded by magnitude
	})
	if time.Since(start) > 5*time.Second {
		t.Fatalf("SleepClock blocked")
	}
	if c.Sleep != 2*time.Hour || clk.Count() != 2 {
		t.Fatalf("sleep = %v count %d, want 2h and 2", c.Sleep, clk.Count())
	}
	if next := p.Measure(1, func() {}); next.Sleep != 0 {
		t.Fatalf("seam not reset between inputs: %v", next.Sleep)
	}
}

func TestLogMeter(t *testing.T) {
	lm := NewLogMeter()
	p := New(t, Options{Log: lm})
	c := p.Measure(1, func() { fmt.Fprint(lm.Writer(), strings.Repeat("x", 1000)) })
	if c.LogBytes != 1000 || lm.Lines() != 1 {
		t.Fatalf("log bytes %d lines %d", c.LogBytes, lm.Lines())
	}
}

func TestNetMeterAirGap(t *testing.T) {
	nm := NewNetMeter()
	p := New(t, Options{Net: nm})
	var err error
	c := p.Measure(1, func() { _, err = nm.DialContext(context.Background(), "tcp", "203.0.113.7:443") })
	if _, ok := err.(*ErrAirGap); !ok {
		t.Fatalf("non-loopback dial returned %v, want ErrAirGap", err)
	}
	var r recorder
	if !(Budget{Target: "x", Factor: 4}).Check(r.fatalf, c) || !strings.Contains(r.msg, "non_loopback_dials") {
		t.Fatalf("air-gap violation did not fail the guard: %q", r.msg)
	}

	ln, lerr := net.Listen("tcp", "127.0.0.1:0")
	if lerr != nil {
		t.Skipf("no loopback listener: %v", lerr)
	}
	defer ln.Close()
	go func() {
		conn, e := ln.Accept()
		if e == nil {
			_, _ = conn.Write([]byte("hello"))
			_ = conn.Close()
		}
	}()
	c = p.Measure(1, func() {
		conn, e := nm.DialContext(context.Background(), "tcp", ln.Addr().String())
		if e != nil {
			t.Error(e)
			return
		}
		buf := make([]byte, 5)
		_, _ = conn.Read(buf)
		_ = conn.Close()
	})
	if c.Dials != 1 || c.NonLoopbackDials != 0 || c.NetBytesIn != 5 {
		t.Fatalf("loopback dial metered as dials=%d nonloop=%d in=%d", c.Dials, c.NonLoopbackDials, c.NetBytesIn)
	}
}

func TestIsLoopbackAddr(t *testing.T) {
	for addr, want := range map[string]bool{
		"127.0.0.1:80": true, "[::1]:80": true, "localhost:80": true, "localhost": true,
		"10.0.0.1:80": false, "example.com:80": false,
	} {
		if got := isLoopbackAddr(addr); got != want {
			t.Errorf("isLoopbackAddr(%q) = %v, want %v", addr, got, want)
		}
	}
}

// RESGUARD-PAR-1: measured inputs run concurrently must not be charged for each
// other's allocations, and a planted blow-up still fires.
func TestConcurrentMeasuredInputsStayGreen(t *testing.T) {
	const workers, per = 8, 1 << 20
	p := New(t, Options{SampleEvery: 1})
	b := Budget{Target: "par", Factor: 4, Meters: map[string]MeterBudget{
		"alloc_bytes": {Floor: per, PerByte: 0, AbsMax: 4 * per, Mode: ModeAbsolute},
	}}
	costs := make([]Cost, workers)
	var wg sync.WaitGroup
	for i := range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			costs[i] = p.Measure(1, func() { alloc(per) })
		}()
	}
	wg.Wait()
	for i, c := range costs {
		var r recorder
		if c.WindowShared || !c.AllocSampled {
			t.Fatalf("worker %d: window shared=%v sampled=%v", i, c.WindowShared, c.AllocSampled)
		}
		if c.AllocBytes > 3*per {
			t.Fatalf("worker %d charged %d bytes for a %d byte input (other windows leaked in)", i, c.AllocBytes, per)
		}
		if b.Check(r.fatalf, c) {
			t.Fatalf("worker %d false positive: %s", i, r.msg)
		}
	}
}

func TestConcurrentPlantedBlowUpStillFires(t *testing.T) {
	const per = 1 << 20
	p := New(t, Options{SampleEvery: 1})
	b := Budget{Target: "par", Factor: 4, Meters: map[string]MeterBudget{
		"alloc_bytes": {Floor: per, AbsMax: 4 * per, Mode: ModeAbsolute},
	}}
	costs := make([]Cost, 8)
	var wg sync.WaitGroup
	for i := range costs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			n := per
			if i == 3 {
				n = 64 << 20
			}
			costs[i] = p.Measure(1, func() { alloc(n) })
		}()
	}
	wg.Wait()
	for i, c := range costs {
		var r recorder
		fired := b.Check(r.fatalf, c)
		if (i == 3) != fired {
			t.Fatalf("worker %d fired=%v (alloc %d): only the planted blow-up may fire", i, fired, c.AllocBytes)
		}
	}
}

func TestStuckWindowDoesNotWedgeLaterInputs(t *testing.T) {
	old := measureLockWait
	measureLockWait = 50 * time.Millisecond
	t.Cleanup(func() { measureLockWait = old })

	p := New(t, Options{SampleEvery: 1})
	measureMu.Lock() // a window held by a hung fn
	c := p.Measure(1, func() {})
	if !c.WindowShared || c.Sampled || c.AllocSampled {
		measureMu.Unlock()
		t.Fatalf("stuck window: shared=%v sampled=%v allocSampled=%v", c.WindowShared, c.Sampled, c.AllocSampled)
	}
	start := time.Now()
	c = p.Measure(1, func() {})
	if !c.WindowShared || time.Since(start) > 40*time.Millisecond {
		measureMu.Unlock()
		t.Fatalf("a later input waited again on a window already known stuck")
	}
	measureMu.Unlock()
	if c = p.Measure(1, func() {}); c.WindowShared || !c.AllocSampled {
		t.Fatalf("serialisation did not resume after the window was released")
	}
}

func TestPlatformNameSet(t *testing.T) {
	if Platform() == "" {
		t.Fatal("empty platform")
	}
}
