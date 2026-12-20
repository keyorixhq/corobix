package oraclekit

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ReplayOpts configures Replay. Dir and Run are required.
type ReplayOpts struct {
	Dir string // directory of corpus files (non-recursive)
	// Run feeds one input to the target. Returning an error is normal (the
	// library rejected the input) and is not a finding; a panic is.
	Run func(name string, data []byte) error
	// Decode turns a file's content into the input; nil = raw bytes. Use
	// GoFuzzV1Bytes for testdata/fuzz/FuzzX files.
	Decode func(raw []byte) ([]byte, bool)

	// SlowMultiple: an input is slow when its time exceeds this multiple of
	// the median (default 20) and also SlowFloor (default 50ms).
	SlowMultiple float64
	SlowFloor    time.Duration
	// Settle is how long to wait for the goroutine count to drop back after an
	// input (default 300ms).
	Settle time.Duration
	// HeapWindow inputs per heap check (default 64); HeapGrowth is the largest
	// live-heap growth in bytes tolerated per window (default 32 MiB).
	HeapWindow int
	HeapGrowth uint64
	// Panics, if the library exposes a recovered-panic counter, returns it; an
	// increase during one input is a finding.
	Panics func() uint64
}

// Finding is one violation. File is the base name plus the SHA-256 of the file
// content; the content itself is never copied into a Finding.
type Finding struct {
	Kind   string // "goroutine", "slow", "heap", "panic", "recovered-panic"
	File   string
	Detail string
}

func (f Finding) String() string { return f.Kind + ": " + f.File + ": " + f.Detail }

// ReplayReport is the outcome of Replay.
type ReplayReport struct {
	Inputs   int
	Skipped  int // files that Decode refused
	Median   time.Duration
	Max      time.Duration
	Findings []Finding
}

// Replay feeds every file of a corpus directory (sorted by name) to the target
// once and applies four cheap oracles: after each input the goroutine count
// must return to the count before it (the baseline then moves, so one leak is
// reported once); an input slower than SlowMultiple times the median of all
// inputs (and above SlowFloor) is reported; after each HeapWindow inputs the
// live heap after a GC must not have grown by more than HeapGrowth; and a
// panic, or an increase of the library's recovered-panic counter, is reported
// with the input. Findings name the file and its SHA-256, never its bytes.
//
// It does NOT verify output correctness, it does not stop an input that never
// returns (run it under a test timeout), and the slow check is relative to this
// corpus on this machine: a corpus where every input is slow reports nothing,
// and a noisy host can report false slow inputs; re-run a hit before believing
// it. Heap growth is the live heap, so legitimate caches look like growth:
// raise HeapGrowth or warm the library first. Goroutines started by the
// runtime or by other tests in the same process are false-positive sources;
// run Replay in a quiet process.
func Replay(o ReplayOpts) (ReplayReport, error) {
	var rep ReplayReport
	if o.Dir == "" || o.Run == nil {
		return rep, fmt.Errorf("replay: Dir and Run are required")
	}
	if o.SlowMultiple <= 0 {
		o.SlowMultiple = 20
	}
	if o.SlowFloor <= 0 {
		o.SlowFloor = 50 * time.Millisecond
	}
	if o.Settle <= 0 {
		o.Settle = 300 * time.Millisecond
	}
	if o.HeapWindow <= 0 {
		o.HeapWindow = 64
	}
	if o.HeapGrowth == 0 {
		o.HeapGrowth = 32 << 20
	}
	ents, err := os.ReadDir(o.Dir)
	if err != nil {
		return rep, fmt.Errorf("replay: %w", err)
	}
	var names []string
	for _, e := range ents {
		if e.Type().IsRegular() {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)

	type timed struct {
		file string
		d    time.Duration
	}
	var times []timed
	baseG := runtime.NumGoroutine()
	heap := func() uint64 {
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return m.HeapAlloc
	}
	winBase := heap()
	winFirst, inWin := "", 0
	for _, name := range names {
		raw, err := os.ReadFile(filepath.Join(o.Dir, name))
		if err != nil {
			return rep, fmt.Errorf("replay: %w", err)
		}
		data := raw
		if o.Decode != nil {
			var ok bool
			if data, ok = o.Decode(raw); !ok {
				rep.Skipped++
				continue
			}
		}
		sum := sha256.Sum256(raw)
		id := name + "@" + hex.EncodeToString(sum[:8])
		add := func(kind, detail string) {
			rep.Findings = append(rep.Findings, Finding{kind, id, detail})
		}
		var p0 uint64
		if o.Panics != nil {
			p0 = o.Panics()
		}
		start := time.Now()
		panicked := runRecover(func() { _ = o.Run(name, data) })
		d := time.Since(start)
		rep.Inputs++
		times = append(times, timed{id, d})
		if panicked != "" {
			add("panic", panicked)
		}
		if o.Panics != nil {
			if p1 := o.Panics(); p1 > p0 {
				add("recovered-panic", fmt.Sprintf("library recovered %d panic(s)", p1-p0))
			}
		}
		deadline := time.Now().Add(o.Settle)
		for runtime.NumGoroutine() > baseG && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		if g := runtime.NumGoroutine(); g > baseG {
			add("goroutine", fmt.Sprintf("goroutines %d -> %d after the input returned", baseG, g))
			baseG = g
		}
		if inWin == 0 {
			winFirst = id
		}
		inWin++
		if inWin >= o.HeapWindow {
			h := heap()
			if h > winBase && h-winBase > o.HeapGrowth {
				add("heap", fmt.Sprintf("live heap grew %d bytes over the window starting at %s (%d inputs)", h-winBase, winFirst, inWin))
			}
			winBase, inWin = h, 0
		}
	}
	if inWin > 0 {
		if h := heap(); h > winBase && h-winBase > o.HeapGrowth {
			rep.Findings = append(rep.Findings, Finding{"heap", winFirst, fmt.Sprintf("live heap grew %d bytes over the last window (%d inputs)", h-winBase, inWin)})
		}
	}
	if len(times) > 0 {
		ds := make([]time.Duration, len(times))
		for i, t := range times {
			ds[i] = t.d
		}
		sort.Slice(ds, func(i, j int) bool { return ds[i] < ds[j] })
		rep.Median, rep.Max = ds[len(ds)/2], ds[len(ds)-1]
		limit := time.Duration(float64(rep.Median) * o.SlowMultiple)
		if limit < o.SlowFloor {
			limit = o.SlowFloor
		}
		for _, t := range times {
			if t.d > limit {
				rep.Findings = append(rep.Findings, Finding{"slow", t.file, fmt.Sprintf("%v against median %v (limit %v)", t.d.Round(time.Millisecond), rep.Median, limit.Round(time.Millisecond))})
			}
		}
	}
	return rep, nil
}

func runRecover(f func()) (msg string) {
	defer func() {
		if p := recover(); p != nil {
			msg = fmt.Sprintf("%T panic", p)
		}
	}()
	f()
	return ""
}

// Err returns an error summarising the findings (counts and kinds), or nil.
func (r ReplayReport) Err() error {
	if len(r.Findings) == 0 {
		return nil
	}
	return fmt.Errorf("replay: %d finding(s), first: %s", len(r.Findings), r.Findings[0])
}

// GoFuzzV1Bytes extracts the single []byte or string argument of a native Go
// fuzz corpus file ("go test fuzz v1"). It reports false for any other layout
// (several arguments, other types).
func GoFuzzV1Bytes(raw []byte) ([]byte, bool) {
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 2 || lines[0] != "go test fuzz v1" {
		return nil, false
	}
	l := strings.TrimSpace(lines[1])
	for _, pre := range []string{"[]byte(", "string("} {
		if strings.HasPrefix(l, pre) && strings.HasSuffix(l, ")") {
			s, err := strconv.Unquote(l[len(pre) : len(l)-1])
			if err != nil {
				return nil, false
			}
			return []byte(s), true
		}
	}
	return nil, false
}
