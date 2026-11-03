// Package dashdiaglibsfuzz's fuzzguard.go is a byte-for-byte copy of
// harnesses/libs/fuzzguard.go (branch libs-fuzzguard-shared-helper, PR #42 at
// the time this harness was written). It's duplicated here rather than
// imported because this harness is its own Go module (a separate go.mod, per
// this campaign's dashdiag-target convention) and libsfuzz isn't published
// as an importable module path outside this monorepo — the same
// mirror-not-import situation the original file's own doc comment describes
// for Keyorix's internal/fuzzutil. If PR #42 merges, replace this file with
// a real module dependency instead of carrying a second copy.
package dashdiaglibsfuzz

import (
	"runtime"
	"time"
)

// FuzzGuardTimeout is the per-input wall-clock budget for a guarded call.
var FuzzGuardTimeout = 3 * time.Second * time.Duration(fuzzGuardTimeoutScale)

// FuzzGuard runs fn with a wall-clock deadline. If fn exceeds FuzzGuardTimeout
// — a hang, or unbounded recursion/amplification that would otherwise balloon
// until something else kills the process — FuzzGuard reports it via fatalf
// (pass t.Fatalf) so the fuzzer saves the input as a reproducer. A panic in
// fn propagates and is recorded by the fuzzer natively; a genuine stack
// overflow inside fn is NOT recoverable and kills the worker process outright
// — go test -fuzz still records the triggering input in that case, since the
// coordinator notices the worker died.
func FuzzGuard(fatalf func(format string, args ...any), label string, fn func()) {
	done := make(chan struct{})
	go func() { fn(); close(done) }()
	select {
	case <-done:
	case <-time.After(FuzzGuardTimeout):
		fatalf("%s exceeded %s — possible amplification or hang", label, FuzzGuardTimeout)
	}
}

// FuzzAssertBoundedAllocation measures runtime.MemStats.TotalAlloc across fn
// and fails (via fatalf, pass t.Fatalf) if the allocation exceeds a generous
// envelope relative to inputSize: baselineBytes + bytesPerInputByte*inputSize.
// Not currently used by this harness's fuzz targets (dashdiag's config shape
// has no "declared length/count drives preallocation" field — YAML sequence
// length is driven directly by input bytes, not a separate count field), but
// kept alongside FuzzGuard for parity with the shared helper and in case a
// future target here needs it.
func FuzzAssertBoundedAllocation(fatalf func(format string, args ...any), label string, inputSize int, baselineBytes, bytesPerInputByte uint64, fn func()) {
	var m0, m1 runtime.MemStats
	runtime.ReadMemStats(&m0)
	fn()
	runtime.ReadMemStats(&m1)

	alloc := m1.TotalAlloc - m0.TotalAlloc
	limit := baselineBytes + bytesPerInputByte*uint64(inputSize)
	if alloc > limit {
		fatalf("BOUNDED-WORK: %s allocated %d bytes for a %d-byte input (limit %d) — amplification regression",
			label, alloc, inputSize, limit)
	}
}
