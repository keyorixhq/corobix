// Package fuzzguard is the importable home of the shared fuzz-target helpers
// from harnesses/libs/fuzzguard.go (PR #42): a wall-clock hang/amplification
// guard and a bounded-allocation assertion. The function bodies are that
// file's, unchanged; see it for the full provenance (Keyorix internal/fuzzutil,
// FuzzDigitorusPKCS7BoundedWork, built after the digitorus/pkcs7 memory-amplification advisory).
//
// Why a separate module: harnesses/libs and harnesses/dashdiag-libs are their
// own Go modules and each carries a hand-copied fuzzguard.go (the two copies
// have already drifted in their comments). This module has no dependencies,
// so a harness module can depend on it via
//
//	require fuzzcorpus/fuzzguard v0.0.0
//	replace fuzzcorpus/fuzzguard => ../../fuzzguard
//
// without the replace pulling any third-party requirement into MVS — the
// version of the library under test stays exactly what the harness pins.
// harnesses/upstream-wave1/* use it this way. Migrating libs and
// dashdiag-libs to it is a separate follow-up, not done here.
package fuzzguard

import (
	"runtime"
	"time"
)

// FuzzGuardTimeout is the per-input wall-clock budget for a guarded call. Scaled
// up under the race detector (see fuzzGuardTimeoutScale in fuzzguard_race.go /
// fuzzguard_norace.go): -race instruments every memory access and slows
// execution ~10-20x, so the native budget would false-trip on ordinary inputs
// during a `go test -race` pass.
var FuzzGuardTimeout = 3 * time.Second * time.Duration(fuzzGuardTimeoutScale)

// FuzzGuard runs fn with a wall-clock deadline. If fn exceeds FuzzGuardTimeout —
// a hang, or a memory-amplification/decompression bomb that would otherwise
// balloon until the process's memory cap kills it — FuzzGuard reports it via
// fatalf (pass t.Fatalf) so the fuzzer saves the input as a reproducer, instead
// of the worker stalling or being killed with no attribution. A panic in fn
// propagates and is recorded by the fuzzer natively. label names the call under
// test, e.g. "mysql.readResultSetHeaderPacket".
//
// On timeout the goroutine running fn is left to finish on its own (it cannot
// be cancelled mid-call); the fuzzer stops at the recorded failure.
func FuzzGuard(fatalf func(format string, args ...any), label string, fn func()) {
	done := make(chan struct{})
	go func() { fn(); close(done) }()
	select {
	case <-done:
	case <-time.After(FuzzGuardTimeout):
		fatalf("%s exceeded %s — possible amplification or hang", label, FuzzGuardTimeout)
	}
}

// FuzzAssertBoundedAllocation measures runtime.MemStats.TotalAlloc across fn and
// fails (via fatalf, pass t.Fatalf) if the allocation exceeds a generous
// envelope relative to inputSize: baselineBytes + bytesPerInputByte*inputSize.
//
// Keyorix's own precedent (FuzzDigitorusPKCS7BoundedWork) uses
// baselineBytes=64<<20 (64 MiB), bytesPerInputByte=4096 (4 KiB). Callers should
// pick baselineBytes/bytesPerInputByte deliberately for their own target and
// state the reasoning in the calling test's doc comment.
//
// This bounds MEMORY; pair it with FuzzGuard (which bounds TIME) in the same
// fuzz iteration for the full "declared length/count drives disproportionate
// work" oracle.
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
