// Package libsfuzz's fuzzguard.go is a small, shared, reusable set of fuzz-target
// helpers: a wall-clock hang/amplification guard and a bounded-allocation
// assertion. Ported from Keyorix's own internal/fuzzutil (guard.go,
// guard_race.go, guard_norace.go) and the measurement technique
// internal/core/digitorus_boundedwork_fuzz_test.go's FuzzDigitorusPKCS7BoundedWork
// established against a real disclosed CVE (CVE-2026-45447, a ~130-byte input
// amplifying to ~1.8GB in digitorus/pkcs7's BER->DER parser) — that internal
// package can't be imported from outside the keyorix module (Go's internal/
// visibility rule, the same constraint every mirror-not-import harness in this
// campaign already works around), so this is a faithful port, not a wrapper.
//
// Every harness in this fuzz-corpus campaign that tests a "declared length/count
// drives an allocation" defect class (mysql, redis, and future third-party-lib
// or dashdiag targets) should use these two helpers directly instead of
// re-deriving a timeout or an allocation-envelope formula per harness.
//
// Copied verbatim (not yet merged to fuzz-corpus main) from commit bb38a775
// "fuzz(libs): shared FuzzGuard/FuzzAssertBoundedAllocation helper" for use by
// this padding-oracle research clone, per that commit's own instructions for
// consumers on a branch ahead of main.
package libsfuzz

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
// baselineBytes=64<<20 (64 MiB), bytesPerInputByte=4096 (4 KiB) — chosen to sit
// far above any legitimate parser's real footprint (GC/fuzzer noise is
// KiB-MiB scale) while still catching a genuine multi-order-of-magnitude
// amplification (the real CVE that motivated this pattern turned ~130 bytes
// into ~1.8GB — three orders of magnitude past even a generous envelope).
// Callers should pick baselineBytes/bytesPerInputByte deliberately for their
// own target rather than copying these defaults blindly if the target's own
// legitimate worst-case footprint is genuinely larger (state that reasoning in
// the calling test's doc comment, the way FuzzDigitorusPKCS7BoundedWork does).
//
// This bounds MEMORY; pair it with FuzzGuard (which bounds TIME) in the same
// fuzz iteration for the full "declared length/count drives disproportionate
// work" oracle — a disproportionate allocation can return fast (no hang) and
// still be a real memory-exhaustion DoS, which is exactly why this is a
// separate assertion from FuzzGuard's timeout, not a replacement for it.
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
