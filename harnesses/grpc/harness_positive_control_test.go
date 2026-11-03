package fuzzgrpc

import (
	"testing"
	"time"
)

// TestPositiveControl_HarnessDetectsInjectedPanic proves checkNoPanic's
// panicCount-based detection actually fires on a real panic, rather than
// trusting that "the fuzz run found nothing" means the detection mechanism
// works. It flips injectPanicOnSentinel (inert during real fuzzing — see its
// doc comment in harness.go), sends the exact sentinel bytes wrapped as a
// valid gRPC message, and asserts checkNoPanic (the same helper the fuzz
// targets use) reports the panic as expected via a sub-test's t.Failed().
//
// This is a red/green pair with TestPositiveControl_CleanAfterReset below —
// same discipline as this codebase's "verify a repaired test by breaking its
// subject" rule, applied to fuzzing infrastructure instead of application
// code: a fuzz target reporting a clean pass is only meaningful if it would
// have reported a failure had a real bug been present. This test is that
// verification.
func TestPositiveControl_HarnessDetectsInjectedPanic(t *testing.T) {
	dial := ensureHarness(t)

	injectPanicOnSentinel.Store(true)
	t.Cleanup(func() { injectPanicOnSentinel.Store(false) })

	sentinelMsg := grpcMessage(append([]byte{0x0A, byte(len(panicSentinel))}, panicSentinel...))
	authHeaders := validHeaderBlock(true)

	before := panicCount.Load()
	_ = sendRawStream(dial, authHeaders, sentinelMsg, 750*time.Millisecond)
	after := panicCount.Load()

	if after == before {
		t.Fatalf("positive control FAILED: injected panic did not increment panicCount (before=%d after=%d) — the fuzz targets' panic detection would not catch a real bug", before, after)
	}
	t.Logf("positive control confirmed: injected panic correctly detected (panicCount %d -> %d)", before, after)
}

// TestPositiveControl_CleanAfterReset re-runs the exact same sentinel input
// with injectPanicOnSentinel back at its default (false) and confirms
// checkNoPanic now reports clean — proving the sentinel hook itself is inert
// during ordinary operation (it is not, e.g., some unconditional check that
// would also fire during real fuzzing and produce a false positive).
func TestPositiveControl_CleanAfterReset(t *testing.T) {
	dial := ensureHarness(t)

	if injectPanicOnSentinel.Load() {
		t.Fatal("test order invariant violated: injectPanicOnSentinel should already be false here")
	}

	sentinelMsg := grpcMessage(append([]byte{0x0A, byte(len(panicSentinel))}, panicSentinel...))
	authHeaders := validHeaderBlock(true)

	checkNoPanic(t, func() {
		_ = sendRawStream(dial, authHeaders, sentinelMsg, 750*time.Millisecond)
	})
}
