package libsfuzz

import (
	"testing"
	"time"
)

// TestFuzzGuard_FastCallPasses is the negative control: a call well under the
// timeout must not trip the guard.
func TestFuzzGuard_FastCallPasses(t *testing.T) {
	tripped := false
	fatalf := func(format string, args ...any) { tripped = true }
	FuzzGuard(fatalf, "fast-call", func() {})
	if tripped {
		t.Fatalf("FuzzGuard incorrectly tripped on a call that returns immediately")
	}
}

// TestFuzzGuard_SlowCallTrips is the positive control: FuzzGuard must actually
// detect a hang, not just pass everything through. Uses a temporarily-shortened
// timeout so this test itself runs fast.
func TestFuzzGuard_SlowCallTrips(t *testing.T) {
	orig := FuzzGuardTimeout
	FuzzGuardTimeout = 50 * time.Millisecond
	defer func() { FuzzGuardTimeout = orig }()

	tripped := false
	var msg string
	fatalf := func(format string, args ...any) {
		tripped = true
		msg = format
	}
	done := make(chan struct{})
	FuzzGuard(fatalf, "slow-call", func() {
		time.Sleep(200 * time.Millisecond)
		close(done)
	})
	if !tripped {
		t.Fatalf("FuzzGuard failed to detect a call that exceeded its timeout")
	}
	if msg == "" {
		t.Fatalf("FuzzGuard tripped but reported no message")
	}
	<-done // avoid leaking the goroutine past test completion
}

// TestFuzzAssertBoundedAllocation_WithinLimitPasses is the negative control: an
// allocation within the envelope must not trip the assertion.
func TestFuzzAssertBoundedAllocation_WithinLimitPasses(t *testing.T) {
	tripped := false
	fatalf := func(format string, args ...any) { tripped = true }
	FuzzAssertBoundedAllocation(fatalf, "small-alloc", 100, 64<<20, 4096, func() {
		_ = make([]byte, 1024) // 1KiB, far under the 64MiB+4KiB*100 envelope
	})
	if tripped {
		t.Fatalf("FuzzAssertBoundedAllocation incorrectly tripped on a small, proportionate allocation")
	}
}

// TestFuzzAssertBoundedAllocation_AmplificationTrips is the positive control:
// the assertion must actually detect a disproportionate allocation, not just
// pass everything through. Uses a small envelope so this test allocates only a
// few MB, not gigabytes.
func TestFuzzAssertBoundedAllocation_AmplificationTrips(t *testing.T) {
	tripped := false
	var msg string
	fatalf := func(format string, args ...any) {
		tripped = true
		msg = format
	}
	// inputSize=10, baseline=1KiB, perByte=1B -> limit = 1024 + 10 = 1034 bytes.
	// Allocating 10MiB for a 10-byte "input" is a ~10,000x amplification.
	FuzzAssertBoundedAllocation(fatalf, "amplifying-alloc", 10, 1024, 1, func() {
		_ = make([]byte, 10<<20)
	})
	if !tripped {
		t.Fatalf("FuzzAssertBoundedAllocation failed to detect a real amplification (10 bytes -> 10MiB)")
	}
	if msg == "" {
		t.Fatalf("FuzzAssertBoundedAllocation tripped but reported no message")
	}
}
